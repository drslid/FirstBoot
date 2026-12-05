//! `firstboot-helper run`: stands in for the `firstboot` command. It sends the request to the daemon, prints what the
//! daemon returns (the JSON lines of `firstboot`) and exits with the exit code of the command.
//!
//! When the daemon cannot be reached, a command that only reads is run here, as the calling user (what the panel and
//! the MCP server did before the helper existed); anything that changes the machine answers "helper unavailable".

use std::io::{IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine;
use serde_json::json;

use crate::allow;
use crate::proto::{Request, Response, EXIT_BUSY, EXIT_REFUSED, EXIT_TIMEOUT, EXIT_UNAVAILABLE};
use crate::Identity;

pub struct Options {
    pub socket: PathBuf,
    /// Pass standard input to the command (the daemon only accepts it where the command takes some).
    pub stdin: bool,
    /// Used only to read, when the daemon is down.
    pub firstboot_bin: PathBuf,
}

fn say(tag: &str, kind: &str, message: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(
        out,
        "{}",
        json!({"tag": tag, "kind": kind, "message": message})
    );
}

/// Is this a read the caller could run itself? (The panel's list is the wider one.)
pub fn is_read_only(argv: &[String]) -> bool {
    allow::check(Identity::Panel, argv).is_ok_and(|p| !p.mutating && !p.stdin)
}

fn read_stdin() -> Result<Option<String>, String> {
    if std::io::stdin().is_terminal() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(allow::MAX_STDIN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read standard input: {e}"))?;
    if bytes.len() > allow::MAX_STDIN {
        return Err("standard input is too large".into());
    }
    Ok((!bytes.is_empty()).then(|| base64::engine::general_purpose::STANDARD.encode(bytes)))
}

fn unavailable(why: &str) -> i32 {
    say(
        "fail",
        "helper_unavailable",
        &format!("helper unavailable: {why}. Changes need the root helper (firstboot-helper.service); reading still works."),
    );
    EXIT_UNAVAILABLE
}

fn read_here(opts: &Options, argv: &[String]) -> i32 {
    eprintln!(
        "firstboot-helper: helper unavailable, reading as {}",
        std::env::var("USER").unwrap_or_else(|_| "this user".into())
    );
    match Command::new(&opts.firstboot_bin)
        .arg("--json")
        .arg("--plain")
        .args(argv.iter().filter(|a| *a != "--json" && *a != "--plain"))
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("LANG", "C")
        .stdin(Stdio::null())
        .status()
    {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => unavailable(&format!("cannot start firstboot: {e}")),
    }
}

pub fn run(opts: &Options, argv: Vec<String>) -> i32 {
    let stdin_b64 = if opts.stdin {
        match read_stdin() {
            Ok(v) => v,
            Err(why) => {
                say("fail", "usage", &why);
                return 2;
            }
        }
    } else {
        None
    };
    let mut stream = match UnixStream::connect(&opts.socket) {
        Ok(s) => s,
        Err(e) => {
            return if is_read_only(&argv) {
                read_here(opts, &argv)
            } else {
                unavailable(&format!(
                    "cannot reach {}: {}",
                    opts.socket.display(),
                    e.kind()
                ))
            };
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1000)));
    let mut line = serde_json::to_string(&Request { argv, stdin_b64 }).expect("a request is JSON");
    line.push('\n');
    // A daemon that refuses the caller answers without reading: a failed write is not yet a failure.
    let sent = stream.write_all(line.as_bytes());
    let mut raw = Vec::new();
    if let Err(e) = stream.take(4 * 1024 * 1024).read_to_end(&mut raw) {
        return unavailable(&format!("the helper stopped answering: {e}"));
    }
    if raw.is_empty() {
        return unavailable(&format!(
            "the helper closed the connection{}",
            sent.err().map(|e| format!(" ({e})")).unwrap_or_default()
        ));
    }
    let Ok(resp) = serde_json::from_slice::<Response>(&raw) else {
        return unavailable("the helper sent an answer that cannot be read");
    };
    relay(resp)
}

fn relay(resp: Response) -> i32 {
    if let Some(why) = resp.refused {
        say("fail", "refused", &format!("refused by the helper: {why}"));
        return EXIT_REFUSED;
    }
    if let Some(why) = resp.busy {
        say(
            "fail",
            "busy",
            &format!("the helper is busy: {why}. Try again in a moment."),
        );
        return EXIT_BUSY;
    }
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(resp.stdout.as_bytes());
    drop(out);
    let _ = std::io::stderr().write_all(resp.stderr.as_bytes());
    if resp.truncated {
        say("warn", "truncated", "the output was cut at 1 MiB");
    }
    if resp.timed_out {
        say(
            "fail",
            "timeout",
            "the command took too long and was stopped",
        );
        return EXIT_TIMEOUT;
    }
    resp.exit.unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split(' ').map(String::from).collect()
    }

    #[test]
    fn only_reads_fall_back_to_running_here() {
        for r in [
            "status",
            "--json --plain status",
            "ports",
            "app list",
            "vpn list",
            "block why ads.example.net",
            "check",
        ] {
            assert!(is_read_only(&v(r)), "{r}");
        }
        for w in [
            "vpn add Phone",
            "trust add 192.0.2.7",
            "app deploy x",
            "check --fix time-sync",
            "backup now",
            "setup",
            "status --root /x",
            "undo",
        ] {
            assert!(!is_read_only(&v(w)), "{w}");
        }
    }
}
