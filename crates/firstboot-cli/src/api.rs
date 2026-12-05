//! The entry point for other FirstBoot crates: run a command and get its JSON lines back.
//!
//! This starts the `firstboot` binary (a short-lived process, so a panic or an `exit` in a command can never take
//! the caller down, and the caller keeps its own small memory footprint). Nothing is parsed from human output.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{json, Value};

/// Where the `firstboot` binary is: `$FIRSTBOOT_BIN`, then next to the running program (or one folder up), then the usual install paths.
pub fn binary_path() -> PathBuf {
    if let Some(p) = std::env::var_os("FIRSTBOOT_BIN") {
        return PathBuf::from(p);
    }
    // next to the running program, or one folder up (a test binary lives in `target/debug/deps`)
    if let Ok(me) = std::env::current_exe() {
        for dir in me.ancestors().skip(1).take(2) {
            let sibling = dir.join("firstboot");
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    for p in [
        "/opt/firstboot/current/firstboot",
        "/usr/local/bin/firstboot",
        "/usr/bin/firstboot",
    ] {
        if std::path::Path::new(p).is_file() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from("firstboot")
}

/// Runs `firstboot --json --plain <args>` and returns `(exit code, one JSON value per output line)`.
///
/// A destructive command still asks for confirmation: pass `--yes` in `args` after the caller has asked its own user.
/// A line that is not JSON (it should not happen) comes back as `{"tag":"text","message":"..."}`.
/// If the binary cannot be started the code is 127 and the only line is a `fail` object.
pub fn run_json(args: &[&str]) -> (i32, Vec<Value>) {
    run_json_with(args, &[], None)
}

/// Like [`run_json`], with extra environment variables (for example `FIRSTBOOT_ROOT`) and a text for the standard input
/// (a secret to read without echo, never put on the command line).
pub fn run_json_with(
    args: &[&str],
    env: &[(&str, &str)],
    stdin: Option<&str>,
) -> (i32, Vec<Value>) {
    let mut cmd = Command::new(binary_path());
    cmd.arg("--json")
        .arg("--plain")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return (
                127,
                vec![
                    json!({"tag":"fail","message":"cannot start firstboot","evidence":e.to_string()}),
                ],
            )
        }
    };
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        let _ = pipe.write_all(text.as_bytes());
    }
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => {
            return (
                127,
                vec![
                    json!({"tag":"fail","message":"cannot read firstboot","evidence":e.to_string()}),
                ],
            )
        }
    };
    let mut lines = parse_lines(&String::from_utf8_lossy(&out.stdout));
    // clap prints usage errors on stderr: give them back as a line so the caller sees why the code is 2
    if lines.is_empty() && !out.stderr.is_empty() {
        lines.push(
            json!({"tag":"fail","message":String::from_utf8_lossy(&out.stderr).trim().to_string()}),
        );
    }
    (out.status.code().unwrap_or(1), lines)
}

pub fn parse_lines(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|_| json!({"tag":"text","message":l})))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_become_values_and_text_is_wrapped() {
        let v = parse_lines("{\"tag\":\"ok\",\"message\":\"a\"}\n\nnot json\n");
        assert_eq!(v.len(), 2);
        assert_eq!(v[0]["tag"], "ok");
        assert_eq!(v[1]["tag"], "text");
    }
}
