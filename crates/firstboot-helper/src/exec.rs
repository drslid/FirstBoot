//! Running `firstboot`: no shell, a cleaned environment, a time limit, a cap on what is read back.

use std::io::{Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::proto::EXIT_TIMEOUT;

const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const MAX_STDERR: usize = 64 * 1024;

#[derive(Debug, Default)]
pub struct Outcome {
    pub exit: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
    pub timed_out: bool,
}

pub struct Limits {
    pub timeout: Duration,
    pub max_stdout: usize,
}

/// Reads to the end. Keeps the first `cap` bytes and throws the rest away, so the child never blocks on a full pipe.
fn drain(mut r: impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut cut = false;
    let mut buf = [0u8; 8192];
    while let Ok(n) = r.read(&mut buf) {
        if n == 0 {
            break;
        }
        let room = cap.saturating_sub(kept.len());
        kept.extend_from_slice(&buf[..n.min(room)]);
        cut |= n > room;
    }
    (kept, cut)
}

fn kill_group(pid: u32) {
    if let Some(p) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(p, rustix::process::Signal::KILL);
    }
}

/// `<bin> --json --plain <args>` in `cwd`, with `stdin` if given, as the user that runs the helper.
pub fn run(
    bin: &Path,
    cwd: &Path,
    args: &[String],
    stdin: Option<Vec<u8>>,
    limits: &Limits,
) -> std::io::Result<Outcome> {
    let mut cmd = Command::new(bin);
    cmd.arg("--json")
        .arg("--plain")
        .args(args)
        .env_clear()
        .env("PATH", PATH)
        .env("LANG", "C")
        .current_dir(cwd)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // its own process group, so that a timeout stops the children as well
        .process_group(0);
    // "Text file busy": another thread forked while the command file was still open for writing; a moment fixes it.
    let mut tries = 0;
    let mut child = loop {
        match cmd.spawn() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            other => break other?,
        }
    };
    let pid = child.id();

    if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
        std::thread::spawn(move || {
            let _ = pipe.write_all(&data);
        });
    }
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    let (stdout, stderr) = (
        child.stdout.take().expect("piped"),
        child.stderr.take().expect("piped"),
    );
    let cap = limits.max_stdout;
    std::thread::spawn(move || {
        let _ = out_tx.send(drain(stdout, cap));
    });
    std::thread::spawn(move || {
        let _ = err_tx.send(drain(stderr, MAX_STDERR));
    });

    let deadline = Instant::now() + limits.timeout;
    let mut timed_out = false;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            kill_group(pid);
            break child.wait()?;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // a grandchild that kept a pipe open must not hold the answer back
    let grace = Duration::from_secs(if timed_out { 1 } else { 5 });
    let (stdout, truncated) = out_rx.recv_timeout(grace).unwrap_or_default();
    let (stderr, _) = err_rx.recv_timeout(grace).unwrap_or_default();
    let exit = if timed_out {
        EXIT_TIMEOUT
    } else {
        status
            .code()
            .or_else(|| status.signal().map(|s| 128 + s))
            .unwrap_or(1)
    };
    Ok(Outcome {
        exit,
        stdout,
        stderr,
        truncated,
        timed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A fake `firstboot`: a shell script.
    pub fn fake(dir: &Path, body: &str) -> std::path::PathBuf {
        let p = dir.join("firstboot");
        let tmp = dir.join("firstboot.tmp");
        std::fs::write(&tmp, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&tmp, &p).unwrap();
        p
    }

    fn limits(secs: u64, cap: usize) -> Limits {
        Limits {
            timeout: Duration::from_secs(secs),
            max_stdout: cap,
        }
    }

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn it_adds_json_and_plain_and_relays_output_and_exit_code() {
        let d = tempfile::tempdir().unwrap();
        let bin = fake(
            d.path(),
            r#"echo "{\"tag\":\"ok\",\"message\":\"$*\"}"; echo oops >&2; exit 1"#,
        );
        let o = run(
            &bin,
            d.path(),
            &args(&["status", "--yes"]),
            None,
            &limits(10, 1024),
        )
        .unwrap();
        assert_eq!(o.exit, 1);
        assert_eq!(
            String::from_utf8_lossy(&o.stdout).trim(),
            r#"{"tag":"ok","message":"--json --plain status --yes"}"#
        );
        assert_eq!(String::from_utf8_lossy(&o.stderr).trim(), "oops");
        assert!(!o.truncated && !o.timed_out);
    }

    #[test]
    fn the_environment_is_cleaned_and_no_shell_reads_the_words() {
        let d = tempfile::tempdir().unwrap();
        let bin = fake(d.path(), "env | sort; echo \"arg:$3\"");
        std::env::set_var("FIRSTBOOT_HELPER_TEST_LEAK", "yes");
        std::env::set_var("FIRSTBOOT_ROOT", "/tmp/leak");
        let o = run(&bin, d.path(), &args(&["$(id)"]), None, &limits(10, 4096)).unwrap();
        let out = String::from_utf8_lossy(&o.stdout).to_string();
        assert!(
            out.contains("LANG=C") && out.contains("PATH=/usr/local/sbin"),
            "{out}"
        );
        assert!(
            !out.contains("LEAK") && !out.contains("FIRSTBOOT_ROOT"),
            "{out}"
        );
        assert!(
            out.contains("arg:$(id)"),
            "the word reaches the command untouched: {out}"
        );
        let vars = out
            .lines()
            .filter(|l| l.contains('=') && !l.starts_with("arg:"))
            .count();
        assert!(vars <= 4, "only PATH, LANG and what the shell adds: {out}");
    }

    #[test]
    fn standard_input_reaches_the_command() {
        let d = tempfile::tempdir().unwrap();
        let bin = fake(d.path(), "cat");
        let o = run(
            &bin,
            d.path(),
            &args(&["app"]),
            Some(b"hello".to_vec()),
            &limits(10, 1024),
        )
        .unwrap();
        assert_eq!(o.stdout, b"hello");
        let none = fake(d.path(), "cat; echo end");
        let o = run(&none, d.path(), &args(&["app"]), None, &limits(10, 1024)).unwrap();
        assert_eq!(
            o.stdout, b"end\n",
            "no input means /dev/null, never the helper's own input"
        );
    }

    #[test]
    fn a_command_that_runs_too_long_is_killed_with_its_children() {
        let d = tempfile::tempdir().unwrap();
        let marker = d.path().join("child-lived");
        let bin = fake(
            d.path(),
            &format!(
                "(sleep 3; touch {}) &\necho started\nsleep 30",
                marker.display()
            ),
        );
        let t = Instant::now();
        let o = run(&bin, d.path(), &args(&["status"]), None, &limits(1, 1024)).unwrap();
        assert!(o.timed_out && o.exit == EXIT_TIMEOUT);
        assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
        assert_eq!(
            String::from_utf8_lossy(&o.stdout).trim(),
            "started",
            "what was printed before the stop is kept"
        );
        std::thread::sleep(Duration::from_millis(3500));
        assert!(!marker.exists(), "the child of the command was stopped too");
    }

    #[test]
    fn output_is_capped_and_the_command_is_not_stuck_on_a_full_pipe() {
        let d = tempfile::tempdir().unwrap();
        let bin = fake(
            d.path(),
            "yes '{\"tag\":\"data\"}' | head -c 3000000; echo done >&2; exit 0",
        );
        let o = run(
            &bin,
            d.path(),
            &args(&["status"]),
            None,
            &limits(20, 1024 * 1024),
        )
        .unwrap();
        assert_eq!(o.stdout.len(), 1024 * 1024);
        assert!(o.truncated);
        assert_eq!(o.exit, 0);
        assert_eq!(String::from_utf8_lossy(&o.stderr).trim(), "done");
    }

    #[test]
    fn a_signal_is_an_exit_code_and_a_missing_binary_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let bin = fake(d.path(), "kill -9 $$");
        let o = run(&bin, d.path(), &args(&["status"]), None, &limits(10, 64)).unwrap();
        assert_eq!(o.exit, 137);
        assert!(run(
            &d.path().join("nope"),
            d.path(),
            &args(&["status"]),
            None,
            &limits(1, 64)
        )
        .is_err());
    }
}
