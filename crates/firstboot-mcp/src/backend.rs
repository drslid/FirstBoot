//! How tools reach the server: the `Backend` trait.
//!
//! `CliBackend` runs `firstboot <args> --json` without a shell, after checking the arguments
//! against a closed allowlist of command shapes. `FakeBackend` serves canned answers for tests.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;

/// Largest answer read from the CLI. Anything beyond is dropped.
const MAX_CLI_OUTPUT: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    /// The `firstboot` command refused the action (exit code 4).
    #[error("refused by a safety rule: {0}")]
    Refused(String),
    /// The command waits for something from the user (exit code 3).
    #[error("waiting for the owner: {0}")]
    Waiting(String),
    #[error("the command failed (exit code {code}): {message}")]
    Failed { code: i32, message: String },
    #[error("the command took too long")]
    Timeout,
    #[error("the arguments are not allowed: {0}")]
    NotAllowed(String),
    #[error("the firstboot command could not be started: {0}")]
    Unavailable(String),
}

#[async_trait]
pub trait Backend: Send + Sync {
    /// Run one command. `args` are the words after `firstboot`, without `--json`.
    async fn run(&self, args: &[String]) -> Result<Value, BackendError>;
}

/// One allowed command shape.
struct Shape {
    words: &'static [&'static str],
    positionals: usize,
    value_flags: &'static [&'static str],
    bool_flags: &'static [&'static str],
}

const YES: &[&str] = &["--dry-run", "--yes"];
const NONE: &[&str] = &[];

static ALLOWED: &[Shape] = &[
    Shape {
        words: &["status"],
        positionals: 0,
        value_flags: NONE,
        bool_flags: NONE,
    },
    Shape {
        words: &["ports"],
        positionals: 0,
        value_flags: NONE,
        bool_flags: NONE,
    },
    Shape {
        words: &["check"],
        positionals: 0,
        value_flags: NONE,
        bool_flags: NONE,
    },
    Shape {
        words: &["app", "list"],
        positionals: 0,
        value_flags: NONE,
        bool_flags: NONE,
    },
    Shape {
        words: &["app", "logs"],
        positionals: 1,
        value_flags: &["--tail"],
        bool_flags: NONE,
    },
    Shape {
        words: &["app", "deploy"],
        positionals: 1,
        value_flags: &["--image", "--domain"],
        bool_flags: YES,
    },
    Shape {
        words: &["app", "update"],
        positionals: 1,
        value_flags: &["--image"],
        bool_flags: YES,
    },
    Shape {
        words: &["app", "rollback"],
        positionals: 1,
        value_flags: NONE,
        bool_flags: YES,
    },
    Shape {
        words: &["app", "restart"],
        positionals: 1,
        value_flags: NONE,
        bool_flags: YES,
    },
    Shape {
        words: &["vpn", "list"],
        positionals: 0,
        value_flags: NONE,
        bool_flags: NONE,
    },
    Shape {
        words: &["vpn", "add"],
        positionals: 1,
        value_flags: &["--guest"],
        bool_flags: YES,
    },
    Shape {
        words: &["vpn", "revoke"],
        positionals: 1,
        value_flags: NONE,
        bool_flags: YES,
    },
    Shape {
        words: &["block", "status"],
        positionals: 0,
        value_flags: NONE,
        bool_flags: NONE,
    },
    Shape {
        words: &["block", "why"],
        positionals: 1,
        value_flags: NONE,
        bool_flags: NONE,
    },
    Shape {
        words: &["block", "allow"],
        positionals: 1,
        value_flags: NONE,
        bool_flags: YES,
    },
    Shape {
        words: &["block", "deny"],
        positionals: 1,
        value_flags: NONE,
        bool_flags: YES,
    },
    Shape {
        words: &["backup", "list"],
        positionals: 0,
        value_flags: NONE,
        bool_flags: NONE,
    },
    Shape {
        words: &["backup", "now"],
        positionals: 0,
        value_flags: NONE,
        bool_flags: YES,
    },
    Shape {
        words: &["update", "check"],
        positionals: 0,
        value_flags: NONE,
        bool_flags: NONE,
    },
    Shape {
        words: &["update", "apply"],
        positionals: 1,
        value_flags: NONE,
        bool_flags: YES,
    },
    Shape {
        words: &["ban", "add"],
        positionals: 1,
        value_flags: &["--for"],
        bool_flags: YES,
    },
];

/// `ban add` from an assistant: one address, and a duration of at most 24 hours that is never
/// left out (the helper enforces the same). `trust add` is not on the list at all.
fn check_ban(args: &[String]) -> Result<(), BackendError> {
    let deny = |m: &str| Err(BackendError::NotAllowed(m.to_string()));
    let rest = &args[2..];
    let address = rest.iter().find(|a| !a.starts_with('-'));
    if !address.is_some_and(|a| !a.contains('/') && crate::validate::public_address(a).is_ok()) {
        return deny("ban add takes one public address, not a range");
    }
    let duration = rest
        .iter()
        .position(|a| a == "--for")
        .and_then(|i| rest.get(i + 1));
    if !duration.is_some_and(|d| crate::validate::day_duration(d).is_ok()) {
        return deny("ban add needs --for with a duration of at most 24 hours");
    }
    Ok(())
}

/// Check `args` against the allowlist. Returns an error naming the first problem.
pub fn check_allowed(args: &[String]) -> Result<(), BackendError> {
    let deny = |m: &str| Err(BackendError::NotAllowed(m.to_string()));
    if args.is_empty() || args.len() > 12 {
        return deny("wrong number of arguments");
    }
    if args
        .iter()
        .any(|a| a.is_empty() || a.len() > 400 || a.chars().any(|c| c.is_control()))
    {
        return deny("an argument is empty, too long or has control characters");
    }
    let Some(shape) = ALLOWED
        .iter()
        .find(|s| args.len() >= s.words.len() && s.words.iter().zip(args).all(|(w, a)| w == a))
    else {
        return deny("this command is not on the allowlist");
    };
    let mut positionals = 0;
    let mut i = shape.words.len();
    while i < args.len() {
        let a = &args[i];
        if let Some(flag) = a.strip_prefix("--") {
            let flag = format!("--{flag}");
            if shape.bool_flags.contains(&flag.as_str()) {
                i += 1;
            } else if shape.value_flags.contains(&flag.as_str()) {
                if i + 1 >= args.len() {
                    return deny("a flag has no value");
                }
                i += 2;
            } else {
                return deny("this flag is not allowed");
            }
        } else if a.starts_with('-') {
            return deny("short flags are not allowed");
        } else {
            positionals += 1;
            if positionals > shape.positionals {
                return deny("too many arguments");
            }
            i += 1;
        }
    }
    if shape.words == ["ban", "add"] {
        check_ban(args)?;
    }
    Ok(())
}

pub struct CliBackend {
    pub bin: PathBuf,
    pub timeout: Duration,
}

impl CliBackend {
    pub fn new(bin: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            bin: bin.into(),
            timeout,
        }
    }
}

#[async_trait]
impl Backend for CliBackend {
    async fn run(&self, args: &[String]) -> Result<Value, BackendError> {
        check_allowed(args)?;
        let mut cmd = tokio::process::Command::new(&self.bin);
        cmd.args(args)
            .arg("--json")
            .arg("--plain")
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("NO_COLOR", "1")
            .env("LANG", "C.UTF-8")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| BackendError::Unavailable(e.kind().to_string()))?;
        let mut out = child.stdout.take().expect("piped");
        let mut err = child.stderr.take().expect("piped");
        let work = async {
            let read_out = async {
                let mut o = Vec::new();
                let _ = (&mut out)
                    .take(MAX_CLI_OUTPUT as u64)
                    .read_to_end(&mut o)
                    .await;
                o
            };
            let read_err = async {
                let mut e = Vec::new();
                let _ = (&mut err).take(64 * 1024).read_to_end(&mut e).await;
                e
            };
            let (o, e) = tokio::join!(read_out, read_err);
            let status = child.wait().await;
            (o, e, status)
        };
        let (o, e, status) = tokio::time::timeout(self.timeout, work)
            .await
            .map_err(|_| BackendError::Timeout)?;
        let code = status
            .map_err(|e| BackendError::Unavailable(e.to_string()))?
            .code()
            .unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&o).trim().to_string();
        let stderr = String::from_utf8_lossy(&e).trim().to_string();
        let parsed = parse_output(&stdout);
        // Exit 1 is "something needs attention" for these read commands and "failed" for the others.
        let attention = matches!(args[0].as_str(), "status" | "ports" | "check");
        match code {
            0 => Ok(parsed.unwrap_or_else(|| json!({ "text": stdout }))),
            1 if attention && parsed.is_some() => Ok(parsed.unwrap_or_default()),
            3 => Err(BackendError::Waiting(failure_message(
                &parsed, &stdout, &stderr,
            ))),
            4 => Err(BackendError::Refused(failure_message(
                &parsed, &stdout, &stderr,
            ))),
            _ => Err(BackendError::Failed {
                code,
                message: failure_message(&parsed, &stdout, &stderr),
            }),
        }
    }
}

/// The CLI prints either one JSON document or one JSON object per line.
fn parse_output(stdout: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(stdout) {
        return Some(v);
    }
    let lines: Option<Vec<Value>> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).ok())
        .collect();
    lines.filter(|l| !l.is_empty()).map(Value::Array)
}

/// Why a command failed: the message of its `fail` record, else standard error, else the first output.
fn failure_message(parsed: &Option<Value>, stdout: &str, stderr: &str) -> String {
    let from_records = parsed.as_ref().and_then(|v| match v {
        Value::Array(a) => a
            .iter()
            .find(|r| r["tag"] == "fail")
            .or_else(|| a.first())
            .and_then(|r| r["message"].as_str().map(str::to_string)),
        Value::Object(_) => v["message"].as_str().map(str::to_string),
        _ => None,
    });
    match from_records {
        Some(m) => crate::util::truncate_chars(&m, 500),
        None => first_line(stderr, stdout),
    }
}

fn first_line(a: &str, b: &str) -> String {
    let s = if a.is_empty() { b } else { a };
    crate::util::truncate_chars(s, 500)
}

/// A backend for tests and demos: records the calls and answers from a table.
#[derive(Default)]
pub struct FakeBackend {
    calls: Mutex<Vec<Vec<String>>>,
    answers: Mutex<HashMap<String, Result<Value, String>>>,
    delay: Mutex<Option<Duration>>,
}

impl FakeBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Answer commands that start with `prefix` (the words joined by a space) with `value`.
    pub fn answer(&self, prefix: &str, value: Value) {
        self.answers
            .lock()
            .unwrap()
            .insert(prefix.to_string(), Ok(value));
    }

    pub fn fail(&self, prefix: &str, message: &str) {
        self.answers
            .lock()
            .unwrap()
            .insert(prefix.to_string(), Err(message.to_string()));
    }

    pub fn set_delay(&self, d: Duration) {
        *self.delay.lock().unwrap() = Some(d);
    }

    pub fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl Backend for FakeBackend {
    async fn run(&self, args: &[String]) -> Result<Value, BackendError> {
        check_allowed(args)?;
        self.calls.lock().unwrap().push(args.to_vec());
        let delay = *self.delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        let joined = args.join(" ");
        let answers = self.answers.lock().unwrap();
        let best = answers
            .iter()
            .filter(|(p, _)| joined == **p || joined.starts_with(&format!("{p} ")))
            .max_by_key(|(p, _)| p.len());
        match best {
            Some((_, Ok(v))) => Ok(v.clone()),
            Some((_, Err(m))) => Err(BackendError::Failed {
                code: 1,
                message: m.clone(),
            }),
            None => Ok(json!({ "ok": true, "command": joined })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn allowlist_accepts_known_shapes() {
        for ok in [
            a(&["status"]),
            a(&["app", "logs", "shop", "--tail", "100"]),
            a(&[
                "app",
                "deploy",
                "shop",
                "--image",
                "nginx:1",
                "--domain",
                "a.example.com",
                "--yes",
            ]),
            a(&["vpn", "add", "Phone", "--guest", "7d", "--dry-run"]),
        ] {
            assert!(check_allowed(&ok).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn ban_is_one_address_for_at_most_a_day_and_trust_is_gone() {
        for ok in [
            a(&["ban", "add", "8.8.8.8", "--for", "1d", "--yes"]),
            a(&["ban", "add", "8.8.8.8", "--for", "90m", "--dry-run"]),
            a(&["ban", "add", "2a00:1450:4007::200e", "--for", "24h"]),
        ] {
            assert!(check_allowed(&ok).is_ok(), "{ok:?}");
        }
        for no in [
            a(&["trust", "add", "8.8.8.8"]),
            a(&["trust", "add", "8.8.8.8", "--for", "1d", "--reason", "x"]),
            a(&["ban", "add", "8.8.8.8"]),
            a(&["ban", "add", "8.8.8.8", "--for", "2d"]),
            a(&["ban", "add", "8.8.8.8", "--for", "25h"]),
            a(&["ban", "add", "8.8.8.0/24", "--for", "1d"]),
            a(&["ban", "add", "8.8.8.8/32", "--for", "1d"]),
            a(&["ban", "add", "10.0.0.1", "--for", "1d"]),
            a(&["ban", "add", "8.8.8.8", "--for", "1d", "--reason", "x"]),
        ] {
            assert!(check_allowed(&no).is_err(), "{no:?}");
        }
    }

    #[test]
    fn allowlist_rejects_everything_else() {
        for no in [
            a(&[]),
            a(&["shell", "shop"]),
            a(&["app", "shell", "shop"]),
            a(&["app", "env", "shop"]),
            a(&["app", "logs", "shop", "--follow"]),
            a(&["app", "logs", "shop", "-f"]),
            a(&["app", "logs", "a", "b"]),
            a(&["app", "logs", "shop", "--tail"]),
            a(&["status", "--fix", "x"]),
            a(&["lockdown"]),
            a(&["mcp", "disable"]),
            a(&["app", "restart", "x\ny"]),
            a(&["uninstall"]),
            a(&["app", "restart", ""]),
        ] {
            assert!(check_allowed(&no).is_err(), "{no:?}");
        }
    }

    #[tokio::test]
    async fn cli_backend_runs_without_a_shell_and_parses_json() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("firstboot");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
if [ \"$1\" = status ]; then echo '{\"tag\":\"ok\",\"message\":\"up\",\"args\":\"'\"$*\"'\"}'; echo '{\"tag\":\"warn\",\"message\":\"one thing\"}'; exit 1; fi\n\
if [ \"$1\" = ports ]; then echo nope >&2; exit 4; fi\n\
if [ \"$1\" = app ] && [ \"$2\" = restart ]; then echo '{\"tag\":\"run\",\"message\":\"restarting\"}'; echo '{\"tag\":\"fail\",\"message\":\"no app named shop\"}'; exit 1; fi\n\
if [ \"$1\" = app ] && [ \"$2\" = list ]; then echo 'plain words'; exit 0; fi\n\
sleep 5\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let b = CliBackend::new(&script, Duration::from_millis(800));
        // One JSON object per line becomes an array; exit 1 on `status` is "needs attention", not a failure.
        let v = b.run(&a(&["status"])).await.unwrap();
        assert_eq!(v[0]["args"], "status --json --plain");
        assert_eq!(v[1]["tag"], "warn");
        // Exit 1 on a change is a failure, with the message of the `fail` record.
        match b.run(&a(&["app", "restart", "shop"])).await {
            Err(BackendError::Failed { code: 1, message }) => {
                assert_eq!(message, "no app named shop")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            b.run(&a(&["app", "list"])).await.unwrap()["text"],
            "plain words"
        );
        assert!(matches!(
            b.run(&a(&["ports"])).await,
            Err(BackendError::Refused(_))
        ));
        assert!(matches!(
            b.run(&a(&["check"])).await,
            Err(BackendError::Timeout)
        ));
        assert!(matches!(
            b.run(&a(&["status", "; id"])).await,
            Err(BackendError::NotAllowed(_))
        ));
    }
}
