//! The audit log: one JSON line per request, in a file only root reads. Secrets are cut out of the words first.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

pub const REDACTED: &str = "<redacted>";
const MAX_LOGGED_WORDS: usize = 40;
const MAX_LOGGED_CHARS: usize = 120;
/// The log is moved to `<name>.1` when it passes this size (the older `.1` is dropped).
const MAX_BYTES: u64 = 8 * 1024 * 1024;

/// A flag whose value is a secret when its name holds one of these.
const SECRET_FLAGS: [&str; 8] = [
    "secret",
    "password",
    "passwd",
    "pass",
    "token",
    "key",
    "credential",
    "auth",
];
const SECRET_PREFIXES: [&str; 8] = [
    "fbmcp_",
    "sk-",
    "ghp_",
    "gho_",
    "github_pat_",
    "xoxb-",
    "eyJ",
    "-----BEGIN",
];

fn secret_flag(flag: &str) -> bool {
    let f = flag.trim_start_matches('-').to_ascii_lowercase();
    SECRET_FLAGS.iter().any(|s| f.contains(s))
}

/// A word that looks like a credential whatever flag it follows: a known prefix, a long run of token characters
/// (hex, base64, base64url) or a URL with a password in it.
fn secret_looking(w: &str) -> bool {
    if w.len() >= 16 && SECRET_PREFIXES.iter().any(|p| w.starts_with(p))
        || w.starts_with("-----BEGIN")
    {
        return true;
    }
    if let Some(rest) = w.split_once("://").map(|(_, r)| r) {
        if let Some((auth, _)) = rest.split_once('@') {
            if !auth.contains('/') {
                return true;
            }
        }
    }
    w.len() >= 32
        && w.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b))
}

fn clip(w: &str) -> String {
    if w.chars().count() > MAX_LOGGED_CHARS {
        let mut s: String = w.chars().take(MAX_LOGGED_CHARS).collect();
        s.push('…');
        s
    } else {
        w.to_string()
    }
}

/// The words as they may be written to the log.
pub fn redact_argv(argv: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut hide_next = false;
    for w in argv.iter().take(MAX_LOGGED_WORDS) {
        if hide_next {
            hide_next = false;
            out.push(REDACTED.to_string());
        } else if secret_looking(w) {
            out.push(REDACTED.to_string());
        } else if let Some((flag, _)) = w
            .split_once('=')
            .filter(|(f, _)| f.starts_with("--") && secret_flag(f))
        {
            out.push(format!("{flag}={REDACTED}"));
        } else if w.starts_with("--") && secret_flag(w) {
            hide_next = true;
            out.push(clip(w));
        } else {
            out.push(clip(w));
        }
    }
    if argv.len() > MAX_LOGGED_WORDS {
        out.push(format!("…(+{} more)", argv.len() - MAX_LOGGED_WORDS));
    }
    out
}

/// `2026-12-05T17:20:17Z`
pub fn rfc3339(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // days since 1970-01-01 to a civil date (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub struct Record<'a> {
    /// `panel`, `mcp` or `uid:1234` for a caller that is not an identity.
    pub who: &'a str,
    pub uid: Option<u32>,
    pub argv: &'a [String],
    /// `ok`, `failed`, `refused`, `busy`, `timeout` or `error`.
    pub outcome: &'a str,
    pub exit: Option<i32>,
    pub reason: Option<&'a str>,
    pub millis: u128,
}

pub struct Audit {
    path: PathBuf,
    lock: Mutex<()>,
}

impl Audit {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn open(&self) -> std::io::Result<File> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        if std::fs::metadata(&self.path).is_ok_and(|m| m.len() > MAX_BYTES) {
            let _ = std::fs::rename(&self.path, self.path.with_extension("log.1"));
        }
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        if f.metadata()?.permissions().mode() & 0o777 != 0o600 {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(f)
    }

    pub fn write(&self, r: &Record) {
        let mut line = json!({
            "time": rfc3339(SystemTime::now()),
            "identity": r.who,
            "uid": r.uid,
            "argv": redact_argv(r.argv),
            "outcome": r.outcome,
            "exit": r.exit,
            "duration_ms": r.millis as u64,
        });
        if let Some(reason) = r.reason {
            line["reason"] = json!(clip(reason));
        }
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let written = self.open().and_then(|mut f| writeln!(f, "{line}"));
        if let Err(e) = written {
            eprintln!(
                "firstboot-helper: cannot write {}: {e}",
                self.path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(a: &[&str]) -> Vec<String> {
        redact_argv(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn values_of_secret_flags_are_cut_out_in_both_forms() {
        assert_eq!(
            w(&["backup", "targets", "add", "--s3-secret", "abc", "--yes"]),
            ["backup", "targets", "add", "--s3-secret", REDACTED, "--yes"]
        );
        assert_eq!(
            w(&["x", "--password=hunter2"]),
            ["x".to_string(), format!("--password={REDACTED}")]
        );
        assert_eq!(
            w(&["mcp", "grant", "--TOKEN", "t"]),
            ["mcp", "grant", "--TOKEN", REDACTED]
        );
        assert_eq!(
            w(&["x", "--api-key", "k", "--name", "n"]),
            ["x", "--api-key", REDACTED, "--name", "n"]
        );
    }

    #[test]
    fn credentials_are_cut_out_wherever_they_appear() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef";
        for secret in [
            "fbmcp_0123456789abcdef",
            hex,
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/==",
            "eyJhbGciOiJIUzI1NiJ9.e30.xyz",
            "https://user:pw@example.com/x",
            "-----BEGIN PRIVATE KEY-----",
            "ghp_0123456789abcdefghij",
        ] {
            assert_eq!(
                w(&["app", "restart", secret]),
                ["app", "restart", REDACTED],
                "{secret}"
            );
        }
    }

    #[test]
    fn ordinary_words_stay() {
        let a = w(&[
            "trust",
            "add",
            "192.0.2.7",
            "--for",
            "30d",
            "--reason",
            "my office",
            "status.example.com",
            "shop-1.v2",
        ]);
        assert_eq!(
            a,
            [
                "trust",
                "add",
                "192.0.2.7",
                "--for",
                "30d",
                "--reason",
                "my office",
                "status.example.com",
                "shop-1.v2"
            ]
        );
    }

    #[test]
    fn long_words_and_long_requests_are_cut() {
        let long = "é".repeat(500);
        let a = w(&[long.as_str()]);
        assert_eq!(a[0].chars().count(), MAX_LOGGED_CHARS + 1);
        let many: Vec<String> = (0..100).map(|i| format!("w{i}")).collect();
        let r = redact_argv(&many);
        assert_eq!(r.len(), MAX_LOGGED_WORDS + 1);
        assert!(r.last().unwrap().contains("+60 more"));
    }

    #[test]
    fn dates_are_right() {
        let at = |s| rfc3339(UNIX_EPOCH + std::time::Duration::from_secs(s));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(at(1_796_491_217), "2026-12-05T17:20:17Z");
    }

    #[test]
    fn lines_are_json_and_the_file_is_private() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("sub/helper.log");
        let audit = Audit::new(&log);
        let argv = vec![
            "trust".to_string(),
            "add".into(),
            "x\ny".into(),
            "--token".into(),
            "s3cret".into(),
        ];
        audit.write(&Record {
            who: "panel",
            uid: Some(998),
            argv: &argv,
            outcome: "refused",
            exit: None,
            reason: Some("bad\nword"),
            millis: 3,
        });
        audit.write(&Record {
            who: "mcp",
            uid: Some(997),
            argv: &argv[..2],
            outcome: "ok",
            exit: Some(0),
            reason: None,
            millis: 12,
        });
        let text = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            text.lines().count(),
            2,
            "a newline in a word never makes a second line"
        );
        assert!(!text.contains("s3cret"));
        let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first["identity"], "panel");
        assert_eq!(first["argv"][2], "x\ny");
        assert_eq!(first["argv"][4], REDACTED);
        assert_eq!(first["outcome"], "refused");
        assert!(first["time"].as_str().unwrap().ends_with('Z'));
        assert_eq!(
            std::fs::metadata(&log).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // an existing file with loose permissions is tightened
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644)).unwrap();
        audit.write(&Record {
            who: "mcp",
            uid: None,
            argv: &[],
            outcome: "ok",
            exit: Some(0),
            reason: None,
            millis: 0,
        });
        assert_eq!(
            std::fs::metadata(&log).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
