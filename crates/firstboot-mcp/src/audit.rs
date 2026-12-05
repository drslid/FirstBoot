//! The audit log: append-only JSON lines.
//!
//! One line per event: `{"ts":"...","event":"tool_call","client":"...","tool":"...",...}`.
//! Arguments are redacted and bounded before they are written.
//!
//! Two files, so that traffic from anyone cannot push out the record of what the owner's grants did:
//!
//! * `audit.jsonl`: what happens under a signed-in owner or a valid token (approvals, tokens,
//!   tool calls, revocations, alerts). Rotated at 10 MB; four older generations are kept
//!   (`audit.jsonl.1` newest to `.4`).
//! * `audit-public.jsonl`: what unauthenticated requests cause (bad tokens, refused authorization
//!   requests, failed sign-ins, registrations). Rotated at 2 MB, two generations. Each source address
//!   is logged at most once a minute per kind of event (the line says how many it left out), and the
//!   whole file takes at most 120 lines a minute.
//!
//! The files are opened without following symbolic links and created with mode 0640.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::{redact, util};

const ROTATE_AT: u64 = 10 * 1024 * 1024;
const GENERATIONS: u32 = 4;
const PUBLIC_ROTATE_AT: u64 = 2 * 1024 * 1024;
const PUBLIC_GENERATIONS: u32 = 2;
const MAX_FIELD_CHARS: usize = 600;
const PUBLIC_EVERY: Duration = Duration::from_secs(60);
const PUBLIC_PER_MINUTE: u32 = 120;
const PUBLIC_KEYS_MAX: usize = 4096;

/// Which public lines may be written now: once a minute per key, and a ceiling for the file.
struct PublicGate {
    keys: HashMap<String, (Instant, u32)>,
    minute_start: Instant,
    minute_count: u32,
    dropped: u32,
}

impl PublicGate {
    /// `Some((similar, dropped))`: write the line; that many lines were left out since the last one.
    /// `None`: skip it.
    fn admit(&mut self, key: &str, now: Instant) -> Option<(u32, u32)> {
        if now.duration_since(self.minute_start) >= PUBLIC_EVERY {
            self.minute_start = now;
            self.minute_count = 0;
        }
        if self.minute_count >= PUBLIC_PER_MINUTE {
            self.dropped += 1;
            return None;
        }
        if let Some((at, n)) = self.keys.get_mut(key) {
            if now.duration_since(*at) < PUBLIC_EVERY {
                *n += 1;
                return None;
            }
        }
        if self.keys.len() >= PUBLIC_KEYS_MAX && !self.keys.contains_key(key) {
            self.keys
                .retain(|_, (t, _)| now.duration_since(*t) < PUBLIC_EVERY);
            if self.keys.len() >= PUBLIC_KEYS_MAX {
                self.dropped += 1;
                return None;
            }
        }
        let similar = self.keys.get(key).map_or(0, |(_, n)| *n);
        self.keys.insert(key.to_string(), (now, 0));
        self.minute_count += 1;
        Some((similar, std::mem::take(&mut self.dropped)))
    }
}

pub struct Audit {
    path: PathBuf,
    public_path: PathBuf,
    lock: Mutex<()>,
    gate: Mutex<PublicGate>,
}

/// `<dir>/audit-public.jsonl` next to `<dir>/audit.jsonl`.
fn public_of(path: &Path) -> PathBuf {
    let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or("audit");
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("jsonl");
    path.with_file_name(format!("{name}-public.{ext}"))
}

impl Audit {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        Self {
            public_path: public_of(&path),
            path,
            lock: Mutex::new(()),
            gate: Mutex::new(PublicGate {
                keys: HashMap::new(),
                minute_start: Instant::now(),
                minute_count: 0,
                dropped: 0,
            }),
        }
    }

    /// The file of events caused by unauthenticated requests.
    pub fn public_file(&self) -> &Path {
        &self.public_path
    }

    fn line(event: &str, fields: Value) -> String {
        let mut line = Map::new();
        line.insert("ts".into(), json!(util::rfc3339(util::now())));
        line.insert("event".into(), json!(event));
        if let Value::Object(m) = fields {
            for (k, mut v) in m {
                redact::redact_value(&mut v);
                line.insert(k, bound(v));
            }
        }
        let mut text = serde_json::to_string(&Value::Object(line)).unwrap_or_default();
        text.push('\n');
        text
    }

    /// Write one event. `fields` must be a JSON object.
    pub fn log(&self, event: &str, fields: Value) {
        let text = Self::line(event, fields);
        let _g = self.lock.lock().unwrap();
        if let Err(e) = append(&self.path, text.as_bytes(), ROTATE_AT, GENERATIONS) {
            eprintln!("firstboot-mcp: cannot write the audit log: {e}");
        }
    }

    /// Write an event that anyone on the internet can cause. `source` is what to rate-limit by
    /// (an address): the same source and event are logged once a minute.
    pub fn log_public(&self, event: &str, source: &str, fields: Value) {
        self.log_public_at(event, source, fields, Instant::now());
    }

    fn log_public_at(&self, event: &str, source: &str, mut fields: Value, now: Instant) {
        let admitted = self
            .gate
            .lock()
            .unwrap()
            .admit(&format!("{event}|{source}"), now);
        let Some((similar, dropped)) = admitted else {
            return;
        };
        if let Value::Object(m) = &mut fields {
            if similar > 0 {
                m.insert("suppressed_similar".into(), json!(similar));
            }
            if dropped > 0 {
                m.insert("dropped_over_limit".into(), json!(dropped));
            }
        }
        let text = Self::line(event, fields);
        let _g = self.lock.lock().unwrap();
        if let Err(e) = append(
            &self.public_path,
            text.as_bytes(),
            PUBLIC_ROTATE_AT,
            PUBLIC_GENERATIONS,
        ) {
            eprintln!("firstboot-mcp: cannot write the public audit log: {e}");
        }
    }
}

fn generation(path: &Path, n: u32) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(format!(".{n}"));
    PathBuf::from(p)
}

fn append(path: &Path, data: &[u8], rotate_at: u64, generations: u32) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.len() > rotate_at) {
        // .3 -> .4, .2 -> .3, .1 -> .2, then the live file -> .1
        for n in (1..generations).rev() {
            let _ = std::fs::rename(generation(path, n), generation(path, n + 1));
        }
        let _ = std::fs::rename(path, generation(path, 1));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o640).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)?.write_all(data)
}

fn bound(v: Value) -> Value {
    match v {
        Value::String(s) => Value::String(util::truncate_chars(&s, MAX_FIELD_CHARS)),
        Value::Object(_) | Value::Array(_) => {
            let s = v.to_string();
            if s.chars().count() > MAX_FIELD_CHARS {
                Value::String(util::truncate_chars(&s, MAX_FIELD_CHARS))
            } else {
                v
            }
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_redacted_json_lines() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path().join("audit.jsonl"));
        a.log("tool_call", json!({"tool":"vpn_add","args":{"name":"Phone","api_token":"zzz"},"note":"password=abc123456"}));
        a.log("denied", json!({"why":"scope"}));
        let text = std::fs::read_to_string(d.path().join("audit.jsonl")).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["event"], "tool_call");
        assert!(!text.contains("zzz") && !text.contains("abc123456"));
    }

    #[test]
    fn several_generations_are_kept() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("audit.jsonl");
        for i in 0..6u8 {
            std::fs::write(&p, vec![b'a' + i; (ROTATE_AT + 1) as usize]).unwrap();
            append(&p, b"x\n", ROTATE_AT, GENERATIONS).unwrap();
        }
        for n in 1..=GENERATIONS {
            assert!(generation(&p, n).exists(), "generation {n}");
        }
        assert!(!generation(&p, GENERATIONS + 1).exists());
        // The newest rotated file is the one rotated last.
        assert_eq!(std::fs::read(generation(&p, 1)).unwrap()[0], b'a' + 5);
        assert_eq!(std::fs::read(generation(&p, 4)).unwrap()[0], b'a' + 2);
    }

    #[test]
    fn unauthenticated_events_go_to_their_own_file_once_a_minute_per_source() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path().join("audit.jsonl"));
        let t0 = Instant::now();
        for i in 0..50 {
            a.log_public_at(
                "auth_failed",
                "203.0.113.9",
                json!({"ip": "203.0.113.9"}),
                t0 + Duration::from_millis(i),
            );
        }
        a.log_public_at("auth_failed", "198.51.100.1", json!({}), t0);
        a.log_public_at(
            "auth_failed",
            "203.0.113.9",
            json!({}),
            t0 + Duration::from_secs(61),
        );
        let text = std::fs::read_to_string(a.public_file()).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert_eq!(lines[2]["suppressed_similar"], 49);
        assert!(
            !d.path().join("audit.jsonl").exists(),
            "the owner's log is untouched"
        );
    }

    #[test]
    fn the_public_file_has_a_ceiling_even_across_many_sources() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path().join("audit.jsonl"));
        let t0 = Instant::now();
        for i in 0..400 {
            let source = format!("10.0.{}.{}", i / 250, i % 250);
            a.log_public_at("auth_failed", &source, json!({}), t0);
        }
        let n = std::fs::read_to_string(a.public_file())
            .unwrap()
            .lines()
            .count();
        assert_eq!(n as u32, PUBLIC_PER_MINUTE);
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("elsewhere");
        std::fs::write(&target, "keep\n").unwrap();
        let p = d.path().join("audit.jsonl");
        std::os::unix::fs::symlink(&target, &p).unwrap();
        assert!(append(&p, b"x\n", ROTATE_AT, GENERATIONS).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep\n");
    }
}
