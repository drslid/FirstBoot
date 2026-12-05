//! The audit log: append-only JSON lines in `audit.jsonl`.
//!
//! One line per event: `{"ts":"...","event":"tool_call","client":"...","tool":"...",...}`.
//! Arguments are redacted and bounded before they are written. When the file passes 10 MB it is
//! moved to `audit.jsonl.1` (one generation) and a new file starts.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{json, Map, Value};

use crate::{redact, util};

const ROTATE_AT: u64 = 10 * 1024 * 1024;
const MAX_FIELD_CHARS: usize = 600;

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

    /// Write one event. `fields` must be a JSON object.
    pub fn log(&self, event: &str, fields: Value) {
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
        let _g = self.lock.lock().unwrap();
        if let Err(e) = self.append(text.as_bytes()) {
            eprintln!("firstboot-mcp: cannot write the audit log: {e}");
        }
    }

    fn append(&self, data: &[u8]) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        if std::fs::metadata(&self.path).is_ok_and(|m| m.len() > ROTATE_AT) {
            let mut old = self.path.clone().into_os_string();
            old.push(".1");
            let _ = std::fs::rename(&self.path, old);
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o640);
        }
        opts.open(&self.path)?.write_all(data)
    }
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
}
