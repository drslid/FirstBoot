//! The audit log: every sign-in and every change, newest last, appended to a file.

use crate::auth::unix_now;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

const KEEP: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub at: u64,
    pub user: String,
    pub action: String,
    /// `ok`, `denied` or `failed`.
    pub result: String,
}

pub struct Audit {
    ring: Mutex<VecDeque<Entry>>,
    file: Option<Mutex<File>>,
}

impl Audit {
    pub fn memory() -> Self {
        Self {
            ring: Mutex::default(),
            file: None,
        }
    }

    pub fn open(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut ring = VecDeque::new();
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text
                .lines()
                .rev()
                .take(KEEP)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
            {
                if let Ok(e) = serde_json::from_str::<Entry>(line) {
                    ring.push_back(e);
                }
            }
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        Ok(Self {
            ring: Mutex::new(ring),
            file: Some(Mutex::new(file)),
        })
    }

    pub fn record(&self, user: &str, action: &str, result: &str) {
        let entry = Entry {
            at: unix_now(),
            user: user.into(),
            action: action.into(),
            result: result.into(),
        };
        if let Some(f) = &self.file {
            if let Ok(mut f) = f.lock() {
                if let Ok(line) = serde_json::to_string(&entry) {
                    let _ = writeln!(f, "{line}");
                }
            }
        }
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        if ring.len() >= KEEP {
            ring.pop_front();
        }
        ring.push_back(entry);
    }

    /// Newest first.
    pub fn recent(&self, n: usize) -> Value {
        let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        serde_json::to_value(ring.iter().rev().take(n).collect::<Vec<_>>()).unwrap_or(Value::Null)
    }
}
