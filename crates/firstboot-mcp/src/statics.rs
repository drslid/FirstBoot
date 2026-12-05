//! Static tokens: the registry that `firstboot mcp grant|revoke|disable` manages.
//!
//! `/etc/firstboot/mcp/clients.json`, written by the command line, read here:
//!
//! ```json
//! { "disabled": false, "disabled_by": "owner",
//!   "clients": [ { "id": "a1b2c3d4", "name": "claude", "scopes": ["read", "operate"],
//!                  "created_at": 1796485404, "expires_at": 1799077404, "revoked": false,
//!                  "token_sha256": "<sha256 hex of the token, which starts with fbmcp_>" } ] }
//! ```
//!
//! A request with `Authorization: Bearer fbmcp_...` is accepted when the SHA-256 of the token matches
//! an entry that is not revoked and not expired, and the registry is not `disabled`. It is the
//! simple path for a client that can send a fixed header (Claude, an editor on the VPN). ChatGPT
//! cannot use it: it only does OAuth. Unknown fields are ignored; this crate never writes the file.
//! A missing file means no static token and nothing switched off; a file that exists but cannot be
//! read or parsed switches the whole endpoint off (fail closed) until it is fixed.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::SystemTime;

use serde::Deserialize;

use crate::config::ScopeSet;
use crate::util;

pub const TOKEN_PREFIX: &str = "fbmcp_";

#[derive(Debug, Default, Deserialize)]
struct Registry {
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    clients: Vec<Entry>,
}

#[derive(Debug, Clone, Deserialize)]
struct Entry {
    id: String,
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    revoked: bool,
    token_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticClient {
    pub id: String,
    pub name: String,
    pub scopes: ScopeSet,
}

struct Inner {
    stamp: Option<(SystemTime, u64)>,
    reg: Registry,
    /// The file exists but cannot be read or understood: everything is off until it can.
    broken: bool,
}

pub struct StaticTokens {
    path: PathBuf,
    inner: Mutex<Inner>,
}

impl StaticTokens {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            inner: Mutex::new(Inner {
                stamp: None,
                reg: Registry::default(),
                broken: false,
            }),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&Registry, bool) -> R) -> R {
        let mut g = self.inner.lock().unwrap();
        let stamp = std::fs::metadata(&self.path)
            .ok()
            .and_then(|m| Some((m.modified().ok()?, m.len())));
        if stamp != g.stamp || stamp.is_none() || g.broken {
            // A file that is missing means no static token and nothing switched off. One that is
            // there but unreadable or unparsable means no static token works and the endpoint is
            // off (fail closed): it is not read again from a cached stamp, so a repair is seen at once.
            (g.reg, g.broken) = match std::fs::read(&self.path) {
                Ok(raw) => match serde_json::from_slice(&raw) {
                    Ok(reg) => (reg, false),
                    Err(_) => (Registry::default(), true),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Registry::default(), false),
                Err(_) => (Registry::default(), true),
            };
            g.stamp = stamp;
        }
        let broken = g.broken;
        f(&g.reg, broken)
    }

    /// The registry says everything is off (`firstboot mcp disable`, or a lockdown), or it cannot be read.
    pub fn disabled(&self) -> bool {
        self.with(|r, broken| r.disabled || broken)
    }

    /// Check a presented token against the registry.
    pub fn authenticate(&self, token: &str, now: u64) -> Option<StaticClient> {
        if !token.starts_with(TOKEN_PREFIX) || token.len() > 200 {
            return None;
        }
        let hash = util::sha256_hex(token.as_bytes());
        self.with(|r, broken| {
            if broken {
                return None;
            }
            r.clients
                .iter()
                .find(|c| util::ct_eq(c.token_sha256.as_bytes(), hash.as_bytes()))
                .filter(|c| !c.revoked && c.expires_at.is_none_or(|e| e > now))
                .map(|c| StaticClient {
                    id: c.id.clone(),
                    name: c.name.clone(),
                    scopes: ScopeSet::parse(&c.scopes.join(" ")),
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &std::path::Path, v: serde_json::Value) -> PathBuf {
        let p = dir.join("clients.json");
        std::thread::sleep(std::time::Duration::from_millis(15));
        std::fs::write(&p, v.to_string()).unwrap();
        p
    }

    #[test]
    fn accepts_only_live_tokens_and_follows_the_registry() {
        let d = tempfile::tempdir().unwrap();
        let token = "fbmcp_0123456789abcdef";
        let entry = |revoked: bool, exp: Option<u64>| {
            serde_json::json!({"disabled": false, "clients": [{
                "id": "a1", "name": "claude", "scopes": ["read", "operate", "bogus"], "created_at": 1,
                "expires_at": exp, "revoked": revoked, "token_sha256": util::sha256_hex(token.as_bytes()), "extra": 1
            }]})
        };
        let p = write(d.path(), entry(false, Some(2_000)));
        let s = StaticTokens::new(&p);
        let c = s.authenticate(token, 1_000).unwrap();
        assert_eq!(
            (c.name.as_str(), c.scopes.to_param().as_str()),
            ("claude", "read operate")
        );
        assert!(s.authenticate(token, 2_000).is_none(), "expired");
        assert!(s.authenticate("fbmcp_wrong", 1_000).is_none());
        assert!(s.authenticate("not-prefixed", 1_000).is_none());
        write(d.path(), entry(true, None));
        assert!(s.authenticate(token, 1_000).is_none(), "revoked");
        write(
            d.path(),
            serde_json::json!({"disabled": true, "clients": []}),
        );
        assert!(s.disabled());
        std::fs::remove_file(&p).unwrap();
        assert!(!s.disabled() && s.authenticate(token, 1).is_none());
    }

    #[test]
    fn an_unreadable_registry_switches_everything_off_until_it_is_fixed() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("clients.json");
        std::fs::write(&p, r#"{"disabled": false, "clients": []}"#).unwrap();
        let s = StaticTokens::new(&p);
        assert!(!s.disabled());
        // A half-written file, with the same size and a new time: no static token, endpoint off.
        std::thread::sleep(std::time::Duration::from_millis(15));
        std::fs::write(&p, r#"{"disabled": fal"#).unwrap();
        assert!(s.disabled());
        assert!(s.authenticate("fbmcp_whatever", 1).is_none());
        std::thread::sleep(std::time::Duration::from_millis(15));
        std::fs::write(&p, r#"{"disabled": false, "clients": []}"#).unwrap();
        assert!(!s.disabled());
    }
}
