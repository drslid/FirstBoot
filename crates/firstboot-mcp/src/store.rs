//! Registered OAuth clients and the grants they received, in `/etc/firstboot/mcp/oauth.json`.
//!
//! This file is private to `firstboot-mcp`. The registry of static tokens that `firstboot mcp grant`
//! manages is a different file, `clients.json` (see `statics.rs`); the two are kept apart so that
//! neither program drops the other's fields when it rewrites its file.
//!
//! # File format (shared with `firstboot mcp clients|grant|revoke`)
//!
//! ```json
//! {
//!   "version": 1,
//!   "clients": [
//!     { "client_id": "fbc_...", "client_name": "ChatGPT", "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
//!       "kind": "dcr",            // dcr | manual (clients that use a metadata document are not stored)
//!       "created_at": 1796485404, // unix seconds
//!       "disabled": false }
//!   ],
//!   "grants": [
//!     { "grant_id": "g_...", "client_id": "fbc_...", "client_name": "ChatGPT", "user": "owner", "role": "owner",
//!       "scopes": ["read"], "apps": [],           // apps: empty means every app, else only these
//!       "created_at": 1796485404, "last_used_at": 1796485500, "revoked_at": null,
//!       "refresh_current": "<sha256 hex of the live refresh token>",
//!       "refresh_previous": ["<sha256 hex of rotated tokens>"], "refresh_expires_at": 1799077404,
//!       "cred_version": "<fingerprint of the user's password hash and authenticator secret, 16 hex>" }
//!   ]
//! }
//! ```
//!
//! Only hashes of refresh tokens are stored. To revoke from the command line, set `revoked_at` of
//! the grant to the current time: the server re-reads the file when it changes and refuses the
//! grant's tokens on the next request. The file is replaced atomically. Every program that rewrites
//! it must hold an exclusive `flock` on `oauth.json.lock` (same directory) while it reads, changes
//! and writes, otherwise a write of the server that started earlier can undo the revocation.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::config::{Role, Scope, ScopeSet};
use crate::util;

/// A client without a grant is not dropped to make room before it is this old.
const EVICT_MIN_AGE: u64 = 600;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClientRecord {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub kind: String,
    pub created_at: u64,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GrantRecord {
    pub grant_id: String,
    pub client_id: String,
    pub client_name: String,
    pub user: String,
    pub role: Role,
    pub scopes: Vec<Scope>,
    #[serde(default)]
    pub apps: Vec<String>,
    pub created_at: u64,
    #[serde(default)]
    pub last_used_at: Option<u64>,
    #[serde(default)]
    pub revoked_at: Option<u64>,
    #[serde(default)]
    pub refresh_current: Option<String>,
    #[serde(default)]
    pub refresh_previous: Vec<String>,
    #[serde(default)]
    pub refresh_expires_at: u64,
    /// The user's credential fingerprint when the grant was made ([`crate::users::UserStatus`]).
    /// A grant from before this field existed has none and takes the current one on its next refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred_version: Option<String>,
}

impl GrantRecord {
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }

    /// What this grant may do: its scopes, capped by the role of the person who signed.
    pub fn effective_scopes(&self) -> ScopeSet {
        ScopeSet(self.scopes.clone()).intersect(&self.role.max_scopes())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientsFile {
    #[serde(default = "one")]
    pub version: u32,
    #[serde(default)]
    pub clients: Vec<ClientRecord>,
    #[serde(default)]
    pub grants: Vec<GrantRecord>,
}

fn one() -> u32 {
    1
}

#[derive(Debug, PartialEq, Eq)]
pub enum RefreshError {
    /// Unknown, expired, revoked or wrong client: all answered as `invalid_grant`.
    Invalid,
    /// A token that was already rotated came back: the whole grant is now revoked.
    Reuse { grant_id: String },
}

struct Inner {
    file: ClientsFile,
    stamp: Option<(SystemTime, u64)>,
}

pub struct ClientStore {
    path: PathBuf,
    inner: Mutex<Inner>,
}

fn stamp_of(path: &Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

impl ClientStore {
    pub fn open(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let store = Self {
            path,
            inner: Mutex::new(Inner {
                file: ClientsFile::default(),
                stamp: None,
            }),
        };
        {
            let mut g = store.inner.lock().unwrap();
            Self::reload(&store.path, &mut g, true)?;
        }
        Ok(store)
    }

    fn reload(path: &Path, inner: &mut Inner, force: bool) -> std::io::Result<()> {
        let stamp = stamp_of(path);
        if !force && stamp == inner.stamp {
            return Ok(());
        }
        match std::fs::read(path) {
            Ok(raw) => {
                inner.file = serde_json::from_slice(&raw).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("oauth.json: {e}"))
                })?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                inner.file = ClientsFile::default()
            }
            Err(e) => return Err(e),
        }
        inner.stamp = stamp;
        Ok(())
    }

    /// Read the current state, re-reading the file if it changed on disk.
    /// A file that cannot be read yields the last good state: revocations done in memory still hold.
    pub fn read<R>(&self, f: impl FnOnce(&ClientsFile) -> R) -> R {
        let mut g = self.inner.lock().unwrap();
        let _ = Self::reload(&self.path, &mut g, false);
        f(&g.file)
    }

    /// Change the state and write it back atomically. Every process that rewrites the file (this
    /// server, `firstboot-mcp revoke`) takes the same `flock` on `<file>.lock` and re-reads the file
    /// under it, so one cannot overwrite the other's change (a revocation in particular).
    pub fn update<R>(&self, f: impl FnOnce(&mut ClientsFile) -> R) -> std::io::Result<R> {
        let mut g = self.inner.lock().unwrap();
        let _flock = match crate::lock::lock_for(&self.path) {
            Ok(l) => Some(l),
            Err(e) => {
                eprintln!("firstboot-mcp: cannot lock {}: {e}", self.path.display());
                None
            }
        };
        match Self::reload(&self.path, &mut g, true) {
            // A damaged file is replaced by the last good state; any other failure must not
            // overwrite what another process wrote.
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {}
            Err(e) => return Err(e),
        }
        let r = f(&mut g.file);
        g.file.version = 1;
        let data = serde_json::to_vec_pretty(&g.file).map_err(std::io::Error::other)?;
        util::write_atomic(&self.path, &data, 0o640)?;
        g.stamp = stamp_of(&self.path);
        Ok(r)
    }

    pub fn client(&self, client_id: &str) -> Option<ClientRecord> {
        self.read(|f| f.clients.iter().find(|c| c.client_id == client_id).cloned())
    }

    pub fn grant(&self, grant_id: &str) -> Option<GrantRecord> {
        self.read(|f| f.grants.iter().find(|g| g.grant_id == grant_id).cloned())
    }

    pub fn grants(&self) -> Vec<GrantRecord> {
        self.read(|f| f.grants.clone())
    }

    /// Register a client (dynamic registration). When full, drops the oldest client that has no
    /// grant and is at least ten minutes old (a registration still in progress is never dropped);
    /// when there is none, refuses.
    pub fn add_client(&self, rec: ClientRecord, max_clients: usize) -> std::io::Result<()> {
        self.update(|f| {
            let now = util::now();
            while f.clients.len() >= max_clients {
                let idle = f
                    .clients
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| {
                        c.kind == "dcr"
                            && now.saturating_sub(c.created_at) >= EVICT_MIN_AGE
                            && !f.grants.iter().any(|g| g.client_id == c.client_id)
                    })
                    .min_by_key(|(_, c)| c.created_at)
                    .map(|(i, _)| i);
                match idle {
                    Some(i) => {
                        f.clients.remove(i);
                    }
                    None => return Err(std::io::Error::other("too many registered clients")),
                }
            }
            f.clients.push(rec);
            Ok(())
        })?
    }

    /// Has this client ever been approved by an owner (a grant exists, revoked or not)?
    pub fn has_grant(&self, client_id: &str) -> bool {
        self.read(|f| f.grants.iter().any(|g| g.client_id == client_id))
    }

    /// Remember the credential fingerprint of a grant made before grants carried one.
    pub fn pin_cred_version(&self, grant_id: &str, version: &str) {
        let _ = self.update(|f| {
            if let Some(g) = f
                .grants
                .iter_mut()
                .find(|g| g.grant_id == grant_id && g.cred_version.is_none())
            {
                g.cred_version = Some(version.to_string());
            }
        });
    }

    /// Create a grant and its first refresh token (returned in clear, stored hashed).
    pub fn create_grant(&self, mut g: GrantRecord, refresh_ttl: u64) -> std::io::Result<String> {
        let token = util::random_token::<32>("fbr_");
        g.refresh_current = Some(util::sha256_hex(token.as_bytes()));
        g.refresh_expires_at = util::now() + refresh_ttl;
        self.update(|f| {
            let cutoff = util::now().saturating_sub(30 * 86_400);
            f.grants.retain(|x| x.revoked_at.is_none_or(|t| t > cutoff));
            f.grants.push(g);
        })?;
        Ok(token)
    }

    /// The live grant that a refresh token (current or rotated) belongs to, for this client.
    pub fn grant_for_refresh(&self, presented: &str, client_id: &str) -> Option<GrantRecord> {
        let h = util::sha256_hex(presented.as_bytes());
        self.read(|f| {
            f.grants
                .iter()
                .find(|g| {
                    g.client_id == client_id
                        && g.is_active()
                        && (g.refresh_current.as_deref() == Some(h.as_str())
                            || g.refresh_previous.contains(&h))
                })
                .cloned()
        })
    }

    /// Exchange a refresh token for a new one. Returns the grant and the new token.
    pub fn rotate_refresh(
        &self,
        presented: &str,
        client_id: &str,
        refresh_ttl: u64,
    ) -> Result<(GrantRecord, String), RefreshError> {
        let h = util::sha256_hex(presented.as_bytes());
        let now = util::now();
        let new_token = util::random_token::<32>("fbr_");
        let new_hash = util::sha256_hex(new_token.as_bytes());
        let res = self
            .update(|f| {
                let Some(g) = f.grants.iter_mut().find(|g| {
                    g.refresh_current.as_deref() == Some(h.as_str())
                        || g.refresh_previous.contains(&h)
                }) else {
                    return Err(RefreshError::Invalid);
                };
                if g.client_id != client_id || !g.is_active() {
                    return Err(RefreshError::Invalid);
                }
                if g.refresh_current.as_deref() != Some(h.as_str()) {
                    g.revoked_at = Some(now);
                    g.refresh_current = None;
                    return Err(RefreshError::Reuse {
                        grant_id: g.grant_id.clone(),
                    });
                }
                if g.refresh_expires_at < now {
                    return Err(RefreshError::Invalid);
                }
                g.refresh_previous.push(h.clone());
                if g.refresh_previous.len() > 8 {
                    g.refresh_previous.remove(0);
                }
                g.refresh_current = Some(new_hash.clone());
                g.refresh_expires_at = now + refresh_ttl;
                g.last_used_at = Some(now);
                Ok(g.clone())
            })
            .map_err(|_| RefreshError::Invalid)?;
        res.map(|g| (g, new_token))
    }

    /// Revoke one grant. Returns false if it did not exist or was already revoked.
    pub fn revoke_grant(&self, grant_id: &str) -> bool {
        self.update(|f| {
            match f
                .grants
                .iter_mut()
                .find(|g| g.grant_id == grant_id && g.is_active())
            {
                Some(g) => {
                    g.revoked_at = Some(util::now());
                    g.refresh_current = None;
                    true
                }
                None => false,
            }
        })
        .unwrap_or(false)
    }

    /// Revoke every grant of a client, or of everyone with `None`. Returns how many.
    pub fn revoke_all(&self, client_id: Option<&str>) -> usize {
        self.update(|f| {
            let now = util::now();
            let mut n = 0;
            for g in f
                .grants
                .iter_mut()
                .filter(|g| g.is_active() && client_id.is_none_or(|c| g.client_id == c))
            {
                g.revoked_at = Some(now);
                g.refresh_current = None;
                n += 1;
            }
            n
        })
        .unwrap_or(0)
    }

    /// Record a use of the grant, writing the file at most once a minute per grant.
    pub fn touch(&self, grant_id: &str) {
        let now = util::now();
        let stale = self.read(|f| {
            f.grants
                .iter()
                .find(|g| g.grant_id == grant_id)
                .is_some_and(|g| g.last_used_at.is_none_or(|t| now.saturating_sub(t) >= 60))
        });
        if stale {
            let _ = self.update(|f| {
                if let Some(g) = f.grants.iter_mut().find(|g| g.grant_id == grant_id) {
                    g.last_used_at = Some(now);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(id: &str) -> GrantRecord {
        GrantRecord {
            grant_id: id.into(),
            client_id: "c1".into(),
            client_name: "Test".into(),
            user: "owner".into(),
            role: Role::Owner,
            scopes: vec![Scope::Read],
            apps: vec![],
            created_at: util::now(),
            last_used_at: None,
            revoked_at: None,
            refresh_current: None,
            refresh_previous: vec![],
            refresh_expires_at: 0,
            cred_version: None,
        }
    }

    #[test]
    fn concurrent_writers_do_not_lose_a_revocation() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("oauth.json");
        let server = ClientStore::open(&p).unwrap();
        server.create_grant(grant("g1"), 1000).unwrap();
        server.create_grant(grant("g2"), 1000).unwrap();
        // The command line is another process with its own copy of the file in memory.
        let cli = ClientStore::open(&p).unwrap();
        let t = {
            let p = p.clone();
            std::thread::spawn(move || {
                let cli2 = ClientStore::open(&p).unwrap();
                for _ in 0..30 {
                    cli2.touch("g2");
                    cli2.update(|f| f.grants[1].last_used_at = Some(1)).unwrap();
                }
            })
        };
        assert!(cli.revoke_grant("g1"));
        t.join().unwrap();
        server
            .update(|f| f.grants[1].last_used_at = Some(2))
            .unwrap();
        assert!(
            !server.grant("g1").unwrap().is_active(),
            "the revocation survived"
        );
        assert!(!ClientStore::open(&p)
            .unwrap()
            .grant("g1")
            .unwrap()
            .is_active());
    }

    #[test]
    fn a_full_registry_keeps_young_clients_and_those_with_grants() {
        let d = tempfile::tempdir().unwrap();
        let s = ClientStore::open(d.path().join("oauth.json")).unwrap();
        let client = |id: &str, age: u64| ClientRecord {
            client_id: id.into(),
            client_name: "x".into(),
            redirect_uris: vec![],
            kind: "dcr".into(),
            created_at: util::now() - age,
            disabled: false,
        };
        s.add_client(client("old", 3600), 2).unwrap();
        s.add_client(client("young", 5), 2).unwrap();
        // Full: the old idle one makes room, the young one stays.
        s.add_client(client("new", 0), 2).unwrap();
        let ids: Vec<String> = s.read(|f| f.clients.iter().map(|c| c.client_id.clone()).collect());
        assert_eq!(ids, ["young", "new"]);
        // Nothing old enough to drop: refuse instead of growing.
        assert!(s.add_client(client("third", 0), 2).is_err());
        assert!(!s.has_grant("young"));
    }

    #[test]
    fn rotation_and_reuse_detection() {
        let d = tempfile::tempdir().unwrap();
        let s = ClientStore::open(d.path().join("clients.json")).unwrap();
        let t1 = s.create_grant(grant("g1"), 1000).unwrap();
        let (_, t2) = s.rotate_refresh(&t1, "c1", 1000).unwrap();
        assert_ne!(t1, t2);
        assert_eq!(
            s.rotate_refresh(&t2, "other", 1000).unwrap_err(),
            RefreshError::Invalid
        );
        // Replaying the first token revokes the grant, including the live token.
        assert_eq!(
            s.rotate_refresh(&t1, "c1", 1000).unwrap_err(),
            RefreshError::Reuse {
                grant_id: "g1".into()
            }
        );
        assert_eq!(
            s.rotate_refresh(&t2, "c1", 1000).unwrap_err(),
            RefreshError::Invalid
        );
        assert!(!s.grant("g1").unwrap().is_active());
    }

    #[test]
    fn external_edit_is_picked_up() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("clients.json");
        let s = ClientStore::open(&p).unwrap();
        s.create_grant(grant("g1"), 1000).unwrap();
        assert!(s.grant("g1").unwrap().is_active());
        // The command line revokes by editing the file.
        let mut f: ClientsFile = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        f.grants[0].revoked_at = Some(1);
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&p, serde_json::to_vec_pretty(&f).unwrap()).unwrap();
        assert!(!s.grant("g1").unwrap().is_active());
    }

    #[test]
    fn role_caps_effective_scopes() {
        let mut g = grant("g");
        g.role = Role::Viewer;
        g.scopes = vec![Scope::Read, Scope::Deploy];
        assert_eq!(g.effective_scopes().to_param(), "read");
    }
}
