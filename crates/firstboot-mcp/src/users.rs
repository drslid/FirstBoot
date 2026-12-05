//! Who may sign in on the consent page and approve actions: the panel's users.
//!
//! # File format of `/etc/firstboot/panel/users.json`
//!
//! Written by the panel (`firstboot-server`), read here. This crate does not depend on the panel
//! crate: the verification below is a small duplicate of the panel's, kept deliberately minimal.
//!
//! ```json
//! {
//!   "version": 1,
//!   "users": [
//!     {
//!       "username": "owner",
//!       "role": "owner",                  // owner | deployer | viewer
//!       "password_hash": "$argon2id$v=19$m=19456,t=2,p=1$...$...",   // PHC string
//!       "totp_secret": "JBSWY3DPEHPK3PXP", // base32 (RFC 4648, no padding), SHA-1, 6 digits, 30 s
//!       "disabled": false                  // optional
//!     }
//!   ]
//! }
//! ```
//!
//! A user without a `totp_secret` cannot sign in here: the second factor is mandatory.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use argon2::password_hash::{PasswordHash, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha1::Sha1;

use crate::authguard::AuthGuard;
use crate::config::Role;
use crate::util;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUser {
    pub username: String,
    pub role: Role,
    /// Changes when the password or the authenticator secret changes ([`UserStatus::cred_version`]).
    pub cred_version: String,
}

/// What `users.json` says about a user right now. A user who is missing or disabled has no status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserStatus {
    pub role: Role,
    /// A fingerprint of the password hash and the authenticator secret. A grant made under one
    /// version stops working when the user's credentials are reset.
    pub cred_version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// Wrong user, password or code. The reason is never revealed.
    #[error("invalid credentials")]
    Invalid,
    #[error("the user store is unavailable")]
    Unavailable,
    /// Too many failed attempts: nothing is checked until `retry_after` seconds have passed.
    #[error("too many failed attempts")]
    Locked { retry_after: u64 },
}

/// Verifies a password and a TOTP code in one step.
pub trait UserStore: Send + Sync {
    fn verify(
        &self,
        username: &str,
        password: &str,
        totp: &str,
        now: u64,
    ) -> Result<VerifiedUser, AuthError>;

    /// Second factor only, for a person already signed in on the panel (approvals).
    fn verify_totp(&self, username: &str, totp: &str, now: u64) -> Result<VerifiedUser, AuthError>;

    /// The user as `users.json` has it now: `Ok(None)` when missing or disabled. Used to re-check
    /// the person behind a grant on every use; `Err` when the file cannot be read.
    fn lookup(&self, username: &str) -> Result<Option<UserStatus>, AuthError>;
}

#[derive(Debug, Deserialize)]
struct UsersFile {
    #[serde(default)]
    users: Vec<UserEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct UserEntry {
    username: String,
    role: Role,
    password_hash: String,
    #[serde(default)]
    totp_secret: Option<String>,
    #[serde(default)]
    disabled: bool,
}

impl UserEntry {
    fn cred_version(&self) -> String {
        let secret = self.totp_secret.as_deref().unwrap_or("");
        let h = util::sha256_hex(format!("{}\0{secret}", self.password_hash).as_bytes());
        h[..16].to_string()
    }
}

type Stamp = (SystemTime, u64, u64);

struct Cached {
    stamp: Stamp,
    read_at: Instant,
    file: Arc<UsersFile>,
}

/// A cached copy is used while the file's modification time, size and inode are unchanged, and for
/// at most this long (a clock with a coarse resolution could hide a quick rewrite).
const MAX_AGE: Duration = Duration::from_secs(2);

fn stamp_of(path: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        m.ino()
    };
    #[cfg(not(unix))]
    let ino = 0;
    Some((m.modified().ok()?, m.len(), ino))
}

/// Reads `users.json` when it changes, so a password change on the panel is effective at once.
/// Attempts are counted by an [`AuthGuard`] that lives in the state directory when there is one.
pub struct FileUserStore {
    path: PathBuf,
    guard: AuthGuard,
    cache: Mutex<Option<Cached>>,
}

impl FileUserStore {
    /// Failures and used codes are remembered in this process only.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self::build(path.into(), AuthGuard::new(None))
    }

    /// Failures and used codes are kept in `<state_dir>/auth-state.json`, shared with every other
    /// process that uses the same directory.
    pub fn with_state_dir(path: impl Into<PathBuf>, state_dir: &Path) -> Self {
        Self::build(path.into(), AuthGuard::new(Some(state_dir)))
    }

    fn build(path: PathBuf, guard: AuthGuard) -> Self {
        Self {
            path,
            guard,
            cache: Mutex::new(None),
        }
    }

    fn load(&self) -> Result<Arc<UsersFile>, AuthError> {
        let mut c = self.cache.lock().unwrap();
        let stamp = stamp_of(&self.path);
        if let (Some(cached), Some(stamp)) = (c.as_ref(), stamp) {
            if cached.stamp == stamp && cached.read_at.elapsed() < MAX_AGE {
                return Ok(cached.file.clone());
            }
        }
        *c = None;
        let stamp = stamp.ok_or(AuthError::Unavailable)?;
        let raw = std::fs::read(&self.path).map_err(|_| AuthError::Unavailable)?;
        let file: Arc<UsersFile> =
            Arc::new(serde_json::from_slice(&raw).map_err(|_| AuthError::Unavailable)?);
        *c = Some(Cached {
            stamp,
            read_at: Instant::now(),
            file: file.clone(),
        });
        Ok(file)
    }
}

/// A valid hash of a random password, checked when the user is unknown so timing does not tell.
fn dummy_hash() -> &'static str {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| hash_password(&util::random_token::<12>("")).unwrap_or_default())
}

impl FileUserStore {
    /// The second factor of a user whose attempt was already counted by the guard.
    fn check_totp(
        &self,
        user: &UserEntry,
        totp: &str,
        now: u64,
    ) -> Result<VerifiedUser, AuthError> {
        let Some(secret) = user.totp_secret.as_deref().and_then(base32_decode) else {
            return Err(AuthError::Invalid);
        };
        let Some(step) = totp_match(&secret, totp, now) else {
            return Err(AuthError::Invalid);
        };
        // A code is good once, in every process: refuse the same or an earlier time step.
        if !self.guard.succeeded(&user.username, step)? {
            return Err(AuthError::Invalid);
        }
        Ok(VerifiedUser {
            username: user.username.clone(),
            role: user.role,
            cred_version: user.cred_version(),
        })
    }
}

impl UserStore for FileUserStore {
    fn verify(
        &self,
        username: &str,
        password: &str,
        totp: &str,
        now: u64,
    ) -> Result<VerifiedUser, AuthError> {
        let file = self.load()?;
        let user = file
            .users
            .iter()
            .find(|u| u.username == username && !u.disabled);
        self.guard.begin(username, user.is_some(), now)?;
        let hash = user
            .map(|u| u.password_hash.as_str())
            .unwrap_or_else(|| dummy_hash());
        let password_ok = verify_password(hash, password);
        let (Some(user), true) = (user, password_ok) else {
            return Err(AuthError::Invalid);
        };
        self.check_totp(user, totp, now)
    }

    fn verify_totp(&self, username: &str, totp: &str, now: u64) -> Result<VerifiedUser, AuthError> {
        let file = self.load()?;
        let user = file
            .users
            .iter()
            .find(|u| u.username == username && !u.disabled);
        self.guard.begin(username, user.is_some(), now)?;
        match user {
            Some(user) => self.check_totp(user, totp, now),
            None => Err(AuthError::Invalid),
        }
    }

    fn lookup(&self, username: &str) -> Result<Option<UserStatus>, AuthError> {
        let file = self.load()?;
        Ok(file
            .users
            .iter()
            .find(|u| u.username == username && !u.disabled)
            .map(|u| UserStatus {
                role: u.role,
                cred_version: u.cred_version(),
            }))
    }
}

pub fn verify_password(phc: &str, password: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(h) => Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok(),
        Err(_) => false,
    }
}

/// Hash a password with argon2id (the panel's default parameters).
pub fn hash_password(password: &str) -> Result<String, String> {
    hash_with(Argon2::default(), password)
}

/// Hash with small parameters: for tests only.
#[doc(hidden)]
pub fn hash_password_cheap(password: &str) -> String {
    let params = Params::new(8, 1, 1, None).expect("params");
    hash_with(
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
        password,
    )
    .expect("hash")
}

fn hash_with(a: Argon2<'_>, password: &str) -> Result<String, String> {
    let salt = SaltString::encode_b64(&util::random_bytes::<16>()).map_err(|e| e.to_string())?;
    a.hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut acc = 0u32;
    let mut out = Vec::new();
    for c in s.bytes().filter(|c| *c != b' ' && *c != b'=') {
        let v = match c.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

pub fn base32_encode(data: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in data {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((acc >> bits) & 31) as usize] as char);
            acc &= (1 << bits) - 1;
        }
    }
    if bits > 0 {
        out.push(A[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The six-digit code of RFC 6238 (HMAC-SHA1, 30 s steps) for a time step.
pub fn totp_code(secret: &[u8], step: u64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("any key length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    format!("{:06}", bin % 1_000_000)
}

/// The time step whose code matches, within one step either side of now.
pub fn totp_match(secret: &[u8], code: &str, now: u64) -> Option<u64> {
    let code = code.trim().replace(' ', "");
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let step = now / 30;
    [step.saturating_sub(1), step, step + 1]
        .into_iter()
        .find(|s| util::ct_eq(totp_code(secret, *s).as_bytes(), code.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_rfc6238_vectors() {
        let secret = b"12345678901234567890";
        // RFC 6238 appendix B, SHA-1, 8 digits: 94287082 at t=59, 07081804 at t=1111111109.
        assert_eq!(totp_code(secret, 59 / 30), "287082");
        assert_eq!(totp_code(secret, 1_111_111_109 / 30), "081804");
    }

    #[test]
    fn base32_roundtrip() {
        let data = b"12345678901234567890";
        let enc = base32_encode(data);
        assert_eq!(enc, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode(&enc).unwrap(), data);
        assert!(base32_decode("not base32!").is_none());
    }

    fn store_with(dir: &std::path::Path, disabled: bool) -> FileUserStore {
        let secret = base32_encode(b"12345678901234567890");
        let hash = hash_password_cheap("correct horse");
        let body = serde_json::json!({"version":1,"users":[
            {"username":"owner","role":"owner","password_hash":hash,"totp_secret":secret,"disabled":disabled},
            {"username":"nototp","role":"viewer","password_hash":hash}
        ]});
        let p = dir.join("users.json");
        std::fs::write(&p, body.to_string()).unwrap();
        FileUserStore::new(p)
    }

    #[test]
    fn verifies_password_and_totp_once() {
        let d = tempfile::tempdir().unwrap();
        let s = store_with(d.path(), false);
        let now = 1_111_111_109;
        let code = totp_code(b"12345678901234567890", now / 30);
        assert!(s.verify("owner", "wrong", &code, now).is_err());
        assert!(s.verify("owner", "correct horse", "000000", now).is_err());
        assert!(s.verify("ghost", "correct horse", &code, now).is_err());
        assert!(s.verify("nototp", "correct horse", &code, now).is_err());
        let u = s.verify("owner", "correct horse", &code, now).unwrap();
        assert_eq!(u.role, Role::Owner);
        // Replay of the same code is refused.
        assert!(s.verify("owner", "correct horse", &code, now).is_err());
    }

    #[test]
    fn disabled_user_cannot_sign_in() {
        let d = tempfile::tempdir().unwrap();
        let s = store_with(d.path(), true);
        let code = totp_code(b"12345678901234567890", 1_111_111_109 / 30);
        assert!(s
            .verify("owner", "correct horse", &code, 1_111_111_109)
            .is_err());
    }

    #[test]
    fn lookup_follows_the_file_and_fingerprints_the_credentials() {
        let d = tempfile::tempdir().unwrap();
        let s = store_with(d.path(), false);
        let first = s.lookup("owner").unwrap().unwrap();
        assert_eq!(first.role, Role::Owner);
        assert!(s.lookup("ghost").unwrap().is_none());
        // Same size, new time: the cache is not trusted past its age, and a new inode or time is seen at once.
        let p = d.path().join("users.json");
        let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        v["users"][0]["password_hash"] = serde_json::json!(hash_password_cheap("other"));
        std::thread::sleep(Duration::from_millis(25));
        std::fs::write(&p, v.to_string()).unwrap();
        let second = s.lookup("owner").unwrap().unwrap();
        assert_ne!(first.cred_version, second.cred_version);
        v["users"][0]["disabled"] = serde_json::json!(true);
        std::thread::sleep(Duration::from_millis(25));
        std::fs::write(&p, v.to_string()).unwrap();
        assert!(s.lookup("owner").unwrap().is_none());
        // A file that cannot be read is an error, never "no such user".
        std::fs::remove_file(&p).unwrap();
        assert_eq!(s.lookup("owner"), Err(AuthError::Unavailable));
    }

    #[test]
    fn a_used_code_and_the_failures_are_shared_through_the_state_directory() {
        let d = tempfile::tempdir().unwrap();
        let state = d.path().join("state");
        let (a, b) = {
            let s = store_with(d.path(), false);
            let path = d.path().join("users.json");
            drop(s);
            (
                FileUserStore::with_state_dir(&path, &state),
                FileUserStore::with_state_dir(&path, &state),
            )
        };
        let now = 1_111_111_109;
        let code = totp_code(b"12345678901234567890", now / 30);
        // The consent page (one process) uses the code: the approval command (another) must not.
        assert!(a.verify("owner", "correct horse", &code, now).is_ok());
        assert_eq!(b.verify_totp("owner", &code, now), Err(AuthError::Invalid));
        // Five wrong codes lock the user for every process, even for the right code.
        let next = totp_code(b"12345678901234567890", now / 30 + 1);
        for _ in 0..4 {
            assert_eq!(
                b.verify_totp("owner", "000000", now),
                Err(AuthError::Invalid)
            );
        }
        assert!(matches!(
            a.verify("owner", "correct horse", &next, now),
            Err(AuthError::Locked { .. })
        ));
        assert!(matches!(
            b.verify_totp("owner", &next, now),
            Err(AuthError::Locked { .. })
        ));
    }
}
