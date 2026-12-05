//! Sign-in: argon2id passwords, TOTP (RFC 6238), sessions, lockout, enrolment, roles.

use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Owner,
    Deployer,
    Viewer,
}

impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "owner" => Some(Self::Owner),
            "deployer" => Some(Self::Deployer),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }
}

// ---- small primitives -------------------------------------------------------------------

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the operating system has no random source");
    b
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn random_token() -> String {
    hex(&random_bytes::<32>())
}

pub fn sha256_hex(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes()))
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(B32[((acc >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut out = Vec::new();
    for c in s.bytes().filter(|c| !matches!(c, b' ' | b'=')) {
        let v = B32.iter().position(|&x| x == c.to_ascii_uppercase())? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((acc >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

// ---- TOTP (RFC 6238, SHA-1, 6 digits, 30 s) ---------------------------------------------

pub const TOTP_PERIOD: u64 = 30;

pub fn hotp(secret: &[u8], counter: u64) -> u32 {
    let mut mac =
        <Hmac<Sha1> as KeyInit>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = (u32::from(h[off] & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    bin % 1_000_000
}

pub fn totp_code(secret: &[u8], now: u64) -> String {
    format!("{:06}", hotp(secret, now / TOTP_PERIOD))
}

/// The step that matches within one step either side (clock drift), if any.
pub fn totp_match(secret: &[u8], code: &str, now: u64) -> Option<u64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let step = now / TOTP_PERIOD;
    let mut found = None;
    for s in step.saturating_sub(1)..=step + 1 {
        let want = format!("{:06}", hotp(secret, s));
        if ct_eq(want.as_bytes(), code.as_bytes()) {
            found = Some(s);
        }
    }
    found
}

pub fn otpauth_uri(user: &str, host: &str, secret_b32: &str) -> String {
    format!("otpauth://totp/FirstBoot%20{host}:{user}?secret={secret_b32}&issuer=FirstBoot%20{host}&algorithm=SHA1&digits=6&period=30")
}

// ---- persisted state -------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub role: Role,
    pub pw_hash: String,
    pub totp_secret: String,
    #[serde(default)]
    pub last_step: u64,
    /// SHA-256 of each unused recovery code.
    #[serde(default)]
    pub recovery: Vec<String>,
    /// Apps a deployer may act on (`*` for all).
    #[serde(default)]
    pub grants: Vec<String>,
    #[serde(default = "simple")]
    pub mode: String,
    pub created_at: u64,
}

fn simple() -> String {
    "simple".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Session {
    token_hash: String,
    user: String,
    created_at: u64,
    #[serde(default)]
    last_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Enrolment {
    token_hash: String,
    role: Role,
    /// Fixed name for an invitation; the first owner picks their own.
    username: Option<String>,
    grants: Vec<String>,
    expires_at: u64,
}

impl Enrolment {
    /// The first-run token: it names no one and makes an owner.
    fn is_setup_token(&self) -> bool {
        self.username.is_none() && self.role == Role::Owner
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    users: Vec<User>,
    sessions: Vec<Session>,
    enrolments: Vec<Enrolment>,
}

pub struct Store {
    path: Option<PathBuf>,
    state: Mutex<State>,
}

impl Store {
    pub fn memory() -> Self {
        Self {
            path: None,
            state: Mutex::default(),
        }
    }

    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let state = match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path: Some(path.to_path_buf()),
            state: Mutex::new(state),
        })
    }

    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    fn save(&self, st: &State) {
        let Some(path) = &self.path else { return };
        let tmp = path.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&serde_json::to_vec(st).map_err(std::io::Error::other)?)?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        if let Err(e) = write() {
            eprintln!("firstboot-server: cannot save {}: {e}", path.display());
        }
    }

    fn mutate<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        self.with(|st| {
            let r = f(st);
            self.save(st);
            r
        })
    }
}

// ---- the service ------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum RoleChange {
    Done,
    NoSuchUser,
    LastOwner,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    /// Wrong name, password or code: never says which.
    Invalid,
    /// Too many attempts; seconds left.
    Locked(u64),
    Policy(&'static str),
}

pub const MAX_FAILURES: u32 = 5;
pub const LOCK_SECONDS: u64 = 15 * 60;
/// A source that fails this often in one window is shut out for longer than a name is, so it
/// cannot lock the same account again the moment the name is free.
pub const SOURCE_MAX_FAILURES: u32 = 10;
pub const SOURCE_LOCK_SECONDS: u64 = 60 * 60;
const MAX_TRACKED: usize = 2000;
pub const SESSION_IDLE: u64 = 8 * 3600;
pub const SESSION_MAX: u64 = 7 * 24 * 3600;
const ENROL_TTL: u64 = 24 * 3600;
const PENDING_TTL: u64 = 15 * 60;
const SETUP_KEY: &str = "\u{0}setup";

#[derive(Default)]
struct Failure {
    count: u32,
    first_at: u64,
    locked_until: u64,
}

struct Pending {
    username: String,
    pw_hash: String,
    secret: Vec<u8>,
    role: Role,
    grants: Vec<String>,
    token_hash: String,
    expires_at: u64,
}

pub struct Enrolling {
    pub id: String,
    pub secret_b32: String,
    pub uri: String,
}

pub struct Enrolled {
    pub user: User,
    pub recovery_codes: Vec<String>,
    pub session: String,
}

pub struct Auth {
    store: Store,
    params: Params,
    dummy_hash: String,
    failures: Mutex<HashMap<String, Failure>>,
    pending: Mutex<HashMap<String, Pending>>,
    host: String,
}

fn new_hasher(p: &Params) -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p.clone())
}

impl Auth {
    pub fn new(store: Store, host: &str) -> Self {
        Self::with_params(store, host, Params::DEFAULT)
    }

    pub fn with_params(store: Store, host: &str, params: Params) -> Self {
        let dummy_hash = hash_password(&params, "not-a-real-password").unwrap_or_default();
        Self {
            store,
            params,
            dummy_hash,
            failures: Mutex::default(),
            pending: Mutex::default(),
            host: host.to_string(),
        }
    }

    pub fn needs_setup(&self) -> bool {
        self.store.with(|s| s.users.is_empty())
    }

    /// Adds an enrolled user directly (demo mode and tests).
    pub fn insert_user(&self, user: User) {
        self.store.mutate(|s| {
            s.users.retain(|u| u.name != user.name);
            s.users.push(user);
        });
    }

    pub fn make_user(
        &self,
        name: &str,
        role: Role,
        password: &str,
        secret: &[u8],
        grants: &[&str],
    ) -> User {
        User {
            name: name.into(),
            role,
            pw_hash: hash_password(&self.params, password).unwrap_or_default(),
            totp_secret: base32_encode(secret),
            last_step: 0,
            recovery: vec![],
            grants: grants.iter().map(|s| s.to_string()).collect(),
            mode: "simple".into(),
            created_at: unix_now(),
        }
    }

    pub fn users(&self) -> Vec<User> {
        self.store.with(|s| s.users.clone())
    }

    pub fn user(&self, name: &str) -> Option<User> {
        self.store
            .with(|s| s.users.iter().find(|u| u.name == name).cloned())
    }

    // -- lockout --

    fn locked_for(&self, key: &str, now: u64) -> Option<u64> {
        let f = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        f.get(key)
            .filter(|f| f.locked_until > now)
            .map(|f| f.locked_until - now)
    }

    fn fail(&self, key: &str, now: u64) {
        self.fail_limit(key, now, MAX_FAILURES, LOCK_SECONDS);
    }

    fn fail_source(&self, key: Option<&str>, now: u64) {
        if let Some(k) = key {
            self.fail_limit(k, now, SOURCE_MAX_FAILURES, SOURCE_LOCK_SECONDS);
        }
    }

    fn fail_limit(&self, key: &str, now: u64, max: u32, lock: u64) {
        let mut f = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if f.len() >= MAX_TRACKED && !f.contains_key(key) {
            // Entries that no longer count go first, then the oldest counter. A counter that
            // is still running is never wiped wholesale, so flooding cannot reset a target's.
            f.retain(|_, v| {
                if v.locked_until != 0 {
                    v.locked_until > now
                } else {
                    now.saturating_sub(v.first_at) <= LOCK_SECONDS
                }
            });
            while f.len() >= MAX_TRACKED {
                let oldest = f
                    .iter()
                    .min_by_key(|(_, v)| (v.locked_until != 0, v.first_at.max(v.locked_until)))
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => f.remove(&k),
                    None => break,
                };
            }
        }
        let e = f.entry(key.to_string()).or_default();
        let locked = e.locked_until > now;
        if !locked && (e.locked_until != 0 || now.saturating_sub(e.first_at) > LOCK_SECONDS) {
            *e = Failure {
                count: 0,
                first_at: now,
                locked_until: 0,
            };
        }
        e.count += 1;
        if e.count >= max {
            e.locked_until = now + lock;
        }
    }

    fn clear(&self, key: &str) {
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }

    // -- sign in --

    pub fn login(
        &self,
        username: &str,
        password: &str,
        code: &str,
        now: u64,
    ) -> Result<(String, User), AuthError> {
        self.login_from(None, username, password, code, now)
    }

    /// `source` is the address the proxy saw. Every wrong attempt counts against the name and
    /// against the source; attempts at a name that is already locked count against the source
    /// only, and a locked source is turned away before it can touch any name. One peer on the
    /// VPN therefore cannot keep the owner locked out.
    pub fn login_from(
        &self,
        source: Option<&str>,
        username: &str,
        password: &str,
        code: &str,
        now: u64,
    ) -> Result<(String, User), AuthError> {
        let key = username.trim().to_lowercase();
        let source = source.map(|s| format!("\u{0}src:{s}"));
        if let Some(left) = source.as_deref().and_then(|k| self.locked_for(k, now)) {
            return Err(AuthError::Locked(left));
        }
        if let Some(left) = self.locked_for(&key, now) {
            self.fail_source(source.as_deref(), now);
            return Err(AuthError::Locked(left));
        }
        let user = self.user(&key);
        // Unknown names pay for a hash too, so the answer and its timing do not reveal them.
        let hash = user
            .as_ref()
            .map_or(self.dummy_hash.as_str(), |u| u.pw_hash.as_str());
        let pw_ok = verify_password(&self.params, password, hash);
        let Some(user) = user.filter(|_| pw_ok) else {
            // The second factor writes the state file; a wrong password does the same write, so
            // the time taken does not say whether the password was right.
            self.store.mutate(|_| ());
            self.fail(&key, now);
            self.fail_source(source.as_deref(), now);
            return Err(AuthError::Invalid);
        };
        let second_ok = self.check_second_factor(&user, code, now);
        if !second_ok {
            self.fail(&key, now);
            self.fail_source(source.as_deref(), now);
            return Err(AuthError::Invalid);
        }
        self.clear(&key);
        let token = self.new_session(&user.name, now);
        let user = self.user(&user.name).unwrap_or(user);
        Ok((token, user))
    }

    /// A TOTP code once per step, or one recovery code once.
    fn check_second_factor(&self, user: &User, code: &str, now: u64) -> bool {
        let code = code.trim();
        let secret = base32_decode(&user.totp_secret).unwrap_or_default();
        if let Some(step) = totp_match(&secret, code, now) {
            if step <= user.last_step {
                self.store.mutate(|_| ());
                return false;
            }
            self.store.mutate(|s| {
                if let Some(u) = s.users.iter_mut().find(|u| u.name == user.name) {
                    u.last_step = step;
                }
            });
            return true;
        }
        let digest = sha256_hex(&normalise_recovery(code));
        self.store.mutate(|s| {
            let Some(u) = s.users.iter_mut().find(|u| u.name == user.name) else {
                return false;
            };
            match u
                .recovery
                .iter()
                .position(|h| ct_eq(h.as_bytes(), digest.as_bytes()))
            {
                Some(i) => {
                    u.recovery.remove(i);
                    true
                }
                None => false,
            }
        })
    }

    fn new_session(&self, user: &str, now: u64) -> String {
        let token = random_token();
        let hash = sha256_hex(&token);
        self.store.mutate(|s| {
            s.sessions
                .retain(|x| now.saturating_sub(x.created_at) < SESSION_MAX);
            s.sessions.push(Session {
                token_hash: hash,
                user: user.to_string(),
                created_at: now,
                last_seen: now,
            });
        });
        token
    }

    pub fn session_user(&self, token: &str, now: u64) -> Option<User> {
        self.lookup_session(token, now, true)
    }

    /// Like [`Self::session_user`] without counting as activity: for a stream that only checks
    /// the sign-in is still good and must not keep an idle session alive.
    pub fn session_peek(&self, token: &str, now: u64) -> Option<User> {
        self.lookup_session(token, now, false)
    }

    fn lookup_session(&self, token: &str, now: u64, touch: bool) -> Option<User> {
        let hash = sha256_hex(token);
        self.store.with(|s| {
            let sess = s
                .sessions
                .iter_mut()
                .find(|x| ct_eq(x.token_hash.as_bytes(), hash.as_bytes()))?;
            let last = sess.last_seen.max(sess.created_at);
            if now.saturating_sub(sess.created_at) > SESSION_MAX
                || now.saturating_sub(last) > SESSION_IDLE
            {
                return None;
            }
            if touch {
                sess.last_seen = now;
            }
            let name = sess.user.clone();
            s.users.iter().find(|u| u.name == name).cloned()
        })
    }

    pub fn logout(&self, token: &str) {
        let hash = sha256_hex(token);
        self.store
            .mutate(|s| s.sessions.retain(|x| x.token_hash != hash));
    }

    pub fn revoke_sessions(&self, user: &str) {
        self.store.mutate(|s| s.sessions.retain(|x| x.user != user));
    }

    // -- enrolment: the first owner (setup token) and invited users --

    /// Creates a one-time token for a new user. The first owner's token is made the same way.
    pub fn create_enrolment(
        &self,
        role: Role,
        username: Option<&str>,
        grants: &[String],
        now: u64,
    ) -> String {
        let token = random_token();
        let hash = sha256_hex(&token);
        self.store.mutate(|s| {
            s.enrolments.retain(|e| e.expires_at > now);
            if let Some(u) = username {
                s.enrolments.retain(|e| e.username.as_deref() != Some(u));
            }
            s.enrolments.push(Enrolment {
                token_hash: hash,
                role,
                username: username.map(str::to_string),
                grants: grants.to_vec(),
                expires_at: now + ENROL_TTL,
            });
        });
        token
    }

    /// The first-run token is kept in a file so the installer can print it at the end of the
    /// session. Returns the token only when this call made it.
    pub fn setup_token_file(&self, path: &Path, now: u64) -> std::io::Result<Option<String>> {
        if !self.needs_setup() {
            let _ = std::fs::remove_file(path);
            return Ok(None);
        }
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(existing) = std::fs::read_to_string(path) {
            let token = existing.trim().to_string();
            if token.len() >= 32 {
                let hash = sha256_hex(&token);
                self.store.mutate(|s| {
                    s.enrolments.retain(|e| {
                        e.expires_at > now && !(e.username.is_none() && e.role == Role::Owner)
                    });
                    s.enrolments.push(Enrolment {
                        token_hash: hash,
                        role: Role::Owner,
                        username: None,
                        grants: vec![],
                        expires_at: now + 7 * ENROL_TTL,
                    });
                });
                return Ok(None);
            }
        }
        let token = self.create_enrolment(Role::Owner, None, &[], now);
        self.store.mutate(|s| {
            if let Some(e) = s.enrolments.last_mut() {
                e.expires_at = now + 7 * ENROL_TTL;
            }
        });
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        std::io::Write::write_all(&mut f, format!("{token}\n").as_bytes())?;
        Ok(Some(token))
    }

    pub fn begin_enrol(
        &self,
        token: &str,
        username: &str,
        password: &str,
        now: u64,
    ) -> Result<Enrolling, AuthError> {
        if let Some(left) = self.locked_for(SETUP_KEY, now) {
            return Err(AuthError::Locked(left));
        }
        let hash = sha256_hex(token.trim());
        let found = self.store.with(|s| {
            s.enrolments
                .iter()
                .find(|e| ct_eq(e.token_hash.as_bytes(), hash.as_bytes()) && e.expires_at > now)
                .cloned()
        });
        let Some(enrolment) = found else {
            self.fail(SETUP_KEY, now);
            return Err(AuthError::Invalid);
        };
        if enrolment.is_setup_token() && !self.needs_setup() {
            // A setup token that outlived the first owner makes no one else an owner.
            self.fail(SETUP_KEY, now);
            return Err(AuthError::Invalid);
        }
        let username = enrolment
            .username
            .clone()
            .unwrap_or_else(|| username.trim().to_lowercase());
        check_username(&username)?;
        check_password(&username, password)?;
        if self.user(&username).is_some() {
            return Err(AuthError::Policy("that name is taken"));
        }
        let pw_hash = hash_password(&self.params, password)
            .map_err(|_| AuthError::Policy("password rejected"))?;
        let secret = random_bytes::<20>().to_vec();
        let secret_b32 = base32_encode(&secret);
        let id = random_token();
        let uri = otpauth_uri(&username, &self.host, &secret_b32);
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        // One open sign-up per token: starting again replaces the earlier attempt.
        p.retain(|_, v| v.expires_at > now && v.token_hash != hash);
        p.insert(
            id.clone(),
            Pending {
                username,
                pw_hash,
                secret,
                role: enrolment.role,
                grants: enrolment.grants,
                token_hash: hash,
                expires_at: now + PENDING_TTL,
            },
        );
        Ok(Enrolling {
            id,
            secret_b32,
            uri,
        })
    }

    pub fn finish_enrol(&self, id: &str, code: &str, now: u64) -> Result<Enrolled, AuthError> {
        let key = format!("\u{0}pending:{id}");
        if let Some(left) = self.locked_for(&key, now) {
            return Err(AuthError::Locked(left));
        }
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pending) = p.get(id).filter(|p| p.expires_at > now) else {
            return Err(AuthError::Invalid);
        };
        let Some(step) = totp_match(&pending.secret, code.trim(), now) else {
            drop(p);
            self.fail(&key, now);
            return Err(AuthError::Invalid);
        };
        let pending = p.remove(id).ok_or(AuthError::Invalid)?;
        let codes: Vec<String> = (0..8).map(|_| recovery_code()).collect();
        let user = User {
            name: pending.username.clone(),
            role: pending.role,
            pw_hash: pending.pw_hash,
            totp_secret: base32_encode(&pending.secret),
            last_step: step,
            recovery: codes
                .iter()
                .map(|c| sha256_hex(&normalise_recovery(c)))
                .collect(),
            grants: pending.grants,
            mode: "simple".into(),
            created_at: now,
        };
        // The token is spent and the name claimed in one step under the store's lock, so two
        // sign-ups that started from the same token cannot both end in an account.
        let created = self.store.mutate(|s| {
            let Some(i) = s
                .enrolments
                .iter()
                .position(|e| e.token_hash == pending.token_hash && e.expires_at > now)
            else {
                return Err(AuthError::Invalid);
            };
            if s.enrolments[i].is_setup_token() && !s.users.is_empty() {
                s.enrolments.remove(i);
                return Err(AuthError::Invalid);
            }
            if s.users.iter().any(|u| u.name == user.name) {
                return Err(AuthError::Policy("that name is taken"));
            }
            s.enrolments.remove(i);
            s.users.push(user.clone());
            Ok(())
        });
        if created.is_ok() {
            p.retain(|_, v| v.token_hash != pending.token_hash);
        }
        drop(p);
        created?;
        let session = self.new_session(&user.name, now);
        Ok(Enrolled {
            user,
            recovery_codes: codes,
            session,
        })
    }

    // -- account management --

    /// Changes the password and signs the user out everywhere except the session that asked.
    pub fn change_password(
        &self,
        name: &str,
        current: &str,
        new: &str,
        keep_token: &str,
    ) -> Result<(), AuthError> {
        let user = self.user(name).ok_or(AuthError::Invalid)?;
        if !verify_password(&self.params, current, &user.pw_hash) {
            return Err(AuthError::Invalid);
        }
        check_password(name, new)?;
        let h =
            hash_password(&self.params, new).map_err(|_| AuthError::Policy("password rejected"))?;
        let keep = sha256_hex(keep_token);
        self.store.mutate(|s| {
            if let Some(u) = s.users.iter_mut().find(|u| u.name == name) {
                u.pw_hash = h;
            }
            s.sessions
                .retain(|x| x.user != name || ct_eq(x.token_hash.as_bytes(), keep.as_bytes()));
        });
        Ok(())
    }

    pub fn set_mode(&self, name: &str, mode: &str) {
        self.store.mutate(|s| {
            if let Some(u) = s.users.iter_mut().find(|u| u.name == name) {
                u.mode = mode.to_string();
            }
        });
    }

    /// Sets a user's role and grants and ends their sessions, so the new role applies at once.
    /// The count of owners and the change happen under one lock: the last owner stays.
    pub fn change_role(&self, name: &str, role: Role, grants: Vec<String>) -> RoleChange {
        self.store.mutate(|s| {
            let owners = s.users.iter().filter(|u| u.role == Role::Owner).count();
            let Some(u) = s.users.iter_mut().find(|u| u.name == name) else {
                return RoleChange::NoSuchUser;
            };
            if u.role == Role::Owner && role != Role::Owner && owners <= 1 {
                return RoleChange::LastOwner;
            }
            u.role = role;
            u.grants = grants;
            s.sessions.retain(|x| x.user != name);
            RoleChange::Done
        })
    }

    /// Removes a user and their sessions. The last owner can never be removed.
    pub fn remove_user(&self, name: &str) -> Result<(), &'static str> {
        self.store.mutate(|s| {
            let Some(target) = s.users.iter().find(|u| u.name == name) else {
                return Err("no such user");
            };
            let owners = s.users.iter().filter(|u| u.role == Role::Owner).count();
            if target.role == Role::Owner && owners <= 1 {
                return Err("the last owner cannot be removed");
            }
            s.users.retain(|u| u.name != name);
            s.sessions.retain(|x| x.user != name);
            Ok(())
        })
    }
}

fn normalise_recovery(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_lowercase()
}

fn recovery_code() -> String {
    let s = base32_encode(&random_bytes::<7>()).to_lowercase();
    format!("{}-{}", &s[..5], &s[5..10])
}

pub fn check_username(name: &str) -> Result<(), AuthError> {
    let ok = (2..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'));
    ok.then_some(()).ok_or(AuthError::Policy(
        "a name is 2 to 32 lowercase letters, digits, dashes or dots",
    ))
}

pub fn check_password(username: &str, password: &str) -> Result<(), AuthError> {
    if password.chars().count() < 12 {
        return Err(AuthError::Policy("a password has at least 12 characters"));
    }
    if password.len() > 256 {
        return Err(AuthError::Policy("a password has at most 256 characters"));
    }
    if password.to_lowercase().contains(username) {
        return Err(AuthError::Policy("a password must not contain the name"));
    }
    Ok(())
}

pub fn hash_password(
    params: &Params,
    password: &str,
) -> Result<String, argon2::password_hash::Error> {
    let salt = random_bytes::<16>();
    new_hasher(params)
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map(|h| h.to_string())
}

pub fn verify_password(params: &Params, password: &str, hash: &str) -> bool {
    new_hasher(params)
        .verify_password(password.as_bytes(), hash)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap() -> Params {
        Params::new(256, 1, 1, None).unwrap()
    }

    fn auth_with_owner() -> (Auth, Vec<u8>) {
        let auth = Auth::with_params(Store::memory(), "test", cheap());
        let secret = b"12345678901234567890".to_vec();
        let u = auth.make_user("owner", Role::Owner, "correct horse battery", &secret, &[]);
        auth.insert_user(u);
        (auth, secret)
    }

    #[test]
    fn rfc6238_vectors() {
        let secret = b"12345678901234567890";
        // RFC 6238 appendix B, truncated to six digits.
        assert_eq!(totp_code(secret, 59), "287082");
        assert_eq!(totp_code(secret, 1111111109), "081804");
        assert_eq!(totp_code(secret, 1234567890), "005924");
    }

    #[test]
    fn base32_round_trip() {
        let data = random_bytes::<20>();
        assert_eq!(base32_decode(&base32_encode(&data)).unwrap(), data);
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn totp_accepts_one_step_of_drift_only() {
        let secret = b"12345678901234567890";
        let now = 1_000_000_000;
        let code = totp_code(secret, now);
        assert!(totp_match(secret, &code, now).is_some());
        assert!(totp_match(secret, &code, now + TOTP_PERIOD).is_some());
        assert!(totp_match(secret, &code, now + 3 * TOTP_PERIOD).is_none());
        assert!(totp_match(secret, "12345", now).is_none());
    }

    #[test]
    fn password_is_argon2id() {
        let h = hash_password(&cheap(), "correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password(&cheap(), "correct horse battery", &h));
        assert!(!verify_password(&cheap(), "wrong horse battery", &h));
    }

    #[test]
    fn login_needs_password_and_code_and_codes_are_single_use() {
        let (auth, secret) = auth_with_owner();
        let now = 1_700_000_000;
        let code = totp_code(&secret, now);
        assert_eq!(
            auth.login("owner", "wrong password!!", &code, now),
            Err(AuthError::Invalid)
        );
        assert_eq!(
            auth.login("owner", "correct horse battery", "000000", now),
            Err(AuthError::Invalid)
        );
        let (token, user) = auth
            .login("owner", "correct horse battery", &code, now)
            .unwrap();
        assert_eq!(user.role, Role::Owner);
        assert!(auth.session_user(&token, now + 5).is_some());
        // the same code a second time is a replay
        assert_eq!(
            auth.login("owner", "correct horse battery", &code, now + 1),
            Err(AuthError::Invalid)
        );
        // the next step works
        let next = totp_code(&secret, now + TOTP_PERIOD);
        assert!(auth
            .login("owner", "correct horse battery", &next, now + TOTP_PERIOD)
            .is_ok());
    }

    #[test]
    fn lockout_after_five_wrong_codes_even_for_the_right_one() {
        let (auth, secret) = auth_with_owner();
        let now = 1_700_000_000;
        for _ in 0..MAX_FAILURES {
            assert_eq!(
                auth.login("owner", "correct horse battery", "111111", now),
                Err(AuthError::Invalid)
            );
        }
        let good = totp_code(&secret, now);
        match auth.login("owner", "correct horse battery", &good, now + 10) {
            Err(AuthError::Locked(left)) => assert!(left > 800 && left <= LOCK_SECONDS),
            other => panic!("expected a lockout, got {other:?}"),
        }
        let later = now + LOCK_SECONDS + 60;
        let good = totp_code(&secret, later);
        assert!(auth
            .login("owner", "correct horse battery", &good, later)
            .is_ok());
    }

    #[test]
    fn unknown_names_lock_out_too() {
        let (auth, _) = auth_with_owner();
        for _ in 0..MAX_FAILURES {
            let _ = auth.login("ghost", "whatever password", "123456", 10);
        }
        assert!(matches!(
            auth.login("ghost", "whatever password", "123456", 11),
            Err(AuthError::Locked(_))
        ));
    }

    #[test]
    fn recovery_code_works_once() {
        let (auth, _) = auth_with_owner();
        let mut u = auth.user("owner").unwrap();
        u.recovery = vec![sha256_hex("abcdefghij")];
        auth.insert_user(u);
        assert!(auth
            .login("owner", "correct horse battery", "abcde-fghij", 100)
            .is_ok());
        assert!(auth
            .login("owner", "correct horse battery", "abcde-fghij", 200)
            .is_err());
    }

    #[test]
    fn sessions_expire_when_idle() {
        let (auth, secret) = auth_with_owner();
        let now = 1_700_000_000;
        let (token, _) = auth
            .login(
                "owner",
                "correct horse battery",
                &totp_code(&secret, now),
                now,
            )
            .unwrap();
        assert!(auth.session_user(&token, now + SESSION_IDLE - 1).is_some());
        assert!(auth.session_user(&token, now + 2 * SESSION_IDLE).is_none());
        auth.logout(&token);
        assert!(auth.session_user(&token, now).is_none());
    }

    #[test]
    fn first_owner_enrols_with_the_setup_token_and_totp() {
        let auth = Auth::with_params(Store::memory(), "test", cheap());
        assert!(auth.needs_setup());
        let now = 1_700_000_000;
        let token = auth.create_enrolment(Role::Owner, None, &[], now);
        assert_eq!(
            auth.begin_enrol("wrong", "boss", "a long password!", now)
                .err(),
            Some(AuthError::Invalid)
        );
        assert!(matches!(
            auth.begin_enrol(&token, "boss", "short", now),
            Err(AuthError::Policy(_))
        ));
        let e = auth
            .begin_enrol(&token, "boss", "a long password!", now)
            .unwrap();
        let secret = base32_decode(&e.secret_b32).unwrap();
        assert!(auth.finish_enrol(&e.id, "000000", now).is_err());
        let done = auth
            .finish_enrol(&e.id, &totp_code(&secret, now), now)
            .unwrap();
        assert_eq!(done.user.role, Role::Owner);
        assert_eq!(done.recovery_codes.len(), 8);
        assert!(!auth.needs_setup());
        // the token cannot be used twice
        assert_eq!(
            auth.begin_enrol(&token, "boss2", "a long password!", now)
                .err(),
            Some(AuthError::Invalid)
        );
    }

    #[test]
    fn the_last_owner_stays() {
        let (auth, _) = auth_with_owner();
        assert!(auth.remove_user("owner").is_err());
    }

    #[test]
    fn state_survives_a_restart() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!(".test-data-{}", hex(&random_bytes::<4>())));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        {
            let auth = Auth::with_params(Store::open(&path).unwrap(), "t", cheap());
            let u = auth.make_user(
                "owner",
                Role::Owner,
                "correct horse battery",
                b"12345678901234567890",
                &[],
            );
            auth.insert_user(u);
        }
        let auth = Auth::with_params(Store::open(&path).unwrap(), "t", cheap());
        assert!(!auth.needs_setup());
        let mode = std::fs::metadata(&path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode.permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn enrol_owner(auth: &Auth, token: &str, name: &str, now: u64) -> Enrolling {
        auth.begin_enrol(token, name, "a long password!", now)
            .unwrap()
    }

    #[test]
    fn one_token_makes_one_account() {
        let auth = Auth::with_params(Store::memory(), "test", cheap());
        let now = 1_700_000_000;
        let token = auth.create_enrolment(Role::Owner, None, &[], now);
        // two sign-ups started from the same token: starting again replaces the first
        let first = enrol_owner(&auth, &token, "boss", now);
        let second = enrol_owner(&auth, &token, "other", now);
        let code = |e: &Enrolling| totp_code(&base32_decode(&e.secret_b32).unwrap(), now);
        assert_eq!(
            auth.finish_enrol(&first.id, &code(&first), now).err(),
            Some(AuthError::Invalid)
        );
        assert!(auth.finish_enrol(&second.id, &code(&second), now).is_ok());
        assert_eq!(auth.users().len(), 1);
        assert_eq!(auth.users()[0].name, "other");
        assert!(auth
            .begin_enrol(&token, "third", "a long password!", now)
            .is_err());
    }

    #[test]
    fn a_stale_setup_token_makes_no_second_owner() {
        let auth = Auth::with_params(Store::memory(), "test", cheap());
        let now = 1_700_000_000;
        let token = auth.create_enrolment(Role::Owner, None, &[], now);
        let e = enrol_owner(&auth, &token, "boss", now);
        // an owner appears by another road (an invitation, a restored state) while the
        // sign-up is open: the setup token must not add a second one
        auth.insert_user(auth.make_user("early", Role::Owner, "correct horse battery", b"x", &[]));
        let code = totp_code(&base32_decode(&e.secret_b32).unwrap(), now);
        assert_eq!(
            auth.finish_enrol(&e.id, &code, now).err(),
            Some(AuthError::Invalid)
        );
        assert_eq!(auth.users().len(), 1);
        assert_eq!(
            auth.begin_enrol(&token, "boss2", "a long password!", now)
                .err(),
            Some(AuthError::Invalid)
        );
    }

    #[test]
    fn a_name_cannot_be_claimed_twice_through_two_invitations() {
        let auth = Auth::with_params(Store::memory(), "test", cheap());
        let now = 1_700_000_000;
        let t1 = auth.create_enrolment(Role::Viewer, Some("alex"), &[], now);
        let e = enrol_owner(&auth, &t1, "ignored", now);
        // the name is taken by someone else before this sign-up finishes
        auth.insert_user(auth.make_user("alex", Role::Viewer, "correct horse battery", b"x", &[]));
        let code = totp_code(&base32_decode(&e.secret_b32).unwrap(), now);
        assert!(matches!(
            auth.finish_enrol(&e.id, &code, now),
            Err(AuthError::Policy(_))
        ));
        assert_eq!(auth.users().len(), 1);
    }

    #[test]
    fn flooding_names_never_wipes_a_running_lockout() {
        let auth = Auth::with_params(Store::memory(), "test", cheap());
        for _ in 0..MAX_FAILURES {
            auth.fail("victim", 100);
        }
        for i in 0..(MAX_TRACKED + 500) {
            auth.fail(&format!("name{i}"), 101 + i as u64 / 100);
        }
        assert!(auth.locked_for("victim", 200).is_some());
        let n = auth.failures.lock().unwrap().len();
        assert!(n <= MAX_TRACKED, "{n}");
    }

    #[test]
    fn a_single_source_cannot_flush_the_counter_of_a_name() {
        let (auth, _) = auth_with_owner();
        let now = 1_700_000_000;
        for _ in 0..MAX_FAILURES - 1 {
            let _ = auth.login_from(Some("10.8.0.9"), "owner", "wrong password!!", "000000", now);
        }
        for i in 0..50 {
            let r = auth.login_from(
                Some("10.8.0.5"),
                &format!("ghost{i}"),
                "whatever password",
                "123456",
                now,
            );
            if matches!(r, Err(AuthError::Locked(_))) {
                assert!(i >= SOURCE_MAX_FAILURES as usize, "locked too early: {i}");
                break;
            }
            assert!(
                i < SOURCE_MAX_FAILURES as usize,
                "the flood was never stopped"
            );
        }
        // the owner's own counter still stands: one more wrong try locks the name
        let _ = auth.login_from(Some("10.8.0.9"), "owner", "wrong password!!", "000000", now);
        assert!(auth.locked_for("owner", now).is_some());
    }

    #[test]
    fn one_peer_cannot_keep_the_owner_locked_out() {
        let (auth, secret) = auth_with_owner();
        let t0 = 1_700_000_000;
        let attack = |at: u64| {
            for _ in 0..SOURCE_MAX_FAILURES + 5 {
                let _ =
                    auth.login_from(Some("10.8.0.5"), "owner", "wrong password!!", "000000", at);
            }
        };
        attack(t0);
        assert!(auth.locked_for("owner", t0).is_some());
        // the name is free again after its lock; the attacker's address is still shut out
        let later = t0 + LOCK_SECONDS + 1;
        attack(later);
        assert!(
            auth.locked_for("owner", later).is_none(),
            "attempts from a locked source must not lock the name"
        );
        let code = totp_code(&secret, later);
        assert!(auth
            .login_from(
                Some("10.8.0.2"),
                "owner",
                "correct horse battery",
                &code,
                later
            )
            .is_ok());
    }

    #[test]
    fn changing_the_password_keeps_only_the_current_session() {
        let (auth, secret) = auth_with_owner();
        let now = 1_700_000_000;
        let login = |at: u64| {
            auth.login(
                "owner",
                "correct horse battery",
                &totp_code(&secret, at),
                at,
            )
            .unwrap()
            .0
        };
        let (a, b) = (login(now), login(now + TOTP_PERIOD));
        auth.change_password(
            "owner",
            "correct horse battery",
            "a different passphrase",
            &a,
        )
        .unwrap();
        assert!(auth.session_user(&a, now + 60).is_some());
        assert!(auth.session_user(&b, now + 60).is_none());
    }

    #[test]
    fn peeking_does_not_keep_a_session_alive() {
        let (auth, secret) = auth_with_owner();
        let now = 1_700_000_000;
        let (t, _) = auth
            .login(
                "owner",
                "correct horse battery",
                &totp_code(&secret, now),
                now,
            )
            .unwrap();
        assert!(auth.session_peek(&t, now + SESSION_IDLE - 10).is_some());
        assert!(auth.session_peek(&t, now + SESSION_IDLE + 10).is_none());
    }
}
