//! Brakes against guessing the second factor online: an escalating lockout per user, a ceiling on
//! all attempts, and the last used TOTP step, kept in `<state dir>/auth-state.json`.
//!
//! The consent page and `firstboot-mcp approvals approve|deny` are separate processes. They share
//! this file under an exclusive `flock`, so a code used on one is refused on the other and the
//! failures of both add up.
//!
//! Every attempt is counted *before* the credentials are checked and given back on success. That makes
//! the decision atomic: parallel guesses cannot all slip through before the lock is set.
//!
//! * Every 5th consecutive failure of a user locks that user: 5 min, 30 min, 2 h, then 6 h each time.
//!   A success, or 24 hours without any attempt, starts again from zero.
//! * More than [`GLOBAL_MAX`] unsuccessful attempts in an hour, over all users, close every sign-in
//!   until the hour is over.
//! * Names that are not users get the same counters in memory only, so the answer does not tell
//!   whether a name exists and the file cannot be grown by guessing names.
//!
//! A lock or a closed ceiling writes an `alert` line in the audit log and on stderr (the journal).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audit::Audit;
use crate::users::AuthError;
use crate::{lock, util};

/// Consecutive failures between two locks.
pub const LOCK_EVERY: u32 = 5;
/// Unsuccessful attempts per hour, all users together, before sign-in closes for the rest of the hour.
pub const GLOBAL_MAX: u32 = 60;
const GLOBAL_WINDOW: u64 = 3600;
const IDLE_RESET: u64 = 86_400;
const GHOSTS_MAX: usize = 4096;
const FILE: &str = "auth-state.json";

/// How long a user is locked once they reach `fails` consecutive failures.
pub fn backoff(fails: u32) -> u64 {
    match fails {
        0..=4 => 0,
        5..=9 => 300,
        10..=14 => 1800,
        15..=19 => 7200,
        _ => 21_600,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct UserAuth {
    #[serde(default)]
    last_step: u64,
    #[serde(default)]
    fails: u32,
    #[serde(default)]
    locked_until: u64,
    #[serde(default)]
    last_attempt: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Global {
    #[serde(default)]
    window_start: u64,
    #[serde(default)]
    attempts: u32,
    #[serde(default)]
    tripped: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    users: HashMap<String, UserAuth>,
    #[serde(default)]
    global: Global,
}

#[derive(Default)]
struct Decision {
    refuse: Option<u64>,
    locked_now: Option<(u32, u64)>,
    ceiling_now: bool,
}

pub struct AuthGuard {
    file: Option<PathBuf>,
    audit: Option<Audit>,
    mem: Mutex<State>,
    ghosts: Mutex<HashMap<String, UserAuth>>,
}

impl AuthGuard {
    /// With a directory the state is shared between processes; without one it lives in this process only.
    pub fn new(state_dir: Option<&Path>) -> Self {
        Self {
            file: state_dir.map(|d| d.join(FILE)),
            audit: state_dir.map(|d| Audit::new(d.join("audit.jsonl"))),
            mem: Mutex::new(State::default()),
            ghosts: Mutex::new(HashMap::new()),
        }
    }

    fn read_file(path: &Path) -> Result<State, AuthError> {
        match std::fs::read(path) {
            Ok(raw) => Ok(serde_json::from_slice(&raw).unwrap_or_else(|e| {
                eprintln!(
                    "firstboot-mcp: {} is damaged, starting it again: {e}",
                    path.display()
                );
                State::default()
            })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => {
                eprintln!("firstboot-mcp: cannot read {}: {e}", path.display());
                Err(AuthError::Unavailable)
            }
        }
    }

    fn apply<R>(
        &self,
        state: &mut State,
        user: &str,
        exists: bool,
        f: impl FnOnce(&mut Global, &mut UserAuth) -> R,
    ) -> R {
        if exists {
            let ua = state.users.entry(user.to_string()).or_default();
            f(&mut state.global, ua)
        } else {
            let mut g = self.ghosts.lock().unwrap();
            if g.len() >= GHOSTS_MAX && !g.contains_key(user) {
                g.clear();
            }
            let ua = g.entry(user.to_string()).or_default();
            f(&mut state.global, ua)
        }
    }

    /// Run `f` on the counters of `user` (and the global ones) under the lock, then save them.
    /// When the file cannot be read or written the answer is `Unavailable`: no sign-in without replay protection.
    fn with<R>(
        &self,
        user: &str,
        exists: bool,
        f: impl FnOnce(&mut Global, &mut UserAuth) -> R,
    ) -> Result<R, AuthError> {
        let Some(path) = &self.file else {
            let mut m = self.mem.lock().unwrap();
            return Ok(self.apply(&mut m, user, exists, f));
        };
        let _flock = lock::lock_for(path).map_err(|e| {
            eprintln!("firstboot-mcp: cannot lock {}: {e}", path.display());
            AuthError::Unavailable
        })?;
        let mut state = Self::read_file(path)?;
        let r = self.apply(&mut state, user, exists, f);
        // Forget users who were last seen long before the newest attempt on record.
        let newest = state
            .users
            .values()
            .map(|u| u.last_attempt)
            .max()
            .unwrap_or(0);
        let cutoff = newest.saturating_sub(30 * 86_400);
        state.users.retain(|_, u| u.last_attempt >= cutoff);
        let data = serde_json::to_vec(&state).map_err(|_| AuthError::Unavailable)?;
        util::write_atomic(path, &data, 0o644).map_err(|e| {
            eprintln!("firstboot-mcp: cannot write {}: {e}", path.display());
            AuthError::Unavailable
        })?;
        Ok(r)
    }

    fn alert(&self, kind: &str, fields: serde_json::Value) {
        let Some(a) = &self.audit else { return };
        eprintln!("firstboot-mcp: ALERT {kind}: {fields}");
        let mut fields = fields;
        fields["kind"] = json!(kind);
        a.log("alert", fields);
    }

    /// Count an attempt and say whether it may go on. Call it before looking at the credentials,
    /// then [`AuthGuard::succeeded`] when they were right.
    pub fn begin(&self, user: &str, exists: bool, now: u64) -> Result<(), AuthError> {
        let d = self.with(user, exists, |g, ua| {
            let mut d = Decision::default();
            if now.saturating_sub(g.window_start) >= GLOBAL_WINDOW {
                *g = Global {
                    window_start: now,
                    ..Global::default()
                };
            }
            if ua.last_attempt != 0 && now.saturating_sub(ua.last_attempt) >= IDLE_RESET {
                ua.fails = 0;
                ua.locked_until = 0;
            }
            if ua.locked_until > now {
                d.refuse = Some(ua.locked_until - now);
                return d;
            }
            if g.attempts >= GLOBAL_MAX {
                d.refuse = Some((g.window_start + GLOBAL_WINDOW).saturating_sub(now).max(1));
                d.ceiling_now = !g.tripped;
                g.tripped = true;
                return d;
            }
            g.attempts += 1;
            ua.fails += 1;
            ua.last_attempt = now;
            let wait = backoff(ua.fails);
            if ua.fails % LOCK_EVERY == 0 && wait > 0 {
                ua.locked_until = now + wait;
                d.locked_now = Some((ua.fails, wait));
            }
            d
        })?;
        if let Some((fails, wait)) = d.locked_now {
            self.alert(
                "signin_locked",
                json!({"user": user, "known_user": exists, "consecutive_failures": fails, "locked_seconds": wait}),
            );
        }
        if d.ceiling_now {
            self.alert(
                "signin_ceiling",
                json!({"attempts_per_hour": GLOBAL_MAX, "note": "too many unsuccessful sign-in attempts; sign-in is closed until the hour is over"}),
            );
        }
        match d.refuse {
            Some(retry_after) => Err(AuthError::Locked { retry_after }),
            None => Ok(()),
        }
    }

    /// The credentials were right and used time step `step`. False when that step (or a later one)
    /// was already used: a replay, which stays counted as a failure.
    pub fn succeeded(&self, user: &str, step: u64) -> Result<bool, AuthError> {
        self.with(user, true, |g, ua| {
            if ua.last_step >= step {
                return false;
            }
            ua.last_step = step;
            ua.fails = 0;
            ua.locked_until = 0;
            g.attempts = g.attempts.saturating_sub(1);
            true
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000;

    #[test]
    fn every_fifth_failure_locks_with_growing_waits() {
        let g = AuthGuard::new(None);
        for _ in 0..4 {
            g.begin("owner", true, T0).unwrap();
        }
        // The 5th attempt may go on, and sets the lock for the next ones.
        g.begin("owner", true, T0).unwrap();
        assert_eq!(
            g.begin("owner", true, T0 + 10),
            Err(AuthError::Locked { retry_after: 290 })
        );
        for _ in 0..5 {
            g.begin("owner", true, T0 + 301).unwrap_or(());
        }
        let after = g.begin("owner", true, T0 + 302);
        assert!(
            matches!(after, Err(AuthError::Locked { retry_after }) if retry_after > 1500),
            "{after:?}"
        );
    }

    #[test]
    fn a_success_clears_the_count_and_a_code_works_once() {
        let g = AuthGuard::new(None);
        for _ in 0..4 {
            g.begin("owner", true, T0).unwrap();
        }
        g.begin("owner", true, T0).unwrap();
        assert!(g.succeeded("owner", 100).unwrap());
        // Locked state was cleared by the success.
        g.begin("owner", true, T0 + 1).unwrap();
        assert!(!g.succeeded("owner", 100).unwrap(), "same step");
        assert!(!g.succeeded("owner", 99).unwrap(), "earlier step");
        assert!(g.succeeded("owner", 101).unwrap());
    }

    #[test]
    fn users_are_independent_and_unknown_names_look_the_same() {
        let g = AuthGuard::new(None);
        for _ in 0..5 {
            g.begin("ghost", false, T0).unwrap();
        }
        assert!(matches!(
            g.begin("ghost", false, T0 + 1),
            Err(AuthError::Locked { .. })
        ));
        g.begin("owner", true, T0 + 1).unwrap();
    }

    #[test]
    fn the_hourly_ceiling_closes_sign_in_for_everyone() {
        let g = AuthGuard::new(None);
        for i in 0..GLOBAL_MAX {
            // Different names so no single lock gets in the way.
            g.begin(&format!("u{i}"), true, T0).unwrap();
        }
        assert!(matches!(
            g.begin("owner", true, T0 + 5),
            Err(AuthError::Locked { retry_after }) if retry_after > 3000
        ));
        g.begin("owner", true, T0 + GLOBAL_WINDOW).unwrap();
    }

    #[test]
    fn state_is_shared_through_the_file_and_alerts_are_written() {
        let d = tempfile::tempdir().unwrap();
        let a = AuthGuard::new(Some(d.path()));
        let b = AuthGuard::new(Some(d.path()));
        a.begin("owner", true, T0).unwrap();
        assert!(a.succeeded("owner", 50).unwrap());
        assert!(
            !b.succeeded("owner", 50).unwrap(),
            "a second process sees the used step"
        );
        for _ in 0..5 {
            b.begin("owner", true, T0 + 1).unwrap();
        }
        assert!(matches!(
            a.begin("owner", true, T0 + 2),
            Err(AuthError::Locked { .. })
        ));
        let log = std::fs::read_to_string(d.path().join("audit.jsonl")).unwrap();
        assert!(log.contains("\"event\":\"alert\"") && log.contains("signin_locked"));
    }
}
