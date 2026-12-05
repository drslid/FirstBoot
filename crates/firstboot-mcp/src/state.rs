//! Shared state of the running server.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::Value;
use tokio::sync::Semaphore;

use crate::approvals::ApprovalStore;
use crate::audit::Audit;
use crate::backend::Backend;
use crate::cimd::MetadataFetcher;
use crate::config::{Config, Role, ScopeSet};
use crate::jwt::{TokenSigner, TokenVerifier};
use crate::ratelimit::{DailyBudget, Limiter};
use crate::store::ClientStore;
use crate::users::UserStore;

/// Who is calling, as established by the middleware from a verified token and the grant on disk.
#[derive(Debug, Clone)]
pub struct Principal {
    pub grant_id: String,
    pub client_id: String,
    pub client_name: String,
    pub user: String,
    pub role: Role,
    pub scopes: ScopeSet,
    pub apps: Vec<String>,
    pub ip: String,
}

/// A client as seen during an authorization request.
#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    /// When the client registered itself here. `None` for a client described by a metadata document.
    pub created_at: Option<u64>,
}

pub struct PendingAuth {
    pub client: ClientInfo,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub challenge: String,
    pub requested: ScopeSet,
    pub offline: bool,
    pub created: Instant,
    /// Unix time the request reached the server.
    pub started_at: u64,
    /// This client ID was approved by an owner before (a grant of it exists).
    pub known_client: bool,
}

pub struct CodeRecord {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub challenge: String,
    pub scopes: ScopeSet,
    pub user: String,
    pub role: Role,
    pub cred_version: String,
    pub expires: u64,
}

pub struct AppState {
    pub cfg: Config,
    pub signer: TokenSigner,
    pub verifier: TokenVerifier,
    pub clients: ClientStore,
    pub users: Arc<dyn UserStore>,
    pub backend: Arc<dyn Backend>,
    pub fetcher: Arc<dyn MetadataFetcher>,
    pub audit: Audit,
    pub approvals: ApprovalStore,
    pub call_limiter: Limiter,
    pub write_limiter: Limiter,
    pub daily: DailyBudget,
    /// Per address: the OAuth endpoints (token, registration, authorize).
    pub ip_limiter: Limiter,
    /// Per address: dynamic client registration.
    pub reg_limiter: Limiter,
    /// All addresses together: dynamic client registration.
    pub reg_global_limiter: Limiter,
    /// Per address and per user name: sign-in attempts on the consent page.
    pub login_limiter: Limiter,
    /// All addresses together: sign-in attempts (each one costs a password hash).
    pub login_global_limiter: Limiter,
    pub cimd_cache: Mutex<HashMap<String, (Instant, ClientInfo)>>,
    pub pending: Mutex<HashMap<String, PendingAuth>>,
    pub codes: Mutex<HashMap<String, CodeRecord>>,
    /// Codes already redeemed, with the grant they produced: replaying one revokes that grant.
    pub used_codes: Mutex<HashMap<String, (String, u64)>>,
    pub idempotency: Mutex<HashMap<String, (u64, Value)>>,
    pub backend_slots: Semaphore,
    pub denied_log: Mutex<VecDeque<u64>>,
    /// Static tokens and the global on/off switch of `firstboot mcp`.
    pub statics: crate::statics::StaticTokens,
}

impl AppState {
    /// Off by the panic flag, or by `firstboot mcp disable` / a lockdown (the registry's `disabled`).
    pub fn is_disabled(&self) -> bool {
        self.cfg.disabled_flag().exists() || self.statics.disabled()
    }

    /// Switch the endpoint off (the panic button). It stays off until `enable`.
    pub fn disable(&self, reason: &str) {
        if let Err(e) =
            crate::util::write_atomic(&self.cfg.disabled_flag(), reason.as_bytes(), 0o640)
        {
            eprintln!("firstboot-mcp: cannot write the disabled flag: {e}");
        }
        self.audit
            .log("endpoint_disabled", serde_json::json!({ "reason": reason }));
    }

    /// Count a denied request. Above the threshold in one minute, the endpoint switches itself off.
    pub fn note_denied(&self) {
        let t = self.cfg.anomaly_threshold;
        if t == 0 {
            return;
        }
        let now = crate::util::now();
        let mut q = self.denied_log.lock().unwrap();
        q.push_back(now);
        while q.front().is_some_and(|x| now.saturating_sub(*x) > 60) {
            q.pop_front();
        }
        if q.len() as u32 >= t {
            q.clear();
            drop(q);
            self.disable("automatic shutdown: a burst of denied requests");
        }
    }
}
