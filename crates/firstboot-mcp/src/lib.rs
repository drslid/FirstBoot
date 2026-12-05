//! `firstboot-mcp`: the MCP server of FirstBoot.
//!
//! It runs in its own process, behind nginx, and listens on a Unix socket or on `127.0.0.1` only.
//! It is both the MCP resource server (`/mcp`, typed tools mapped to the `firstboot` command line)
//! and a small OAuth 2.1 authorization server, because ChatGPT can only authenticate with OAuth.
//!
//! Layout: [`tools`] is the registry of tools, [`exec`] runs one call (scope, role, approval, rate
//! limits, redaction), [`backend`] reaches the `firstboot` CLI, [`oauth`] and [`http`] are the web
//! surface, [`store`] and [`approvals`] are the file-based state under `/etc/firstboot/mcp` and
//! `/var/lib/firstboot/mcp`.

pub mod allownft;
pub mod approvals;
pub mod audit;
pub mod authguard;
pub mod backend;
pub mod cimd;
pub mod config;
pub mod exec;
pub mod handler;
pub mod http;
pub mod jwt;
pub mod lock;
pub mod mem;
pub mod net;
pub mod oauth;
pub mod ratelimit;
pub mod redact;
pub mod redirect;
pub mod standing;
pub mod state;
pub mod statics;
pub mod store;
pub mod tools;
pub mod users;
pub mod util;
pub mod validate;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use anyhow::Context;

use approvals::ApprovalStore;
use audit::Audit;
use backend::Backend;
use cimd::MetadataFetcher;
use config::Config;
use ratelimit::{DailyBudget, Limiter};
use state::AppState;
use store::ClientStore;
use users::UserStore;

/// Build the shared state: opens (or creates) the signing key and the client store.
pub fn build_state(
    cfg: Config,
    backend: Arc<dyn Backend>,
    users: Arc<dyn UserStore>,
    fetcher: Arc<dyn MetadataFetcher>,
) -> anyhow::Result<Arc<AppState>> {
    std::fs::create_dir_all(&cfg.state_dir)
        .with_context(|| format!("cannot create {}", cfg.state_dir.display()))?;
    std::fs::create_dir_all(&cfg.config_dir)
        .with_context(|| format!("cannot create {}", cfg.config_dir.display()))?;
    let signer =
        jwt::TokenSigner::load_or_create(&cfg.signing_key_file()).context("signing key")?;
    let verifier = signer.verifier();
    let clients = ClientStore::open(cfg.oauth_file()).context("oauth.json")?;
    Ok(Arc::new(AppState {
        audit: Audit::new(cfg.audit_file()),
        approvals: ApprovalStore::new(cfg.approvals_dir(), cfg.approval_ttl),
        call_limiter: Limiter::new(cfg.calls_per_minute, 30),
        write_limiter: Limiter::new(cfg.writes_per_minute, 6),
        daily: DailyBudget::new(cfg.writes_per_day),
        ip_limiter: Limiter::new(60, 30),
        reg_limiter: Limiter::new(cfg.register_per_minute, cfg.register_burst),
        reg_global_limiter: Limiter::new(cfg.register_per_minute * 3, cfg.register_burst * 2),
        login_limiter: Limiter::new(6, 5),
        login_global_limiter: Limiter::new(60, 20),
        cimd_cache: Mutex::new(HashMap::new()),
        pending: Mutex::new(HashMap::new()),
        codes: Mutex::new(HashMap::new()),
        used_codes: Mutex::new(HashMap::new()),
        idempotency: Mutex::new(HashMap::new()),
        backend_slots: tokio::sync::Semaphore::new(4),
        denied_log: Mutex::new(VecDeque::new()),
        statics: statics::StaticTokens::new(cfg.registry_file()),
        cfg,
        signer,
        verifier,
        clients,
        users,
        backend,
        fetcher,
    }))
}
