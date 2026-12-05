//! A demo server for manual conformance runs (MCP Inspector): fake backend, one pre-made grant.
//!
//! cargo run -p firstboot-mcp --example demo_server -- [port] [scopes] [state-dir]
//!
//! Prints `URL=...` and `TOKEN=...` (an access token valid for an hour), then serves until killed.
//! Not shipped, not for production: the data is made up.

use std::sync::Arc;

use firstboot_mcp::backend::FakeBackend;
use firstboot_mcp::cimd::SafeFetcher;
use firstboot_mcp::config::{Config, Role, Scope, ScopeSet};
use firstboot_mcp::jwt::Claims;
use firstboot_mcp::store::GrantRecord;
use firstboot_mcp::users::FileUserStore;
use firstboot_mcp::{build_state, http, util};
use serde_json::json;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    firstboot_mcp::mem::tune_malloc();
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|p| p.parse().ok())
        .unwrap_or(8799);
    let scopes = ScopeSet::parse(
        &std::env::args()
            .nth(2)
            .unwrap_or_else(|| "read deploy".into()),
    );
    let dir = std::path::PathBuf::from(
        std::env::args()
            .nth(3)
            .unwrap_or_else(|| format!("demo-state-{port}")),
    );
    std::fs::create_dir_all(&dir)?;
    // A real panel user, so that the OAuth flow can be run by hand against this server.
    let users = json!({"version": 1, "users": [{
        "username": "owner", "role": "owner",
        "password_hash": firstboot_mcp::users::hash_password("demo-password").map_err(anyhow::Error::msg)?,
        "totp_secret": firstboot_mcp::users::base32_encode(b"12345678901234567890"),
    }]});
    std::fs::write(dir.join("users.json"), users.to_string())?;
    println!("LOGIN=owner / demo-password / TOTP secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    let mut cfg = Config::new("https://mcp.demo.example")?;
    cfg.config_dir = dir.join("etc");
    cfg.state_dir = dir.join("var");
    cfg.users_file = dir.join("users.json");
    cfg.extra_hosts = vec![format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    let backend = Arc::new(FakeBackend::new());
    backend.answer(
        "status",
        json!({"apps": 2, "attention": [], "uptime": "12 days"}),
    );
    backend.answer("app list", json!({"apps": [{"name": "shop", "state": "running"}, {"name": "blog", "state": "running"}]}));
    backend.answer(
        "app logs",
        json!({"lines": ["listening on :8080", "GET / 200", "DB_PASSWORD=hunter2hunter2"]}),
    );
    let st = build_state(
        cfg,
        backend,
        Arc::new(FileUserStore::new(dir.join("users.json"))),
        Arc::new(SafeFetcher::default()),
    )?;

    let grant = GrantRecord {
        grant_id: util::random_token::<12>("g_"),
        client_id: "demo".into(),
        client_name: "Demo client".into(),
        user: "owner".into(),
        role: Role::Owner,
        scopes: Scope::ALL
            .into_iter()
            .filter(|s| scopes.allows(*s))
            .collect(),
        apps: vec![],
        created_at: util::now(),
        last_used_at: None,
        revoked_at: None,
        refresh_current: None,
        refresh_previous: vec![],
        refresh_expires_at: 0,
        cred_version: None,
    };
    let gid = grant.grant_id.clone();
    st.clients.create_grant(grant, 3600)?;
    let now = util::now();
    let token = st.signer.sign(&Claims {
        iss: st.cfg.issuer(),
        sub: "owner".into(),
        aud: st.cfg.resource(),
        exp: now + 3600,
        iat: now,
        nbf: now,
        jti: "demo".into(),
        scope: scopes.to_param(),
        client_id: "demo".into(),
        grant: gid,
    });
    println!("URL=http://127.0.0.1:{port}/mcp");
    println!("TOKEN={token}");
    http::serve_tcp(
        st,
        format!("127.0.0.1:{port}").parse()?,
        std::future::pending(),
    )
    .await
}
