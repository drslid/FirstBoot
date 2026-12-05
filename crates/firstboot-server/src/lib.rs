//! The private panel of FirstBoot: an axum server that embeds the static build of `web/`,
//! a JSON API under `/api` and no other way in than a Unix socket (production, behind nginx
//! on the VPN address) or `127.0.0.1` (development).

#![deny(unsafe_code)]

pub mod api;
pub mod assets;
pub mod audit;
pub mod auth;
pub mod backend;
pub mod mem;

use anyhow::Context;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

pub struct Config {
    /// Development listener. Only a loopback address is accepted, never `0.0.0.0`.
    pub listen: Option<SocketAddr>,
    /// Production listener, behind nginx.
    pub socket: Option<PathBuf>,
    /// Users, sessions, audit log and setup token. In memory when absent (demo mode).
    pub data_dir: Option<PathBuf>,
    pub demo: bool,
    pub firstboot_bin: PathBuf,
    /// Mark the cookie `Secure` even when the proxy does not say it is HTTPS.
    pub secure_cookies: bool,
    pub host: String,
    /// Names and addresses a request may be addressed to, besides `host` and loopback.
    /// Empty: any IP address is accepted (see [`api::HostPolicy`]).
    pub allowed_hosts: Vec<String>,
}

pub fn validate_listen(addr: &SocketAddr) -> anyhow::Result<()> {
    anyhow::ensure!(
        addr.ip().is_loopback(),
        "the panel never listens on {addr}: use 127.0.0.1 or a Unix socket"
    );
    Ok(())
}

pub fn build_state(cfg: &Config) -> anyhow::Result<Arc<api::AppState>> {
    let (store, audit) = match (&cfg.data_dir, cfg.demo) {
        (Some(dir), _) => {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
            (
                auth::Store::open(&dir.join("state.json"))?,
                audit::Audit::open(&dir.join("audit.log"))?,
            )
        }
        (None, true) => (auth::Store::memory(), audit::Audit::memory()),
        (None, false) => anyhow::bail!("--data-dir is required outside demo mode"),
    };
    let backend: Box<dyn backend::Backend> = if cfg.demo {
        Box::new(backend::DemoBackend::new())
    } else {
        Box::new(backend::CliBackend::new(cfg.firstboot_bin.clone()))
    };
    let auth = if cfg.demo {
        // The demo accounts are public, so their hashes are cheap and the demo starts at once.
        let cheap = argon2::Params::new(1024, 1, 1, None).expect("valid parameters");
        auth::Auth::with_params(store, &cfg.host, cheap)
    } else {
        auth::Auth::new(store, &cfg.host)
    };
    if cfg.demo {
        api::seed_demo_users(&auth);
    } else if let Some(dir) = &cfg.data_dir {
        let file = dir.join("setup-token");
        // The secret never goes to the journal: only where it is kept.
        match auth.setup_token_file(&file, auth::unix_now())? {
            Some(_) => eprintln!(
                "firstboot-server: first run. The setup token for the first owner is in {} (readable by this service's user and root).",
                file.display()
            ),
            None if auth.needs_setup() => {
                eprintln!("firstboot-server: waiting for the first owner. The setup token is in {}", file.display())
            }
            None => {}
        }
    }
    let mut state = api::AppState::new(auth, audit, backend, cfg.secure_cookies, cfg.demo);
    if let (false, Some(dir)) = (cfg.demo, &cfg.data_dir) {
        state = state.with_setup_token(dir.join("setup-token"));
    }
    // Demo data is made up, so the demo answers to any name unless told otherwise.
    if !cfg.demo || !cfg.allowed_hosts.is_empty() {
        if cfg.allowed_hosts.is_empty() {
            eprintln!(
                "firstboot-server: no --allowed-host given: any IP address is accepted as a Host, names only if they are --host. Give --allowed-host <vpn address> to restrict it."
            );
        }
        state = state.with_host_policy(api::HostPolicy::new(&cfg.allowed_hosts, &cfg.host));
    }
    Ok(Arc::new(state))
}

pub async fn run(cfg: Config) -> anyhow::Result<()> {
    anyhow::ensure!(
        cfg.listen.is_some() || cfg.socket.is_some(),
        "give --socket, --listen or both"
    );
    if let Some(addr) = &cfg.listen {
        validate_listen(addr)?;
    }
    let state = build_state(&cfg)?;
    let mut tasks = tokio::task::JoinSet::new();

    if let Some(addr) = cfg.listen {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding {addr}"))?;
        eprintln!(
            "firstboot-server: http://{addr}  ({} backend)",
            state.backend.name()
        );
        let app = api::router(state.clone(), false);
        tasks.spawn(async move { axum::serve(listener, app).await });
    }
    if let Some(path) = &cfg.socket {
        let _ = std::fs::remove_file(path);
        let listener = tokio::net::UnixListener::bind(path)
            .with_context(|| format!("binding {}", path.display()))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        }
        eprintln!(
            "firstboot-server: unix:{}  ({} backend)",
            path.display(),
            state.backend.name()
        );
        let app = api::router(state.clone(), true);
        tasks.spawn(async move { axum::serve(listener, app).await });
    }

    tokio::select! {
        r = tasks.join_next() => {
            if let Some(r) = r {
                r.context("a listener stopped")?.context("serving")?;
            }
        }
        _ = tokio::signal::ctrl_c() => {}
    }
    if let Some(path) = &cfg.socket {
        let _ = std::fs::remove_file(path);
    }
    Ok(())
}
