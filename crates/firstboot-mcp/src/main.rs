//! The `firstboot-mcp` command: run the server, and manage its grants, approvals and allowlist.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Args, Parser, Subcommand};
use serde_json::json;

use firstboot_mcp::approvals::{ApprovalStore, Status};
use firstboot_mcp::backend::CliBackend;
use firstboot_mcp::cimd::SafeFetcher;
use firstboot_mcp::config::{Config, Role};
use firstboot_mcp::store::ClientStore;
use firstboot_mcp::users::{AuthError, FileUserStore, UserStore};
use firstboot_mcp::{allownft, http, util};

#[derive(Parser)]
#[command(
    name = "firstboot-mcp",
    version,
    about = "The MCP server of FirstBoot (OAuth 2.1 resource and authorization server)"
)]
struct Cli {
    #[command(flatten)]
    paths: Paths,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args)]
struct Paths {
    /// Public origin of the MCP host, for example https://mcp.example.com
    #[arg(
        long,
        env = "FIRSTBOOT_MCP_PUBLIC_URL",
        global = true,
        default_value = "https://mcp.invalid"
    )]
    public_url: String,
    #[arg(
        long,
        env = "FIRSTBOOT_MCP_CONFIG_DIR",
        global = true,
        default_value = "/etc/firstboot/mcp"
    )]
    config_dir: PathBuf,
    #[arg(
        long,
        env = "FIRSTBOOT_MCP_STATE_DIR",
        global = true,
        default_value = "/var/lib/firstboot/mcp"
    )]
    state_dir: PathBuf,
    #[arg(
        long,
        env = "FIRSTBOOT_MCP_USERS_FILE",
        global = true,
        default_value = "/etc/firstboot/panel/users.json"
    )]
    users_file: PathBuf,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server
    Serve(Serve),
    /// Show whether the endpoint is on, and how many grants and approvals exist
    Status,
    /// Panic button: switch the public endpoint off at once
    Disable {
        /// Also revoke every grant
        #[arg(long)]
        revoke_all: bool,
    },
    /// Switch the endpoint on again
    Enable,
    /// List the grants (what each assistant may do)
    Clients,
    /// Revoke a grant, every grant of a client, or all grants
    Revoke {
        grant_id: Option<String>,
        #[arg(long)]
        client: Option<String>,
        #[arg(long)]
        all: bool,
    },
    /// Pending approvals of dangerous actions
    #[command(subcommand)]
    Approvals(ApprovalsCmd),
    /// Write the nftables allowlist of the vendors' addresses
    Allowlist(Allowlist),
}

#[derive(Args)]
struct Serve {
    /// Loopback address to listen on
    #[arg(
        long,
        env = "FIRSTBOOT_MCP_LISTEN",
        default_value = "127.0.0.1:8787",
        conflicts_with = "socket"
    )]
    listen: SocketAddr,
    /// Unix socket to listen on instead of TCP
    #[arg(long, env = "FIRSTBOOT_MCP_SOCKET")]
    socket: Option<PathBuf>,
    #[arg(
        long,
        env = "FIRSTBOOT_BIN",
        default_value = "/usr/local/bin/firstboot"
    )]
    firstboot_bin: PathBuf,
    /// Accept Claude Code's loopback redirect URIs
    #[arg(long)]
    allow_loopback_redirects: bool,
    /// Extra exact redirect URI to accept (repeatable)
    #[arg(long = "redirect-uri")]
    redirect_uris: Vec<String>,
    /// Accept ChatGPT's per-connector callback address (https://chatgpt.com/connector/oauth/<id>) for
    /// any id. Weaker than the stable address or an exact --redirect-uri: every ChatGPT user has one.
    #[arg(long)]
    allow_chatgpt_callback_ids: bool,
    /// Do not believe X-Real-IP at all (the server is not behind a reverse proxy)
    #[arg(long)]
    no_proxy_headers: bool,
    /// Address of a reverse proxy whose X-Real-IP is believed, over TCP (repeatable; default 127.0.0.1 and ::1).
    /// Behind a Unix socket the peer is always the proxy.
    #[arg(long = "trusted-proxy")]
    trusted_proxies: Vec<std::net::IpAddr>,
    /// Extra host allowed to publish a client metadata document (repeatable)
    #[arg(long = "cimd-host")]
    cimd_hosts: Vec<String>,
    /// Allow any public host to publish a client metadata document
    #[arg(long)]
    cimd_any_host: bool,
    /// Extra Host header accepted besides the public host (repeatable)
    #[arg(long = "extra-host")]
    extra_hosts: Vec<String>,
    /// Denied requests per minute that switch the endpoint off by itself (0 = never)
    #[arg(long, default_value_t = 0)]
    anomaly_threshold: u32,
    /// Seconds an access token lives
    #[arg(long, default_value_t = 600)]
    access_ttl: u64,
    /// Do not accept the static tokens (`fbmcp_...`) of `firstboot mcp grant`: OAuth only
    #[arg(long)]
    no_static_tokens: bool,
}

#[derive(Subcommand)]
enum ApprovalsCmd {
    List,
    Show {
        id: String,
    },
    /// Approve an action. Needs the owner's user name and a current authenticator code.
    Approve {
        id: String,
        #[arg(long)]
        user: String,
        /// The code. Leave it out to type it on the next line of the terminal (or pipe it in): a
        /// code on the command line shows in `ps` and in the shell history.
        #[arg(long)]
        code: Option<String>,
    },
    /// Deny an action (the owner's code is needed too)
    Deny {
        id: String,
        #[arg(long)]
        user: String,
        #[arg(long)]
        code: Option<String>,
    },
}

#[derive(Args)]
struct Allowlist {
    /// Download the OpenAI list now
    #[arg(long, conflicts_with = "from")]
    fetch: bool,
    /// Read the OpenAI list from a saved file
    #[arg(long)]
    from: Option<PathBuf>,
    /// Output file
    #[arg(long)]
    out: Option<PathBuf>,
    /// Write an nginx include (allow lines) instead of an nftables file
    #[arg(long)]
    nginx: bool,
    /// Extra prefixes to allow (repeatable)
    #[arg(long = "extra")]
    extra: Vec<String>,
}

fn main() -> anyhow::Result<()> {
    firstboot_mcp::mem::tune_malloc();
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("fb-mcp")
        .enable_all()
        .build()?;
    rt.block_on(run(cli))
}

fn base_config(p: &Paths) -> anyhow::Result<Config> {
    let mut cfg = Config::new(&p.public_url)?;
    cfg.config_dir = p.config_dir.clone();
    cfg.state_dir = p.state_dir.clone();
    cfg.users_file = p.users_file.clone();
    Ok(cfg)
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let mut cfg = base_config(&cli.paths)?;
    match cli.cmd {
        Cmd::Serve(s) => {
            cfg.firstboot_bin = s.firstboot_bin.clone();
            cfg.allow_loopback_redirects = s.allow_loopback_redirects;
            cfg.extra_redirect_uris = s.redirect_uris;
            cfg.allow_chatgpt_callback_ids = s.allow_chatgpt_callback_ids;
            cfg.behind_proxy = !s.no_proxy_headers;
            if !s.trusted_proxies.is_empty() {
                cfg.trusted_proxies = s.trusted_proxies;
            }
            cfg.cimd_hosts.extend(s.cimd_hosts);
            cfg.cimd_any_host = s.cimd_any_host;
            cfg.extra_hosts = s.extra_hosts;
            cfg.anomaly_threshold = s.anomaly_threshold;
            cfg.access_ttl = s.access_ttl;
            cfg.static_tokens = !s.no_static_tokens;
            anyhow::ensure!(
                cfg.public_url.host_str() != Some("mcp.invalid"),
                "--public-url is required, for example https://mcp.example.com"
            );
            let backend = Arc::new(CliBackend::new(
                &cfg.firstboot_bin,
                cfg.call_budget - Duration::from_secs(3),
            ));
            let users = Arc::new(FileUserStore::with_state_dir(
                &cfg.users_file,
                &cfg.state_dir,
            ));
            let st =
                firstboot_mcp::build_state(cfg, backend, users, Arc::new(SafeFetcher::default()))?;
            eprintln!(
                "firstboot-mcp {}: resource {}",
                env!("CARGO_PKG_VERSION"),
                st.cfg.resource()
            );
            st.audit.log(
                "server_started",
                json!({"resource": st.cfg.resource(), "version": env!("CARGO_PKG_VERSION")}),
            );
            let shutdown = async {
                let mut term =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .expect("SIGTERM handler");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            };
            match s.socket {
                Some(path) => http::serve_unix(st, &path, shutdown).await,
                None => http::serve_tcp(st, s.listen, shutdown).await,
            }
        }
        Cmd::Status => {
            let store = ClientStore::open(cfg.oauth_file())?;
            let grants = store.grants();
            let approvals = ApprovalStore::new(cfg.approvals_dir(), cfg.approval_ttl).list();
            let now = util::now();
            println!(
                "{}",
                json!({
                    "enabled": !cfg.disabled_flag().exists() && !firstboot_mcp::statics::StaticTokens::new(cfg.registry_file()).disabled(),
                    "active_grants": grants.iter().filter(|g| g.is_active()).count(),
                    "pending_approvals": approvals.iter().filter(|a| a.status == Status::Pending && a.expires_at > now).count(),
                })
            );
            Ok(())
        }
        Cmd::Disable { revoke_all } => {
            util::write_atomic(
                &cfg.disabled_flag(),
                format!("disabled by command at {}", util::rfc3339(util::now())).as_bytes(),
                0o640,
            )?;
            let revoked = if revoke_all {
                ClientStore::open(cfg.oauth_file())?.revoke_all(None)
            } else {
                0
            };
            firstboot_mcp::audit::Audit::new(cfg.audit_file()).log(
                "endpoint_disabled",
                json!({"reason": "command", "revoked_grants": revoked}),
            );
            println!("{}", json!({"enabled": false, "revoked_grants": revoked}));
            Ok(())
        }
        Cmd::Enable => {
            match std::fs::remove_file(cfg.disabled_flag()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            firstboot_mcp::audit::Audit::new(cfg.audit_file()).log("endpoint_enabled", json!({}));
            println!("{}", json!({"enabled": true}));
            Ok(())
        }
        Cmd::Clients => {
            let store = ClientStore::open(cfg.oauth_file())?;
            for g in store.grants() {
                println!(
                    "{}",
                    json!({
                        "grant_id": g.grant_id, "client": g.client_name, "client_id": g.client_id, "user": g.user, "role": g.role.as_str(),
                        "scopes": g.effective_scopes().to_param(), "created": util::rfc3339(g.created_at),
                        "last_used": g.last_used_at.map(util::rfc3339), "revoked": g.revoked_at.map(util::rfc3339),
                    })
                );
            }
            Ok(())
        }
        Cmd::Revoke {
            grant_id,
            client,
            all,
        } => {
            let store = ClientStore::open(cfg.oauth_file())?;
            let n = match (grant_id, client, all) {
                (Some(g), None, false) => usize::from(store.revoke_grant(&g)),
                (None, Some(c), false) => store.revoke_all(Some(&c)),
                (None, None, true) => store.revoke_all(None),
                _ => bail!("give one grant id, or --client <id>, or --all"),
            };
            firstboot_mcp::audit::Audit::new(cfg.audit_file())
                .log("grants_revoked", json!({"count": n, "by": "command"}));
            println!("{}", json!({"revoked": n}));
            Ok(())
        }
        Cmd::Approvals(a) => approvals_cmd(&cfg, a),
        Cmd::Allowlist(a) => allowlist_cmd(&cfg, a).await,
    }
}

fn approvals_cmd(cfg: &Config, cmd: ApprovalsCmd) -> anyhow::Result<()> {
    let store = ApprovalStore::new(cfg.approvals_dir(), cfg.approval_ttl);
    let audit = firstboot_mcp::audit::Audit::new(cfg.audit_file());
    match cmd {
        ApprovalsCmd::List => {
            for a in store.list() {
                println!(
                    "{}",
                    json!({"id": a.id, "status": a.status, "tool": a.tool, "summary": a.summary, "client": a.client_name, "requested_by": a.requested_by,
                           "expires_in": a.expires_at.saturating_sub(util::now())})
                );
            }
        }
        ApprovalsCmd::Show { id } => {
            println!("{}", serde_json::to_string_pretty(&store.get(&id)?)?)
        }
        ApprovalsCmd::Approve { id, user, code } => {
            decide(cfg, &store, &audit, &id, &user, code.as_deref(), true)?
        }
        ApprovalsCmd::Deny { id, user, code } => {
            decide(cfg, &store, &audit, &id, &user, code.as_deref(), false)?
        }
    }
    Ok(())
}

fn decide(
    cfg: &Config,
    store: &ApprovalStore,
    audit: &firstboot_mcp::audit::Audit,
    id: &str,
    user: &str,
    code: Option<&str>,
    approve: bool,
) -> anyhow::Result<()> {
    let typed;
    let code = match code {
        Some(c) => c,
        None => {
            eprint!("Authenticator code for {user}: ");
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .context("cannot read the code")?;
            typed = line;
            typed.trim()
        }
    };
    // Failures and used codes are shared with the server through the state directory: a code used on
    // the consent page is refused here, and guessing is slowed down by the same lockout.
    let users = FileUserStore::with_state_dir(&cfg.users_file, &cfg.state_dir);
    let who = users
        .verify_totp(user, code, util::now())
        .map_err(|e| {
            audit.log(
                "approval_auth_failed",
                json!({"approval_id": id, "why": format!("{e:?}")}),
            );
            match e {
                AuthError::Locked { retry_after } => anyhow::anyhow!(
                    "too many wrong codes: try again in {} minutes",
                    retry_after.div_ceil(60)
                ),
                AuthError::Unavailable => anyhow::anyhow!(
                    "cannot check the code: the users file or the state directory is not readable and writable by this account"
                ),
                AuthError::Invalid => anyhow::anyhow!("the user name or the code is not valid"),
            }
        })?;
    if who.role != Role::Owner {
        bail!("only the owner can decide on an approval");
    }
    let a = store
        .decide(id, approve, &who.username)
        .context("cannot record the decision")?;
    audit.log(
        "approval_decided",
        json!({"approval_id": a.id, "tool": a.tool, "decision": a.status, "by": who.username}),
    );
    println!("{}", json!({"id": a.id, "status": a.status}));
    Ok(())
}

async fn allowlist_cmd(cfg: &Config, a: Allowlist) -> anyhow::Result<()> {
    let json_text = match (&a.from, a.fetch) {
        (Some(p), _) => {
            std::fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))?
        }
        (None, true) => allownft::fetch_openai().await.map_err(anyhow::Error::msg)?,
        (None, false) => bail!("use --fetch or --from <file>"),
    };
    let parsed = allownft::parse_openai(&json_text).map_err(anyhow::Error::msg)?;
    let now = util::rfc3339(util::now());
    let (text, default_name) = if a.nginx {
        (
            allownft::render_nginx(&parsed, &a.extra, &now),
            "allow.conf",
        )
    } else {
        (allownft::render(&parsed, &a.extra, &now), "allow.nft")
    };
    let text = text.map_err(anyhow::Error::msg)?;
    let out = a.out.unwrap_or_else(|| cfg.config_dir.join(default_name));
    util::write_atomic(&out, text.as_bytes(), 0o644)?;
    println!(
        "{}",
        json!({"written": out, "openai_prefixes": parsed.v4.len() + parsed.v6.len()})
    );
    Ok(())
}
