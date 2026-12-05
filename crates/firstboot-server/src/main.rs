use anyhow::Context;
use clap::Parser;
use firstboot_server::{run, Config};
use std::net::SocketAddr;
use std::path::PathBuf;

/// The private panel of FirstBoot.
#[derive(Parser)]
#[command(name = "firstboot-server", version, about)]
struct Args {
    /// Listen on a Unix socket (production, behind nginx on the VPN address).
    #[arg(long, env = "FIRSTBOOT_SOCKET")]
    socket: Option<PathBuf>,

    /// Also listen on 127.0.0.1:PORT, for development. Never on another address.
    #[arg(long, value_name = "ADDR", env = "FIRSTBOOT_LISTEN")]
    listen: Option<SocketAddr>,

    /// Where users, sessions, the audit log and the setup token live.
    #[arg(long, env = "FIRSTBOOT_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Use fixture data and in-memory accounts instead of the `firstboot` command.
    #[arg(long)]
    demo: bool,

    /// The `firstboot` command the panel calls with `--json`.
    #[arg(long, default_value = "firstboot", env = "FIRSTBOOT_BIN")]
    firstboot_bin: PathBuf,

    /// Mark the session cookie Secure (the proxy terminates TLS).
    #[arg(long)]
    secure_cookies: bool,

    /// Name of this server, shown in the authenticator app.
    #[arg(long, default_value = "srv-paris-01", env = "FIRSTBOOT_HOST")]
    host: String,

    /// A name or address the panel answers to (the VPN address, the panel's name). Repeat it
    /// or separate with commas. Loopback is always allowed. Any other Host is refused.
    #[arg(
        long = "allowed-host",
        value_name = "HOST",
        env = "FIRSTBOOT_ALLOWED_HOSTS",
        value_delimiter = ','
    )]
    allowed_hosts: Vec<String>,
}

fn main() -> anyhow::Result<()> {
    let a = Args::parse();
    firstboot_server::mem::tune_malloc();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .context("starting the runtime")?;
    rt.block_on(run(Config {
        listen: a.listen,
        socket: a.socket,
        data_dir: a.data_dir,
        demo: a.demo,
        firstboot_bin: a.firstboot_bin,
        secure_cookies: a.secure_cookies,
        host: a.host,
        allowed_hosts: a.allowed_hosts,
    }))
}
