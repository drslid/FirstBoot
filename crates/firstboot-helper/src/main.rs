use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use firstboot_helper::client::{self, Options};
use firstboot_helper::identity::{MCP_USER, PANEL_USER};
use firstboot_helper::server::{self, Config, IdentitySource};
use firstboot_helper::Identity;

/// The name the panel and the MCP server are pointed at: the client, with the words of `firstboot` as its arguments.
const RUN_ALIAS: &str = "firstboot-helper-run";

#[derive(Parser)]
#[command(
    name = "firstboot-helper",
    version,
    about = "The root helper of FirstBoot"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the root daemon (the systemd service does this)
    Serve {
        #[arg(long, default_value = server::SOCKET)]
        socket: PathBuf,
        #[arg(long, default_value = server::LOG)]
        log: PathBuf,
        /// The command to run (tests only)
        #[arg(long, hide = true, default_value = server::FIRSTBOOT_BIN)]
        firstboot_bin: PathBuf,
        /// Where commands start (tests only)
        #[arg(long, hide = true, default_value = "/run/firstboot")]
        cwd: PathBuf,
        /// A user id to accept, as `UID=panel` or `UID=mcp` (tests only; replaces the lookup of the two users)
        #[arg(long = "identity", hide = true, value_name = "UID=NAME")]
        identity: Vec<String>,
        /// The group that may reach the socket (tests only: none)
        #[arg(long, hide = true, default_value = server::GROUP)]
        group: String,
    },
    /// Send one command to the daemon, as `firstboot` would run it
    Run {
        /// Pass standard input to the command
        #[arg(long)]
        stdin: bool,
        #[arg(long, hide = true, default_value = server::SOCKET)]
        socket: PathBuf,
        #[arg(long, hide = true, default_value = server::FIRSTBOOT_BIN)]
        firstboot_bin: PathBuf,
        /// The words of the firstboot command
        #[arg(last = true, required = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },
}

fn identities(pairs: &[String]) -> anyhow::Result<IdentitySource> {
    if pairs.is_empty() {
        return Ok(IdentitySource::Passwd {
            file: "/etc/passwd".into(),
            panel: PANEL_USER.into(),
            mcp: MCP_USER.into(),
        });
    }
    let mut v = Vec::new();
    for p in pairs {
        let (uid, name) = p
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("use UID=panel or UID=mcp"))?;
        let who = match name {
            "panel" => Identity::Panel,
            "mcp" => Identity::Mcp,
            _ => anyhow::bail!("an identity is panel or mcp"),
        };
        v.push((uid.parse()?, who));
    }
    Ok(IdentitySource::Fixed(
        firstboot_helper::identity::IdentityMap::from_pairs(&v),
    ))
}

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // Called as `firstboot-helper-run <firstboot words>`: the client, with standard input passed on when it is a pipe.
    if args
        .first()
        .and_then(|a| std::path::Path::new(a).file_name())
        .is_some_and(|n| n == OsStr::new(RUN_ALIAS))
    {
        let argv = args[1..]
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let opts = Options {
            socket: server::SOCKET.into(),
            stdin: true,
            firstboot_bin: server::FIRSTBOOT_BIN.into(),
        };
        return exit(client::run(&opts, argv));
    }
    match Cli::parse().cmd {
        Cmd::Run {
            stdin,
            socket,
            firstboot_bin,
            argv,
        } => exit(client::run(
            &Options {
                socket,
                stdin,
                firstboot_bin,
            },
            argv,
        )),
        Cmd::Serve {
            socket,
            log,
            firstboot_bin,
            cwd,
            identity,
            group,
        } => {
            let test_mode = !identity.is_empty();
            let result = identities(&identity).and_then(|identities| {
                server::run(Config {
                    socket,
                    log,
                    firstboot_bin,
                    cwd,
                    identities,
                    group: (!test_mode).then_some(group),
                    ..Config::production()
                })
            });
            if let Err(e) = result {
                eprintln!("firstboot-helper: {e:#}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
    }
}

fn exit(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
