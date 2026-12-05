//! The command tree, the global flags and the dispatch. The grouped help text is the design of plan section 6.7.

use std::path::PathBuf;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{CommandFactory, Parser, Subcommand};
use firstboot_core::{exit, run_steps, Answers, Ctx, RunOptions, Tag, Ui};

use crate::cmd;
use crate::cx::Cx;
use crate::sys::RealSys;

const HELP_TEMPLATE: &str = "\
firstboot {version} · run your server from one command

Usage: firstboot [COMMAND]          no command shows the status

Everyday
  status     What is running, what needs you
  app        Deploy, update, roll back and read the logs of your apps
  vpn        Add a device with a QR code, guests that expire
  block      Ad blocking: pause, allow, block, why a site is blocked
  backup     Back up now, list, test a restore

Security
  check      Security check, with fixes
  ports      What the internet sees
  trust      Addresses that are never banned
  ban        Blocked addresses
  lockdown   Close everything public but the VPN, now

Server
  setup      Run or resume the guided installation
  domain     Names and certificates
  cert       List and renew HTTPS certificates
  update     Updates of FirstBoot and its components
  profile    lite, standard or full
  mcp        AI assistants allowed to act on this server
  doctor     Diagnose, memory report, a redacted bundle for an issue

Examples
  firstboot app deploy uptime-kuma --domain status.example.com
  firstboot vpn add \"Phone\"
  firstboot block why ads.example.net

Options:
{options}
Guides: firstboot help deploy · Report a problem: firstboot doctor --bundle
Exit codes: 0 done · 1 failed or needs attention · 2 usage · 3 waiting for you · 4 refused by a safety rule";

#[derive(Parser, Debug)]
#[command(name = "firstboot", version, about = "Turn a blank VPS into a locked-down, app-ready server", help_template = HELP_TEMPLATE, disable_help_subcommand = true)]
pub struct Cli {
    /// Print what would change, change nothing
    #[arg(long, global = true)]
    pub dry_run: bool,
    /// No colour, no glyphs
    #[arg(long, global = true)]
    pub plain: bool,
    /// One JSON object per line
    #[arg(long, global = true)]
    pub json: bool,
    /// Answer yes to confirmations
    #[arg(long, short = 'y', global = true)]
    pub yes: bool,
    /// Only warnings and failures
    #[arg(short, long, global = true)]
    pub quiet: bool,
    /// Work under this root directory instead of / (tests)
    #[arg(long, global = true, hide = true, env = "FIRSTBOOT_ROOT")]
    pub root: Option<PathBuf>,
    /// A JSON file with the answers to the installer's questions
    #[arg(long, global = true, value_name = "FILE")]
    pub answers: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// What is running, what needs you
    #[command(
        long_about = "Shows the installer's steps, every service of the server, your apps, the backups and what needs you.\nExit code 1 when something needs attention.\n\nExamples:\n  firstboot status\n  firstboot status --json"
    )]
    Status,
    /// Run or resume the guided installation
    #[command(
        alias = "resume",
        long_about = "Runs the installer's steps in order, skipping what is done; after a kill it resumes where it stopped.\n\nExamples:\n  firstboot setup\n  firstboot setup --only 04\n  firstboot resume"
    )]
    Setup {
        /// Run only these steps (ids such as 04)
        #[arg(long, value_name = "ID")]
        only: Vec<String>,
        /// Stop after this step
        #[arg(long, value_name = "ID")]
        until: Option<String>,
        /// Keep every package the OS came with (skip the automatic slimming)
        #[arg(long)]
        no_slim: bool,
    },
    #[command(alias = "stack")]
    App(cmd::app::Opts),
    Domain(cmd::domain::Opts),
    Cert(cmd::cert::Opts),
    Vpn(cmd::vpn::Opts),
    #[command(alias = "dns")]
    Block(cmd::block::Opts),
    Trust(cmd::trust::Opts),
    Ban(cmd::ban::Opts),
    Ssh(cmd::ssh::Opts),
    Backup(cmd::backup::Opts),
    Update(cmd::update::Opts),
    Alert(cmd::alert::Opts),
    Mcp(cmd::mcp::Opts),
    Profile(cmd::profile::Opts),
    Ports(cmd::ports::Opts),
    #[command(alias = "audit")]
    Check(cmd::check::Opts),
    Lockdown(cmd::lockdown::Opts),
    Unlock(cmd::lockdown::UnlockOpts),
    Doctor(cmd::doctor::Opts),
    Undo(cmd::undo::Opts),
    Logs(cmd::logs::Opts),
    Help(cmd::help::HelpOpts),
    Completions(cmd::help::CompletionsOpts),
    Man(cmd::help::ManOpts),
    /// Print the version
    Version,
}

pub fn command() -> clap::Command {
    Cli::command()
}

pub fn dispatch(cx: &mut Cx, command: Option<Command>) -> i32 {
    match command {
        None | Some(Command::Status) => cmd::status::run(cx),
        Some(Command::Setup {
            only,
            until,
            no_slim,
        }) => {
            if no_slim {
                cx.ctx.answers.extra.insert("no_slim".into(), "true".into());
            }
            cx.ctx
                .ui
                .heading(&format!("firstboot {}", env!("CARGO_PKG_VERSION")));
            run_steps(
                &mut cx.ctx,
                &firstboot_steps::all(),
                &RunOptions { only, until },
            )
        }
        Some(Command::App(o)) => cmd::app::run(o, cx),
        Some(Command::Domain(o)) => cmd::domain::run(o, cx),
        Some(Command::Cert(o)) => cmd::cert::run(o, cx),
        Some(Command::Vpn(o)) => cmd::vpn::run(o, cx),
        Some(Command::Block(o)) => cmd::block::run(o, cx),
        Some(Command::Trust(o)) => cmd::trust::run(o, cx),
        Some(Command::Ban(o)) => cmd::ban::run(o, cx),
        Some(Command::Ssh(o)) => cmd::ssh::run(o, cx),
        Some(Command::Backup(o)) => cmd::backup::run(o, cx),
        Some(Command::Update(o)) => cmd::update::run(o, cx),
        Some(Command::Alert(o)) => cmd::alert::run(o, cx),
        Some(Command::Mcp(o)) => cmd::mcp::run(o, cx),
        Some(Command::Profile(o)) => cmd::profile::run(o, cx),
        Some(Command::Ports(o)) => cmd::ports::run(o, cx),
        Some(Command::Check(o)) => cmd::check::run(o, cx),
        Some(Command::Lockdown(o)) => cmd::lockdown::run(o, cx),
        Some(Command::Unlock(o)) => cmd::lockdown::unlock(o, cx),
        Some(Command::Doctor(o)) => cmd::doctor::run(o, cx),
        Some(Command::Undo(o)) => cmd::undo::run(o, cx),
        Some(Command::Logs(o)) => cmd::logs::run(o, cx),
        Some(Command::Help(o)) => cmd::help::help(o, cx),
        Some(Command::Completions(o)) => cmd::help::completions(o),
        Some(Command::Man(o)) => cmd::help::man(o, cx),
        Some(Command::Version) => {
            if cx.json() {
                cx.emit(
                    Tag::Ok,
                    "firstboot",
                    Some(env!("CARGO_PKG_VERSION")),
                    serde_json::json!({"kind":"version","version":env!("CARGO_PKG_VERSION")}),
                );
            } else {
                println!("firstboot {}", env!("CARGO_PKG_VERSION"));
            }
            exit::DONE
        }
    }
}

/// A usage error in plain words, with the suggestion of the typo. Exit code 2.
fn usage_error(e: clap::Error) -> ! {
    if e.kind() == ErrorKind::InvalidSubcommand {
        let bad = match e.get(ContextKind::InvalidSubcommand) {
            Some(ContextValue::String(s)) => s.clone(),
            _ => String::new(),
        };
        let parent = match e.get(ContextKind::Usage) {
            Some(ContextValue::StyledStr(u)) => {
                u.to_string().lines().next().unwrap_or("").to_string()
            }
            _ => String::new(),
        };
        let scope = parent
            .trim_start_matches("Usage:")
            .split_whitespace()
            .take_while(|w| !w.starts_with('[') && !w.starts_with('<'))
            .collect::<Vec<_>>()
            .join(" ");
        let scope = if scope.is_empty() {
            "firstboot".to_string()
        } else {
            scope
        };
        eprintln!("error: `{bad}` is not a command of `{scope}`");
        if let Some(ContextValue::Strings(s)) = e.get(ContextKind::SuggestedSubcommand) {
            if let Some(first) = s.first() {
                eprintln!("did you mean `{scope} {first}`?");
            }
        }
        eprintln!("\nSee: {scope} --help");
        std::process::exit(exit::USAGE);
    }
    e.exit()
}

/// The `firstboot` program: parses the command line, runs the command against the real machine, exits with the documented code.
pub fn main_entry() -> ! {
    std::panic::set_hook(Box::new(|info| {
        let text = info.to_string();
        // `firstboot status | head` closes the pipe: that is not an error
        if text.contains("Broken pipe") || text.contains("failed printing to stdout") {
            std::process::exit(exit::DONE);
        }
        eprintln!("[FAIL] firstboot hit a problem it did not expect: {text}");
        eprintln!("Report it with: firstboot doctor --bundle");
        std::process::exit(exit::FAILED);
    }));
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => usage_error(e),
    };
    let ui = Ui::detect(cli.plain, cli.json, cli.quiet);
    let mut ctx = Ctx::new(cli.root.clone().unwrap_or_else(|| "/".into()), ui);
    ctx.dry_run = cli.dry_run;
    ctx.sandbox = std::env::var("FIRSTBOOT_SANDBOX").as_deref() == Ok("1");
    if let Some(path) = &cli.answers {
        match Answers::load(path) {
            Ok(a) => ctx.answers = a,
            Err(e) => {
                ctx.ui.line(
                    Tag::Fail,
                    "cannot read the answers file",
                    Some(&format!("{e:#}")),
                );
                std::process::exit(exit::USAGE);
            }
        }
    }
    let mut cx = Cx::new(ctx, Box::new(RealSys));
    cx.yes = cli.yes;
    cx.skip_system_off_root = true;
    let code = dispatch(&mut cx, cli.command);
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_tree_is_consistent() {
        command().debug_assert();
    }

    #[test]
    fn typos_are_suggested() {
        let e = Cli::try_parse_from(["firstboot", "vpm"]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidSubcommand);
        match e.get(ContextKind::SuggestedSubcommand) {
            Some(ContextValue::Strings(s)) => assert_eq!(s[0], "vpn"),
            other => panic!("no suggestion: {other:?}"),
        }
    }

    #[test]
    fn every_command_has_help_with_examples() {
        let cmd = command();
        for name in [
            "app", "domain", "vpn", "block", "trust", "ban", "ssh", "backup", "update", "alert",
            "mcp", "profile", "ports", "check", "lockdown", "doctor", "undo", "status", "setup",
        ] {
            let sub = cmd
                .find_subcommand(name)
                .unwrap_or_else(|| panic!("{name}"));
            let long = sub.clone().render_long_help().to_string();
            assert!(long.contains("Examples"), "{name} has no examples:\n{long}");
        }
    }

    #[test]
    fn global_flags_work_after_the_command() {
        let c = Cli::try_parse_from(["firstboot", "vpn", "list", "--json", "--yes"]).unwrap();
        assert!(c.json && c.yes);
        let c = Cli::try_parse_from(["firstboot", "stack", "list"]).unwrap();
        assert!(matches!(c.command, Some(Command::App(_))));
    }
}
