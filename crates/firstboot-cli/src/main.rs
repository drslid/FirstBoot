mod cmd;

use std::path::PathBuf;

use clap::{CommandFactory, Parser, Subcommand};
use firstboot_core::{exit, run_steps, sys, Answers, Ctx, RunOptions, State, Tag, Ui};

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
struct Cli {
    /// Print what would change, change nothing
    #[arg(long, global = true)]
    dry_run: bool,
    /// No colour, no glyphs
    #[arg(long, global = true)]
    plain: bool,
    /// One JSON object per line
    #[arg(long, global = true)]
    json: bool,
    /// Answer yes to confirmations
    #[arg(long, short = 'y', global = true)]
    yes: bool,
    /// Only warnings and failures
    #[arg(short, long, global = true)]
    quiet: bool,
    /// Work under this root directory instead of / (tests)
    #[arg(long, global = true, hide = true, env = "FIRSTBOOT_ROOT")]
    root: Option<PathBuf>,
    /// A JSON file with the answers to the installer's questions
    #[arg(long, global = true, value_name = "FILE")]
    answers: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// What is running, what needs you
    Status,
    /// Run or resume the guided installation
    #[command(alias = "resume")]
    Setup {
        /// Run only these steps (ids such as 04)
        #[arg(long, value_name = "ID")]
        only: Vec<String>,
        /// Stop after this step
        #[arg(long, value_name = "ID")]
        until: Option<String>,
    },
    App(cmd::app::Opts),
    Domain(cmd::domain::Opts),
    Vpn(cmd::vpn::Opts),
    Block(cmd::block::Opts),
    Trust(cmd::trust::Opts),
    Ban(cmd::ban::Opts),
    Ssh(cmd::ssh::Opts),
    Backup(cmd::backup::Opts),
    Update(cmd::update::Opts),
    Alert(cmd::alert::Opts),
    Mcp(cmd::mcp::Opts),
    Profile(cmd::profile::Opts),
    /// What the internet sees, and why each entry is open
    Ports,
    /// Security check, with fixes
    Check,
    /// Close everything public but the VPN, now
    Lockdown,
    /// Undo the lockdown
    Unlock,
    /// Diagnose: memory report, a redacted bundle for an issue
    Doctor,
    /// Undo the last reversible change
    Undo,
    /// Print the version
    Version,
}

fn main() {
    let cli = Cli::parse();
    let ui = Ui::detect(cli.plain, cli.json, cli.quiet);
    let mut ctx = Ctx::new(cli.root.clone().unwrap_or_else(|| "/".into()), ui);
    ctx.dry_run = cli.dry_run;
    ctx.sandbox = std::env::var("FIRSTBOOT_SANDBOX").as_deref() == Ok("1");
    if let Some(path) = &cli.answers {
        match Answers::load(path) {
            Ok(a) => ctx.answers = a,
            Err(e) => {
                ctx.ui.line(Tag::Fail, "cannot read the answers file", Some(&format!("{e:#}")));
                std::process::exit(exit::USAGE);
            }
        }
    }

    let code = match cli.command {
        None | Some(Command::Status) => status(&ctx),
        Some(Command::Setup { only, until }) => {
            ctx.ui.heading(&format!("firstboot {}", env!("CARGO_PKG_VERSION")));
            run_steps(&mut ctx, &firstboot_steps::all(), &RunOptions { only, until })
        }
        Some(Command::App(o)) => cmd::app::run(o, &mut ctx),
        Some(Command::Domain(o)) => cmd::domain::run(o, &mut ctx),
        Some(Command::Vpn(o)) => cmd::vpn::run(o, &mut ctx),
        Some(Command::Block(o)) => cmd::block::run(o, &mut ctx),
        Some(Command::Trust(o)) => cmd::trust::run(o, &mut ctx),
        Some(Command::Ban(o)) => cmd::ban::run(o, &mut ctx),
        Some(Command::Ssh(o)) => cmd::ssh::run(o, &mut ctx),
        Some(Command::Backup(o)) => cmd::backup::run(o, &mut ctx),
        Some(Command::Update(o)) => cmd::update::run(o, &mut ctx),
        Some(Command::Alert(o)) => cmd::alert::run(o, &mut ctx),
        Some(Command::Mcp(o)) => cmd::mcp::run(o, &mut ctx),
        Some(Command::Profile(o)) => cmd::profile::run(o, &mut ctx),
        Some(Command::Ports) => cmd::not_yet(&ctx, "ports"),
        Some(Command::Check) => cmd::not_yet(&ctx, "check"),
        Some(Command::Lockdown) => cmd::not_yet(&ctx, "lockdown"),
        Some(Command::Unlock) => cmd::not_yet(&ctx, "unlock"),
        Some(Command::Doctor) => cmd::not_yet(&ctx, "doctor"),
        Some(Command::Undo) => cmd::not_yet(&ctx, "undo"),
        Some(Command::Version) => {
            println!("firstboot {}", env!("CARGO_PKG_VERSION"));
            exit::DONE
        }
    };
    std::process::exit(code);
}

/// What the installer has done so far, from the state file.
fn status(ctx: &Ctx) -> i32 {
    let steps = firstboot_steps::all();
    let state = match State::load(&ctx.state_path()) {
        Ok(s) => s,
        Err(e) => {
            ctx.ui.line(Tag::Fail, "cannot read the state file", Some(&format!("{e:#}")));
            return exit::FAILED;
        }
    };
    if state.steps.is_empty() {
        ctx.ui.line(Tag::Warn, "FirstBoot has not run on this server yet", Some("run: firstboot setup"));
        let _ = sys::which("true");
        return exit::FAILED;
    }
    let mut attention = false;
    for step in &steps {
        match state.steps.get(step.id()) {
            Some(s) if s.status == firstboot_core::StepStatus::Done => ctx.ui.line(Tag::Ok, step.title(), Some(&s.evidence)),
            Some(s) => {
                attention = true;
                ctx.ui.line(Tag::Warn, step.title(), Some(&format!("{:?}: {}", s.status, s.evidence).to_lowercase()));
            }
            None => {
                attention = true;
                ctx.ui.line(Tag::Skip, step.title(), Some("not run yet"));
            }
        }
    }
    if attention { exit::FAILED } else { exit::DONE }
}

#[allow(dead_code)]
fn command_factory() -> clap::Command {
    Cli::command()
}
