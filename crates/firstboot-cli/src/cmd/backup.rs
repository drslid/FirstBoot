use clap::{Args, Subcommand};
use firstboot_core::Ctx;

use super::not_yet;

#[derive(Args, Debug)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// now
    Now {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// list
    List {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// test
    Test {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// restore
    Restore {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// targets
    Targets {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

pub fn run(opts: Opts, ctx: &mut Ctx) -> i32 {
    let name = match opts.cmd {
        Cmd::Now { .. } => "backup now",
        Cmd::List { .. } => "backup list",
        Cmd::Test { .. } => "backup test",
        Cmd::Restore { .. } => "backup restore",
        Cmd::Targets { .. } => "backup targets",
    };
    not_yet(ctx, name)
}
