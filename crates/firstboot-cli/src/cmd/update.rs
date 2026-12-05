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
    /// check
    Check {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// apply
    Apply {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// rollback
    Rollback {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// policy
    Policy {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

pub fn run(opts: Opts, ctx: &mut Ctx) -> i32 {
    let name = match opts.cmd {
        Cmd::Check { .. } => "update check",
        Cmd::Apply { .. } => "update apply",
        Cmd::Rollback { .. } => "update rollback",
        Cmd::Policy { .. } => "update policy",
    };
    not_yet(ctx, name)
}
