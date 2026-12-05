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
    /// status
    Status {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// pause
    Pause {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// allow
    Allow {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// deny
    Deny {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// why
    Why {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// lists
    Lists {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// log
    Log {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

pub fn run(opts: Opts, ctx: &mut Ctx) -> i32 {
    let name = match opts.cmd {
        Cmd::Status { .. } => "block status",
        Cmd::Pause { .. } => "block pause",
        Cmd::Allow { .. } => "block allow",
        Cmd::Deny { .. } => "block deny",
        Cmd::Why { .. } => "block why",
        Cmd::Lists { .. } => "block lists",
        Cmd::Log { .. } => "block log",
    };
    not_yet(ctx, name)
}
