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
    /// show
    Show {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// set
    Set {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

pub fn run(opts: Opts, ctx: &mut Ctx) -> i32 {
    let name = match opts.cmd {
        Cmd::Show { .. } => "profile show",
        Cmd::Set { .. } => "profile set",
    };
    not_yet(ctx, name)
}
