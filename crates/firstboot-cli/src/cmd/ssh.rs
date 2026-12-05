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
    /// keys
    Keys {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// add-key
    AddKey {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// remove-key
    RemoveKey {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// vpn-only
    VpnOnly {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

pub fn run(opts: Opts, ctx: &mut Ctx) -> i32 {
    let name = match opts.cmd {
        Cmd::Keys { .. } => "ssh keys",
        Cmd::AddKey { .. } => "ssh add-key",
        Cmd::RemoveKey { .. } => "ssh remove-key",
        Cmd::VpnOnly { .. } => "ssh vpn-only",
    };
    not_yet(ctx, name)
}
