//! The `firstboot` command as a library.
//!
//! The panel and the MCP server call the command through [`run_json`]: it starts the `firstboot` binary with
//! `--json` and returns the exit code and the parsed output lines. See `README-api.md` for the contract.

pub mod api;
pub mod catalogue;
pub mod cli;
pub mod cmd;
pub mod compose_policy;
pub mod cx;
pub mod redact;
pub mod stack;
pub mod sys;
pub mod topics;
pub mod util;

pub use api::{run_json, run_json_with};
pub use cli::main_entry;
