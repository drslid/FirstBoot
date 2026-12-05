//! The root helper of FirstBoot.
//!
//! The panel and the MCP server run without privileges. Whatever they must change on the machine goes through this
//! helper: a daemon on `/run/firstboot/helper.sock` that runs `firstboot` as root, but only for the commands on the
//! caller's list ([`allow`]), and writes one line to an audit log for every request. `firstboot-helper run` is the
//! client; it stands in for the `firstboot` command.
#![forbid(unsafe_code)]

pub mod allow;
pub mod audit;
pub mod client;
pub mod exec;
pub mod identity;
pub mod proto;
pub mod server;

/// Who is asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Identity {
    /// The panel, which acts for a signed-in person.
    Panel,
    /// The MCP server, which acts for an AI assistant that its owner approved.
    Mcp,
}

impl Identity {
    pub fn name(self) -> &'static str {
        match self {
            Self::Panel => "panel",
            Self::Mcp => "mcp",
        }
    }
}
