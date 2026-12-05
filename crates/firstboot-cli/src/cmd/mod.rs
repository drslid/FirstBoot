use firstboot_core::{exit, Ctx, Tag};

pub mod alert;
pub mod app;
pub mod backup;
pub mod ban;
pub mod block;
pub mod domain;
pub mod mcp;
pub mod profile;
pub mod ssh;
pub mod trust;
pub mod update;
pub mod vpn;

/// Placeholder for a command whose group has not been implemented yet.
pub fn not_yet(ctx: &Ctx, name: &str) -> i32 {
    ctx.ui.line(Tag::Warn, &format!("`firstboot {name}` is not implemented yet"), None);
    exit::FAILED
}
