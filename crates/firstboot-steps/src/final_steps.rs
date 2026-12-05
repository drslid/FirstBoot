//! Steps 14 to 20 of the journey: the panel and the MCP server, the list of skipped items, backups, alerts, the first
//! audit, SSH through the VPN only (optional) and the summary.
//!
//! Answers read by these steps (all in `answers.extra`): `owner_wait_seconds`, `mcp_remote`, `mcp_public`,
//! `mcp_allow_any` (14); `backup_target`, `backup_s3_key_id`, `backup_s3_secret` (16); `ntfy`, `ntfy_topic`,
//! `ntfy_server`, `alert_email`, `smtp_host`, `smtp_port`, `smtp_user`, `smtp_password`, `smtp_from`, `smtp_tls`,
//! `alert_quiet`, `heartbeat_url` (17); `ssh_vpn_only`, `ssh_vpn_wait_seconds` (19); `recovery_include_secrets` (20).

use firstboot_core::Step;

mod alerts;
pub(crate) mod allowlist;
mod audit;
mod backups;
mod server;
mod skipped;
mod sshvpn;
mod summary;
mod util;

/// Steps 14 to 20, in order.
pub fn steps() -> Vec<Box<dyn Step>> {
    vec![
        Box::new(server::Server),
        Box::new(skipped::SkippedItems),
        Box::new(backups::Backups),
        Box::new(alerts::Alerts),
        Box::new(audit::Audit),
        Box::new(sshvpn::SshVpnOnly),
        Box::new(summary::Summary),
    ]
}
