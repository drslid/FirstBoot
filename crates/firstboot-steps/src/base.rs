//! Steps 00 to 08 of the journey: secure the base (plan, section 9).
//!
//! Answers keys read by these steps, beyond the typed ones of `firstboot_core::Answers` (all in `answers.extra`):
//! `hostname`, `timezone`, `no_slim` (`true` is `--no-slim`), `ssh_allow_users`, `ssh_confirm` (`unattended` confirms
//! the second login without checking it), `confirm_wait_secs`, `unguarded_session`, `firewall_web`, `firewall_http3`,
//! `wireguard_port`, `vpn_subnet`, `user_addr_expiry` (`none`, `30d`, `until_vpn`).

use firstboot_core::Step;

mod admin;
mod baseline;
mod deadman;
mod defence;
mod exceptions;
pub(crate) mod facts;
pub(crate) mod firewall;
mod kernel;
pub(crate) mod preflight;
mod session;
mod ssh;
mod util;

/// Steps 00 to 08, in order.
pub fn steps() -> Vec<Box<dyn Step>> {
    vec![
        Box::new(preflight::Preflight),
        Box::new(session::SessionSafety),
        Box::new(baseline::Baseline),
        Box::new(admin::AdminUser),
        Box::new(ssh::SshHardening),
        Box::new(firewall::Firewall),
        Box::new(kernel::KernelHardening),
        Box::new(exceptions::Exceptions),
        Box::new(defence::Defence),
    ]
}
