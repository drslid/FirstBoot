//! The steps of the journey, in order. One module per step, each implementing `firstboot_core::Step`.
//! `base` holds steps 00 to 08 (secure the base), `apps` holds steps 09 to 13 (private access, runtime, proxy, domain),
//! `final_steps` holds steps 14 to 20 (panel and MCP, skipped items, backups, alerts, audit, SSH through the VPN, summary).

use firstboot_core::Step;

mod apps;

/// What the `firstboot` command needs to publish an app: the same site files and certificate client as steps 12 and 13.
pub mod proxy_api {
    pub use crate::apps::proxy::{
        acme_config, acme_only_conf, app_site_conf, AppSite, CERTS_DIR, WEBROOT,
    };
}
mod base;
mod final_steps;

/// What `firstboot profile` needs: the override file the steps read, the profile that fits a RAM size (step 00's rule),
/// the profile step 00 detected, and what each profile changes for Blocky.
pub mod profile_api {
    pub use crate::base::facts::PROFILE_OVERRIDE;
    use firstboot_core::Ctx;

    /// The valid override of `/etc/firstboot/profile.json` that the steps honour (`lite`, `standard` or `full`).
    pub fn profile_override(ctx: &Ctx) -> Option<&'static str> {
        crate::base::facts::profile_override(ctx).map(|p| p.as_str())
    }

    /// The profile step 00 recorded in `facts.json` (what it detected, or what the answers asked for).
    pub fn detected(ctx: &Ctx) -> Option<String> {
        crate::base::facts::Facts::load(ctx)
            .ok()
            .map(|f| f.profile)
            .filter(|p| !p.is_empty())
    }

    /// The largest profile a machine with this much memory (in kB) can run; an error text when it is too small.
    pub fn largest_for_ram_kb(kb: u64) -> Result<&'static str, String> {
        crate::base::preflight::judge_ram(kb).map(|(p, _)| p.as_str())
    }

    /// The Blocky block lists a profile starts with.
    pub fn blocky_lists(profile: &str) -> &'static [&'static str] {
        use crate::apps::blocky::default_list_ids;
        use crate::apps::util::Profile as P;
        default_list_ids(P::parse(profile).unwrap_or(P::Standard))
    }
}

/// What the `firstboot vpn` command needs to see the devices step 09 made: the same registry, `wg0.conf` renderer and parser.
/// The files and config Blocky really uses (step 10), so `firstboot block` edits the same ones.
pub mod blocky_api {
    pub use crate::apps::blocky::{ALLOW_FILE, CONFIG, DENY_FILE, LOG_DIR};
}

/// What `firstboot mcp install-allowlist` needs: the root-side check of the address list that `firstboot-mcp` writes for
/// the public endpoint (see `final_steps::allowlist`). Run it as root after `firstboot-mcp allowlist`, before nginx reloads.
pub mod mcp_api {
    pub use crate::final_steps::allowlist::{
        refresh as install_allowlist, validate as validate_allowlist, Outcome as AllowlistOutcome,
        CANDIDATE as ALLOWLIST_CANDIDATE, ROOT_LIST as ALLOWLIST_ROOT,
    };
}

pub mod vpn_api {
    pub use crate::apps::wireguard::{
        load_registry, parse_server, render_server, Device, Peer, Registry, ServerConf,
        DEVICES_DIR, REGISTRY,
    };
}

/// Every step, in journey order (plan, section 9).
pub fn all() -> Vec<Box<dyn Step>> {
    let mut steps = base::steps();
    steps.extend(apps::steps());
    steps.extend(final_steps::steps());
    steps
}
