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

/// What the `firstboot vpn` command needs to see the devices step 09 made: the same registry, `wg0.conf` renderer and parser.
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
