//! Steps 09 to 13: private access, the container runtime, the reverse proxy and the domain wizard.

use firstboot_core::Step;

pub(crate) mod blocky;
mod components;
mod dns;
pub(crate) mod domain;
#[cfg(test)]
mod live;
pub(crate) mod proxy;
mod runtime;
pub(crate) mod util;
pub(crate) mod wireguard;

pub fn steps() -> Vec<Box<dyn Step>> {
    vec![
        Box::new(wireguard::WireGuard),
        Box::new(blocky::Blocky),
        Box::new(runtime::Runtime),
        Box::new(proxy::Proxy),
        Box::new(domain::DomainWizard),
    ]
}
