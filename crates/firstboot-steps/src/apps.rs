//! Steps 09 to 13: private access, the container runtime, the reverse proxy and the domain wizard.

use firstboot_core::Step;

mod blocky;
mod components;
mod dns;
pub(crate) mod domain;
#[cfg(test)]
mod live;
pub(crate) mod proxy;
mod runtime;
mod util;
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
