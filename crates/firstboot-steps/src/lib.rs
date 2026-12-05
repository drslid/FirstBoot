//! The steps of the journey, in order. One module per step, each implementing `firstboot_core::Step`.
//! `base` holds steps 00 to 08 (secure the base), `apps` holds steps 09 to 13 (private access, runtime, proxy, domain).

use firstboot_core::Step;

mod apps;
mod base;

/// Every step, in journey order (plan, section 9).
pub fn all() -> Vec<Box<dyn Step>> {
    let mut steps = base::steps();
    steps.extend(apps::steps());
    steps
}
