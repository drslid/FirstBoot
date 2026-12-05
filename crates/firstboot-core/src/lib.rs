//! Core of FirstBoot: the step contract, the runner, the persisted state, the boot-line output
//! and the few system helpers every step needs.
//!
//! Every host path goes through [`Ctx::path`], so tests run against a temporary root and never touch the machine.

mod ctx;
mod runner;
mod safefs;
mod state;
mod step;
mod ui;

pub mod sys;

pub use ctx::{Answers, Ctx};
pub use runner::{exit, run_steps, RunOptions};
pub use safefs::{lock, read_untrusted, with_lock, write_new, FileLock, Owner};
pub use state::{State, StepState, StepStatus};
pub use step::{Risk, Step, StepError};
pub use ui::{Tag, Ui};
