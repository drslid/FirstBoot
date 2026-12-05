use crate::Ctx;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    Safe,
    Careful,
    Dangerous,
}

/// Why a step stopped. Each variant maps to a documented exit code.
#[derive(Debug)]
pub enum StepError {
    /// A safety rule says no (exit 4). Nothing was changed.
    Refused(String),
    /// The user has something to do before the step can go on (exit 3).
    Waiting(String),
    /// Something went wrong (exit 1). The runner calls `rollback`.
    Failed(anyhow::Error),
}

impl From<anyhow::Error> for StepError {
    fn from(e: anyhow::Error) -> Self {
        StepError::Failed(e)
    }
}

impl From<std::io::Error> for StepError {
    fn from(e: std::io::Error) -> Self {
        StepError::Failed(e.into())
    }
}

impl std::fmt::Display for StepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StepError::Refused(m) | StepError::Waiting(m) => f.write_str(m),
            StepError::Failed(e) => write!(f, "{e:#}"),
        }
    }
}

/// The contract of a step of the journey (plan, section 9).
///
/// `check` must be cheap and side-effect free: it answers "already done?" with the evidence to show.
/// `apply` must be safe to run again after a kill in the middle. `verify` proves the result.
pub trait Step {
    fn id(&self) -> &'static str;
    fn title(&self) -> &'static str;
    fn risk(&self) -> Risk {
        Risk::Safe
    }
    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError>;
    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError>;
    fn verify(&self, _ctx: &mut Ctx) -> Result<(), StepError> {
        Ok(())
    }
    fn rollback(&self, _ctx: &mut Ctx) -> Result<(), StepError> {
        Ok(())
    }
}
