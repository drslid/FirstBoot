use crate::state::{State, StepStatus};
use crate::{Ctx, Step, StepError, Tag};

/// Exit codes of every FirstBoot command (plan, 6.7).
pub mod exit {
    pub const DONE: i32 = 0;
    pub const FAILED: i32 = 1;
    pub const USAGE: i32 = 2;
    pub const WAITING: i32 = 3;
    pub const REFUSED: i32 = 4;
}

#[derive(Clone, Debug, Default)]
pub struct RunOptions {
    /// Run only these step ids (in journey order).
    pub only: Vec<String>,
    /// Stop after this step id.
    pub until: Option<String>,
}

/// Runs the steps in order: skip what `check` says is done, apply and verify the rest, roll back on failure,
/// and persist the state after every step so that a kill in the middle resumes cleanly.
pub fn run_steps(ctx: &mut Ctx, steps: &[Box<dyn Step>], opts: &RunOptions) -> i32 {
    let state_path = ctx.state_path();
    // One run at a time: the state is read once and written after every step, a second run would overwrite it.
    let _lock = if ctx.dry_run {
        None
    } else {
        match crate::safefs::lock(&state_path.with_extension("lock"), false) {
            Ok(Some(l)) => Some(l),
            Ok(None) => {
                ctx.ui.line(
                    Tag::Fail,
                    "another firstboot run is in progress",
                    Some("wait for it to finish, then run this again"),
                );
                return exit::REFUSED;
            }
            Err(e) => {
                ctx.ui.line(
                    Tag::Fail,
                    "cannot lock the state file",
                    Some(&format!("{e:#}")),
                );
                return exit::FAILED;
            }
        }
    };
    let mut state = match State::load(&state_path) {
        Ok(s) => s,
        Err(e) => {
            ctx.ui.line(
                Tag::Fail,
                "cannot read the state file",
                Some(&format!("{e:#}")),
            );
            return exit::FAILED;
        }
    };
    let total = steps.len();

    for (index, step) in steps.iter().enumerate() {
        if !opts.only.is_empty() && !opts.only.iter().any(|id| id == step.id()) {
            continue;
        }
        let label = format!("{} {}", step.id(), step.title());
        let progress = format!("step {} of {}", index + 1, total);

        match step.check(ctx) {
            Ok(Some(evidence)) => {
                ctx.ui.line(Tag::Ok, &label, Some(&evidence));
                if !ctx.dry_run {
                    state.set(step.id(), StepStatus::Done, &evidence);
                    let _ = state.save(&state_path);
                }
                if opts.until.as_deref() == Some(step.id()) {
                    break;
                }
                continue;
            }
            Ok(None) => {}
            Err(e) => return finish_error(ctx, &mut state, step.as_ref(), &label, e, false),
        }

        if ctx.dry_run {
            ctx.ui
                .line(Tag::Skip, &format!("{label}: would apply"), Some(&progress));
            continue;
        }

        state.set(step.id(), StepStatus::Running, "");
        let _ = state.save(&state_path);

        let result = step
            .apply(ctx)
            .and_then(|evidence| step.verify(ctx).map(|_| evidence));
        match result {
            Ok(evidence) => {
                ctx.ui.line(Tag::Ok, &label, Some(&evidence));
                state.set(step.id(), StepStatus::Done, &evidence);
                let _ = state.save(&state_path);
            }
            Err(e) => return finish_error(ctx, &mut state, step.as_ref(), &label, e, true),
        }
        if opts.until.as_deref() == Some(step.id()) {
            break;
        }
    }
    exit::DONE
}

fn finish_error(
    ctx: &mut Ctx,
    state: &mut State,
    step: &dyn Step,
    label: &str,
    err: StepError,
    rollback: bool,
) -> i32 {
    let state_path = ctx.state_path();
    let (code, tag, status) = match &err {
        StepError::Refused(_) => (exit::REFUSED, Tag::Fail, StepStatus::Failed),
        StepError::Waiting(_) => (exit::WAITING, Tag::Warn, StepStatus::Waiting),
        StepError::Failed(_) => (exit::FAILED, Tag::Fail, StepStatus::Failed),
    };
    ctx.ui.line(tag, label, Some(&err.to_string()));
    if rollback && matches!(err, StepError::Failed(_)) {
        match step.rollback(ctx) {
            Ok(()) => ctx
                .ui
                .line(Tag::Ok, &format!("{} rolled back", step.id()), None),
            Err(e) => ctx.ui.line(
                Tag::Fail,
                &format!("{} rollback failed", step.id()),
                Some(&e.to_string()),
            ),
        }
    }
    if !ctx.dry_run {
        state.set(step.id(), status, &err.to_string());
        let _ = state.save(&state_path);
    }
    code
}
