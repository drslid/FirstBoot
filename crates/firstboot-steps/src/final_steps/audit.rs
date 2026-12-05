//! Step 18: the first audit. Runs the read-only `firstboot check --json` and keeps the first score and report as the
//! baseline in `/var/lib/firstboot/audit-baseline.json` (0600). A low score never fails the journey: the baseline is
//! what later scores are compared with. If the check cannot run, the step says so and tries again on the next run.

use anyhow::{anyhow, Result};
use firstboot_core::{Ctx, Risk, Step, StepError};
use serde_json::{json, Value};

use super::util;

pub const BASELINE: &str = "/var/lib/firstboot/audit-baseline.json";

#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub score: u32,
    pub failing: u32,
    pub checks: Vec<Value>,
}

/// Reads the JSON lines of `firstboot check --json`: the `check` records and the `score` record.
pub fn parse_report(stdout: &str) -> Option<Report> {
    let mut checks = Vec::new();
    let mut score: Option<(u32, u32)> = None;
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        match v.get("kind").and_then(Value::as_str) {
            Some("check") => checks.push(json!({
                "id": v.get("id"),
                "status": v.get("status"),
                "weight": v.get("weight"),
                "why": v.get("why"),
                "detail": v.get("detail"),
                "fix": v.get("fix"),
            })),
            Some("score") => {
                let s = v.get("score").and_then(Value::as_u64)?;
                let f = v.get("failing").and_then(Value::as_u64).unwrap_or(0);
                score = Some((u32::try_from(s).ok()?, u32::try_from(f).ok()?));
            }
            _ => {}
        }
    }
    score.map(|(score, failing)| Report {
        score,
        failing,
        checks,
    })
}

/// The report in words: what failed, why it matters, and the fix when there is a safe one.
pub fn markdown(r: &Report) -> String {
    let mut m = format!(
        "# FirstBoot audit, first run\n\nScore: {}/100. {} to look at.\n\n",
        r.score, r.failing
    );
    let failed: Vec<&Value> = r.checks.iter().filter(|c| c["status"] == "fail").collect();
    if failed.is_empty() {
        m.push_str("Every check passed.\n");
    }
    for c in failed {
        let text = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("");
        m.push_str(&format!(
            "- **{}**: {} ({})",
            text("id"),
            text("why"),
            text("detail")
        ));
        if let Some(fix) = c.get("fix").and_then(Value::as_str) {
            m.push_str(&format!(" Fix: `{fix}`"));
        }
        m.push('\n');
    }
    m
}

pub fn baseline_json(r: &Report, taken_at: u64) -> Result<String> {
    let mut text = serde_json::to_string_pretty(&json!({
        "version": 1,
        "taken_at": taken_at,
        "score": r.score,
        "failing": r.failing,
        "checks": r.checks,
        "report": markdown(r),
    }))?;
    text.push('\n');
    Ok(text)
}

fn baseline_score(ctx: &Ctx) -> Option<(u64, u64)> {
    let v: Value = serde_json::from_str(&ctx.read(BASELINE).ok().flatten()?).ok()?;
    Some((
        v.get("score")?.as_u64()?,
        v.get("failing").and_then(Value::as_u64).unwrap_or(0),
    ))
}

pub struct Audit;

impl Step for Audit {
    fn id(&self) -> &'static str {
        "18"
    }
    fn title(&self) -> &'static str {
        "Audit"
    }
    fn risk(&self) -> Risk {
        Risk::Safe
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        Ok(baseline_score(ctx)
            .map(|(s, f)| format!("baseline {s}/100, {f} to look at ({BASELINE})")))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let root = ctx.root.to_string_lossy().into_owned();
        let mut args = vec!["--json", "--plain"];
        if !ctx.live() {
            args.splice(0..0, ["--root", root.as_str()]);
        }
        args.push("check");
        // exit code 1 means "something needs attention": it is the normal answer of a fresh server
        let out = match ctx.query("firstboot", &args) {
            Ok(o) if o.status <= 1 => o,
            Ok(o) => {
                return Ok(not_taken(&format!(
                    "`firstboot check` ended with code {}",
                    o.status
                )))
            }
            Err(e) => return Ok(not_taken(&format!("`firstboot check` cannot run: {e:#}"))),
        };
        let Some(report) = parse_report(&out.stdout) else {
            return Ok(not_taken("`firstboot check --json` gave no score"));
        };
        util::create_dir_mode(&ctx.path(util::STATE_DIR), 0o700)?;
        ctx.write_file(BASELINE, &baseline_json(&report, util::now())?, 0o600)?;
        Ok(format!(
            "first score {}/100, {} to look at: saved as the baseline",
            report.score, report.failing
        ))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        // A baseline that could not be taken is not an error (see `not_taken`); one that exists must be readable.
        if ctx.path(BASELINE).exists() && baseline_score(ctx).is_none() {
            return Err(StepError::Failed(anyhow!(
                "{BASELINE} does not hold a score"
            )));
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        ctx.restore_file(BASELINE)?;
        Ok(())
    }
}

fn not_taken(why: &str) -> String {
    format!("no baseline yet: {why}; run `firstboot check` yourself, and `firstboot setup` again to save it")
}

#[cfg(test)]
mod tests {
    use super::*;
    use firstboot_core::Ui;

    const OUTPUT: &str = r#"{"tag":"ok","message":"SSH","kind":"check","id":"ssh-keys-only","status":"pass","weight":10,"why":"w","detail":"d","fix":null}
{"tag":"warn","message":"Updates","kind":"check","id":"updates","status":"fail","weight":8,"why":"Old packages carry known holes","detail":"3 pending","fix":"firstboot check --fix updates"}
not json at all
{"tag":"warn","message":"Security score 62/100","kind":"score","score":62,"failing":1}
"#;

    #[test]
    fn the_score_and_the_checks_are_read_from_the_json_lines() {
        let r = parse_report(OUTPUT).unwrap();
        assert_eq!((r.score, r.failing, r.checks.len()), (62, 1, 2));
        assert_eq!(
            parse_report("{\"kind\":\"check\"}\n"),
            None,
            "no score, no baseline"
        );
        assert_eq!(parse_report(""), None);
    }

    #[test]
    fn the_report_names_what_failed_and_how_to_fix_it() {
        let m = markdown(&parse_report(OUTPUT).unwrap());
        assert!(
            m.contains("Score: 62/100")
                && m.contains("**updates**")
                && m.contains("Fix: `firstboot check --fix updates`")
        );
        assert!(
            !m.contains("ssh-keys-only"),
            "a passing check is not a finding"
        );
    }

    #[test]
    fn the_baseline_is_kept_and_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        assert!(Audit.check(&mut ctx).unwrap().is_none());
        let text = baseline_json(&parse_report(OUTPUT).unwrap(), 1_800_000_000).unwrap();
        ctx.write_file(BASELINE, &text, 0o600).unwrap();
        let note = Audit.check(&mut ctx).unwrap().unwrap();
        assert!(note.starts_with("baseline 62/100, 1 to look at"), "{note}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["taken_at"], 1_800_000_000u64);
        assert!(Audit.verify(&mut ctx).is_ok());
    }

    #[test]
    fn a_check_that_cannot_run_never_fails_the_journey() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        // on a test root `firstboot --root <dir> check` either is not installed or finds an empty machine
        let note = Audit.apply(&mut ctx).unwrap();
        assert!(
            note.contains("first score") || note.starts_with("no baseline yet"),
            "{note}"
        );
    }
}
