//! Live tests of steps 09 to 13. They run the real steps on the machine they are started on, so they need root and
//! systemd, and they are ignored by default. They are meant for the test sandbox (a container with systemd):
//!
//! ```text
//! FIRSTBOOT_LIVE=1 FIRSTBOOT_SANDBOX=1 FIRSTBOOT_ANSWERS=/root/answers.json \
//!     <test binary> apps::live --ignored --test-threads=1 --nocapture
//! ```
//!
//! `FIRSTBOOT_LIVE_STEPS` (default `09,10,12`) says which steps `second_apply_changes_nothing` exercises.

use std::collections::BTreeMap;
use std::path::Path;

use firstboot_core::{run_steps, Answers, Ctx, RunOptions, Step, StepError, Ui};

use super::util::{mode_of, sha256_file};
use super::{blocky, domain, proxy, runtime, wireguard};

fn live_ctx() -> Option<Ctx> {
    if std::env::var("FIRSTBOOT_LIVE").as_deref() != Ok("1") || !firstboot_core::sys::is_root() {
        eprintln!("skipped: set FIRSTBOOT_LIVE=1 and run as root in the sandbox");
        return None;
    }
    let mut ctx = Ctx::new("/", Ui::plain());
    ctx.sandbox = std::env::var("FIRSTBOOT_SANDBOX").as_deref() == Ok("1");
    if let Ok(path) = std::env::var("FIRSTBOOT_ANSWERS") {
        ctx.answers = Answers::load(Path::new(&path)).expect("the answers file");
    }
    Some(ctx)
}

fn step_by_id(id: &str) -> Box<dyn Step> {
    match id {
        "09" => Box::new(wireguard::WireGuard),
        "10" => Box::new(blocky::Blocky),
        "11" => Box::new(runtime::Runtime),
        "12" => Box::new(proxy::Proxy),
        "13" => Box::new(domain::DomainWizard),
        other => panic!("no step {other}"),
    }
}

/// Content hash, mode and modification time of every file under the directories FirstBoot writes to.
fn snapshot() -> BTreeMap<String, (String, Option<u32>, u64)> {
    let roots = [
        "/etc/wireguard",
        "/etc/firstboot",
        "/etc/blocky",
        "/etc/nginx",
        "/etc/docker",
        "/var/www",
        "/etc/sysctl.d",
    ];
    let single = [
        "/etc/systemd/system/blocky.service",
        "/etc/systemd/system/firstboot-docker-user.service",
        "/etc/systemd/system/firstboot-cert-renew.service",
        "/etc/systemd/system/firstboot-cert-renew.timer",
        "/usr/local/bin/blocky",
        "/usr/local/lib/firstboot/docker-user-guard",
        "/var/lib/firstboot/domain.json",
    ];
    let mut out = BTreeMap::new();
    let mut files: Vec<String> = single.iter().map(|s| s.to_string()).collect();
    for r in roots {
        walk(Path::new(r), &mut files);
    }
    for f in files {
        let p = Path::new(&f);
        if let Ok(meta) = std::fs::metadata(p) {
            if meta.is_file() {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                out.insert(
                    f.clone(),
                    (sha256_file(p).unwrap_or_default(), mode_of(p), mtime),
                );
            }
        }
    }
    out
}

fn walk(dir: &Path, out: &mut Vec<String>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p.to_string_lossy().into_owned());
            }
        }
    }
}

fn units(ctx: &Ctx) -> BTreeMap<String, bool> {
    [
        "wg-quick@wg0.service",
        "blocky.service",
        "nginx.service",
        "kiri.service",
        "docker.service",
        "firstboot-docker-user.service",
        "firstboot-cert-renew.timer",
    ]
    .iter()
    .map(|u| (u.to_string(), super::util::unit_active(ctx, u)))
    .collect()
}

/// Runs the real apply of a step that is already done, and proves that nothing on disk changed: same files, same
/// bytes, same modes, same modification times, same units running.
#[test]
#[ignore]
fn second_apply_changes_nothing() {
    let Some(mut ctx) = live_ctx() else { return };
    let ids = std::env::var("FIRSTBOOT_LIVE_STEPS").unwrap_or_else(|_| "09,10,12".into());
    for id in ids.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let step = step_by_id(id);
        let evidence = step
            .check(&mut ctx)
            .unwrap_or_else(|e| panic!("{id} check: {e}"));
        assert!(
            evidence.is_some(),
            "step {id} must be done before this test"
        );
        let (files_before, units_before) = (snapshot(), units(&ctx));
        std::thread::sleep(std::time::Duration::from_millis(1100)); // so that a rewrite would show in the mtime
        let result = step.apply(&mut ctx);
        match &result {
            Ok(e) => eprintln!("[apply again] {id}: {e}"),
            Err(StepError::Waiting(w)) => panic!("{id} is waiting: {w}"),
            Err(e) => panic!("{id} apply again failed: {e}"),
        }
        step.verify(&mut ctx)
            .unwrap_or_else(|e| panic!("{id} verify: {e}"));
        let (files_after, units_after) = (snapshot(), units(&ctx));
        let changed: Vec<&String> = files_after
            .iter()
            .filter(|(k, v)| files_before.get(*k) != Some(v))
            .map(|(k, _)| k)
            .collect();
        let removed: Vec<&String> = files_before
            .keys()
            .filter(|k| !files_after.contains_key(*k))
            .collect();
        assert!(
            changed.is_empty() && removed.is_empty(),
            "step {id}: second apply changed {changed:?}, removed {removed:?}"
        );
        assert_eq!(units_before, units_after, "step {id}: units changed state");
        eprintln!(
            "[ OK ] step {id}: the second apply changed no file and no unit ({} files compared)",
            files_before.len()
        );
    }
}

/// A step whose `verify` fails on purpose after a real `apply`, to exercise the real `rollback` through the runner.
struct Inject(Box<dyn Step>);

impl Step for Inject {
    fn id(&self) -> &'static str {
        self.0.id()
    }
    fn title(&self) -> &'static str {
        self.0.title()
    }
    fn check(&self, _: &mut Ctx) -> Result<Option<String>, StepError> {
        Ok(None)
    }
    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        self.0.apply(ctx)
    }
    fn verify(&self, _: &mut Ctx) -> Result<(), StepError> {
        Err(StepError::Failed(anyhow::anyhow!(
            "injected failure after a real apply"
        )))
    }
    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        self.0.rollback(ctx)
    }
}

fn exists(p: &str) -> bool {
    Path::new(p).exists()
}

/// Starting from a machine where the step is not installed: apply for real, fail on purpose, and check that the runner's
/// rollback leaves nothing of it behind. `FIRSTBOOT_LIVE_STEP` says which step (10 or 12).
#[test]
#[ignore]
fn rollback_after_an_injected_failure() {
    let Some(mut ctx) = live_ctx() else { return };
    let id = std::env::var("FIRSTBOOT_LIVE_STEP").unwrap_or_else(|_| "10".into());
    let step = step_by_id(&id);
    assert!(
        step.check(&mut ctx).unwrap().is_none(),
        "start from a machine without step {id}: run the step's rollback first"
    );
    let content = |m: BTreeMap<String, (String, Option<u32>, u64)>| {
        m.into_iter()
            .map(|(k, (h, mode, _))| (k, (h, mode)))
            .collect::<BTreeMap<_, _>>()
    };
    let before = content(snapshot());
    let steps: Vec<Box<dyn Step>> = vec![Box::new(Inject(step_by_id(&id)))];
    let code = run_steps(
        &mut ctx,
        &steps,
        &RunOptions {
            only: vec![id.clone()],
            until: None,
        },
    );
    assert_eq!(
        code,
        firstboot_core::exit::FAILED,
        "the injected failure must fail the run"
    );
    let after = content(snapshot());
    assert_eq!(
        before, after,
        "step {id}: the rollback must put every file back (same bytes, same mode)"
    );
    match id.as_str() {
        "10" => {
            assert!(
                !exists("/usr/local/bin/blocky")
                    && !exists("/etc/blocky/blocky.yml")
                    && !exists("/etc/systemd/system/blocky.service")
            );
            assert!(
                !super::util::unit_active(&ctx, "blocky.service"),
                "blocky must be stopped"
            );
            assert!(
                std::net::UdpSocket::bind("127.0.0.1:53").is_ok(),
                "port 53 must be free again"
            );
        }
        "12" => {
            assert!(
                !exists("/etc/nginx/conf.d/firstboot.conf")
                    && !exists("/etc/nginx/snippets/firstboot-acme.conf")
            );
            let conf = std::fs::read_to_string("/etc/nginx/nginx.conf").unwrap_or_default();
            assert!(
                conf.contains("worker_processes auto;") && !conf.contains("FirstBoot"),
                "nginx.conf must be the distribution's again"
            );
            let default_site =
                std::fs::read_to_string("/etc/nginx/sites-enabled/default").unwrap_or_default();
            assert!(
                !default_site.contains("FirstBoot"),
                "the distribution's default site must be back"
            );
        }
        _ => {}
    }
    eprintln!("[ OK ] step {id}: applied for real, failed on purpose, and the rollback left the machine as it was");
}
