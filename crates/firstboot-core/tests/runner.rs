use std::cell::Cell;
use std::rc::Rc;

use firstboot_core::{exit, run_steps, Ctx, RunOptions, Step, StepError, Ui};

struct Fake {
    id: &'static str,
    path: &'static str,
    applied: Rc<Cell<u32>>,
    rolled_back: Rc<Cell<u32>>,
    outcome: fn() -> Result<(), StepError>,
}

impl Step for Fake {
    fn id(&self) -> &'static str {
        self.id
    }
    fn title(&self) -> &'static str {
        "fake step"
    }
    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        Ok(ctx.read(self.path)?.map(|_| "file present".to_string()))
    }
    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        self.applied.set(self.applied.get() + 1);
        (self.outcome)()?;
        ctx.write_file(self.path, "hello\n", 0o600)?;
        Ok("written".into())
    }
    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        self.rolled_back.set(self.rolled_back.get() + 1);
        ctx.restore_file(self.path)?;
        Ok(())
    }
}

type Counter = Rc<Cell<u32>>;

fn fake(
    id: &'static str,
    path: &'static str,
    outcome: fn() -> Result<(), StepError>,
) -> (Box<dyn Step>, Counter, Counter) {
    let a = Rc::new(Cell::new(0));
    let r = Rc::new(Cell::new(0));
    (
        Box::new(Fake {
            id,
            path,
            applied: a.clone(),
            rolled_back: r.clone(),
            outcome,
        }),
        a,
        r,
    )
}

#[test]
fn second_run_changes_nothing_and_state_is_saved() {
    let dir = tempfile::tempdir().unwrap();
    let mut ctx = Ctx::new(dir.path(), Ui::plain());
    let (s1, a1, _) = fake("01", "/etc/one", || Ok(()));
    let (s2, a2, _) = fake("02", "/etc/two", || Ok(()));
    let steps = vec![s1, s2];

    assert_eq!(
        run_steps(&mut ctx, &steps, &RunOptions::default()),
        exit::DONE
    );
    assert_eq!((a1.get(), a2.get()), (1, 1));
    assert_eq!(
        run_steps(&mut ctx, &steps, &RunOptions::default()),
        exit::DONE
    );
    assert_eq!(
        (a1.get(), a2.get()),
        (1, 1),
        "a second run must not apply anything again"
    );

    let state = std::fs::read_to_string(ctx.state_path()).unwrap();
    assert!(state.contains("\"01\"") && state.contains("done"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(ctx.state_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn failure_rolls_back_and_exits_1() {
    let dir = tempfile::tempdir().unwrap();
    let mut ctx = Ctx::new(dir.path(), Ui::plain());
    let (s, applied, rolled) = fake("01", "/etc/one", || {
        Err(StepError::Failed(anyhow::anyhow!("boom")))
    });
    assert_eq!(
        run_steps(&mut ctx, &[s], &RunOptions::default()),
        exit::FAILED
    );
    assert_eq!((applied.get(), rolled.get()), (1, 1));
}

#[test]
fn waiting_exits_3_and_refusal_exits_4_without_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let mut ctx = Ctx::new(dir.path(), Ui::plain());
    let (w, _, rw) = fake("01", "/etc/one", || {
        Err(StepError::Waiting("scan the QR code".into()))
    });
    assert_eq!(
        run_steps(&mut ctx, &[w], &RunOptions::default()),
        exit::WAITING
    );
    let (r, _, rr) = fake("02", "/etc/two", || {
        Err(StepError::Refused("OpenVZ is not supported".into()))
    });
    assert_eq!(
        run_steps(&mut ctx, &[r], &RunOptions::default()),
        exit::REFUSED
    );
    assert_eq!((rw.get(), rr.get()), (0, 0));
}

#[test]
fn a_second_run_at_the_same_time_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut ctx = Ctx::new(dir.path(), Ui::plain());
    let (s, applied, _) = fake("01", "/etc/one", || Ok(()));
    let _held = firstboot_core::lock(&ctx.state_path().with_extension("lock"), false).unwrap();
    assert_eq!(
        run_steps(&mut ctx, &[s], &RunOptions::default()),
        exit::REFUSED
    );
    assert_eq!(applied.get(), 0);
}

#[test]
fn dry_run_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut ctx = Ctx::new(dir.path(), Ui::plain());
    ctx.dry_run = true;
    let (s, applied, _) = fake("01", "/etc/one", || Ok(()));
    assert_eq!(
        run_steps(&mut ctx, &[s], &RunOptions::default()),
        exit::DONE
    );
    assert_eq!(applied.get(), 0);
    assert!(!ctx.path("/etc/one").exists());
    assert!(!ctx.state_path().exists());
}

#[test]
fn write_file_is_idempotent_and_restorable() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = Ctx::new(dir.path(), Ui::plain());
    std::fs::create_dir_all(ctx.path("/etc")).unwrap();
    std::fs::write(ctx.path("/etc/sshd"), "original\n").unwrap();

    assert!(ctx.write_file("/etc/sshd", "hardened\n", 0o644).unwrap());
    assert!(
        !ctx.write_file("/etc/sshd", "hardened\n", 0o644).unwrap(),
        "same content and mode: no change"
    );
    assert!(ctx.write_file("/etc/new", "x\n", 0o600).unwrap());

    assert!(ctx.restore_file("/etc/sshd").unwrap());
    assert_eq!(
        std::fs::read_to_string(ctx.path("/etc/sshd")).unwrap(),
        "original\n"
    );
    assert!(ctx.restore_file("/etc/new").unwrap());
    assert!(
        !ctx.path("/etc/new").exists(),
        "a file that did not exist is removed again"
    );
}

#[test]
fn boot_line_formats() {
    use firstboot_core::Tag;
    let ui = Ui::plain();
    assert_eq!(ui.render(Tag::Ok, "Firewall", None), "[ OK ] Firewall");
    assert!(ui
        .render(Tag::Warn, "Backup", Some("03:00"))
        .ends_with("  03:00"));
    let json = Ui {
        colour: false,
        json: true,
        quiet: false,
    };
    assert_eq!(
        json.render(Tag::Fail, "x", Some("y")),
        r#"{"tag":"fail","message":"x","evidence":"y"}"#
    );
}
