//! Step 01: session safety. A dropped SSH connection must not stop the installation in the middle, two installers
//! must not run at once, and there is a private place for the state, the backups and the log.

use std::io::IsTerminal;

use firstboot_core::{Ctx, Risk, Step, StepError};

use super::util::{
    answer_true, ensure_dir, mode_of, now, refused, CONF_DIR, LOG_DIR, LOG_FILE, STATE_DIR,
};

pub struct SessionSafety;

const LOCK: &str = "/var/lib/firstboot/lock";

impl Step for SessionSafety {
    fn id(&self) -> &'static str {
        "01"
    }
    fn title(&self) -> &'static str {
        "Session safety"
    }
    fn risk(&self) -> Risk {
        Risk::Safe
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        guard(ctx)?;
        let me = lock_content(std::process::id());
        let ready = dir_mode(ctx, STATE_DIR) == Some(0o700)
            && dir_mode(ctx, LOG_DIR) == Some(0o700)
            && mode_of(&ctx.path(LOG_FILE)) == Some(0o600)
            && ctx.read(LOCK)?.as_deref() == Some(me.as_str());
        Ok(ready.then(|| "lock held, state and log are private".to_string()))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let how = guard(ctx)?;
        ensure_dir(ctx, STATE_DIR, 0o700)?;
        ensure_dir(ctx, &format!("{STATE_DIR}/backups"), 0o700)?;
        ensure_dir(ctx, &format!("{STATE_DIR}/deadman"), 0o700)?;
        ensure_dir(ctx, CONF_DIR, 0o755)?;
        ensure_dir(ctx, LOG_DIR, 0o700)?;
        if ctx.read(LOG_FILE)?.is_none() {
            ctx.write_file(
                LOG_FILE,
                &format!(
                    "{} FirstBoot log started. No secrets are written here.\n",
                    now()
                ),
                0o600,
            )?;
        } else {
            super::util::set_mode(&ctx.path(LOG_FILE), 0o600)?;
        }
        std::fs::write(ctx.path(LOCK), lock_content(std::process::id()))?;
        super::util::set_mode(&ctx.path(LOCK), 0o600)?;
        super::util::log_line(ctx, &format!("session: {how}"));
        Ok(how)
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        for (p, m) in [(STATE_DIR, 0o700), (LOG_DIR, 0o700)] {
            if dir_mode(ctx, p) != Some(m) {
                return Err(StepError::Failed(anyhow::anyhow!("{p} is not mode {m:o}")));
            }
        }
        if mode_of(&ctx.path(LOG_FILE)) != Some(0o600) {
            return Err(StepError::Failed(anyhow::anyhow!(
                "{LOG_FILE} is not mode 600"
            )));
        }
        Ok(())
    }
}

fn dir_mode(ctx: &Ctx, abs: &str) -> Option<u32> {
    mode_of(&ctx.path(abs))
}

/// Refuses when another installer is running, and when this SSH session is not protected against a dropped connection.
fn guard(ctx: &Ctx) -> Result<String, StepError> {
    if let Some(content) = ctx.read(LOCK)? {
        if let Some(pid) = lock_holder(&content, |p| {
            start_time(&std::fs::read_to_string(format!("/proc/{p}/stat")).ok()?)
        }) {
            if pid != std::process::id() {
                return refused(format!(
                    "another FirstBoot is running (process {pid}); wait for it or stop it first"
                ));
            }
        }
    }
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let ssh = std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_TTY").is_some();
    let g = judge_session(
        std::env::var_os("TMUX").is_some(),
        std::env::var_os("STY").is_some(),
        &cgroup,
        ssh,
        std::io::stdin().is_terminal(),
    );
    match g {
        Session::Unprotected if !answer_true(ctx, "unguarded_session") => Err(StepError::Waiting(
            "this SSH session is not protected: if the connection drops, the installation stops in the middle. \
             Run `tmux new -A -s firstboot` (apt install tmux if missing) and run `firstboot setup` inside it, \
             or set the answer `unguarded_session` to `true` to go on anyway"
                .into(),
        )),
        Session::Unprotected => Ok("running unprotected, as you asked".into()),
        Session::Tmux => Ok("inside tmux".into()),
        Session::Screen => Ok("inside screen".into()),
        Session::Unit(u) => Ok(format!("inside systemd unit {u}")),
        Session::Unattended => Ok("no terminal: unattended run".into()),
        Session::Local => Ok("not an SSH session".into()),
    }
}

#[derive(Debug, PartialEq)]
pub enum Session {
    Tmux,
    Screen,
    Unit(String),
    /// SSH session with no terminal (cloud-init, a script): nothing a person could re-attach to.
    Unattended,
    /// Console or other local session: no SSH connection to lose.
    Local,
    Unprotected,
}

/// The decision, from facts that tests can give: environment, the cgroup file and whether stdin is a terminal.
pub fn judge_session(tmux: bool, screen: bool, cgroup: &str, ssh: bool, tty: bool) -> Session {
    if tmux {
        return Session::Tmux;
    }
    if screen {
        return Session::Screen;
    }
    if let Some(unit) = cgroup_unit(cgroup) {
        if unit.starts_with("run-") || (unit.ends_with(".service") && !unit.starts_with("ssh")) {
            return Session::Unit(unit);
        }
    }
    if !ssh {
        return Session::Local;
    }
    if !tty {
        return Session::Unattended;
    }
    Session::Unprotected
}

/// The last component of the cgroup v2 path (`0::/system.slice/run-u12.service` gives `run-u12.service`).
pub fn cgroup_unit(cgroup: &str) -> Option<String> {
    let line = cgroup.lines().find(|l| l.starts_with("0::"))?;
    line.trim_start_matches("0::")
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn lock_content(pid: u32) -> String {
    let start = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| start_time(&s))
        .unwrap_or(0);
    format!("{pid} {start}\n")
}

/// The start time (field 22 of `/proc/<pid>/stat`), which tells a process from a later one that reuses its pid.
pub fn start_time(stat: &str) -> Option<u64> {
    let after = stat.rsplit_once(')')?.1;
    after.split_whitespace().nth(19)?.parse().ok()
}

/// The pid in a lock file when that exact process is still alive.
pub fn lock_holder(content: &str, live_start: impl Fn(u32) -> Option<u64>) -> Option<u32> {
    let mut it = content.split_whitespace();
    let pid: u32 = it.next()?.parse().ok()?;
    let start: u64 = it.next()?.parse().ok()?;
    (live_start(pid)? == start).then_some(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_ssh_terminal_is_not_protected() {
        let ssh_cg = "0::/user.slice/user-1000.slice/session-3.scope\n";
        assert_eq!(
            judge_session(false, false, ssh_cg, true, true),
            Session::Unprotected
        );
        assert_eq!(
            judge_session(true, false, ssh_cg, true, true),
            Session::Tmux
        );
        assert_eq!(
            judge_session(false, true, ssh_cg, true, true),
            Session::Screen
        );
        assert_eq!(
            judge_session(
                false,
                false,
                "0::/system.slice/run-u99.service\n",
                true,
                true
            ),
            Session::Unit("run-u99.service".into())
        );
        assert_eq!(
            judge_session(false, false, "0::/system.slice/run-r12.scope\n", true, true),
            Session::Unit("run-r12.scope".into())
        );
        assert_eq!(
            judge_session(false, false, ssh_cg, true, false),
            Session::Unattended
        );
        assert_eq!(
            judge_session(false, false, ssh_cg, false, true),
            Session::Local
        );
    }

    #[test]
    fn the_ssh_service_itself_is_not_a_guard() {
        let cg = "0::/system.slice/ssh.service\n";
        assert_eq!(
            judge_session(false, false, cg, true, true),
            Session::Unprotected
        );
    }

    #[test]
    fn lock_belongs_to_a_live_process_only() {
        assert_eq!(
            lock_holder("42 1000\n", |p| (p == 42).then_some(1000)),
            Some(42)
        );
        assert_eq!(
            lock_holder("42 1000\n", |p| (p == 42).then_some(2000)),
            None,
            "pid reused by another process"
        );
        assert_eq!(lock_holder("42 1000\n", |_| None), None, "process gone");
        assert_eq!(lock_holder("junk", |_| Some(1)), None);
    }

    #[test]
    fn start_time_survives_a_name_with_spaces_and_brackets() {
        let stat = "123 (my (odd) name) S 1 123 123 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 100 18446744073709551615";
        assert_eq!(start_time(stat), Some(987654));
    }

    #[test]
    fn apply_creates_private_places_and_a_lock_and_is_repeatable() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        ctx.answers
            .extra
            .insert("unguarded_session".into(), "true".into());
        let step = SessionSafety;
        assert!(step.check(&mut ctx).unwrap().is_none());
        step.apply(&mut ctx).unwrap();
        step.verify(&mut ctx).unwrap();
        assert_eq!(mode_of(&ctx.path(LOG_FILE)), Some(0o600));
        assert_eq!(mode_of(&ctx.path(STATE_DIR)), Some(0o700));
        assert!(step.check(&mut ctx).unwrap().is_some());
        let before = ctx.read(LOG_FILE).unwrap();
        step.apply(&mut ctx).unwrap();
        assert!(ctx
            .read(LOG_FILE)
            .unwrap()
            .unwrap()
            .starts_with(before.unwrap().lines().next().unwrap()));
    }

    #[test]
    fn a_live_foreign_lock_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        ctx.answers
            .extra
            .insert("unguarded_session".into(), "true".into());
        std::fs::create_dir_all(ctx.path(STATE_DIR)).unwrap();
        // pid 1 is alive on any Linux machine; its real start time makes the lock valid
        let start = std::fs::read_to_string("/proc/1/stat")
            .ok()
            .and_then(|s| start_time(&s));
        if let Some(start) = start {
            std::fs::write(ctx.path(LOCK), format!("1 {start}\n")).unwrap();
            assert!(matches!(
                SessionSafety.check(&mut ctx),
                Err(StepError::Refused(_))
            ));
        }
    }
}
