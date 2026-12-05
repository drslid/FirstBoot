//! The dead-man's switch of safety rule 1: before a change that can lock the user out (SSH, firewall), the files
//! are saved and a timer is armed that puts them back. Only a second, new login that works cancels it.
//!
//! The revert is a small shell script written to `/var/lib/firstboot/deadman/<name>.sh`, started by a transient
//! systemd timer after five minutes, and also by a boot unit when the machine restarts before the change was confirmed.

use std::time::{Duration, Instant};

use anyhow::Result;
use firstboot_core::{Ctx, StepError};

use super::util::{answer, ensure_dir, log_line, now, STATE_DIR};

const BOOT_UNIT: &str = "/etc/systemd/system/firstboot-deadman.service";
pub const DEFAULT_WINDOW_SECS: u64 = 300;
const DEFAULT_WAIT_SECS: u64 = 240;

pub struct Deadman {
    pub name: &'static str,
    /// Host paths saved before the change and restored by the revert.
    pub files: Vec<String>,
    /// Shell lines run after the files are back (reload the service, reload the rules).
    pub after: Vec<String>,
}

fn encode(path: &str) -> String {
    path.trim_start_matches('/').replace('/', "__")
}

impl Deadman {
    fn pending_path(&self) -> String {
        format!("{STATE_DIR}/deadman/{}.pending", self.name)
    }
    fn script_path(&self) -> String {
        format!("{STATE_DIR}/deadman/{}.sh", self.name)
    }
    fn saved_dir(&self) -> String {
        format!("{STATE_DIR}/deadman/{}.d", self.name)
    }
    fn timer_unit(&self) -> String {
        format!("firstboot-deadman-{}", self.name)
    }

    /// True while a change is waiting for its confirmation.
    pub fn pending(&self, ctx: &Ctx) -> bool {
        ctx.path(&self.pending_path()).exists()
    }

    /// The revert script (shell, no dependency but coreutils).
    pub fn script(&self) -> String {
        let mut s = format!(
            "#!/bin/sh\n# FirstBoot dead-man's switch for {name}: puts back what the change replaced.\n[ -e {pending} ] || exit 0\n",
            name = self.name,
            pending = self.pending_path()
        );
        for f in &self.files {
            let saved = format!("{}/{}.saved", self.saved_dir(), encode(f));
            s.push_str(&format!("if [ -e {saved} ]; then cp -p {saved} {f}.fb-undo && mv -f {f}.fb-undo {f}; else rm -f {f}; fi\n"));
        }
        for line in &self.after {
            s.push_str(line);
            s.push('\n');
        }
        s.push_str(&format!(
            "rm -rf {} {}\nexit 0\n",
            self.saved_dir(),
            self.pending_path()
        ));
        s
    }

    /// Saves the files, writes the script and the boot unit. Does nothing when an earlier attempt is still
    /// unconfirmed: its snapshot is the real "before" and must not be replaced by half of a change.
    pub fn snapshot(&self, ctx: &mut Ctx) -> Result<()> {
        ensure_dir(ctx, &format!("{STATE_DIR}/deadman"), 0o700)?;
        if !self.pending(ctx) {
            let saved = ctx.path(&self.saved_dir());
            let _ = std::fs::remove_dir_all(&saved);
            std::fs::create_dir_all(&saved)?;
            for f in &self.files {
                if let Ok(content) = std::fs::read(ctx.path(f)) {
                    let target = saved.join(format!("{}.saved", encode(f)));
                    std::fs::write(&target, content)?;
                    if let Ok(meta) = std::fs::metadata(ctx.path(f)) {
                        let _ = std::fs::set_permissions(&target, meta.permissions());
                    }
                }
            }
            std::fs::write(ctx.path(&self.pending_path()), format!("{}\n", now()))?;
        }
        ctx.write_file(&self.script_path(), &self.script(), 0o700)?;
        let boot = ctx.write_file(BOOT_UNIT, &boot_unit(), 0o644)?;
        if boot {
            ctx.run_ok("systemctl", &["daemon-reload"])?;
        }
        ctx.run_ok("systemctl", &["enable", "firstboot-deadman.service"])?;
        Ok(())
    }

    /// Starts the timer. Call it right before the change takes effect.
    pub fn arm(&self, ctx: &mut Ctx, secs: u64) -> Result<()> {
        let unit = self.timer_unit();
        ctx.run(
            "systemctl",
            &["stop", &format!("{unit}.timer"), &format!("{unit}.service")],
        )?;
        ctx.run("systemctl", &["reset-failed", &format!("{unit}.service")])?;
        let script_s = self.script_path();
        let on_active = format!("--on-active={secs}s");
        let unit_arg = format!("--unit={unit}");
        ctx.run_ok(
            "systemd-run",
            &[
                &unit_arg,
                &on_active,
                "--timer-property=AccuracySec=1s",
                "--description=FirstBoot dead-man's switch",
                "/bin/sh",
                &script_s,
            ],
        )?;
        log_line(
            ctx,
            &format!("dead-man's switch {} armed for {secs}s", self.name),
        );
        Ok(())
    }

    /// The change was confirmed: stop the timer, forget the snapshot.
    pub fn disarm(&self, ctx: &mut Ctx) -> Result<()> {
        let unit = self.timer_unit();
        ctx.run(
            "systemctl",
            &["stop", &format!("{unit}.timer"), &format!("{unit}.service")],
        )?;
        let _ = std::fs::remove_dir_all(ctx.path(&self.saved_dir()));
        let _ = std::fs::remove_file(ctx.path(&self.pending_path()));
        log_line(
            ctx,
            &format!(
                "dead-man's switch {} cancelled: change confirmed",
                self.name
            ),
        );
        Ok(())
    }

    /// Puts everything back now (the wait ran out, or the change failed).
    pub fn revert(&self, ctx: &mut Ctx) -> Result<()> {
        let unit = self.timer_unit();
        ctx.run("systemctl", &["stop", &format!("{unit}.timer")])?;
        if self.pending(ctx) {
            ctx.run("/bin/sh", &[&self.script_path()])?;
        }
        log_line(
            ctx,
            &format!("dead-man's switch {} reverted the change", self.name),
        );
        Ok(())
    }
}

fn boot_unit() -> String {
    format!(
        "[Unit]\nDescription=FirstBoot: undo changes that were never confirmed\nConditionPathExistsGlob={STATE_DIR}/deadman/*.pending\n\
         Before=ssh.service sshd.service\nAfter=firstboot-nftables.service\n\n[Service]\nType=oneshot\n\
         ExecStart=/bin/sh -c 'for p in {STATE_DIR}/deadman/*.pending; do n=$(basename \"$p\" .pending); /bin/sh {STATE_DIR}/deadman/$n.sh; done'\n\n\
         [Install]\nWantedBy=multi-user.target\n"
    )
}

/// How a second login is confirmed (answers key `ssh_confirm`).
#[derive(Debug, PartialEq)]
pub enum Confirm {
    /// Wait for a new login of the admin user to appear in the journal (the default).
    Login { wait_secs: u64 },
    /// Unattended run: the operator says the key was tested. FirstBoot still checks the effective settings.
    Assume,
}

pub fn confirm_mode(ctx: &Ctx) -> Confirm {
    match answer(ctx, "ssh_confirm") {
        Some("unattended") => Confirm::Assume,
        _ => Confirm::Login {
            wait_secs: answer(ctx, "confirm_wait_secs")
                .and_then(|s| s.parse().ok())
                .unwrap_or(DEFAULT_WAIT_SECS),
        },
    }
}

/// True when the journal shows a successful key login of `user` (sshd's own line).
///
/// The line must BEGIN with sshd's message (after an optional `sshd[pid]: ` tag): `Accepted publickey for <user> from
/// <address> port <n> ssh2...`. A name chosen by an unauthenticated client shows up in lines such as `Invalid user
/// <name> from ...`; matching the text anywhere in a line would let `<name>` carry a forged login and disarm the timer.
pub fn login_seen(journal: &str, user: &str) -> bool {
    if user.is_empty() || user.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let needle = format!("Accepted publickey for {user} from ");
    journal.lines().any(|l| {
        message_after_tag(l)
            .strip_prefix(&needle)
            .is_some_and(accepted_tail_is_sshd)
    })
}

/// The message of a journal line: the line itself (`-o cat`), or what follows a leading `sshd[pid]: `.
fn message_after_tag(line: &str) -> &str {
    for tag in ["sshd-session[", "sshd["] {
        if let Some((pid, msg)) = line
            .strip_prefix(tag)
            .and_then(|rest| rest.split_once("]: "))
        {
            if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) {
                return msg;
            }
        }
    }
    line
}

/// What follows `from ` in a real acceptance: `<ip address> port <number> ssh2` and the key details.
fn accepted_tail_is_sshd(tail: &str) -> bool {
    let mut parts = tail.split(' ');
    let (Some(addr), Some("port"), Some(port), Some(proto)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    addr.parse::<std::net::IpAddr>().is_ok()
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && proto.starts_with("ssh2")
}

/// Waits for the second connection. `Ok(true)` when it came, `Ok(false)` when time ran out or the switch fired.
pub fn wait_for_login(
    ctx: &Ctx,
    d: &Deadman,
    user: &str,
    since: u64,
    wait_secs: u64,
) -> Result<bool> {
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let since_arg = format!("@{since}");
    loop {
        let out = ctx.query(
            "journalctl",
            &[
                "--since",
                &since_arg,
                "--no-pager",
                "-o",
                "cat",
                "SYSLOG_IDENTIFIER=sshd",
                "SYSLOG_IDENTIFIER=sshd-session",
            ],
        );
        if let Ok(o) = out {
            if login_seen(&o.stdout, user) {
                return Ok(true);
            }
        }
        if !d.pending(ctx) || Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// The whole confirmation: tells the user what to do, waits (or trusts the answer), then cancels the switch,
/// or puts everything back and asks the user to try again.
pub fn confirm_or_revert(
    ctx: &mut Ctx,
    d: &Deadman,
    user: &str,
    what: &str,
    since: u64,
) -> Result<(), StepError> {
    match confirm_mode(ctx) {
        Confirm::Assume => {
            ctx.ui.note(&format!("{what}: confirmed by your answers (ssh_confirm = unattended), no second login was checked"));
            log_line(
                ctx,
                &format!("{what}: confirmed without a second login (unattended answer)"),
            );
        }
        Confirm::Login { wait_secs } => {
            let host = std::env::var("SSH_CONNECTION")
                .ok()
                .and_then(|c| c.split_whitespace().nth(2).map(String::from))
                .unwrap_or_else(|| "this-server".into());
            ctx.ui.note(&format!(
                "{what}: the change is live. Keep this session open, open a NEW terminal and log in: ssh {user}@{host}\n\
                 FirstBoot sees the login and carries on. If none arrives within {wait_secs} seconds, the change is undone."
            ));
            if !wait_for_login(ctx, d, user, since, wait_secs)? {
                d.revert(ctx)?;
                return Err(StepError::Waiting(format!(
                    "{what}: no new login of {user} was seen, so the change was undone and nothing is locked. Log in from a second terminal while this step waits, then run `firstboot setup` again"
                )));
            }
        }
    }
    d.disarm(ctx)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d() -> Deadman {
        Deadman {
            name: "ssh",
            files: vec!["/etc/ssh/sshd_config.d/00-firstboot.conf".into()],
            after: vec!["/usr/sbin/sshd -t && systemctl reload ssh".into()],
        }
    }

    #[test]
    fn script_restores_saved_files_or_removes_new_ones_and_cleans_up() {
        let s = d().script();
        assert!(s.starts_with("#!/bin/sh"));
        assert!(s.contains("[ -e /var/lib/firstboot/deadman/ssh.pending ] || exit 0"));
        assert!(s.contains("etc__ssh__sshd_config.d__00-firstboot.conf.saved"));
        assert!(s.contains("else rm -f /etc/ssh/sshd_config.d/00-firstboot.conf; fi"));
        assert!(s.contains("sshd -t && systemctl reload ssh"));
        assert!(s.trim_end().ends_with("exit 0"));
        assert!(s.contains(
            "rm -rf /var/lib/firstboot/deadman/ssh.d /var/lib/firstboot/deadman/ssh.pending"
        ));
    }

    #[test]
    fn login_is_recognised_by_user() {
        let j = "Accepted publickey for ubuntu from 172.17.0.1 port 40000 ssh2: ED25519 SHA256:abc\nFailed password for root from 1.2.3.4\n";
        assert!(login_seen(j, "ubuntu"));
        assert!(!login_seen(j, "admin"));
        assert!(!login_seen(
            "Accepted password for ubuntu from 1.1.1.1",
            "ubuntu"
        ));
        assert!(login_seen(
            "sshd[812]: Accepted publickey for ubuntu from 2001:db8::7 port 51000 ssh2: ED25519 SHA256:abc",
            "ubuntu"
        ));
        assert!(login_seen(
            "sshd-session[812]: Accepted publickey for ubuntu from 10.0.0.2 port 22 ssh2",
            "ubuntu"
        ));
    }

    #[test]
    fn a_name_chosen_by_an_attacker_cannot_fake_a_login() {
        for spoof in [
            "Invalid user x Accepted publickey for admin from 1.2.3.4 port 22 ssh2 from 9.9.9.9 port 5555",
            "Connection closed by invalid user Accepted publickey for admin from 1.2.3.4 port 22 ssh2 9.9.9.9 port 5555 [preauth]",
            "Failed password for invalid user Accepted publickey for admin from 1.2.3.4 port 22 ssh2 from 9.9.9.9 port 1 ssh2",
            "Invalid user sshd[1]: Accepted publickey for admin from 1.2.3.4 port 22 ssh2 from 9.9.9.9",
            "sshd[1]: Invalid user sshd[2]: Accepted publickey for admin from 1.2.3.4 port 22 ssh2",
            "Dec  5 10:00:00 host sshd[1]: Invalid user x sshd[2]: Accepted publickey for admin from 1.2.3.4 port 22 ssh2",
            " Accepted publickey for admin from 1.2.3.4 port 22 ssh2",
            "Accepted publickey for admin from not-an-address port 22 ssh2",
            "Accepted publickey for admin from 1.2.3.4 port 22",
            "Accepted publickey for admin from 1.2.3.4 port 2x2 ssh2",
        ] {
            assert!(!login_seen(spoof, "admin"), "must not match: {spoof}");
        }
        // a user name with a space can never be confirmed by a line that merely contains it
        assert!(!login_seen(
            "Accepted publickey for evil from 1.2.3.4 port 22 ssh2",
            "evil from 1.2.3.4 port 22 ssh2: x Accepted publickey for evil"
        ));
        assert!(!login_seen(
            "Accepted publickey for  from 1.2.3.4 port 22 ssh2",
            ""
        ));
    }

    #[test]
    fn answers_choose_the_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        assert_eq!(confirm_mode(&ctx), Confirm::Login { wait_secs: 240 });
        ctx.answers
            .extra
            .insert("confirm_wait_secs".into(), "30".into());
        assert_eq!(confirm_mode(&ctx), Confirm::Login { wait_secs: 30 });
        ctx.answers
            .extra
            .insert("ssh_confirm".into(), "unattended".into());
        assert_eq!(confirm_mode(&ctx), Confirm::Assume);
    }

    #[test]
    fn snapshot_keeps_the_first_before_state_until_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        let path = "/etc/ssh/sshd_config.d/00-firstboot.conf";
        std::fs::create_dir_all(ctx.path("/etc/ssh/sshd_config.d")).unwrap();
        std::fs::write(ctx.path(path), "old\n").unwrap();
        let sw = d();
        sw.snapshot(&mut ctx).unwrap();
        assert!(sw.pending(&ctx));
        std::fs::write(ctx.path(path), "half applied\n").unwrap();
        sw.snapshot(&mut ctx).unwrap();
        let saved = ctx.path(&format!(
            "/var/lib/firstboot/deadman/ssh.d/{}.saved",
            encode(path)
        ));
        assert_eq!(std::fs::read_to_string(saved).unwrap(), "old\n");
        sw.disarm(&mut ctx).unwrap();
        assert!(!sw.pending(&ctx));
        assert!(ctx
            .commands
            .iter()
            .any(|c| c.starts_with("systemctl stop firstboot-deadman-ssh.timer")));
    }

    #[test]
    fn the_script_really_restores_a_file() {
        // run the generated script for real, with the host paths moved under a temporary root
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap().to_string();
        let sw = Deadman {
            name: "t",
            files: vec!["/etc/x.conf".into(), "/etc/new.conf".into()],
            after: vec![],
        };
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        std::fs::create_dir_all(ctx.path("/etc")).unwrap();
        std::fs::write(ctx.path("/etc/x.conf"), "before\n").unwrap();
        sw.snapshot(&mut ctx).unwrap();
        std::fs::write(ctx.path("/etc/x.conf"), "after\n").unwrap();
        std::fs::write(ctx.path("/etc/new.conf"), "created by the change\n").unwrap();
        let script = sw
            .script()
            .replace("/etc/", &format!("{root}/etc/"))
            .replace("/var/lib/firstboot", &format!("{root}/var/lib/firstboot"));
        let sh = format!("{root}/run.sh");
        std::fs::write(&sh, script).unwrap();
        let out = std::process::Command::new("/bin/sh")
            .arg(&sh)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(
            std::fs::read_to_string(ctx.path("/etc/x.conf")).unwrap(),
            "before\n"
        );
        assert!(
            !ctx.path("/etc/new.conf").exists(),
            "a file the change created is removed"
        );
        assert!(!sw.pending(&ctx), "the script cleans up after itself");
    }
}
