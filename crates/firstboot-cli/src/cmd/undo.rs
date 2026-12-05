//! `firstboot undo`: puts back the file that FirstBoot changed last, from the copy `Ctx::write_file` saved before the first change.

use clap::Args;
use firstboot_core::{exit, Tag};
use serde_json::json;

use crate::cx::Cx;
use crate::sys::Cmd;
use crate::util;

const BACKUPS: &str = "/var/lib/firstboot/backups";

#[derive(Args, Debug)]
#[command(
    about = "Undo the last reversible change",
    long_about = "Every file FirstBoot changes is first saved once. `undo` puts back the most recently changed one (the file as it was before\nFirstBoot touched it, or removes it when FirstBoot created it) and reloads the service that reads it. Run it again to go further back. SSH, firewall, sudo and unit files (the server's hardening) are only put back with --yes.",
    after_long_help = "Examples:\n  firstboot undo --list     what can be undone, newest first\n  firstboot undo            put back the last change"
)]
pub struct Opts {
    /// Only list what can be undone
    #[arg(long)]
    list: bool,
}

#[derive(Clone, Debug)]
pub struct Change {
    pub path: String,
    pub existed: bool,
    pub at: std::time::SystemTime,
}

/// `etc__ssh__sshd_config.d__00-x.conf.orig` to `/etc/ssh/sshd_config.d/00-x.conf`.
pub fn path_of(file_name: &str) -> Option<(String, bool)> {
    let (stem, existed) = if let Some(s) = file_name.strip_suffix(".orig") {
        (s, true)
    } else {
        (file_name.strip_suffix(".absent")?, false)
    };
    Some((format!("/{}", stem.replace("__", "/")), existed))
}

pub fn changes(cx: &Cx) -> Vec<Change> {
    let Ok(dir) = std::fs::read_dir(cx.path(BACKUPS)) else {
        return vec![];
    };
    let mut v: Vec<Change> = dir
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let (path, existed) = path_of(&name)?;
            Some(Change {
                path,
                existed,
                at: e.metadata().ok()?.modified().ok()?,
            })
        })
        .collect();
    v.sort_by_key(|c| std::cmp::Reverse(c.at));
    v
}

/// Files the installer owns: the hardening (SSH, the firewall, sudo, units, kernel settings). `undo` puts them back
/// only when the admin says yes (`--yes`, or at the prompt), because that takes the protection away.
const INSTALLER_OWNED: &[&str] = &[
    "/etc/ssh/",
    "/etc/firstboot/nftables.nft",
    "/etc/nftables",
    "/etc/sudoers",
    "/etc/systemd/system/",
    "/lib/systemd/system/",
    "/etc/sysctl.d/",
    "/etc/pam.d/",
    "/etc/crowdsec/",
    "/etc/fail2ban/",
];

pub fn installer_owned(path: &str) -> bool {
    INSTALLER_OWNED.iter().any(|p| path.starts_with(p))
}

fn epoch(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("undo", |cx| {
        let list = changes(cx);
        if list.is_empty() {
            cx.ok("nothing to undo", "FirstBoot has not changed any file yet");
            return Ok(exit::DONE);
        }
        if opts.list {
            for c in &list {
                cx.emit(
                    Tag::Ok,
                    &c.path,
                    Some(&format!("{} · {}", util::fmt_date(epoch(c.at)), if c.existed { "the original is saved" } else { "FirstBoot created it" })),
                    json!({"kind":"change","path":c.path,"created_by_firstboot":!c.existed,"installer_owned":installer_owned(&c.path),"at":util::rfc3339(epoch(c.at))}),
                );
            }
            return Ok(exit::DONE);
        }
        let c = list[0].clone();
        if cx.ctx.dry_run {
            cx.line(Tag::Skip, &format!("would restore {}", c.path), None);
            return Ok(exit::DONE);
        }
        if installer_owned(&c.path) {
            crate::confirm_r!(
                cx,
                &format!(
                    "{} is part of the server's hardening. Put it back as it was before FirstBoot set it up?",
                    c.path
                )
            );
        }
        if !cx.ctx.restore_file(&c.path)? {
            return Ok(cx.fail(&format!("cannot restore {}", c.path), "its saved copy is gone"));
        }
        cx.emit(Tag::Ok, &format!("{} is {}", c.path, if c.existed { "back as it was" } else { "removed" }), Some("the last change is undone"), json!({"kind":"undo","path":c.path,"removed":!c.existed}));
        reload_for(cx, &c.path);
        if list.len() > 1 {
            cx.next("firstboot undo   (to go back one more)");
        }
        Ok(exit::DONE)
    })
}

/// Reloads what reads the file, after checking its configuration where a checker exists.
fn reload_for(cx: &mut Cx, path: &str) {
    if path.starts_with("/etc/ssh/") {
        if cx
            .query(Cmd::new("sshd").arg("-t"))
            .is_some_and(|o| !o.ok())
        {
            cx.warn(
                "sshd does not accept the restored configuration",
                "check it before reloading: sshd -t",
            );
            return;
        }
        for unit in ["ssh", "sshd"] {
            if cx
                .mutate(Cmd::new("systemctl").args(["reload", unit]))
                .is_some_and(|o| o.ok())
            {
                cx.ok("SSH reloaded", "");
                return;
            }
        }
    } else if path.starts_with("/etc/nginx/") {
        if cx.sys.which("nginx") {
            if cx
                .mutate(Cmd::new("nginx").arg("-t"))
                .is_some_and(|o| o.ok())
            {
                cx.mutate(Cmd::new("systemctl").args(["reload", "nginx"]));
                cx.ok("nginx reloaded", "");
            } else {
                cx.warn(
                    "nginx does not accept the restored configuration",
                    "check: nginx -t",
                );
            }
        }
    } else if path.starts_with("/etc/blocky/") || path.starts_with("/etc/firstboot/blocky/") {
        cx.mutate(Cmd::new("systemctl").args(["restart", "blocky"]));
        cx.ok("Blocky restarted", "");
    } else if let Some(app) = path
        .strip_prefix("/srv/apps/")
        .and_then(|r| r.split('/').next())
    {
        if let Some(rt) = crate::sys::docker::detect(cx) {
            let dir = cx.path(&format!("/srv/apps/{app}"));
            cx.mutate(rt.compose(app, &dir, &["up", "-d", "--remove-orphans"]));
            cx.ok(&format!("{app} restarted with the restored file"), "");
        }
    } else if path.starts_with("/etc/wireguard/") {
        cx.info("Reload WireGuard when you are ready: systemctl restart wg-quick@wg0");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;

    #[test]
    fn backup_names_map_back_to_paths() {
        assert_eq!(
            path_of("etc__ssh__sshd_config.d__00-x.conf.orig"),
            Some(("/etc/ssh/sshd_config.d/00-x.conf".into(), true))
        );
        assert_eq!(path_of("etc__x.absent"), Some(("/etc/x".into(), false)));
        assert_eq!(path_of("other"), None);
    }

    #[test]
    fn undo_restores_the_newest_change_then_the_one_before() {
        let (mut cx, d, s) = cx_with(FakeSys::new());
        std::fs::create_dir_all(d.path().join("etc/ssh")).unwrap();
        std::fs::write(d.path().join("etc/ssh/sshd_config"), "original\n").unwrap();
        cx.write("/etc/ssh/sshd_config", "hardened\n", 0o644)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        cx.write("/etc/firstboot/new.json", "{}", 0o644).unwrap();
        assert_eq!(run(Opts { list: true }, &mut cx), 0);
        assert_eq!(cx.records[0]["path"], "/etc/firstboot/new.json");
        assert_eq!(run(Opts { list: false }, &mut cx), 0);
        assert!(
            !d.path().join("etc/firstboot/new.json").exists(),
            "a file FirstBoot created is removed"
        );
        assert_eq!(
            std::fs::read_to_string(d.path().join("etc/ssh/sshd_config")).unwrap(),
            "hardened\n"
        );
        assert_eq!(
            run(Opts { list: false }, &mut cx),
            3,
            "SSH hardening is only put back when the admin says yes"
        );
        assert!(has(&cx, "warn", "part of the server's hardening"));
        assert_eq!(
            std::fs::read_to_string(d.path().join("etc/ssh/sshd_config")).unwrap(),
            "hardened\n"
        );
        cx.yes = true;
        assert_eq!(run(Opts { list: false }, &mut cx), 0);
        assert_eq!(
            std::fs::read_to_string(d.path().join("etc/ssh/sshd_config")).unwrap(),
            "original\n"
        );
        assert!(
            s.called("sshd -t") && s.called("systemctl reload ssh"),
            "ssh is checked and reloaded"
        );
        assert_eq!(run(Opts { list: false }, &mut cx), 0);
        assert!(has(&cx, "ok", "nothing to undo"));
    }

    #[test]
    fn hardening_paths_are_installer_owned() {
        for p in [
            "/etc/ssh/sshd_config.d/00-firstboot.conf",
            "/etc/firstboot/nftables.nft",
            "/etc/sudoers.d/firstboot",
            "/etc/systemd/system/firstboot-helper.service",
        ] {
            assert!(installer_owned(p), "{p}");
        }
        assert!(!installer_owned("/srv/apps/blog/stack.yml"));
        assert!(!installer_owned("/etc/firstboot/domains.json"));
    }

    #[test]
    fn dry_run_changes_nothing() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        cx.write("/etc/firstboot/new.json", "{}", 0o644).unwrap();
        cx.ctx.dry_run = true;
        assert_eq!(run(Opts { list: false }, &mut cx), 0);
        assert!(d.path().join("etc/firstboot/new.json").exists());
    }
}
