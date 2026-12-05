//! Small nftables tables that FirstBoot adds next to the main firewall (lockdown, SSH through the VPN only), with a
//! dead-man's timer so that a mistake lifts itself, and a systemd unit that restores the table after a reboot.

use anyhow::Result;
use firstboot_core::Tag;

use crate::cx::Cx;
use crate::sys::Cmd;

pub struct Table {
    /// The nftables table name in the `inet` family, for example `firstboot_lockdown`.
    pub name: &'static str,
    /// The rules file, under `/etc/firstboot/nft/`.
    pub file: &'static str,
    /// The systemd unit that loads it at boot.
    pub unit: &'static str,
    /// The transient timer that lifts it.
    pub deadman: &'static str,
}

pub const LOCKDOWN: Table = Table {
    name: "firstboot_lockdown",
    file: "/etc/firstboot/nft/lockdown.nft",
    unit: "firstboot-lockdown.service",
    deadman: "firstboot-lockdown-deadman",
};
pub const SSH_VPN: Table = Table {
    name: "firstboot_sshvpn",
    file: "/etc/firstboot/nft/ssh-vpn-only.nft",
    unit: "firstboot-sshvpn.service",
    deadman: "firstboot-sshvpn-deadman",
};

impl Table {
    /// The file wraps the rules so that loading it twice replaces the table instead of adding to it.
    pub fn wrap(&self, body: &str) -> String {
        format!(
            "table inet {n}\ndelete table inet {n}\ntable inet {n} {{\n{body}}}\n",
            n = self.name
        )
    }

    fn unit_text(&self) -> String {
        format!(
            "[Unit]\nDescription=FirstBoot nftables table {n}\nAfter=network-pre.target nftables.service\nBefore=network.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/nft -f {f}\nExecStop=-/usr/sbin/nft delete table inet {n}\n\n[Install]\nWantedBy=multi-user.target\n",
            n = self.name,
            f = self.file
        )
    }
}

pub fn exists(cx: &Cx, t: &Table) -> bool {
    cx.query(Cmd::new("nft").args(["list", "table", "inet", t.name]))
        .is_some_and(|o| o.ok())
}

pub fn firstboot_exe() -> String {
    std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|p| !p.contains("/target/"))
        .unwrap_or_else(|| "/usr/local/bin/firstboot".into())
}

/// Validates and loads the rules, and arms the dead-man's timer that runs `revert_args` after `minutes`.
/// Returns an error text when nftables refuses the rules; nothing is changed then.
pub fn apply(
    cx: &mut Cx,
    t: &Table,
    body: &str,
    revert_args: &[&str],
    minutes: u32,
) -> Result<std::result::Result<(), String>> {
    let text = t.wrap(body);
    cx.write(t.file, &text, 0o600)?;
    if cx.ctx.dry_run {
        return Ok(Ok(()));
    }
    let file = cx.path(t.file).to_string_lossy().into_owned();
    match cx.query(Cmd::new("nft").args(["-c", "-f", &file])) {
        None => return Ok(Err("nftables is not installed".into())),
        Some(o) if !o.ok() => {
            let _ = cx.ctx.restore_file(t.file);
            return Ok(Err(format!("nftables refused the rules: {}", o.reason())));
        }
        _ => {}
    }
    // the timer first: if loading hangs the connection, the rules lift themselves
    let on_active = format!("--on-active={minutes}min");
    let unit = format!("--unit={}", t.deadman);
    let exe = firstboot_exe();
    cx.mutate(Cmd::new("systemctl").args(["stop", &format!("{}.timer", t.deadman)]));
    cx.mutate(
        Cmd::new("systemd-run")
            .args([
                unit.as_str(),
                "--description=FirstBoot dead-man timer",
                on_active.as_str(),
                exe.as_str(),
            ])
            .args(revert_args),
    );
    match cx.mutate(Cmd::new("nft").args(["-f", &file])) {
        Some(o) if o.ok() => Ok(Ok(())),
        Some(o) => Ok(Err(format!(
            "nftables could not load the rules: {}",
            o.reason()
        ))),
        None => Ok(Err("nftables is not installed".into())),
    }
}

/// Cancels the dead-man's timer and makes the table survive a reboot.
pub fn make_permanent(cx: &mut Cx, t: &Table) -> Result<()> {
    cx.mutate(Cmd::new("systemctl").args(["stop", &format!("{}.timer", t.deadman)]));
    let unit_path = format!("/etc/systemd/system/{}", t.unit);
    if cx.write(&unit_path, &t.unit_text(), 0o644)? {
        cx.mutate(Cmd::new("systemctl").arg("daemon-reload"));
    }
    cx.mutate(Cmd::new("systemctl").args(["enable", t.unit]));
    Ok(())
}

/// Takes the table out, now and at boot.
pub fn remove(cx: &mut Cx, t: &Table) -> Result<()> {
    cx.mutate(Cmd::new("systemctl").args(["stop", &format!("{}.timer", t.deadman)]));
    cx.mutate(Cmd::new("systemctl").args(["disable", t.unit]));
    if exists(cx, t) || cx.ctx.dry_run {
        cx.mutate(Cmd::new("nft").args(["delete", "table", "inet", t.name]));
    }
    if !cx.ctx.dry_run {
        let _ = std::fs::remove_file(cx.path(t.file));
        let _ = std::fs::remove_file(cx.path(&format!("/etc/systemd/system/{}", t.unit)));
    } else {
        cx.line(Tag::Skip, &format!("would remove {}", t.file), None);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    #[test]
    fn the_file_replaces_the_table() {
        let w = SSH_VPN.wrap("  chain input { }\n");
        assert!(w.starts_with("table inet firstboot_sshvpn\ndelete table inet firstboot_sshvpn\ntable inet firstboot_sshvpn {"));
    }

    #[test]
    fn rules_are_checked_before_they_are_loaded_and_a_timer_is_armed() {
        let (mut cx, _d, s) = cx_with(FakeSys::new());
        assert_eq!(
            apply(&mut cx, &LOCKDOWN, "  chain input { }\n", &["unlock"], 10).unwrap(),
            Ok(())
        );
        let calls = s.calls();
        let check = calls
            .iter()
            .position(|c| c.starts_with("nft -c -f"))
            .unwrap();
        let timer = calls.iter().position(|c| c.starts_with("systemd-run --unit=firstboot-lockdown-deadman --description=FirstBoot dead-man timer --on-active=10min")).unwrap();
        let load = calls.iter().position(|c| c.starts_with("nft -f")).unwrap();
        assert!(check < timer && timer < load, "{calls:?}");
    }

    #[test]
    fn bad_rules_change_nothing() {
        let (mut cx, d, s) =
            cx_with(FakeSys::new().on("nft -c -f", Out::with(1, "", "Error: syntax error")));
        let r = apply(&mut cx, &LOCKDOWN, "garbage", &["unlock"], 10).unwrap();
        assert!(r.unwrap_err().contains("syntax error"));
        assert!(!s.called("systemd-run") && !s.called("nft -f"));
        assert!(!d.path().join("etc/firstboot/nft/lockdown.nft").exists());
    }
}
