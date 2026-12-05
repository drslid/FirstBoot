//! Step 20: the summary. Prints the receipt and writes the recovery sheet.
//!
//! The recovery sheet is Markdown in `/root/firstboot-recovery.md` (root only, mode 0600): how to get in through the
//! provider's console and rescue mode, the commands that bring things back, and where the backup key and the panel's
//! recovery codes are kept. It holds no secret unless the answer `recovery_include_secrets` is `true`. It has no date, so
//! a second run writes the same bytes. The step has no "already done" shortcut: the receipt is shown on every run.

use anyhow::anyhow;
use firstboot_core::{Ctx, Risk, Step, StepError};
use serde_json::Value;

use super::alerts;
use super::backups;
use super::server;
use super::skipped;
use super::util::{self, extra_true};

pub const SHEET: &str = "/root/firstboot-recovery.md";

/// Everything the receipt and the sheet say, as plain data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub hostname: String,
    pub admin_user: Option<String>,
    pub vpn: String,
    pub public_ip: Option<String>,
    pub panel: String,
    pub owner: Option<String>,
    pub domain: Option<String>,
    pub backup_targets: Vec<String>,
    pub ntfy_topic: Option<String>,
    pub skipped: Vec<String>,
    pub ssh_vpn_only: bool,
}

/// Secrets, filled only when the user asked for them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Secrets {
    pub backup_key: Option<String>,
    pub ntfy_topic: Option<String>,
}

pub fn next_line(info: &Info) -> String {
    match &info.domain {
        Some(d) => format!("Next: firstboot app deploy uptime-kuma --domain status.{d}"),
        None => "Next: firstboot app deploy uptime-kuma --vpn-only   (to give an app a public name, add a domain first: firstboot domain add)".into(),
    }
}

fn ssh_line(info: &Info) -> String {
    let user = info.admin_user.as_deref().unwrap_or("<you>");
    match (&info.public_ip, info.ssh_vpn_only) {
        (_, true) => format!("ssh {user}@{}   (through the VPN only)", info.vpn),
        (Some(ip), false) => format!(
            "ssh {user}@{ip}   or, through the VPN, ssh {user}@{}",
            info.vpn
        ),
        (None, false) => {
            format!(
                "ssh {user}@<the server's public address>   or, through the VPN, ssh {user}@{}",
                info.vpn
            )
        }
    }
}

pub fn render_receipt(info: &Info, topic_shown: bool) -> Vec<String> {
    let mut l = vec![
        "".to_string(),
        "  FirstBoot is set up. Keep this:".into(),
        "".into(),
    ];
    let owner = info
        .owner
        .as_deref()
        .map(|o| format!("  (owner: {o})"))
        .unwrap_or_default();
    l.push(format!("  Panel           {}{owner}", info.panel));
    l.push(format!("  SSH             {}", ssh_line(info)));
    l.push("  Devices         the QR code of each device is in /etc/firstboot/devices (root only); add one: firstboot vpn add <name>".into());
    if info.backup_targets.is_empty() {
        l.push(
            "  Backups         none yet: firstboot backup targets add offsite sftp:user@host:/path"
                .into(),
        );
    } else {
        l.push(format!(
            "  Backups         {} ({}). The key was shown once: keep a copy away from this server ({})",
            info.backup_targets.len(),
            info.backup_targets.join(", "),
            backups::PASS
        ));
    }
    match (&info.ntfy_topic, topic_shown) {
        (Some(t), true) => l.push(format!(
            "  Alerts          ntfy topic {t} (subscribe to it in the ntfy app)"
        )),
        (Some(_), false) => l.push(
            "  Alerts          ntfy is set; the topic is in /etc/firstboot/alerts.json (root only)"
                .into(),
        ),
        (None, _) => l.push(
            "  Alerts          no channel yet: firstboot alert set ntfy --random-topic".into(),
        ),
    }
    l.push("  Recovery codes  the panel showed the owner 8 codes once, at the first sign-in; they are kept by you, not by the server".into());
    l.push(format!(
        "  Recovery sheet  {SHEET} (root only): the provider's console, rescue mode, the commands, where the keys are"
    ));
    l.push("".into());
    l.push("  If something goes wrong: open the provider's web console (it needs no SSH and no VPN), then:".into());
    l.push("      firstboot undo                 put back the last file FirstBoot changed".into());
    l.push("      firstboot ssh vpn-only --off   open public SSH again".into());
    l.push("      firstboot lockdown             close every public entry except the VPN".into());
    if !info.skipped.is_empty() {
        l.push("".into());
        l.push(format!(
            "  Left for later: {} (the list is in /var/lib/firstboot/skipped.json)",
            info.skipped.join(", ")
        ));
    }
    l.push("".into());
    l.push(format!("  {}", next_line(info)));
    l
}

pub fn render_sheet(info: &Info, secrets: Option<&Secrets>) -> String {
    let user = info.admin_user.as_deref().unwrap_or("your admin user");
    let mut m = format!(
        "# FirstBoot recovery sheet for {host}\n\n\
Keep this file offline (print it, or copy it to a password manager). On the server it is root only, mode 0600.\n\
It holds no secret unless you asked for that (the section at the end says which).\n\n\
## If you cannot reach the server\n\n\
1. **Provider console.** Every provider has a web console that needs no SSH and no VPN: sign in to your provider's site, open the server and choose Console (also called VNC or Recovery console). Log in as `{user}` or `root` with the console password (set one in the provider's panel if you never did).\n\
2. **Rescue mode.** If the server does not boot or you are locked out, boot the provider's rescue system from the same panel, mount the server's disk (`mount /dev/vda1 /mnt`; the name of the disk can differ) and look in `/mnt/var/lib/firstboot/backups`: every file FirstBoot replaced was saved there once. Copy the original back, then reboot into the normal system.\n\
3. **The VPN does not connect.** From the console run `firstboot status`, then `systemctl restart wg-quick@wg0`. The device files are in `/etc/firstboot/devices` (`.conf` and `.png`, root only).\n\n\
## Commands that bring things back\n\n\
```text\n\
firstboot status                 what is running and what needs you\n\
firstboot undo                   put back the last file FirstBoot changed\n\
firstboot ssh vpn-only --off     open public SSH again\n\
firstboot lockdown / unlock      close every public entry except the VPN, and open them again\n\
firstboot mcp disable            switch every AI assistant off at once\n\
firstboot backup list            see the snapshots on each target\n\
firstboot backup restore --include /etc/firstboot --to /root/restore\n\
firstboot setup                  resume the setup where it stopped\n\
systemctl restart firstboot-panel nginx\n\
```\n\n\
## Where things are kept\n\n\
- **Panel:** {panel}. Owner: {owner}. The owner's recovery codes were shown once, in the panel, at the first sign-in; the server keeps only hashes of them. If every owner is lost: `systemctl stop firstboot-panel`, `rm /var/lib/firstboot-panel/state.json`, then run `firstboot setup`: it prints a new setup token and waits for the new owner.\n\
- **Backup key:** `{pass}` (root only). Without it no backup can be read: keep a copy away from this server.\n\
- **Backup targets:** {targets}.\n\
- **Alerts:** the ntfy topic is in `/etc/firstboot/alerts.json` (root only).\n\
- **VPN:** the server's key is in `/etc/wireguard/wg0.conf` (root only); the list of devices is `/etc/firstboot/devices/devices.json`.\n\
- **Public SSH:** {ssh}.\n",
        host = if info.hostname.is_empty() { "this server" } else { &info.hostname },
        panel = info.panel,
        owner = info.owner.as_deref().unwrap_or("not created yet"),
        pass = backups::PASS,
        targets = if info.backup_targets.is_empty() { "none yet".to_string() } else { info.backup_targets.join(", ") },
        ssh = if info.ssh_vpn_only { "closed, SSH answers through the VPN only" } else { "open, hardened (keys only)" },
    );
    if let Some(s) = secrets {
        m.push_str(
            "\n## Secrets (you asked for them: recovery_include_secrets)\n\nTreat this file like a password.\n\n",
        );
        match &s.backup_key {
            Some(k) => m.push_str(&format!("- Backup key: `{k}`\n")),
            None => m.push_str("- Backup key: none (no backup target)\n"),
        }
        match &s.ntfy_topic {
            Some(t) => m.push_str(&format!("- ntfy topic: `{t}`\n")),
            None => m.push_str("- ntfy topic: none\n"),
        }
    }
    m
}

fn read_json(ctx: &Ctx, abs: &str) -> Value {
    ctx.read(abs)
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null)
}

fn ntfy_topic(ctx: &Ctx) -> Option<String> {
    read_json(ctx, alerts::CONFIG)
        .pointer("/ntfy/topic")
        .and_then(Value::as_str)
        .map(String::from)
}

fn gather(ctx: &Ctx) -> anyhow::Result<Info> {
    let facts = util::facts(ctx);
    let owner = ctx
        .read(server::PANEL_STATE)?
        .and_then(|t| server::owner_in(&t));
    let targets: Vec<String> = ctx
        .read(backups::CONFIG)?
        .map(|t| backups::config_targets(&t))
        .unwrap_or_default()
        .into_iter()
        .map(|t| t.name)
        .collect();
    Ok(Info {
        hostname: ctx
            .query("hostname", &[])
            .map(|o| o.stdout.trim().to_string())
            .unwrap_or_default(),
        admin_user: util::admin_user(ctx),
        vpn: util::vpn_address(ctx)?.to_string(),
        public_ip: facts
            .get("public_addrs")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .map(String::from),
        panel: server::panel_address(ctx)?,
        owner,
        domain: util::verified_domain(ctx),
        backup_targets: targets,
        ntfy_topic: ntfy_topic(ctx),
        skipped: skipped::recorded(ctx).into_iter().map(|i| i.id).collect(),
        ssh_vpn_only: ctx
            .query("nft", &["list", "table", "inet", "firstboot_sshvpn"])
            .map(|o| o.ok())
            .unwrap_or(false),
    })
}

fn secrets(ctx: &Ctx) -> Secrets {
    Secrets {
        backup_key: ctx
            .read(backups::PASS)
            .ok()
            .flatten()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty()),
        ntfy_topic: ntfy_topic(ctx),
    }
}

pub struct Summary;

impl Step for Summary {
    fn id(&self) -> &'static str {
        "20"
    }
    fn title(&self) -> &'static str {
        "Summary"
    }
    fn risk(&self) -> Risk {
        Risk::Safe
    }

    fn check(&self, _ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        Ok(None)
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let info = gather(ctx)?;
        let with_secrets = extra_true(ctx, "recovery_include_secrets");
        let sheet = render_sheet(&info, with_secrets.then(|| secrets(ctx)).as_ref());
        ctx.write_file(SHEET, &sheet, 0o600)?;
        for line in render_receipt(&info, true) {
            ctx.ui.note(&line);
        }
        Ok(format!(
            "recovery sheet in {SHEET} (root only){}",
            if with_secrets {
                ", with the secrets you asked for"
            } else {
                ", no secrets"
            }
        ))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let sheet = ctx
            .read(SHEET)?
            .ok_or_else(|| anyhow!("{SHEET} was not written"))?;
        if util::mode_of(&ctx.path(SHEET)) != Some(0o600) {
            return Err(StepError::Failed(anyhow!("{SHEET} must be mode 0600")));
        }
        if !extra_true(ctx, "recovery_include_secrets") {
            let s = secrets(ctx);
            for secret in [s.backup_key, s.ntfy_topic].into_iter().flatten() {
                if sheet.contains(&secret) {
                    return Err(StepError::Failed(anyhow!(
                        "a secret ended up in {SHEET} although it was not asked for"
                    )));
                }
            }
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        ctx.restore_file(SHEET)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use firstboot_core::Ui;

    fn info() -> Info {
        Info {
            hostname: "srv-1".into(),
            admin_user: Some("ubuntu".into()),
            vpn: "10.44.0.1".into(),
            public_ip: Some("203.0.113.7".into()),
            panel: "http://10.44.0.1/".into(),
            owner: Some("ana".into()),
            domain: None,
            backup_targets: vec!["offsite".into(), "local".into()],
            ntfy_topic: Some("firstboot-abc123".into()),
            skipped: vec!["domain".into()],
            ssh_vpn_only: false,
        }
    }

    #[test]
    fn the_receipt_says_what_to_keep_and_ends_with_the_next_command() {
        let r = render_receipt(&info(), true).join("\n");
        for want in [
            "http://10.44.0.1/",
            "ssh ubuntu@203.0.113.7",
            "/etc/firstboot/devices",
            "offsite, local",
            "firstboot-abc123",
            "Recovery codes",
            "firstboot undo",
            "provider's web console",
        ] {
            assert!(r.contains(want), "{want}\n{r}");
        }
        assert!(render_receipt(&info(), true)
            .last()
            .unwrap()
            .trim()
            .starts_with("Next: firstboot app deploy uptime-kuma"));
        let with_domain = Info {
            domain: Some("example.org".into()),
            ..info()
        };
        assert!(render_receipt(&with_domain, true)
            .last()
            .unwrap()
            .ends_with("--domain status.example.org"));
        assert!(
            !render_receipt(&info(), false)
                .join("\n")
                .contains("firstboot-abc123"),
            "the topic is shown only when asked"
        );
    }

    #[test]
    fn the_sheet_has_the_recovery_steps_and_no_secret() {
        let s = render_sheet(&info(), None);
        for want in [
            "Provider console",
            "Rescue mode",
            "firstboot undo",
            "firstboot ssh vpn-only --off",
            "/var/lib/firstboot/vault/backup.pass",
            "recovery codes",
            "offsite, local",
        ] {
            assert!(s.contains(want), "{want}\n{s}");
        }
        assert!(!s.contains("firstboot-abc123") && !s.contains("Secrets"));
        assert_eq!(
            render_sheet(&info(), None),
            s,
            "no date: a second run writes the same bytes"
        );
    }

    #[test]
    fn secrets_appear_only_when_asked_for() {
        let sec = Secrets {
            backup_key: Some("KEY123".into()),
            ntfy_topic: Some("topic-1".into()),
        };
        let s = render_sheet(&info(), Some(&sec));
        assert!(
            s.contains("Backup key: `KEY123`")
                && s.contains("ntfy topic: `topic-1`")
                && s.contains("recovery_include_secrets")
        );
    }

    #[test]
    fn the_sheet_is_root_only_and_never_holds_the_backup_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        std::fs::create_dir_all(ctx.path("/var/lib/firstboot/vault")).unwrap();
        std::fs::write(ctx.path(backups::PASS), "SECRETKEYSECRETKEY\n").unwrap();
        let note = Summary.apply(&mut ctx).unwrap();
        assert!(note.contains("no secrets"), "{note}");
        assert_eq!(util::mode_of(&ctx.path(SHEET)), Some(0o600));
        assert!(!ctx
            .read(SHEET)
            .unwrap()
            .unwrap()
            .contains("SECRETKEYSECRETKEY"));
        assert!(Summary.verify(&mut ctx).is_ok());
        ctx.answers
            .extra
            .insert("recovery_include_secrets".into(), "true".into());
        Summary.apply(&mut ctx).unwrap();
        assert!(ctx
            .read(SHEET)
            .unwrap()
            .unwrap()
            .contains("SECRETKEYSECRETKEY"));
        assert_eq!(util::mode_of(&ctx.path(SHEET)), Some(0o600));
    }

    #[test]
    fn a_second_apply_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        Summary.apply(&mut ctx).unwrap();
        let first = ctx.read(SHEET).unwrap().unwrap();
        assert!(!ctx.write_file(SHEET, &first, 0o600).unwrap());
    }
}
