//! Step 05: firewall. FirstBoot's own `nftables` table `inet firstboot` (IPv4 and IPv6 alike): drop by default,
//! loopback, established traffic, ICMP, SSH and the ports other steps open. Loaded atomically after `nft -c`,
//! kept across reboots by a unit, and put back by the dead-man's switch unless a second login works.
//!
//! Other steps open ports through [`open_ports`] (a file in `/etc/firstboot/nft.d/`), and step 07 fills the
//! `exempt4` and `exempt6` sets through the same directory.

use std::collections::BTreeSet;

use anyhow::Result;
use firstboot_core::{Ctx, Risk, Step, StepError};

use super::deadman::{confirm_or_revert, Deadman, DEFAULT_WINDOW_SECS};
use super::util::{
    answer, answer_true, ensure_dir, fingerprint, log_line, now, refused, unit_enabled, CONF_DIR,
};

pub struct Firewall;

pub const MAIN: &str = "/etc/firstboot/nftables.nft";
pub const DROPIN_DIR: &str = "/etc/firstboot/nft.d";
const UNIT: &str = "/etc/systemd/system/firstboot-nftables.service";
const MARKER: &str = "/var/lib/firstboot/confirmed/firewall";
const NFT: &str = "/usr/sbin/nft";

impl Step for Firewall {
    fn id(&self) -> &'static str {
        "05"
    }
    fn title(&self) -> &'static str {
        "Firewall"
    }
    fn risk(&self) -> Risk {
        Risk::Dangerous
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let ports = ssh_ports(ctx);
        let (rules, unit) = (render_ruleset(&ports), service_unit());
        if ctx.read(MAIN)?.as_deref() != Some(rules.as_str())
            || ctx.read(UNIT)?.as_deref() != Some(unit.as_str())
        {
            return Ok(None);
        }
        if ctx.read(MARKER)?.as_deref().map(str::trim)
            != Some(fingerprint(&format!("{rules}{unit}")).as_str())
            || deadman().pending(ctx)
        {
            return Ok(None);
        }
        if ctx.live() && (!table_loaded(ctx) || !unit_enabled(ctx, "firstboot-nftables.service")) {
            return Ok(None);
        }
        Ok(Some(summary(&ports)))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        if ctx.live() && !std::path::Path::new(NFT).exists() {
            return refused("nftables is not installed (step 02 installs it)");
        }
        let facts = super::facts::Facts::load(ctx)?;
        let user = facts.admin_user.clone().ok_or_else(|| {
            StepError::Refused(
                "step 03 has not set an admin user: nobody could log in to confirm the firewall"
                    .into(),
            )
        })?;
        let ports = ssh_ports(ctx);
        let (rules, unit) = (render_ruleset(&ports), service_unit());

        let dm = deadman();
        dm.snapshot(ctx)?;
        ensure_dir(ctx, CONF_DIR, 0o755)?;
        ensure_dir(ctx, DROPIN_DIR, 0o755)?;
        ctx.write_file(&format!("{DROPIN_DIR}/00-firstboot.nft"), "# Files here are loaded with the firewall: other steps open ports and fill the exception sets.\n", 0o644)?;
        ctx.write_file(MAIN, &rules, 0o644)?;
        ctx.write_file(UNIT, &unit, 0o644)?;

        if ctx.live() {
            let c = ctx.query(NFT, &["-c", "-f", MAIN])?;
            if !c.ok() {
                undo(ctx, &dm)?;
                return Err(StepError::Failed(anyhow::anyhow!(
                    "nft refuses the rules (nft -c): {}",
                    c.stderr.trim()
                )));
            }
        }
        let since = now();
        dm.arm(ctx, DEFAULT_WINDOW_SECS)?;
        let loaded = load(ctx).and_then(|_| {
            ctx.run_ok("systemctl", &["daemon-reload"])?;
            ctx.run_ok(
                "systemctl",
                &["enable", "--now", "firstboot-nftables.service"],
            )
        });
        if let Err(e) = loaded {
            dm.revert(ctx)?;
            return Err(StepError::Failed(e));
        }
        open_requested_ports(ctx)?;
        confirm_or_revert(ctx, &dm, &user, "the firewall", since)?;
        ensure_dir(ctx, "/var/lib/firstboot/confirmed", 0o700)?;
        ctx.write_file(
            MARKER,
            &format!("{}\n", fingerprint(&format!("{rules}{unit}"))),
            0o600,
        )?;
        log_line(ctx, "firewall loaded and confirmed by a second login");
        Ok(summary(&ports))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        if !ctx.live() {
            return Ok(());
        }
        let out = ctx.query("nft", &["list", "ruleset"])?;
        let problems = ruleset_problems(&out.stdout, &ssh_ports(ctx));
        if !problems.is_empty() {
            return Err(StepError::Failed(anyhow::anyhow!(
                "the loaded firewall is not what FirstBoot wrote: {}",
                problems.join("; ")
            )));
        }
        if !unit_enabled(ctx, "firstboot-nftables.service") {
            return Err(StepError::Failed(anyhow::anyhow!(
                "the firewall would not come back after a reboot (unit not enabled)"
            )));
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        ctx.run("nft", &["delete", "table", "inet", "firstboot"])?;
        ctx.run(
            "systemctl",
            &["disable", "--now", "firstboot-nftables.service"],
        )?;
        ctx.restore_file(MAIN)?;
        ctx.restore_file(UNIT)?;
        let _ = std::fs::remove_file(ctx.path(MARKER));
        deadman().revert(ctx)?;
        Ok(())
    }
}

pub fn deadman() -> Deadman {
    Deadman {
        name: "firewall",
        files: vec![MAIN.to_string(), UNIT.to_string()],
        after: vec![format!(
            "if [ -e {MAIN} ]; then {NFT} -f {MAIN}; else {NFT} delete table inet firstboot 2>/dev/null; systemctl disable --now firstboot-nftables.service 2>/dev/null; fi"
        )],
    }
}

fn undo(ctx: &mut Ctx, dm: &Deadman) -> Result<(), StepError> {
    ctx.restore_file(MAIN)?;
    ctx.restore_file(UNIT)?;
    dm.disarm(ctx)?;
    Ok(())
}

fn summary(ports: &[u16]) -> String {
    let p: Vec<String> = ports.iter().map(u16::to_string).collect();
    format!("table inet firstboot, input dropped by default, SSH {} open, loaded at boot, confirmed by a second login", p.join(", "))
}

fn table_loaded(ctx: &Ctx) -> bool {
    ctx.query("nft", &["list", "table", "inet", "firstboot"])
        .map(|o| o.ok())
        .unwrap_or(false)
}

/// The ports sshd listens on, from its effective configuration (22 when it cannot be asked).
pub fn ssh_ports(ctx: &Ctx) -> Vec<u16> {
    if !ctx.live() {
        return vec![22];
    }
    let out = ctx
        .query("/usr/sbin/sshd", &["-T"])
        .map(|o| o.stdout)
        .unwrap_or_default();
    let ports = parse_ports(&out);
    if ports.is_empty() {
        vec![22]
    } else {
        ports
    }
}

pub fn parse_ports(sshd_t: &str) -> Vec<u16> {
    let set: BTreeSet<u16> = sshd_t
        .lines()
        .filter_map(|l| l.strip_prefix("port "))
        .filter_map(|p| p.trim().parse().ok())
        .collect();
    set.into_iter().collect()
}

fn set_elements(ports: &BTreeSet<u16>) -> String {
    if ports.is_empty() {
        return String::new();
    }
    format!(
        "\t\telements = {{ {} }}\n",
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// The whole ruleset as one file: loaded in one transaction, so there is never a moment without or with half of it.
pub fn render_ruleset(ssh: &[u16]) -> String {
    let tcp: BTreeSet<u16> = ssh.iter().copied().collect();
    format!(
        "#!{NFT} -f\n\
# Managed by FirstBoot (step 05). Edit through `firstboot`, not by hand: the file is rewritten.\n\
# The two lines below create the table if it is missing and delete it, so that this file replaces the old one atomically.\n\
table inet firstboot\n\
delete table inet firstboot\n\
\n\
table inet firstboot {{\n\
\tset allow_tcp {{\n\
\t\ttype inet_service\n\
{tcp}\t}}\n\
\tset allow_udp {{\n\
\t\ttype inet_service\n\
\t}}\n\
\t# Filled by step 07 (the VPN subnet), accepted only from the VPN interface.\n\
\tset exempt4 {{\n\
\t\ttype ipv4_addr\n\
\t\tflags interval\n\
\t}}\n\
\tset exempt6 {{\n\
\t\ttype ipv6_addr\n\
\t\tflags interval\n\
\t}}\n\
\n\
\tchain input {{\n\
\t\ttype filter hook input priority filter; policy drop;\n\
\t\tiifname \"lo\" accept\n\
\t\tct state invalid drop\n\
\t\tct state {{ established, related }} accept\n\
\t\tiifname \"wg0\" ip saddr @exempt4 accept\n\
\t\tiifname \"wg0\" ip6 saddr @exempt6 accept\n\
\t\ticmp type {{ echo-request, destination-unreachable, time-exceeded, parameter-problem }} limit rate 20/second accept\n\
\t\ticmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept\n\
\t\tudp sport 67 udp dport 68 accept\n\
\t\tudp sport 547 udp dport 546 accept\n\
\t\ttcp dport @allow_tcp accept\n\
\t\tudp dport @allow_udp accept\n\
\t}}\n\
}}\n\
\n\
include \"{DROPIN_DIR}/*.nft\"\n",
        tcp = set_elements(&tcp)
    )
}

pub fn service_unit() -> String {
    format!(
        "[Unit]\nDescription=FirstBoot firewall (nftables table inet firstboot)\nDocumentation=https://github.com/drslid/FirstBoot\n\
         Wants=network-pre.target\nBefore=network-pre.target\nAfter=nftables.service local-fs.target\nDefaultDependencies=no\n\n\
         [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={NFT} -f {MAIN}\nExecReload={NFT} -c -f {MAIN}\nExecReload={NFT} -f {MAIN}\n\
         ExecStop=-{NFT} delete table inet firstboot\n\n[Install]\nWantedBy=multi-user.target\n"
    )
}

/// What the loaded ruleset must contain: the table, the drop policy, the SSH ports and loopback.
pub fn ruleset_problems(list: &str, ssh: &[u16]) -> Vec<String> {
    let mut p = Vec::new();
    if !list.contains("table inet firstboot") {
        p.push("table inet firstboot is not loaded".to_string());
        return p;
    }
    let table: String = list
        .split("table inet firstboot")
        .nth(1)
        .unwrap_or("")
        .split("\ntable ")
        .next()
        .unwrap_or("")
        .to_string();
    if !table.contains("policy drop") {
        p.push("the input policy is not drop".into());
    }
    if !table.contains("iifname \"lo\" accept") {
        p.push("loopback is not accepted".into());
    }
    if !table.contains("ct state established,related accept")
        && !table.contains("ct state { established, related } accept")
    {
        p.push("established connections are not accepted".into());
    }
    for port in ssh {
        let in_set = table.lines().any(|l| {
            l.trim_start().starts_with("elements")
                && l.split(|c: char| !c.is_ascii_digit())
                    .any(|n| n == port.to_string())
        });
        if !in_set {
            p.push(format!("SSH port {port} is not open"));
        }
    }
    p
}

fn load(ctx: &mut Ctx) -> Result<()> {
    if ctx.live() {
        let c = ctx.query(NFT, &["-c", "-f", MAIN])?;
        if !c.ok() {
            anyhow::bail!("nft refuses the rules: {}", c.stderr.trim());
        }
    }
    ctx.run_ok(NFT, &["-f", MAIN])?;
    Ok(())
}

/// Reloads the whole firewall (after a file of `nft.d` changed). Checked first, loaded atomically.
pub fn reload(ctx: &mut Ctx) -> Result<()> {
    if ctx.live() && !table_loaded(ctx) {
        return Ok(());
    }
    load(ctx)
}

/// Opens ports for another step: writes `/etc/firstboot/nft.d/20-<owner>.nft` and reloads when the table is loaded.
pub fn open_ports(ctx: &mut Ctx, owner: &str, tcp: &[u16], udp: &[u16]) -> Result<()> {
    let mut body = format!("# Managed by FirstBoot ({owner}).\n");
    for (set, ports) in [("allow_tcp", tcp), ("allow_udp", udp)] {
        if !ports.is_empty() {
            let list: Vec<String> = ports.iter().map(u16::to_string).collect();
            body.push_str(&format!(
                "add element inet firstboot {set} {{ {} }}\n",
                list.join(", ")
            ));
        }
    }
    if ctx.write_file(&format!("{DROPIN_DIR}/20-{owner}.nft"), &body, 0o644)? {
        reload(ctx)?;
    }
    Ok(())
}

fn open_requested_ports(ctx: &mut Ctx) -> Result<()> {
    if answer_true(ctx, "firewall_web") {
        open_ports(ctx, "web", &[80, 443], &[])?;
    }
    if answer_true(ctx, "firewall_http3") {
        open_ports(ctx, "http3", &[], &[443])?;
    }
    if let Some(p) = answer(ctx, "wireguard_port")
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p > 0)
    {
        open_ports(ctx, "wireguard", &[], &[p])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_has_the_policy_and_the_open_ports_for_both_families() {
        let r = render_ruleset(&[22, 2222]);
        assert!(r.contains("table inet firstboot\ndelete table inet firstboot"));
        assert!(r.contains("policy drop"));
        assert!(r.contains("elements = { 22, 2222 }"));
        assert!(r.contains("iifname \"lo\" accept"));
        assert!(r.contains("ct state { established, related } accept"));
        assert!(r.contains("icmpv6 type"), "IPv6 needs neighbour discovery");
        assert!(r.contains("nd-neighbor-solicit"));
        assert!(r.contains(&format!("include \"{DROPIN_DIR}/*.nft\"")));
        assert!(
            !r.contains("dport 80") && !r.contains("{ 80"),
            "web ports are opened by the proxy step, not here"
        );
    }

    #[test]
    fn loaded_ruleset_is_checked_for_what_matters() {
        let good = "table inet firstboot {\n\tset allow_tcp {\n\t\ttype inet_service\n\t\telements = { 22 }\n\t}\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tiifname \"lo\" accept\n\t\tct state established,related accept\n\t}\n}\ntable ip crowdsec {\n}\n";
        assert!(ruleset_problems(good, &[22]).is_empty());
        assert_eq!(ruleset_problems(good, &[22, 2222]).len(), 1);
        assert!(!ruleset_problems("table ip other {\n}\n", &[22]).is_empty());
        let accept = good.replace("policy drop", "policy accept");
        assert!(ruleset_problems(&accept, &[22])
            .iter()
            .any(|p| p.contains("policy")));
    }

    #[test]
    fn ssh_ports_come_from_sshd_t() {
        assert_eq!(
            parse_ports("port 22\nport 2222\naddressfamily any\nport 22\n"),
            vec![22, 2222]
        );
        assert!(parse_ports("nothing").is_empty());
    }

    #[test]
    fn unit_loads_the_file_atomically_and_after_the_distros_nftables() {
        let u = service_unit();
        assert!(u.contains("ExecStart=/usr/sbin/nft -f /etc/firstboot/nftables.nft"));
        assert!(u.contains("After=nftables.service"));
        assert!(u.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn opening_ports_writes_a_dropin_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        open_ports(&mut ctx, "web", &[80, 443], &[]).unwrap();
        open_ports(&mut ctx, "http3", &[], &[443]).unwrap();
        let web = ctx
            .read("/etc/firstboot/nft.d/20-web.nft")
            .unwrap()
            .unwrap();
        assert!(web.contains("add element inet firstboot allow_tcp { 80, 443 }"));
        assert!(ctx
            .read("/etc/firstboot/nft.d/20-http3.nft")
            .unwrap()
            .unwrap()
            .contains("allow_udp { 443 }"));
        let n = ctx.commands.len();
        open_ports(&mut ctx, "web", &[80, 443], &[]).unwrap();
        assert_eq!(ctx.commands.len(), n, "an unchanged file reloads nothing");
    }

    #[test]
    fn apply_on_a_test_root_arms_the_switch_and_loads_with_a_check() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        ctx.answers
            .extra
            .insert("ssh_confirm".into(), "unattended".into());
        ctx.answers
            .extra
            .insert("firewall_web".into(), "true".into());
        super::super::facts::Facts {
            profile: "lite".into(),
            admin_user: Some("alice".into()),
            ..Default::default()
        }
        .save(&ctx)
        .unwrap();
        let step = Firewall;
        assert!(step.check(&mut ctx).unwrap().is_none());
        step.apply(&mut ctx).unwrap();
        let i = |needle: &str| {
            ctx.commands
                .iter()
                .position(|c| c.contains(needle))
                .unwrap_or_else(|| panic!("{needle} missing in {:?}", ctx.commands))
        };
        assert!(
            i("systemd-run --unit=firstboot-deadman-firewall")
                < i("nft -f /etc/firstboot/nftables.nft"),
            "the switch is armed before the rules load"
        );
        assert!(step.check(&mut ctx).unwrap().is_some());
        let mode = std::fs::read_to_string(ctx.path("/etc/firstboot/nft.d/20-web.nft")).unwrap();
        assert!(mode.contains("80, 443"));
        let before = ctx.read(MAIN).unwrap();
        step.apply(&mut ctx).unwrap();
        assert_eq!(ctx.read(MAIN).unwrap(), before);
    }
}
