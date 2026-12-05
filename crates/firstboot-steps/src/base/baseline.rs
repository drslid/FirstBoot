//! Step 02: system baseline. Hostname and time, the base packages, journald limits, zram swap, the automatic
//! slimming of the operating system (printed, recorded, reversible, `--no-slim` to opt out), a low-memory killer
//! and unattended security updates.
//!
//! Host-wide settings (`vm.*` sysctls, zram, swap, the time service, the OOM killer) are never written in sandbox
//! mode: a privileged container shares the host kernel.

use std::collections::BTreeSet;

use anyhow::Context as _;
use firstboot_core::{Ctx, Risk, Step, StepError, Tag};
use serde::{Deserialize, Serialize};

use super::facts::{Facts, Profile};
use super::util::{
    answer, answer_true, apt_install, apt_update, log_line, missing_packages, pkg_installed,
    unit_active, unit_exists,
};

pub struct Baseline;

const BASE_PACKAGES: &[&str] = &[
    "ca-certificates",
    "curl",
    "gnupg",
    "iproute2",
    "nftables",
    "sudo",
    "tmux",
    "unattended-upgrades",
];
const SLIM_FILE: &str = "/var/lib/firstboot/slim.json";

/// Packages the slimming removes (or masks when something depends on them), with their units.
const SLIM: &[(&str, &[&str])] = &[
    ("snapd", &["snapd.service", "snapd.socket"]),
    (
        "multipath-tools",
        &["multipathd.service", "multipathd.socket"],
    ),
    ("modemmanager", &["ModemManager.service"]),
    ("packagekit", &["packagekit.service"]),
    ("udisks2", &["udisks2.service"]),
    ("fwupd", &["fwupd.service", "fwupd-refresh.timer"]),
    ("apport", &["apport.service"]),
    ("landscape-client", &["landscape-client.service"]),
    ("lxd", &[]),
    ("lxd-installer", &[]),
];

/// What the slimming did, so that `rollback` can put it back.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SlimRecord {
    pub removed: BTreeSet<String>,
    pub masked: BTreeSet<String>,
    pub disabled: BTreeSet<String>,
    pub motd_news: bool,
}

impl SlimRecord {
    fn load(ctx: &Ctx) -> anyhow::Result<SlimRecord> {
        match ctx.read(SLIM_FILE)? {
            Some(t) => serde_json::from_str(&t).context("reading slim.json"),
            None => Ok(SlimRecord::default()),
        }
    }
    fn save(&self, ctx: &Ctx) -> anyhow::Result<()> {
        ctx.write_file(
            SLIM_FILE,
            &(serde_json::to_string_pretty(self)? + "\n"),
            0o600,
        )?;
        Ok(())
    }
}

#[derive(Debug, Default)]
struct Plan {
    hostname: Option<String>,
    timezone: Option<String>,
    packages: Vec<String>,
    files: Vec<(String, String, u32)>,
    remove: Vec<String>,
    mask: Vec<String>,
    disable: Vec<String>,
    enable: Vec<String>,
    motd_news: bool,
    zram: bool,
    time_sync: bool,
    notes: Vec<String>,
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.hostname.is_none()
            && self.timezone.is_none()
            && self.packages.is_empty()
            && self.files.is_empty()
            && self.remove.is_empty()
            && self.mask.is_empty()
            && self.disable.is_empty()
            && self.enable.is_empty()
            && !self.motd_news
            && !self.zram
            && !self.time_sync
    }
}

impl Step for Baseline {
    fn id(&self) -> &'static str {
        "02"
    }
    fn title(&self) -> &'static str {
        "System baseline"
    }
    fn risk(&self) -> Risk {
        Risk::Safe
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let facts = Facts::load(ctx)?;
        if facts.profile.is_empty() && ctx.dry_run {
            return Ok(None); // step 00 would run first
        }
        if facts.profile.is_empty() {
            return Err(StepError::Refused(
                "step 00 has not run: there is no profile yet".into(),
            ));
        }
        let plan = plan(ctx, &facts)?;
        Ok(plan.is_empty().then(|| evidence(ctx)))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let facts = Facts::load(ctx)?;
        let plan = plan(ctx, &facts)?;
        run_plan(ctx, &facts, plan)?;
        Ok(evidence(ctx))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        if ctx.live() {
            let dump = ctx
                .query("apt-config", &["dump", "Unattended-Upgrade"])
                .map(|o| o.stdout)
                .unwrap_or_default();
            if !security_only(&dump) {
                return Err(StepError::Failed(anyhow::anyhow!("unattended-upgrades would install more than security updates (apt-config dump)")));
            }
        }
        let facts = Facts::load(ctx)?;
        let left = plan(ctx, &facts)?;
        if left.is_empty() {
            return Ok(());
        }
        let mut what = Vec::new();
        if !left.packages.is_empty() {
            what.push(format!("packages {}", left.packages.join(", ")));
        }
        for (f, _, _) in &left.files {
            what.push(f.clone());
        }
        if left.zram {
            what.push("zram swap".into());
        }
        if left.time_sync {
            what.push("time sync".into());
        }
        if !left.remove.is_empty() || !left.mask.is_empty() {
            what.push("slimming".into());
        }
        Err(StepError::Failed(anyhow::anyhow!(
            "not in the expected state after the step: {}",
            what.join(", ")
        )))
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let facts = Facts::load(ctx)?;
        for (path, _, _) in desired_files(&facts, ctx.sandbox, &os_id(ctx)) {
            ctx.restore_file(&path)?;
        }
        ctx.restore_file("/etc/default/motd-news")?;
        undo_slimming(ctx)?;
        Ok(())
    }
}

fn os_id(ctx: &Ctx) -> String {
    firstboot_core::sys::os_release(&ctx.root)
        .get("ID")
        .cloned()
        .unwrap_or_default()
}

fn evidence(ctx: &Ctx) -> String {
    let mut parts = vec![
        format!("{} packages", BASE_PACKAGES.len()),
        "journald capped".to_string(),
    ];
    if ctx.sandbox {
        parts.push("zram, OOM killer and time sync skipped in sandbox".into());
    } else {
        parts.push("zram swap".into());
        parts.push("earlyoom".into());
    }
    parts.push("security updates only".into());
    if let Ok(rec) = SlimRecord::load(ctx) {
        if !rec.removed.is_empty() || !rec.masked.is_empty() {
            parts.push(format!(
                "slimmed: {}",
                rec.removed
                    .iter()
                    .chain(rec.masked.iter())
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    parts.join(", ")
}

pub fn no_slim(ctx: &Ctx) -> bool {
    answer_true(ctx, "no_slim") || std::env::var("FIRSTBOOT_NO_SLIM").as_deref() == Ok("1")
}

fn plan(ctx: &Ctx, facts: &Facts) -> Result<Plan, StepError> {
    let mut p = Plan::default();
    let profile = facts.profile();

    if let Some(h) = answer(ctx, "hostname") {
        let h = h.to_lowercase();
        if !valid_hostname(&h) {
            return Err(StepError::Refused(format!("{h:?} is not a valid host name: letters, digits and hyphens, 63 characters per part")));
        }
        let current = ctx.read("/etc/hostname")?.unwrap_or_default();
        if current.trim() != h {
            p.hostname = Some(h);
        }
    }
    if let Some(tz) = answer(ctx, "timezone") {
        if !valid_timezone(tz) || !ctx.path(&format!("/usr/share/zoneinfo/{tz}")).exists() {
            return Err(StepError::Refused(format!(
                "{tz:?} is not a time zone of this system (see `timedatectl list-timezones`)"
            )));
        }
        let current = ctx
            .query("timedatectl", &["show", "-p", "Timezone", "--value"])
            .map(|o| o.stdout.trim().to_string())
            .unwrap_or_default();
        if current != tz {
            p.timezone = Some(tz.to_string());
        }
    }

    let mut wanted: Vec<&str> = BASE_PACKAGES.to_vec();
    if !ctx.sandbox {
        wanted.push("systemd-zram-generator");
        wanted.push("earlyoom");
    }
    p.packages = missing_packages(ctx, &wanted)
        .into_iter()
        .map(String::from)
        .collect();

    if !ctx.sandbox {
        let has_time = ["chrony", "systemd-timesyncd", "ntp", "ntpsec", "openntpd"]
            .iter()
            .any(|u| {
                unit_active(ctx, &format!("{u}.service"))
                    || unit_active(ctx, &format!("{u}d.service"))
            });
        if !has_time {
            p.time_sync = true;
            if !pkg_installed(ctx, "chrony") && !p.packages.iter().any(|x| x == "chrony") {
                p.packages.push("chrony".into());
            }
        }
    }

    for (path, content, mode) in desired_files(facts, ctx.sandbox, &os_id(ctx)) {
        if ctx.read(&path)?.as_deref() != Some(content.as_str())
            || super::util::mode_of(&ctx.path(&path)) != Some(mode)
        {
            p.files.push((path, content, mode));
        }
    }

    if !ctx.sandbox && zram_possible(ctx) {
        let swaps = ctx
            .query("swapon", &["--noheadings", "--show=NAME"])
            .map(|o| o.stdout)
            .unwrap_or_default();
        p.zram = !swaps.contains("zram");
    }
    if !ctx.sandbox && !unit_active(ctx, "earlyoom.service") && pkg_installed(ctx, "earlyoom") {
        p.enable.push("earlyoom.service".into());
    }

    if !no_slim(ctx) {
        slim_plan(ctx, &mut p, profile)?;
    }
    Ok(p)
}

fn zram_possible(ctx: &Ctx) -> bool {
    ctx.path("/sys/module/zram").exists()
        || ctx
            .query("modinfo", &["zram"])
            .map(|o| o.ok())
            .unwrap_or(false)
}

fn slim_plan(ctx: &Ctx, p: &mut Plan, _profile: Profile) -> Result<(), StepError> {
    let snaps = ctx
        .query("snap", &["list"])
        .map(|o| o.stdout)
        .unwrap_or_default();
    let snaps_busy = snaps_in_use(&snaps);
    let all: BTreeSet<&str> = SLIM.iter().map(|(n, _)| *n).collect();
    for (pkg, units) in SLIM {
        if !pkg_installed(ctx, pkg) {
            continue;
        }
        if snaps_busy && (*pkg == "snapd" || pkg.starts_with("lxd")) {
            p.notes
                .push(format!("{pkg} kept: snaps are installed and in use"));
            continue;
        }
        let sim = ctx
            .query(
                "apt-get",
                &["-s", "-o", "Debug::NoLocking=1", "remove", pkg],
            )
            .map(|o| o.stdout)
            .unwrap_or_default();
        if removal_is_safe(pkg, &parse_removals(&sim), &all) {
            p.remove.push((*pkg).to_string());
        } else {
            for u in *units {
                if unit_exists(ctx, u) && unit_state(ctx, u) != "masked" {
                    p.mask.push((*u).to_string());
                }
            }
            p.notes.push(format!(
                "{pkg} kept: another package needs it, its services are masked instead"
            ));
        }
    }
    if unit_active(ctx, "rsyslog.service") {
        p.disable.push("rsyslog.service".into());
    }
    if let Some(t) = ctx.read("/etc/default/motd-news")? {
        p.motd_news = !t.lines().any(|l| l.trim() == "ENABLED=0");
    }
    Ok(())
}

fn unit_state(ctx: &Ctx, unit: &str) -> String {
    ctx.query("systemctl", &["is-enabled", unit])
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default()
}

fn run_plan(ctx: &mut Ctx, facts: &Facts, plan: Plan) -> Result<(), StepError> {
    if let Some(h) = &plan.hostname {
        ctx.run_ok("hostnamectl", &["set-hostname", h])?;
        ctx.ui.line(Tag::Ok, "host name", Some(h));
    }
    if let Some(tz) = &plan.timezone {
        ctx.run_ok("timedatectl", &["set-timezone", tz])?;
        ctx.ui.line(Tag::Ok, "time zone", Some(tz));
    }
    if !plan.packages.is_empty() {
        apt_update(ctx)?;
        let pk: Vec<&str> = plan.packages.iter().map(String::as_str).collect();
        apt_install(ctx, &pk)?;
        ctx.ui
            .line(Tag::Ok, "base packages", Some(&plan.packages.join(", ")));
    }
    if plan.time_sync {
        ctx.run_ok("systemctl", &["enable", "--now", "chrony"])?;
        ctx.ui.line(Tag::Ok, "time sync", Some("chrony"));
    }

    let mut changed_units = false;
    for (path, content, mode) in &plan.files {
        ctx.write_file(path, content, *mode)?;
        changed_units |= path.starts_with("/etc/systemd/");
    }
    if plan
        .files
        .iter()
        .any(|(p, _, _)| p.contains("journald.conf.d"))
    {
        ctx.run_ok("systemctl", &["restart", "systemd-journald"])?;
        ctx.ui.line(Tag::Ok, "journald", Some("capped"));
    }
    if plan.files.iter().any(|(p, _, _)| p.contains("sysctl.d")) {
        ctx.run_ok("sysctl", &["-p", "/etc/sysctl.d/90-firstboot-memory.conf"])?;
    }
    if ctx.sandbox {
        ctx.ui.line(
            Tag::Skip,
            "zram swap, swappiness, OOM killer, time sync",
            Some("sandbox mode: the kernel is shared with the host"),
        );
    } else if plan.zram || changed_units {
        ctx.run_ok("systemctl", &["daemon-reload"])?;
        ctx.run("systemctl", &["start", "systemd-zram-setup@zram0.service"])?;
        let swaps = ctx
            .query("swapon", &["--noheadings", "--show=NAME"])
            .map(|o| o.stdout)
            .unwrap_or_default();
        if swaps.contains("zram") {
            ctx.ui.line(Tag::Ok, "zram swap", Some("active"));
        } else {
            ctx.ui.line(
                Tag::Warn,
                "zram swap did not start",
                Some("this kernel may lack the zram module"),
            );
        }
    }
    let mut enable = plan.enable.clone();
    if !ctx.sandbox && plan.packages.iter().any(|p| p == "earlyoom") {
        enable.push("earlyoom.service".into());
    }
    for unit in &enable {
        ctx.run_ok("systemctl", &["enable", "--now", unit])?;
    }

    if no_slim(ctx) {
        ctx.ui.line(Tag::Skip, "slimming", Some("--no-slim"));
    } else {
        run_slimming(ctx, facts, &plan)?;
    }
    if plan
        .files
        .iter()
        .any(|(p, _, _)| p.contains("20auto-upgrades"))
        || plan.packages.iter().any(|p| p == "unattended-upgrades")
    {
        ctx.run(
            "systemctl",
            &[
                "enable",
                "--now",
                "apt-daily.timer",
                "apt-daily-upgrade.timer",
            ],
        )?;
    }
    log_line(ctx, "baseline applied");
    Ok(())
}

fn run_slimming(ctx: &mut Ctx, facts: &Facts, plan: &Plan) -> Result<(), StepError> {
    let nothing = plan.remove.is_empty()
        && plan.mask.is_empty()
        && plan.disable.is_empty()
        && !plan.motd_news;
    for n in &plan.notes {
        ctx.ui.line(Tag::Skip, "slimming", Some(n));
    }
    if nothing {
        return Ok(());
    }
    let mut list: Vec<String> = plan.remove.iter().map(|p| format!("remove {p}")).collect();
    list.extend(plan.mask.iter().map(|u| format!("mask {u}")));
    list.extend(plan.disable.iter().map(|u| format!("stop {u}")));
    if plan.motd_news {
        list.push("turn off motd-news".into());
    }
    ctx.ui.line(
        Tag::Run,
        &format!(
            "slimming ({} profile), reversible with `firstboot rollback 02`",
            facts.profile
        ),
        Some(&list.join(", ")),
    );
    let mut rec = SlimRecord::load(ctx)?;
    // The record is written first: a kill in the middle still leaves what to undo.
    rec.removed.extend(plan.remove.iter().cloned());
    rec.masked.extend(plan.mask.iter().cloned());
    rec.disabled.extend(plan.disable.iter().cloned());
    rec.motd_news |= plan.motd_news;
    rec.save(ctx)?;

    if !plan.remove.is_empty() {
        let mut args = vec![
            "DEBIAN_FRONTEND=noninteractive",
            "apt-get",
            "remove",
            "-y",
            "-o",
            "DPkg::Lock::Timeout=300",
        ];
        args.extend(plan.remove.iter().map(String::as_str));
        ctx.run_ok("env", &args)?;
    }
    for u in &plan.mask {
        ctx.run_ok("systemctl", &["mask", "--now", u])?;
    }
    for u in &plan.disable {
        ctx.run_ok("systemctl", &["disable", "--now", u])?;
    }
    if plan.motd_news {
        let current = ctx.read("/etc/default/motd-news")?.unwrap_or_default();
        ctx.write_file(
            "/etc/default/motd-news",
            &set_motd_news_off(&current),
            0o644,
        )?;
        ctx.run("systemctl", &["disable", "--now", "motd-news.timer"])?;
    }
    Ok(())
}

fn undo_slimming(ctx: &mut Ctx) -> Result<(), StepError> {
    let rec = SlimRecord::load(ctx)?;
    for u in &rec.masked {
        ctx.run("systemctl", &["unmask", u])?;
    }
    for u in &rec.disabled {
        ctx.run("systemctl", &["enable", "--now", u])?;
    }
    if !rec.removed.is_empty() {
        let pk: Vec<&str> = rec.removed.iter().map(String::as_str).collect();
        apt_install(ctx, &pk)?;
    }
    if rec.motd_news {
        ctx.run("systemctl", &["enable", "--now", "motd-news.timer"])?;
    }
    ctx.restore_file(SLIM_FILE)?;
    Ok(())
}

pub fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

pub fn valid_timezone(tz: &str) -> bool {
    !tz.is_empty()
        && !tz.contains("..")
        && !tz.starts_with('/')
        && tz
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
}

/// True when any installed snap besides the base runtimes exists.
pub fn snaps_in_use(snap_list: &str) -> bool {
    snap_list
        .lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next())
        .any(|n| {
            !(matches!(n, "core" | "bare" | "snapd")
                || n.starts_with("core2")
                || n.starts_with("core1")
                || n.starts_with("gnome-")
                || n.starts_with("gtk-common"))
        })
}

/// The packages `apt-get -s remove` would remove ("Remv name [version]" lines).
pub fn parse_removals(sim: &str) -> Vec<String> {
    sim.lines()
        .filter_map(|l| l.strip_prefix("Remv "))
        .filter_map(|l| l.split_whitespace().next())
        .map(String::from)
        .collect()
}

/// Safe when the removal takes nothing but the package, its own family (`fwupd-signed`) and other slimming targets.
pub fn removal_is_safe(pkg: &str, removals: &[String], slim_set: &BTreeSet<&str>) -> bool {
    !removals.is_empty()
        && removals
            .iter()
            .all(|r| r == pkg || r.starts_with(&format!("{pkg}-")) || slim_set.contains(r.as_str()))
}

pub fn set_motd_news_off(current: &str) -> String {
    let mut seen = false;
    let mut out: Vec<String> = current
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("ENABLED=") {
                seen = true;
                "ENABLED=0".to_string()
            } else {
                l.to_string()
            }
        })
        .collect();
    if !seen {
        out.push("ENABLED=0".into());
    }
    out.join("\n") + "\n"
}

pub fn journald_conf(profile: Profile) -> String {
    let (system, runtime) = match profile {
        Profile::Lite => ("50M", "16M"),
        Profile::Standard => ("100M", "32M"),
        Profile::Full => ("200M", "64M"),
    };
    format!(
        "# Managed by FirstBoot: a capped persistent journal.\n[Journal]\nStorage=persistent\nSystemMaxUse={system}\nRuntimeMaxUse={runtime}\nMaxRetentionSec=1month\nCompress=yes\nForwardToSyslog=no\n"
    )
}

pub fn zram_conf(profile: Profile) -> String {
    let size = match profile {
        Profile::Lite => "ram / 2",
        Profile::Standard => "min(ram / 2, 2048)",
        Profile::Full => "min(ram / 2, 4096)",
    };
    format!("# Managed by FirstBoot: compressed swap in RAM, used before any disk swap.\n[zram0]\nzram-size = {size}\ncompression-algorithm = zstd\nswap-priority = 100\n")
}

pub fn memory_sysctl() -> String {
    "# Managed by FirstBoot: tuned for compressed swap in RAM.\nvm.swappiness = 100\nvm.page-cluster = 0\n".to_string()
}

pub fn auto_upgrades() -> String {
    "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
        .to_string()
}

/// Overrides the distribution's list of origins so that only security updates install by themselves.
pub fn unattended_conf(os_id: &str) -> String {
    let origins = if os_id == "debian" {
        "Unattended-Upgrade::Origins-Pattern {\n    \"origin=Debian,codename=${distro_codename}-security,label=Debian-Security\";\n    \"origin=Debian,codename=${distro_codename},label=Debian-Security\";\n};\n"
    } else {
        "Unattended-Upgrade::Allowed-Origins {\n    \"${distro_id}:${distro_codename}-security\";\n    \"${distro_id}ESMApps:${distro_codename}-apps-security\";\n    \"${distro_id}ESM:${distro_codename}-infra-security\";\n};\n"
    };
    format!(
        "// Managed by FirstBoot: security updates only, no automatic reboot.\n#clear Unattended-Upgrade::Allowed-Origins;\n#clear Unattended-Upgrade::Origins-Pattern;\n{origins}Unattended-Upgrade::Automatic-Reboot \"false\";\nUnattended-Upgrade::Remove-Unused-Dependencies \"false\";\n"
    )
}

/// The files this step owns, with their modes. Host-wide ones are left out in sandbox mode.
pub fn desired_files(facts: &Facts, sandbox: bool, os_id: &str) -> Vec<(String, String, u32)> {
    let profile = facts.profile();
    let mut v = vec![
        (
            "/etc/systemd/journald.conf.d/50-firstboot.conf".to_string(),
            journald_conf(profile),
            0o644,
        ),
        (
            "/etc/apt/apt.conf.d/20auto-upgrades".to_string(),
            auto_upgrades(),
            0o644,
        ),
        (
            "/etc/apt/apt.conf.d/52firstboot-unattended-upgrades".to_string(),
            unattended_conf(os_id),
            0o644,
        ),
    ];
    if !sandbox {
        v.push((
            "/etc/systemd/zram-generator.conf.d/50-firstboot.conf".to_string(),
            zram_conf(profile),
            0o644,
        ));
        v.push((
            "/etc/sysctl.d/90-firstboot-memory.conf".to_string(),
            memory_sysctl(),
            0o644,
        ));
    }
    v
}

/// True when every origin apt would use for unattended upgrades is a security pocket.
pub fn security_only(apt_config_dump: &str) -> bool {
    let entries: Vec<&str> = apt_config_dump
        .lines()
        .filter(|l| {
            l.starts_with("Unattended-Upgrade::Allowed-Origins::")
                || l.starts_with("Unattended-Upgrade::Origins-Pattern::")
        })
        .collect();
    !entries.is_empty()
        && entries
            .iter()
            .all(|l| l.to_lowercase().contains("security"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_names_are_checked() {
        assert!(valid_hostname("web-1.example.com"));
        assert!(!valid_hostname("Web"));
        assert!(!valid_hostname("-bad"));
        assert!(!valid_hostname("a b"));
        assert!(!valid_hostname(""));
        assert!(!valid_hostname(&"a".repeat(64)));
    }

    #[test]
    fn time_zones_cannot_escape_the_zoneinfo_directory() {
        assert!(valid_timezone("Europe/Paris"));
        assert!(!valid_timezone("../../etc/passwd"));
        assert!(!valid_timezone("/etc/passwd"));
    }

    #[test]
    fn snap_list_tells_busy_from_idle() {
        let idle = "Name    Version  Rev  Tracking  Publisher  Notes\ncore22  20240111 1380 latest/stable canonical base\nsnapd   2.61     21465 latest/stable canonical snapd\n";
        assert!(!snaps_in_use(idle));
        let busy = format!("{idle}lxd     5.0      1 latest/stable canonical -\n");
        assert!(snaps_in_use(&busy));
        assert!(!snaps_in_use(""));
    }

    #[test]
    fn removal_must_not_drag_other_packages() {
        let all: BTreeSet<&str> = SLIM.iter().map(|(n, _)| *n).collect();
        let sim = "Inst foo\nRemv fwupd [1.9]\nRemv fwupd-signed [1.9]\n";
        assert_eq!(parse_removals(sim), vec!["fwupd", "fwupd-signed"]);
        assert!(removal_is_safe("fwupd", &parse_removals(sim), &all));
        assert!(!removal_is_safe(
            "snapd",
            &["snapd".into(), "ubuntu-server".into()],
            &all
        ));
        assert!(removal_is_safe(
            "snapd",
            &["snapd".into(), "lxd".into()],
            &all
        ));
        assert!(
            !removal_is_safe("snapd", &[], &all),
            "an empty simulation means the simulation failed"
        );
    }

    #[test]
    fn motd_news_is_switched_off_in_place() {
        assert_eq!(set_motd_news_off("# c\nENABLED=1\n"), "# c\nENABLED=0\n");
        assert_eq!(set_motd_news_off("# c\n"), "# c\nENABLED=0\n");
    }

    #[test]
    fn journald_and_zram_scale_with_the_profile() {
        assert!(journald_conf(Profile::Lite).contains("SystemMaxUse=50M"));
        assert!(journald_conf(Profile::Full).contains("SystemMaxUse=200M"));
        assert!(zram_conf(Profile::Lite).contains("zram-size = ram / 2"));
        assert!(zram_conf(Profile::Standard).contains("min(ram / 2, 2048)"));
        assert!(zram_conf(Profile::Lite).contains("swap-priority = 100"));
    }

    #[test]
    fn unattended_upgrades_are_security_only_on_both_distributions() {
        for id in ["ubuntu", "debian"] {
            let c = unattended_conf(id);
            assert!(c.contains("#clear Unattended-Upgrade::Allowed-Origins;"));
            assert!(c.contains("security"));
            assert!(!c.contains("-updates"));
            assert!(c.contains("Automatic-Reboot \"false\""));
        }
        assert!(unattended_conf("ubuntu").contains("Allowed-Origins {"));
        assert!(unattended_conf("debian").contains("Origins-Pattern {"));
        let dump = "Unattended-Upgrade::Allowed-Origins \"\";\nUnattended-Upgrade::Allowed-Origins:: \"Ubuntu:noble-security\";\nUnattended-Upgrade::Allowed-Origins:: \"UbuntuESM:noble-infra-security\";\n";
        assert!(security_only(dump));
        assert!(!security_only(
            "Unattended-Upgrade::Allowed-Origins:: \"Ubuntu:noble-updates\";\n"
        ));
        assert!(!security_only(""));
    }

    #[test]
    fn sandbox_never_writes_host_wide_files() {
        let facts = Facts {
            profile: "lite".into(),
            ..Facts::default()
        };
        let sb: Vec<String> = desired_files(&facts, true, "ubuntu")
            .into_iter()
            .map(|f| f.0)
            .collect();
        assert!(!sb
            .iter()
            .any(|p| p.contains("zram") || p.contains("sysctl.d")));
        let real: Vec<String> = desired_files(&facts, false, "ubuntu")
            .into_iter()
            .map(|f| f.0)
            .collect();
        assert!(real.iter().any(|p| p.contains("zram")));
        assert!(real.iter().any(|p| p.contains("sysctl.d")));
    }

    #[test]
    fn slim_record_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        let mut r = SlimRecord::default();
        r.removed.insert("snapd".into());
        r.save(&ctx).unwrap();
        assert_eq!(SlimRecord::load(&ctx).unwrap(), r);
    }
}
