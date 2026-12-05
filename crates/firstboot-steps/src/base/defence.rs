//! Step 08: defence. CrowdSec and its nftables bouncer on every profile, from the vendor's apt repository (its
//! signing key is checked against a pinned fingerprint, and apt verifies the signed index), tuned to the profile,
//! with the first exception set as its allowlist, and the verification checklist of plan 4.3.2.
//!
//! If the memory does not fit, the step stops and asks for a bigger VPS: it never swaps the engine for another one.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use anyhow::anyhow;
use firstboot_core::{Ctx, Risk, Step, StepError, Tag};

use super::exceptions::{self, Set};
use super::facts::{Facts, Profile};
use super::util::{apt_install, apt_update, log_line, now, pkg_installed, refused, unit_active};

pub struct Defence;

const ENGINE_PKG: &str = "crowdsec";
const BOUNCER_PKG: &str = "crowdsec-firewall-bouncer-nftables";
const KEY_URL: &str = "https://packagecloud.io/crowdsec/crowdsec/gpgkey";
/// Fingerprint of the repository's signing key, as published by the vendor (and by its issue tracker).
const KEY_FPR: &str = "6A89E3C2303A901A889971D3376ED5326E93CD0C";
const KEY_FILE: &str = "/etc/apt/keyrings/crowdsec.asc";
const KEY_STAGE: &str = "/var/lib/firstboot/crowdsec-key.asc";
const REPO_FILE: &str = "/etc/apt/sources.list.d/crowdsec_crowdsec.list";
const PIN_FILE: &str = "/etc/apt/preferences.d/crowdsec";
const CONFIG_LOCAL: &str = "/etc/crowdsec/config.yaml.local";
const ACQUIS: &str = "/etc/crowdsec/acquis.d/firstboot.yaml";
const ENGINE_DROPIN: &str = "/etc/systemd/system/crowdsec.service.d/10-firstboot.conf";
const BOUNCER_DROPIN: &str =
    "/etc/systemd/system/crowdsec-firewall-bouncer.service.d/10-firstboot.conf";
const RECORD: &str = "/var/lib/firstboot/defence.json";
const ALLOWLIST: &str = "firstboot";
const BOUNCER_CFG: &str = "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml";
const BOUNCER_NAME: &str = "firstboot-nftables-bouncer";
/// TEST-NET-1 (RFC 5737): never routed, safe for the ban test.
const TEST_IP: &str = "192.0.2.1";

/// Memory and engine settings of a profile. The numbers come from measurements of CrowdSec 1.8 on Ubuntu 24.04
/// (idle engine about 150 to 170 MB PSS, bouncer about 25 MB; the engine's start-up peak is above 128 MiB, so a
/// lower `MemoryMax` kills it). Keep them in this one place: the 1 GB measurement may move them.
#[derive(Clone, Debug, PartialEq)]
pub struct Tuning {
    pub engine_gomemlimit_mib: u32,
    pub engine_memory_high_mb: u32,
    pub engine_memory_max_mb: u32,
    pub bouncer_gomemlimit_mib: u32,
    pub bouncer_memory_max_mb: u32,
    pub db_max_age: &'static str,
    pub db_max_items: u32,
    /// Free memory needed before installing.
    pub min_available_mb: u64,
    /// Engine and bouncer together, idle: above this the VPS is too small.
    pub ceiling_mb: u64,
}

pub fn tuning(p: Profile) -> Tuning {
    match p {
        Profile::Lite => Tuning {
            engine_gomemlimit_mib: 64,
            engine_memory_high_mb: 192,
            engine_memory_max_mb: 256,
            bouncer_gomemlimit_mib: 32,
            bouncer_memory_max_mb: 64,
            db_max_age: "3d",
            db_max_items: 2000,
            min_available_mb: 300,
            ceiling_mb: 230,
        },
        Profile::Standard => Tuning {
            engine_gomemlimit_mib: 160,
            engine_memory_high_mb: 256,
            engine_memory_max_mb: 384,
            bouncer_gomemlimit_mib: 48,
            bouncer_memory_max_mb: 96,
            db_max_age: "7d",
            db_max_items: 5000,
            min_available_mb: 450,
            ceiling_mb: 300,
        },
        Profile::Full => Tuning {
            engine_gomemlimit_mib: 256,
            engine_memory_high_mb: 384,
            engine_memory_max_mb: 512,
            bouncer_gomemlimit_mib: 64,
            bouncer_memory_max_mb: 128,
            db_max_age: "14d",
            db_max_items: 10000,
            min_available_mb: 700,
            ceiling_mb: 450,
        },
    }
}

/// Only what the server needs: no AppSec, no WAF. `http-cve` (more scenarios, more memory) is left out of `lite`.
pub fn collections(p: Profile) -> Vec<&'static str> {
    let mut v = vec![
        "crowdsecurity/linux",
        "crowdsecurity/sshd",
        "crowdsecurity/nginx",
        "crowdsecurity/base-http-scenarios",
    ];
    if p != Profile::Lite {
        v.push("crowdsecurity/http-cve");
    }
    v
}

pub fn config_local(t: &Tuning) -> String {
    format!(
        "# Managed by FirstBoot (step 08): the smallest engine that does the job.\n\
crowdsec_service:\n  parser_routines: 1\n  buckets_routines: 1\n  output_routines: 1\n\
db_config:\n  use_wal: true\n  flush:\n    max_age: {}\n    max_items: {}\n\
prometheus:\n  enabled: false\n",
        t.db_max_age, t.db_max_items
    )
}

pub fn engine_dropin(t: &Tuning) -> String {
    format!(
        "# Managed by FirstBoot (step 08).\n[Service]\nEnvironment=GOMEMLIMIT={}MiB\nEnvironment=MALLOC_ARENA_MAX=1\nMemoryHigh={}M\nMemoryMax={}M\n",
        t.engine_gomemlimit_mib, t.engine_memory_high_mb, t.engine_memory_max_mb
    )
}

pub fn bouncer_dropin(t: &Tuning) -> String {
    format!("# Managed by FirstBoot (step 08).\n[Service]\nEnvironment=GOMEMLIMIT={}MiB\nEnvironment=MALLOC_ARENA_MAX=1\nMemoryMax={}M\n", t.bouncer_gomemlimit_mib, t.bouncer_memory_max_mb)
}

/// The log sources FirstBoot adds to the SSH one that CrowdSec sets up itself: sudo, and nginx's two logs
/// (a missing file is only a warning until the proxy step installs nginx).
pub fn acquisition() -> String {
    "# Managed by FirstBoot (step 08).\nsource: journalctl\njournalctl_filter:\n  - \"SYSLOG_IDENTIFIER=sudo\"\nlabels:\n  type: syslog\n---\n\
source: file\nfilenames:\n  - /var/log/nginx/access.log\n  - /var/log/nginx/error.log\nlabels:\n  type: nginx\n"
        .to_string()
}

pub fn repo_list() -> String {
    format!("deb [signed-by={KEY_FILE}] https://packagecloud.io/crowdsec/crowdsec/any any main\n")
}

/// Keeps Ubuntu's old `crowdsec` package (1.4) from winning over the vendor's.
pub fn pin() -> String {
    format!("Package: {ENGINE_PKG} {BOUNCER_PKG}\nPin: release o=packagecloud.io/crowdsec/crowdsec,a=any,n=any,c=main\nPin-Priority: 1001\n")
}

/// The primary key's fingerprint in `gpg --with-colons` output.
pub fn key_fingerprint(colons: &str) -> Option<String> {
    let mut seen_pub = false;
    for l in colons.lines() {
        if l.starts_with("pub:") {
            seen_pub = true;
        } else if seen_pub && l.starts_with("fpr:") {
            return l.split(':').nth(9).map(str::to_string);
        }
    }
    None
}

pub fn allowlist_value(cidr: &str) -> String {
    cidr.strip_suffix("/32")
        .or_else(|| cidr.strip_suffix("/128"))
        .unwrap_or(cidr)
        .to_string()
}

/// What the allowlist should hold: value, description, seconds until expiry (None: never).
pub fn desired_allowlist(set: &Set, now: u64) -> BTreeMap<String, (String, Option<u64>)> {
    exceptions::crowdsec_entries(set, now)
        .into_iter()
        .map(|(cidr, desc, exp)| {
            (
                allowlist_value(&cidr),
                (desc, exp.map(|e| e.saturating_sub(now).max(1))),
            )
        })
        .collect()
}

/// Values of `cscli allowlists inspect <name> -o json`.
pub fn parse_allowlist_values(json: &str) -> BTreeSet<String> {
    serde_json::from_str::<serde_json::Value>(json)
        .ok()
        .and_then(|v| v.get("items").cloned())
        .and_then(|i| i.as_array().cloned())
        .map(|items| {
            items
                .iter()
                .filter_map(|i| i.get("value").and_then(|v| v.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// (to add, to remove) to make the allowlist equal to what is wanted.
pub fn allowlist_diff(
    have: &BTreeSet<String>,
    want: &BTreeMap<String, (String, Option<u64>)>,
) -> (Vec<String>, Vec<String>) {
    let add = want
        .keys()
        .filter(|k| !have.contains(*k))
        .cloned()
        .collect();
    let remove = have
        .iter()
        .filter(|h| !want.contains_key(*h))
        .cloned()
        .collect();
    (add, remove)
}

/// Names of the enabled collections in `cscli collections list -o json`.
pub fn parse_collections(json: &str) -> BTreeSet<String> {
    serde_json::from_str::<serde_json::Value>(json)
        .ok()
        .and_then(|v| v.get("collections").cloned())
        .and_then(|c| c.as_array().cloned())
        .map(|a| {
            a.iter()
                .filter(|c| {
                    c.get("status")
                        .and_then(|s| s.as_str())
                        .map(|s| s.starts_with("enabled"))
                        .unwrap_or(false)
                })
                .filter_map(|c| c.get("name").and_then(|n| n.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// The package registers the bouncer with the local API when it installs; if the engine was not up at that moment
/// (an install that was killed and resumed) the placeholder stays and the bouncer cannot log in.
pub fn bouncer_has_placeholder(cfg: &str) -> bool {
    cfg.lines()
        .any(|l| l.trim_start().starts_with("api_key:") && l.contains("<API_KEY>"))
}

pub fn with_api_key(cfg: &str, key: &str) -> String {
    let mut out: Vec<String> = cfg
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("api_key:") {
                format!("api_key: {key}")
            } else {
                l.to_string()
            }
        })
        .collect();
    out.push(String::new());
    out.join("\n")
}

pub fn valid_api_key(k: &str) -> bool {
    (16..=128).contains(&k.len())
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'))
}

pub fn parse_meminfo_kb(meminfo: &str, key: &str) -> Option<u64> {
    meminfo
        .lines()
        .find(|l| l.starts_with(key))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// `Pss:` of `/proc/<pid>/smaps_rollup`, in kB.
pub fn pss_kb(rollup: &str) -> Option<u64> {
    parse_meminfo_kb(rollup, "Pss:")
}

/// True when the nftables listing of a chain shows a hook before FirstBoot's own table (priority `filter - N`).
pub fn hooks_before_filter(chain_listing: &str) -> bool {
    chain_listing.contains("priority filter - ")
}

pub fn set_has_ip(listing: &str, ip: &str) -> bool {
    listing.lines().any(|l| {
        l.split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'))
            .any(|w| w == ip)
    })
}

fn wait_until(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

impl Step for Defence {
    fn id(&self) -> &'static str {
        "08"
    }
    fn title(&self) -> &'static str {
        "Defence"
    }
    fn risk(&self) -> Risk {
        Risk::Careful
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        if ctx.dry_run
            && (Facts::load(ctx)?.profile.is_empty() || Set::load(ctx)?.entries.is_empty())
        {
            return Ok(None); // steps 00 and 07 would run first
        }
        let (facts, set) = prerequisites(ctx)?;
        let t = tuning(facts.profile());
        for (path, content) in desired_files(&facts, &t) {
            if ctx.read(&path)?.as_deref() != Some(content.as_str()) {
                return Ok(None);
            }
        }
        if !(pkg_installed(ctx, ENGINE_PKG)
            && pkg_installed(ctx, BOUNCER_PKG)
            && unit_active(ctx, "crowdsec.service")
            && unit_active(ctx, "crowdsec-firewall-bouncer.service"))
        {
            return Ok(None);
        }
        let have = parse_collections(&query_text(
            ctx,
            "cscli",
            &["collections", "list", "-o", "json"],
        ));
        if !collections(facts.profile())
            .iter()
            .all(|c| have.contains(*c))
        {
            return Ok(None);
        }
        let want = desired_allowlist(&set, now());
        let current = parse_allowlist_values(&query_text(
            ctx,
            "cscli",
            &["allowlists", "inspect", ALLOWLIST, "-o", "json"],
        ));
        let (add, remove) = allowlist_diff(&current, &want);
        if !add.is_empty() || !remove.is_empty() {
            return Ok(None);
        }
        Ok(Some(evidence(ctx, &want)))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let (facts, set) = prerequisites(ctx)?;
        let profile = facts.profile();
        let t = tuning(profile);
        memory_gate(ctx, &t, profile)?;

        let mut record = Record::load(ctx)?;
        let was_installed = pkg_installed(ctx, ENGINE_PKG) && pkg_installed(ctx, BOUNCER_PKG);
        if !was_installed {
            record.installed_by_firstboot = true;
            record.save(ctx)?;
        }

        let repo_changed = ensure_repository(ctx)?;
        if repo_changed || !was_installed {
            apt_update(ctx)?;
        }
        if !was_installed {
            if !pkg_installed(ctx, ENGINE_PKG) {
                apt_install(ctx, &[ENGINE_PKG])?;
            }
            // The bouncer registers itself with the engine's local API when it installs, so the engine
            // must answer first (installing both in one go is a race on a slow machine).
            ctx.run_ok("systemctl", &["enable", "--now", "crowdsec.service"])?;
            wait_for_lapi(ctx)?;
            if !pkg_installed(ctx, BOUNCER_PKG) && apt_install(ctx, &[BOUNCER_PKG]).is_err() {
                ensure_bouncer_key(ctx)?;
                ctx.run_ok(
                    "env",
                    &[
                        "DEBIAN_FRONTEND=noninteractive",
                        "dpkg",
                        "--configure",
                        "-a",
                    ],
                )?;
            }
            ctx.ui.line(
                Tag::Ok,
                "CrowdSec and its nftables bouncer installed",
                Some(&versions(ctx)),
            );
        }

        let mut config_changed = false;
        let mut units_changed = false;
        for (path, content) in desired_files(&facts, &t)
            .into_iter()
            .filter(|(p, _)| !p.starts_with("/etc/apt/"))
        {
            let changed = ctx.write_file(&path, &content, 0o644)?;
            config_changed |= changed && !path.starts_with("/etc/systemd/");
            units_changed |= changed && path.starts_with("/etc/systemd/");
        }
        if units_changed {
            ctx.run_ok("systemctl", &["daemon-reload"])?;
        }

        ctx.run_ok(
            "systemctl",
            &[
                "enable",
                "crowdsec.service",
                "crowdsec-firewall-bouncer.service",
            ],
        )?;
        if !unit_active(ctx, "crowdsec.service") {
            ctx.run_ok("systemctl", &["start", "crowdsec.service"])?;
        }
        wait_for_lapi(ctx)?;
        ensure_bouncer_key(ctx)?;

        ctx.run_ok("cscli", &["hub", "update"])?;
        let have = parse_collections(&query_text(
            ctx,
            "cscli",
            &["collections", "list", "-o", "json"],
        ));
        let missing: Vec<&str> = collections(profile)
            .into_iter()
            .filter(|c| !have.contains(*c))
            .collect();
        if !missing.is_empty() {
            let mut args = vec!["collections", "install"];
            args.extend(missing.iter().copied());
            ctx.run_ok("cscli", &args)?;
            config_changed = true;
            ctx.ui.line(
                Tag::Ok,
                "collections",
                Some(&collections(profile).join(", ")),
            );
        }

        let (added, removed) = sync_allowlist(ctx, &set)?;
        if added + removed > 0 {
            ctx.ui.line(
                Tag::Ok,
                "allowlist from the exceptions",
                Some(&format!("{added} added, {removed} removed")),
            );
        }

        if config_changed || units_changed || !unit_active(ctx, "crowdsec-firewall-bouncer.service")
        {
            ctx.run_ok("systemctl", &["restart", "crowdsec.service"])?;
            wait_for_lapi(ctx)?;
            ctx.run_ok(
                "systemctl",
                &["restart", "crowdsec-firewall-bouncer.service"],
            )?;
        }
        record.versions = versions(ctx);
        record.save(ctx)?;
        log_line(ctx, &format!("defence applied: {}", record.versions));
        Ok(evidence(ctx, &desired_allowlist(&set, now())))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        if !ctx.live() {
            return Ok(());
        }
        let (facts, set) = prerequisites(ctx)?;
        let t = tuning(facts.profile());

        // 1. packages, services, and they stay up
        for pkg in [ENGINE_PKG, BOUNCER_PKG] {
            if !pkg_installed(ctx, pkg) {
                return Err(StepError::Failed(anyhow!("{pkg} is not installed")));
            }
        }
        std::thread::sleep(Duration::from_secs(8));
        for unit in ["crowdsec.service", "crowdsec-firewall-bouncer.service"] {
            if !unit_active(ctx, unit) {
                let log = query_text(
                    ctx,
                    "journalctl",
                    &["-u", unit, "-n", "6", "--no-pager", "-o", "cat"],
                );
                return Err(StepError::Failed(anyhow!(
                    "{unit} is not running: {}",
                    log.trim().replace('\n', " | ")
                )));
            }
        }
        ctx.ui.line(
            Tag::Ok,
            "check: services",
            Some("crowdsec and the bouncer are running"),
        );

        // 2. the engine's configuration and the log sources it reads
        let test = ctx.query("crowdsec", &["-c", "/etc/crowdsec/config.yaml", "-t"])?;
        if !test.ok() {
            return Err(StepError::Failed(anyhow!(
                "crowdsec rejects its configuration: {}",
                test.stderr.trim()
            )));
        }
        ctx.ui
            .line(Tag::Ok, "check: configuration", Some("crowdsec -t passes"));

        // 3. no enrolment is needed: the central API answers
        let capi = ctx.query("cscli", &["capi", "status"])?;
        if !capi.ok() {
            ctx.ui.line(
                Tag::Warn,
                "check: community list",
                Some("the central API did not answer: shared lists arrive once it does"),
            );
        } else {
            ctx.ui.line(Tag::Ok, "check: community list", Some("central API reachable without an account; the first list arrives within about 2 hours"));
        }

        // 4. the collections of the server
        let have = parse_collections(&query_text(
            ctx,
            "cscli",
            &["collections", "list", "-o", "json"],
        ));
        let lacking: Vec<&str> = collections(facts.profile())
            .into_iter()
            .filter(|c| !have.contains(*c))
            .collect();
        if !lacking.is_empty() {
            return Err(StepError::Failed(anyhow!(
                "collections missing: {}",
                lacking.join(", ")
            )));
        }
        ctx.ui.line(
            Tag::Ok,
            "check: collections",
            Some(&collections(facts.profile()).join(", ")),
        );

        // 5. exceptions: every entry is allowlisted, and an allowlisted address cannot be banned
        let want = desired_allowlist(&set, now());
        let current = parse_allowlist_values(&query_text(
            ctx,
            "cscli",
            &["allowlists", "inspect", ALLOWLIST, "-o", "json"],
        ));
        let (add, remove) = allowlist_diff(&current, &want);
        if !add.is_empty() || !remove.is_empty() {
            return Err(StepError::Failed(anyhow!(
                "the allowlist differs from the exceptions (missing: {}, extra: {})",
                add.join(", "),
                remove.join(", ")
            )));
        }
        let probe = set
            .entries
            .iter()
            .find(|e| e.active(now()) && e.kind == "host")
            .map(|e| allowlist_value(&e.cidr))
            .or_else(|| {
                want.keys()
                    .find(|v| !v.contains('/') && !v.starts_with("127.") && v.as_str() != "::1")
                    .cloned()
            });
        if let Some(ip) = &probe {
            let check = query_text(ctx, "cscli", &["allowlists", "check", ip]);
            if !check.contains("is allowlisted") {
                return Err(StepError::Failed(anyhow!(
                    "`cscli allowlists check {ip}` does not report it as allowlisted: {}",
                    check.trim()
                )));
            }
            let try_ban = ctx.run(
                "cscli",
                &[
                    "decisions",
                    "add",
                    "--ip",
                    ip,
                    "--duration",
                    "1m",
                    "--reason",
                    "firstboot self-test",
                ],
            )?;
            if try_ban.ok() {
                ctx.run("cscli", &["decisions", "delete", "--ip", ip])?;
                return Err(StepError::Failed(anyhow!("the allowlisted address {ip} could be banned: the allowlist does not protect it")));
            }
            ctx.ui.line(
                Tag::Ok,
                "check: exceptions",
                Some(&format!(
                    "{} entries allowlisted; a ban on {ip} is refused",
                    want.len()
                )),
            );
        }

        // 6. the bouncer: nftables mode, its table hooks before FirstBoot's, and a real ban reaches the set
        let bouncer_cfg = ctx
            .read("/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml")?
            .unwrap_or_default();
        if !bouncer_cfg.lines().any(|l| l.trim() == "mode: nftables") {
            return Err(StepError::Failed(anyhow!(
                "the bouncer is not in nftables mode"
            )));
        }
        let tables = query_text(ctx, "nft", &["list", "tables"]);
        let chain = query_text(
            ctx,
            "nft",
            &["list", "chain", "ip", "crowdsec", "crowdsec-chain-input"],
        );
        if tables.contains("table ip crowdsec") && !hooks_before_filter(&chain) {
            return Err(StepError::Failed(anyhow!(
                "the bouncer's hook does not run before FirstBoot's firewall table"
            )));
        }
        match ban_test(ctx)? {
            BanTest::Works => ctx.ui.line(Tag::Ok, "check: ban test", Some(&format!("{TEST_IP} reached the nftables set within seconds and left it on delete; the bouncer hooks before the firewall"))),
            BanTest::NotLoaded(why) if ctx.sandbox => ctx.ui.line(
                Tag::Warn,
                "check: ban test",
                Some(&format!("not proven in this container: the bouncer did not load the decision into nftables ({why})")),
            ),
            BanTest::NotLoaded(why) => return Err(StepError::Failed(anyhow!("the bouncer does not enforce decisions: {why}"))),
        }

        // 7. memory: more than the profile's ceiling means the VPS is too small
        let used = measured_mb(ctx);
        if let Some(mb) = used {
            if mb > t.ceiling_mb {
                return refused(format!(
                    "CrowdSec and its bouncer use {mb} MB, more than the {} MB budget of the {} profile. FirstBoot does not replace CrowdSec with a weaker engine: use a VPS with 2 GB of memory or more, then run `firstboot setup` again",
                    t.ceiling_mb,
                    facts.profile().as_str()
                ));
            }
            ctx.ui.line(
                Tag::Ok,
                "check: memory",
                Some(&format!(
                    "{mb} MB for the engine and the bouncer (budget {} MB)",
                    t.ceiling_mb
                )),
            );
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let record = Record::load(ctx)?;
        ctx.run(
            "systemctl",
            &["disable", "--now", "crowdsec-firewall-bouncer.service"],
        )?;
        ctx.run("cscli", &["allowlists", "delete", ALLOWLIST])?;
        if record.installed_by_firstboot {
            ctx.run("systemctl", &["disable", "--now", "crowdsec.service"])?;
            ctx.run(
                "env",
                &[
                    "DEBIAN_FRONTEND=noninteractive",
                    "apt-get",
                    "remove",
                    "-y",
                    "-o",
                    "DPkg::Lock::Timeout=300",
                    ENGINE_PKG,
                    BOUNCER_PKG,
                ],
            )?;
        }
        for (path, _) in desired_files(&Facts::load(ctx)?, &tuning(Profile::Lite)) {
            ctx.restore_file(&path)?;
        }
        ctx.restore_file(KEY_FILE)?;
        ctx.run("systemctl", &["daemon-reload"])?;
        Ok(())
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct Record {
    installed_by_firstboot: bool,
    versions: String,
}

impl Record {
    fn load(ctx: &Ctx) -> anyhow::Result<Record> {
        match ctx.read(RECORD)? {
            Some(t) => Ok(serde_json::from_str(&t)?),
            None => Ok(Record::default()),
        }
    }
    fn save(&self, ctx: &Ctx) -> anyhow::Result<()> {
        ctx.write_file(RECORD, &(serde_json::to_string_pretty(self)? + "\n"), 0o600)?;
        Ok(())
    }
}

/// The files of the step (everything but the signing key, which is verified before it is written).
fn desired_files(_facts: &Facts, t: &Tuning) -> Vec<(String, String)> {
    vec![
        (REPO_FILE.to_string(), repo_list()),
        (PIN_FILE.to_string(), pin()),
        (CONFIG_LOCAL.to_string(), config_local(t)),
        (ACQUIS.to_string(), acquisition()),
        (ENGINE_DROPIN.to_string(), engine_dropin(t)),
        (BOUNCER_DROPIN.to_string(), bouncer_dropin(t)),
    ]
}

/// Facts, and the exception set: the step refuses to start when an address of the host is not covered.
fn prerequisites(ctx: &Ctx) -> Result<(Facts, Set), StepError> {
    let facts = Facts::load(ctx)?;
    if facts.profile.is_empty() {
        return refused("step 00 has not run: there is no profile yet");
    }
    let set = Set::load(ctx)?;
    if set.entries.is_empty() {
        return refused("step 07 has not run: no defence is installed before the exceptions exist");
    }
    let hosts: Vec<std::net::IpAddr> =
        super::util::parse_ip_addr(&query_text(ctx, "ip", &["-o", "addr", "show"]))
            .into_iter()
            .map(|a| a.addr)
            .filter(super::util::is_usable_addr)
            .collect();
    let bad = exceptions::uncovered(&hosts, &set, now());
    if !bad.is_empty() {
        let list: Vec<String> = bad.iter().map(|a| a.to_string()).collect();
        return refused(format!("these addresses of this server are not in the exceptions: {}. A ban on one of them could cut the server off from itself, so no defence is installed", list.join(", ")));
    }
    Ok((facts, set))
}

fn memory_gate(ctx: &Ctx, t: &Tuning, profile: Profile) -> Result<(), StepError> {
    if pkg_installed(ctx, ENGINE_PKG) {
        return Ok(());
    }
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let free_mb = parse_meminfo_kb(&meminfo, "MemAvailable:").unwrap_or(u64::MAX / 2048) / 1024;
    if ctx.live() && free_mb < t.min_available_mb {
        return refused(format!(
            "not enough free memory for CrowdSec: {free_mb} MB available, about {} MB needed on the {} profile. FirstBoot does not switch to a weaker engine: use a VPS with 2 GB of memory or more",
            t.min_available_mb,
            profile.as_str()
        ));
    }
    Ok(())
}

/// Adds the vendor's signing key (after checking its fingerprint), the repository and the pin. True when a file changed.
fn ensure_repository(ctx: &mut Ctx) -> Result<bool, StepError> {
    let mut changed = false;
    let installed_ok = ctx
        .read(KEY_FILE)?
        .map(|t| fingerprint_of(ctx, &t, KEY_STAGE).as_deref() == Some(KEY_FPR))
        .unwrap_or(false);
    if !installed_ok {
        let out = ctx.query(
            "curl",
            &[
                "-fsSL",
                "--max-time",
                "30",
                "--max-filesize",
                "100000",
                KEY_URL,
            ],
        )?;
        if !out.ok()
            || !out
                .stdout
                .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
        {
            return Err(StepError::Failed(anyhow!(
                "could not download the CrowdSec signing key from {KEY_URL}: {}",
                out.stderr.trim()
            )));
        }
        let fpr = fingerprint_of(ctx, &out.stdout, KEY_STAGE);
        if fpr.as_deref() != Some(KEY_FPR) {
            return refused(format!(
                "the CrowdSec repository key has fingerprint {} instead of the expected {KEY_FPR}: nothing was installed",
                fpr.unwrap_or_else(|| "(unreadable)".into())
            ));
        }
        super::util::ensure_dir(ctx, "/etc/apt/keyrings", 0o755)?;
        ctx.write_file(KEY_FILE, &out.stdout, 0o644)?;
        changed = true;
    }
    changed |= ctx.write_file(REPO_FILE, &repo_list(), 0o644)?;
    changed |= ctx.write_file(PIN_FILE, &pin(), 0o644)?;
    Ok(changed)
}

/// The primary key fingerprint of an armored key, read by gpg from a staging file (gpg reads files, not strings).
fn fingerprint_of(ctx: &Ctx, armored: &str, stage: &str) -> Option<String> {
    let path = ctx.path(stage);
    std::fs::create_dir_all(path.parent()?).ok()?;
    std::fs::write(&path, armored).ok()?;
    let out = ctx
        .query(
            "gpg",
            &[
                "--batch",
                "--show-keys",
                "--with-colons",
                &path.to_string_lossy(),
            ],
        )
        .ok()?;
    let _ = std::fs::remove_file(&path);
    key_fingerprint(&out.stdout)
}

fn query_text(ctx: &Ctx, prog: &str, args: &[&str]) -> String {
    ctx.query(prog, args).map(|o| o.stdout).unwrap_or_default()
}

fn wait_for_lapi(ctx: &Ctx) -> Result<(), StepError> {
    if !ctx.live() {
        return Ok(());
    }
    let up = wait_until(90, || {
        ctx.query("cscli", &["lapi", "status"])
            .map(|o| o.ok())
            .unwrap_or(false)
    });
    if up {
        Ok(())
    } else {
        Err(StepError::Failed(anyhow!(
            "the CrowdSec local API did not come up within 90 seconds"
        )))
    }
}

/// Registers the bouncer when the package could not (the key is written to a `0600` file, never printed or logged).
fn ensure_bouncer_key(ctx: &mut Ctx) -> Result<(), StepError> {
    let cfg = ctx.read(BOUNCER_CFG)?.unwrap_or_default();
    if !bouncer_has_placeholder(&cfg) {
        return Ok(());
    }
    ctx.run("cscli", &["bouncers", "delete", BOUNCER_NAME])?;
    let out = ctx.run_ok("cscli", &["bouncers", "add", BOUNCER_NAME, "-o", "raw"])?;
    let key = out.stdout.trim();
    if ctx.live() && !valid_api_key(key) {
        return Err(StepError::Failed(anyhow!(
            "`cscli bouncers add` did not return an API key"
        )));
    }
    ctx.write_file(BOUNCER_CFG, &with_api_key(&cfg, key), 0o600)?;
    ctx.ui
        .line(Tag::Ok, "bouncer registered with the local API", None);
    Ok(())
}

/// Makes the allowlist equal to the exceptions. Returns (added, removed).
fn sync_allowlist(ctx: &mut Ctx, set: &Set) -> Result<(usize, usize), StepError> {
    let lists = query_text(ctx, "cscli", &["allowlists", "list", "-o", "json"]);
    if !lists.contains(&format!("\"name\": \"{ALLOWLIST}\"")) {
        ctx.run_ok(
            "cscli",
            &[
                "allowlists",
                "create",
                ALLOWLIST,
                "-d",
                "FirstBoot exceptions (managed: edit them with `firstboot trust`)",
            ],
        )?;
    }
    let want = desired_allowlist(set, now());
    let have = parse_allowlist_values(&query_text(
        ctx,
        "cscli",
        &["allowlists", "inspect", ALLOWLIST, "-o", "json"],
    ));
    let (add, remove) = allowlist_diff(&have, &want);
    if !remove.is_empty() {
        let mut args = vec!["allowlists", "remove", ALLOWLIST];
        args.extend(remove.iter().map(String::as_str));
        ctx.run_ok("cscli", &args)?;
    }
    for value in &add {
        let (desc, expiry) = &want[value];
        let exp = expiry.map(|s| format!("{s}s"));
        let mut args = vec![
            "allowlists",
            "add",
            ALLOWLIST,
            value.as_str(),
            "-d",
            desc.as_str(),
        ];
        if let Some(e) = &exp {
            args.extend(["-e", e.as_str()]);
        }
        ctx.run_ok("cscli", &args)?;
    }
    Ok((add.len(), remove.len()))
}

enum BanTest {
    Works,
    NotLoaded(String),
}

/// A real decision for a documentation address: it must appear in the bouncer's nftables set, and leave on delete.
fn ban_test(ctx: &mut Ctx) -> Result<BanTest, StepError> {
    ctx.run_ok(
        "cscli",
        &[
            "decisions",
            "add",
            "--ip",
            TEST_IP,
            "--duration",
            "5m",
            "--reason",
            "firstboot self-test",
        ],
    )?;
    let seen = wait_until(45, || {
        set_has_ip(
            &query_text(ctx, "nft", &["list", "table", "ip", "crowdsec"]),
            TEST_IP,
        )
    });
    ctx.run("cscli", &["decisions", "delete", "--ip", TEST_IP])?;
    if !seen {
        let log = query_text(
            ctx,
            "journalctl",
            &[
                "-u",
                "crowdsec-firewall-bouncer",
                "-n",
                "5",
                "--no-pager",
                "-o",
                "cat",
            ],
        );
        return Ok(BanTest::NotLoaded(log.trim().replace('\n', " | ")));
    }
    let gone = wait_until(45, || {
        !set_has_ip(
            &query_text(ctx, "nft", &["list", "table", "ip", "crowdsec"]),
            TEST_IP,
        )
    });
    if !gone {
        return Err(StepError::Failed(anyhow!(
            "{TEST_IP} stayed in the nftables set after `cscli decisions delete`"
        )));
    }
    Ok(BanTest::Works)
}

fn pid_of(ctx: &Ctx, unit: &str) -> Option<u32> {
    query_text(
        ctx,
        "systemctl",
        &["show", "-p", "MainPID", "--value", unit],
    )
    .trim()
    .parse()
    .ok()
    .filter(|p| *p > 0)
}

/// PSS of the engine and the bouncer together, in MB.
fn measured_mb(ctx: &Ctx) -> Option<u64> {
    let mut total = 0;
    for unit in ["crowdsec.service", "crowdsec-firewall-bouncer.service"] {
        let pid = pid_of(ctx, unit)?;
        total += pss_kb(&std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).ok()?)?;
    }
    Some(total / 1024)
}

fn versions(ctx: &Ctx) -> String {
    let v = |p: &str| query_text(ctx, "dpkg-query", &["-W", "-f=${Version}", p]);
    format!("crowdsec {}, bouncer {}", v(ENGINE_PKG), v(BOUNCER_PKG))
}

fn evidence(ctx: &Ctx, allow: &BTreeMap<String, (String, Option<u64>)>) -> String {
    format!(
        "{}, nftables bouncer, {} exceptions allowlisted",
        versions(ctx),
        allow.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lite_is_the_tightest_and_the_engine_never_changes() {
        let (l, s, f) = (
            tuning(Profile::Lite),
            tuning(Profile::Standard),
            tuning(Profile::Full),
        );
        assert!(
            l.engine_gomemlimit_mib < s.engine_gomemlimit_mib
                && s.engine_gomemlimit_mib < f.engine_gomemlimit_mib
        );
        assert!(
            l.engine_memory_max_mb > l.engine_memory_high_mb,
            "MemoryMax is above MemoryHigh"
        );
        assert!(
            l.engine_memory_max_mb >= 256,
            "CrowdSec 1.8 is killed at start with a lower MemoryMax"
        );
        assert!(collections(Profile::Lite).len() < collections(Profile::Standard).len());
        for p in [Profile::Lite, Profile::Standard, Profile::Full] {
            let c = collections(p);
            for need in [
                "crowdsecurity/linux",
                "crowdsecurity/sshd",
                "crowdsecurity/nginx",
                "crowdsecurity/base-http-scenarios",
            ] {
                assert!(c.contains(&need), "{need}");
            }
            assert!(
                !c.iter().any(|x| x.contains("appsec") || x.contains("waf")),
                "no AppSec or WAF component"
            );
        }
    }

    #[test]
    fn config_has_the_keys_of_plan_4_3_6() {
        let c = config_local(&tuning(Profile::Lite));
        for want in [
            "parser_routines: 1",
            "buckets_routines: 1",
            "output_routines: 1",
            "use_wal: true",
            "max_age: 3d",
            "prometheus:\n  enabled: false",
        ] {
            assert!(c.contains(want), "{want}");
        }
        assert!(engine_dropin(&tuning(Profile::Lite)).contains("GOMEMLIMIT=64MiB"));
        assert!(engine_dropin(&tuning(Profile::Lite)).contains("MemoryHigh=192M"));
        assert!(bouncer_dropin(&tuning(Profile::Lite)).contains("MemoryMax=64M"));
    }

    #[test]
    fn acquisition_reads_sudo_and_both_nginx_logs() {
        let a = acquisition();
        assert!(a.contains("SYSLOG_IDENTIFIER=sudo"));
        assert!(a.contains("/var/log/nginx/access.log") && a.contains("/var/log/nginx/error.log"));
        assert!(a.contains("type: nginx"));
    }

    #[test]
    fn repository_is_signed_by_the_pinned_key() {
        assert!(repo_list().contains("signed-by=/etc/apt/keyrings/crowdsec.asc"));
        assert!(repo_list().starts_with("deb [signed-by="));
        assert!(pin().contains("Pin-Priority: 1001"));
        assert!(pin().contains("crowdsec-firewall-bouncer-nftables"));
        assert!(
            !pin().contains("iptables"),
            "the nftables flavour, not the iptables one"
        );
        let colons = "pub:-:4096:1:376ED5326E93CD0C:1623225161:::-:::escaESCA::::::23::0:\nfpr:::::::::6A89E3C2303A901A889971D3376ED5326E93CD0C:\nuid:-::::::::x:::::::::0:\nsub:-:4096:1:9EB2753BF09DFB77:::::::e::::::23:\nfpr:::::::::C358C5638A13ACC3A665A9419EB2753BF09DFB77:\n";
        assert_eq!(key_fingerprint(colons).as_deref(), Some(KEY_FPR));
        assert_eq!(key_fingerprint("nothing"), None);
    }

    #[test]
    fn allowlist_is_made_equal_to_the_exceptions() {
        let mut set = exceptions::compute(
            &exceptions::Inputs {
                hosts: vec!["203.0.113.5".parse().unwrap()],
                user: Some("198.51.100.7".into()),
                vpn: "10.44.0.0/24".into(),
                trusted: vec![],
                user_expiry: "30d".into(),
            },
            Set::default(),
            1_000,
        )
        .unwrap();
        let want = desired_allowlist(&set, 1_000);
        assert!(
            want.contains_key("203.0.113.5"),
            "a /32 is written as the bare address"
        );
        assert!(want.contains_key("10.44.0.0/24"));
        assert_eq!(want["198.51.100.7"].1, Some(30 * 86_400));
        assert_eq!(want["10.44.0.0/24"].1, None);
        let have: BTreeSet<String> = ["203.0.113.5".to_string(), "9.9.9.9".to_string()].into();
        let (add, remove) = allowlist_diff(&have, &want);
        assert_eq!(remove, vec!["9.9.9.9"]);
        assert!(
            add.contains(&"10.44.0.0/24".to_string()) && !add.contains(&"203.0.113.5".to_string())
        );
        set.entries.iter_mut().for_each(|e| e.enabled = false);
        assert!(
            desired_allowlist(&set, 1_000).is_empty(),
            "a switched-off exception is not allowlisted"
        );
    }

    #[test]
    fn cscli_output_is_parsed() {
        let inspect = r#"{"name":"firstboot","items":[{"value":"203.0.113.5","expiration":"0001-01-01T00:00:00.000Z"},{"value":"10.44.0.0/24"}]}"#;
        assert_eq!(
            parse_allowlist_values(inspect),
            BTreeSet::from(["203.0.113.5".to_string(), "10.44.0.0/24".to_string()])
        );
        assert!(parse_allowlist_values("Error: nope").is_empty());
        let cols = r#"{"collections":[{"name":"crowdsecurity/linux","status":"enabled"},{"name":"crowdsecurity/x","status":"enabled,tainted"},{"name":"crowdsecurity/y","status":"disabled"}]}"#;
        assert_eq!(
            parse_collections(cols),
            BTreeSet::from([
                "crowdsecurity/linux".to_string(),
                "crowdsecurity/x".to_string()
            ])
        );
    }

    #[test]
    fn a_bouncer_without_a_key_is_detected_and_filled() {
        let cfg = "mode: nftables\napi_url: http://127.0.0.1:8080/\napi_key: <API_KEY>\nupdate_frequency: 10s\n";
        assert!(bouncer_has_placeholder(cfg));
        let fixed = with_api_key(cfg, "abcDEF0123456789abcdef0123456789");
        assert!(!bouncer_has_placeholder(&fixed));
        assert!(
            fixed.contains("api_key: abcDEF0123456789abcdef0123456789\nupdate_frequency: 10s\n")
        );
        assert!(valid_api_key("abcDEF0123456789abcdef0123456789"));
        assert!(!valid_api_key("Error: nope\nbad"));
        assert!(!valid_api_key("short"));
    }

    #[test]
    fn nft_and_memory_readers() {
        let chain = "table ip crowdsec {\n\tchain crowdsec-chain-input {\n\t\ttype filter hook input priority filter - 10; policy accept;\n\t}\n}\n";
        assert!(hooks_before_filter(chain));
        assert!(!hooks_before_filter(
            "type filter hook input priority filter; policy drop;"
        ));
        let set =
            "elements = { 192.0.2.1 timeout 4m52s expires 4m47s336ms, 192.0.2.10 timeout 1m }";
        assert!(set_has_ip(set, "192.0.2.1"));
        assert!(!set_has_ip("elements = { 192.0.2.10 }", "192.0.2.1"));
        assert_eq!(
            pss_kb("Rss:  100 kB\nPss:             159492 kB\n"),
            Some(159_492)
        );
        assert_eq!(
            parse_meminfo_kb("MemAvailable:    1234 kB\n", "MemAvailable:"),
            Some(1234)
        );
    }

    #[test]
    fn no_defence_without_exceptions_or_with_an_uncovered_host_address() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        Facts {
            profile: "lite".into(),
            ..Facts::default()
        }
        .save(&ctx)
        .unwrap();
        assert!(
            matches!(Defence.check(&mut Ctx::new(dir.path(), firstboot_core::Ui::plain())), Err(StepError::Refused(m)) if m.contains("step 07"))
        );
    }
}
