//! `firstboot check`: the security check of plan section 13. Read-only; `--fix <id>` applies the safe fixes.

use std::collections::HashMap;

use clap::Args;
use firstboot_core::Tag;
use serde_json::json;

use super::{common, ports};
use crate::cx::Cx;
use crate::sys::ss::Reach;
use crate::sys::Cmd;

#[derive(Args, Debug)]
#[command(
    about = "Security check, with fixes",
    long_about = "Runs read-only checks of the server (SSH, firewall, open ports, defence, updates, backups, containers, secrets)\nand gives a score from 0 to 100. Each finding has an id, says in one sentence why it matters, and names the fix\nwhen a safe one exists. Nothing changes unless you pass --fix.",
    after_long_help = "Examples:\n  firstboot check                              the report and the score\n  firstboot check --fix unattended-upgrades    apply one safe fix\n  firstboot check --json                       for scripts and the panel\n\nExit code: 0 when every check passes, 1 when something needs attention."
)]
pub struct Opts {
    /// Apply the safe fix of this finding (the id is shown in the report)
    #[arg(long, value_name = "ID")]
    fix: Option<String>,
}

impl Opts {
    pub fn report() -> Opts {
        Opts { fix: None }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    Skip,
}

#[derive(Clone, Debug)]
pub struct Item {
    pub id: &'static str,
    pub title: &'static str,
    pub weight: u32,
    pub why: &'static str,
    pub status: Status,
    pub evidence: String,
    pub fixable: bool,
}

struct Def {
    id: &'static str,
    title: &'static str,
    weight: u32,
    why: &'static str,
    fixable: bool,
}

const DEFS: &[Def] = &[
    Def { id: "ssh-root-login", title: "SSH does not accept a root password", weight: 10, why: "A root password can be guessed from anywhere; keys cannot.", fixable: true },
    Def { id: "ssh-password-login", title: "SSH accepts keys only", weight: 15, why: "Password logins are what attackers try first; keys are not guessable.", fixable: true },
    Def { id: "firewall-active", title: "A firewall drops what is not allowed", weight: 15, why: "Without a default-drop rule every service that starts is open to the internet.", fixable: false },
    Def { id: "ports-expected", title: "Only expected ports are open", weight: 10, why: "Every open port is something an attacker can talk to.", fixable: false },
    Def { id: "containers-published", title: "No container publishes a port to the internet by accident", weight: 10, why: "Published container ports skip the host firewall.", fixable: false },
    Def { id: "dns-resolver-exposure", title: "No DNS resolver answers the internet", weight: 8, why: "An open resolver is used in amplification attacks and leaks what your devices look up.", fixable: false },
    Def { id: "defence-engine", title: "CrowdSec and its firewall bouncer run", weight: 15, why: "It bans attackers, using the shared lists of other servers.", fixable: true },
    Def { id: "vpn-up", title: "The WireGuard VPN is up", weight: 5, why: "The VPN is the private way to the panel and, later, to SSH.", fixable: false },
    Def { id: "unattended-upgrades", title: "Security updates install by themselves", weight: 10, why: "Most break-ins use a bug that was fixed weeks before.", fixable: true },
    Def { id: "updates-pending", title: "No security update is waiting", weight: 5, why: "A fix that is not installed does not protect.", fixable: false },
    Def { id: "reboot-pending", title: "No reboot is waiting", weight: 3, why: "A kernel update only protects after a reboot.", fixable: false },
    Def { id: "time-sync", title: "The clock is synchronised", weight: 4, why: "Certificates, logs and one-time codes depend on the right time.", fixable: true },
    Def { id: "disk-space", title: "The disk is not nearly full", weight: 4, why: "A full disk stops logs, databases and updates.", fixable: false },
    Def { id: "memory-budget", title: "There is memory left", weight: 6, why: "A machine out of memory kills its own services.", fixable: false },
    Def { id: "kernel-hardening", title: "Basic kernel network hardening is on", weight: 3, why: "SYN cookies and address-space randomisation block common attacks.", fixable: false },
    Def { id: "backup-recent", title: "A backup ran in the last 2 days", weight: 10, why: "Without a recent backup, a failed disk or a break-in costs everything.", fixable: false },
    Def { id: "backup-tested", title: "A restore was tested in the last 35 days", weight: 5, why: "A backup nobody restored is a hope.", fixable: false },
    Def { id: "containers-safe", title: "No container is privileged or holds the engine socket", weight: 8, why: "Such a container is root on this server.", fixable: false },
    Def { id: "containers-limits", title: "Every container has a memory limit", weight: 4, why: "One runaway container can take the machine down.", fixable: false },
    Def { id: "images-pinned", title: "App images are pinned by digest", weight: 3, why: "A tag can change under you; a digest cannot.", fixable: false },
    Def { id: "state-permissions", title: "FirstBoot's own files are private", weight: 5, why: "State and keys must not be readable by other users.", fixable: true },
    Def { id: "mcp-tokens", title: "AI assistant tokens expire and are small", weight: 5, why: "A token without an expiry is a key you can forget.", fixable: false },
    Def { id: "certificates", title: "Certificates are valid for two more weeks", weight: 6, why: "An expired certificate takes your sites down and trains users to click through warnings.", fixable: false },
];

fn def(id: &str) -> Option<&'static Def> {
    DEFS.iter().find(|d| d.id == id)
}

fn item(id: &'static str, status: Status, evidence: impl Into<String>) -> Item {
    let d = def(id).expect("known check id");
    Item {
        id,
        title: d.title,
        weight: d.weight,
        why: d.why,
        status,
        evidence: evidence.into(),
        fixable: d.fixable,
    }
}

pub fn score(items: &[Item]) -> u32 {
    let total: u32 = items
        .iter()
        .filter(|i| i.status != Status::Skip)
        .map(|i| i.weight)
        .sum();
    if total == 0 {
        return 0;
    }
    let got: u32 = items
        .iter()
        .filter(|i| i.status == Status::Pass)
        .map(|i| i.weight)
        .sum();
    (got * 100 + total / 2) / total
}

/// Effective SSH settings: `sshd -T`, else the files (first match wins, as in sshd).
pub fn ssh_settings(cx: &Cx) -> HashMap<String, String> {
    if let Some(o) = cx.query(Cmd::new("sshd").arg("-T")) {
        if o.ok() && !o.stdout.is_empty() {
            return o
                .stdout
                .lines()
                .filter_map(|l| l.split_once(' '))
                .map(|(k, v)| (k.to_lowercase(), v.trim().to_lowercase()))
                .collect();
        }
    }
    let mut files: Vec<String> = std::fs::read_dir(cx.path("/etc/ssh/sshd_config.d"))
        .map(|d| {
            d.flatten()
                .filter_map(|e| {
                    e.file_name()
                        .to_str()
                        .filter(|n| n.ends_with(".conf"))
                        .map(String::from)
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    let mut text = String::new();
    for f in files {
        text.push_str(
            &cx.ctx
                .read(&format!("/etc/ssh/sshd_config.d/{f}"))
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
        text.push('\n');
    }
    text.push_str(
        &cx.ctx
            .read("/etc/ssh/sshd_config")
            .ok()
            .flatten()
            .unwrap_or_default(),
    );
    parse_sshd_files(&text)
}

pub fn parse_sshd_files(text: &str) -> HashMap<String, String> {
    let mut m: HashMap<String, String> = HashMap::new();
    m.insert("permitrootlogin".into(), "prohibit-password".into());
    m.insert("passwordauthentication".into(), "yes".into());
    let mut seen = std::collections::HashSet::new();
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut it = l.splitn(2, char::is_whitespace);
        let (k, v) = (
            it.next().unwrap_or("").to_lowercase(),
            it.next().unwrap_or("").trim().to_lowercase(),
        );
        if seen.insert(k.clone()) {
            m.insert(k, v);
        }
    }
    m
}

pub fn run_checks(cx: &mut Cx) -> Vec<Item> {
    let mut items = Vec::new();
    let ssh = ssh_settings(cx);
    let root = ssh
        .get("permitrootlogin")
        .map(String::as_str)
        .unwrap_or("prohibit-password");
    items.push(
        if matches!(
            root,
            "no" | "prohibit-password" | "without-password" | "forced-commands-only"
        ) {
            item(
                "ssh-root-login",
                Status::Pass,
                format!("PermitRootLogin {root}"),
            )
        } else {
            item(
                "ssh-root-login",
                Status::Fail,
                format!("PermitRootLogin {root}"),
            )
        },
    );
    let pw = ssh
        .get("passwordauthentication")
        .map(String::as_str)
        .unwrap_or("yes");
    items.push(if pw == "no" {
        item(
            "ssh-password-login",
            Status::Pass,
            "PasswordAuthentication no",
        )
    } else {
        item(
            "ssh-password-login",
            Status::Fail,
            format!("PasswordAuthentication {pw}"),
        )
    });

    let rules = common::nft_ruleset(cx);
    items.push(match &rules {
        Ok(rs) => {
            let dropping =
                rs.chains.iter().any(|c| {
                    c.hook.as_deref() == Some("input") && c.policy.as_deref() == Some("drop")
                }) || rs.chains.iter().any(|c| {
                    c.hook.as_deref() == Some("input")
                        && c.rules
                            .last()
                            .is_some_and(|r| r.iter().any(|e| e.get("drop").is_some()))
                });
            if dropping {
                item(
                    "firewall-active",
                    Status::Pass,
                    "an input chain drops by default",
                )
            } else {
                item(
                    "firewall-active",
                    Status::Fail,
                    "no input chain drops by default",
                )
            }
        }
        Err(e) => item("firewall-active", Status::Fail, e.clone()),
    });

    match ports::collect(cx) {
        Ok((entries, _)) => {
            let bad: Vec<String> = entries
                .iter()
                .filter(|e| e.exposed() && !e.expected && e.container.is_none())
                .map(|e| format!("{}/{}", e.proto, e.port))
                .collect();
            items.push(if bad.is_empty() {
                item(
                    "ports-expected",
                    Status::Pass,
                    "every open port is explained",
                )
            } else {
                item(
                    "ports-expected",
                    Status::Fail,
                    format!("unexpected: {}", bad.join(", ")),
                )
            });
            let docker: Vec<String> = entries
                .iter()
                .filter(|e| e.exposed() && !e.expected && e.container.is_some())
                .map(|e| {
                    format!(
                        "{} ({}/{})",
                        e.container.clone().unwrap_or_default(),
                        e.proto,
                        e.port
                    )
                })
                .collect();
            items.push(if docker.is_empty() {
                item("containers-published", Status::Pass, "none")
            } else {
                item("containers-published", Status::Fail, docker.join(", "))
            });
            let dns: Vec<String> = entries
                .iter()
                .filter(|e| e.port == 53 && e.reach == Reach::Any && e.exposed())
                .map(|e| format!("{}/53 on {}", e.proto, e.addr))
                .collect();
            items.push(if dns.is_empty() {
                item(
                    "dns-resolver-exposure",
                    Status::Pass,
                    "no resolver is exposed",
                )
            } else {
                item("dns-resolver-exposure", Status::Fail, dns.join(", "))
            });
        }
        Err(e) => {
            for id in [
                "ports-expected",
                "containers-published",
                "dns-resolver-exposure",
            ] {
                items.push(item(id, Status::Skip, e.clone()));
            }
        }
    }

    let crowdsec = common::unit_state(cx, "crowdsec");
    let bouncer = common::unit_state(cx, "crowdsec-firewall-bouncer");
    items.push(match (&crowdsec, &bouncer) {
        (common::UnitState::Active, common::UnitState::Active) => item(
            "defence-engine",
            Status::Pass,
            "crowdsec and its bouncer are active",
        ),
        (common::UnitState::NotInstalled, _) => {
            item("defence-engine", Status::Fail, "CrowdSec is not installed")
        }
        (common::UnitState::NoSystemd, _) => {
            item("defence-engine", Status::Skip, "systemd is not available")
        }
        (c, b) => item(
            "defence-engine",
            Status::Fail,
            format!("crowdsec {}, bouncer {}", state_word(c), state_word(b)),
        ),
    });
    let wg = cx.query(Cmd::new("wg").args(["show", common::WG_IFACE, "public-key"]));
    items.push(match wg {
        None => item("vpn-up", Status::Fail, "WireGuard tools are not installed"),
        Some(o) if o.ok() => item("vpn-up", Status::Pass, "wg0 is up"),
        Some(_) => item("vpn-up", Status::Fail, "wg0 is not up"),
    });

    let uu_installed = cx
        .query(Cmd::new("dpkg-query").args(["-W", "-f=${Status}", "unattended-upgrades"]))
        .is_some_and(|o| o.ok() && o.stdout.contains("install ok installed"));
    let uu_on = cx
        .ctx
        .read("/etc/apt/apt.conf.d/20auto-upgrades")
        .ok()
        .flatten()
        .is_some_and(|t| {
            t.lines()
                .any(|l| l.contains("Unattended-Upgrade") && l.contains("\"1\""))
        });
    items.push(match (uu_installed, uu_on) {
        (true, true) => item(
            "unattended-upgrades",
            Status::Pass,
            "installed and switched on",
        ),
        (false, _) => item(
            "unattended-upgrades",
            Status::Fail,
            "unattended-upgrades is not installed",
        ),
        (true, false) => item(
            "unattended-upgrades",
            Status::Fail,
            "installed but not switched on",
        ),
    });
    items.push(
        match cx.query(Cmd::new("apt-get").args(["-s", "-o", "Debug::NoLocking=1", "upgrade"])) {
            Some(o) if o.ok() => {
                let sec = o
                    .stdout
                    .lines()
                    .filter(|l| l.starts_with("Inst ") && l.contains("-security"))
                    .count();
                if sec == 0 {
                    item(
                        "updates-pending",
                        Status::Pass,
                        "no security update waiting",
                    )
                } else {
                    item(
                        "updates-pending",
                        Status::Fail,
                        format!("{sec} security updates waiting"),
                    )
                }
            }
            _ => item("updates-pending", Status::Skip, "apt is not available"),
        },
    );
    items.push(
        if cx.exists("/var/run/reboot-required") || cx.exists("/run/reboot-required") {
            item("reboot-pending", Status::Fail, "a reboot is required")
        } else {
            item("reboot-pending", Status::Pass, "none")
        },
    );
    items.push(if cx.ctx.sandbox {
        item("time-sync", Status::Skip, "in sandbox")
    } else {
        match cx.query(Cmd::new("timedatectl").args(["show", "-p", "NTPSynchronized", "--value"])) {
            Some(o) if o.stdout.trim() == "yes" => item("time-sync", Status::Pass, "synchronised"),
            Some(o) if o.ok() => item("time-sync", Status::Fail, "not synchronised"),
            _ => item("time-sync", Status::Skip, "timedatectl is not available"),
        }
    });
    items.push(match cx.query(Cmd::new("df").args(["-Pk", "/"])) {
        Some(o) if o.ok() => {
            let pct = o
                .stdout
                .lines()
                .nth(1)
                .and_then(|l| l.split_whitespace().nth(4))
                .and_then(|p| p.trim_end_matches('%').parse::<u32>().ok());
            match pct {
                Some(p) if p < 90 => item("disk-space", Status::Pass, format!("{p}% used")),
                Some(p) => item("disk-space", Status::Fail, format!("{p}% used")),
                None => item("disk-space", Status::Skip, "cannot read df"),
            }
        }
        _ => item("disk-space", Status::Skip, "df is not available"),
    });
    items.push(match meminfo(cx) {
        Some((total, avail)) if avail * 100 / total.max(1) >= 10 || avail >= 150 * 1024 => item(
            "memory-budget",
            Status::Pass,
            format!("{} MiB available of {} MiB", avail / 1024, total / 1024),
        ),
        Some((total, avail)) => item(
            "memory-budget",
            Status::Fail,
            format!(
                "only {} MiB available of {} MiB",
                avail / 1024,
                total / 1024
            ),
        ),
        None => item("memory-budget", Status::Skip, "cannot read /proc/meminfo"),
    });
    let read = |p: &str| cx.ctx.read(p).ok().flatten().map(|t| t.trim().to_string());
    items.push(
        match (
            read("/proc/sys/net/ipv4/tcp_syncookies"),
            read("/proc/sys/kernel/randomize_va_space"),
        ) {
            (Some(a), Some(b)) if a == "1" && b == "2" => {
                item("kernel-hardening", Status::Pass, "syncookies on, ASLR full")
            }
            (Some(a), Some(b)) => item(
                "kernel-hardening",
                Status::Fail,
                format!("tcp_syncookies={a}, randomize_va_space={b}"),
            ),
            _ => item("kernel-hardening", Status::Skip, "cannot read /proc/sys"),
        },
    );

    let b = super::backup::load_status(cx);
    let now = cx.now;
    items.push(match b.last_success() {
        Some(t) if now.saturating_sub(t) < 2 * 86_400 => {
            item("backup-recent", Status::Pass, crate::util::ago(now, t))
        }
        Some(t) => item(
            "backup-recent",
            Status::Fail,
            format!("the last backup was {}", crate::util::ago(now, t)),
        ),
        None => item("backup-recent", Status::Fail, "no backup has run"),
    });
    items.push(match b.last_test() {
        Some(t) if now.saturating_sub(t) < 35 * 86_400 => {
            item("backup-tested", Status::Pass, crate::util::ago(now, t))
        }
        Some(t) => item(
            "backup-tested",
            Status::Fail,
            format!("the last restore test was {}", crate::util::ago(now, t)),
        ),
        None => item("backup-tested", Status::Fail, "no restore was ever tested"),
    });

    items.extend(container_checks(cx));
    items.push(state_permissions(cx));
    items.push(mcp_tokens(cx));
    items.push(certificates(cx));
    items
}

fn state_word(s: &common::UnitState) -> String {
    match s {
        common::UnitState::Active => "active".into(),
        common::UnitState::Inactive(a) => a.clone(),
        common::UnitState::NotInstalled => "not installed".into(),
        common::UnitState::NoSystemd => "unknown".into(),
    }
}

fn meminfo(cx: &Cx) -> Option<(u64, u64)> {
    let t = cx.ctx.read("/proc/meminfo").ok().flatten()?;
    let get = |k: &str| {
        t.lines()
            .find(|l| l.starts_with(k))?
            .split_whitespace()
            .nth(1)?
            .parse::<u64>()
            .ok()
    };
    Some((get("MemTotal:")?, get("MemAvailable:")?))
}

fn container_checks(cx: &mut Cx) -> Vec<Item> {
    let Some(rt) = crate::sys::docker::detect(cx) else {
        return ["containers-safe", "containers-limits"]
            .iter()
            .map(|id| item(id, Status::Skip, "no container engine"))
            .chain(std::iter::once(images_pinned(cx)))
            .collect();
    };
    let ids = cx
        .query(rt.cmd().args(["ps", "-q"]))
        .filter(|o| o.ok())
        .map(|o| {
            o.stdout
                .split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>()
        });
    let mut out = Vec::new();
    match ids {
        None => {
            out.push(item(
                "containers-safe",
                Status::Skip,
                "the engine does not answer",
            ));
            out.push(item(
                "containers-limits",
                Status::Skip,
                "the engine does not answer",
            ));
        }
        Some(ids) if ids.is_empty() => {
            out.push(item(
                "containers-safe",
                Status::Pass,
                "no container is running",
            ));
            out.push(item(
                "containers-limits",
                Status::Pass,
                "no container is running",
            ));
        }
        Some(ids) => {
            let o = cx
                .query(rt.cmd().arg("inspect").args(&ids))
                .filter(|o| o.ok());
            let all = o
                .map(|o| crate::sys::docker::parse_inspect_all(&o.stdout))
                .unwrap_or_default();
            let risky: Vec<String> = all
                .iter()
                .filter(|(_, i)| i.privileged || i.host_network || i.socket_mount || i.root_mount)
                .map(|(n, _)| n.clone())
                .collect();
            out.push(if risky.is_empty() {
                item(
                    "containers-safe",
                    Status::Pass,
                    format!("{} containers checked", all.len()),
                )
            } else {
                item("containers-safe", Status::Fail, risky.join(", "))
            });
            let nolimit: Vec<String> = all
                .iter()
                .filter(|(_, i)| i.memory_limit == 0)
                .map(|(n, _)| n.clone())
                .collect();
            out.push(if nolimit.is_empty() {
                item("containers-limits", Status::Pass, "all limited")
            } else {
                item(
                    "containers-limits",
                    Status::Fail,
                    format!("no limit: {}", nolimit.join(", ")),
                )
            });
        }
    }
    out.push(images_pinned(cx));
    out
}

fn images_pinned(cx: &Cx) -> Item {
    let mut loose = Vec::new();
    for app in common::app_names(cx) {
        if let Ok(Some(doc)) = common::load_stack(cx, &app) {
            for (svc, img) in crate::stack::images(&doc) {
                if !img.contains("@sha256:") {
                    loose.push(format!("{app}/{svc}"));
                }
            }
        }
    }
    if loose.is_empty() {
        item("images-pinned", Status::Pass, "every app image is pinned")
    } else {
        item("images-pinned", Status::Fail, loose.join(", "))
    }
}

#[cfg(unix)]
fn mode(p: &std::path::Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode(_: &std::path::Path) -> Option<u32> {
    None
}

const PRIVATE_PATHS: &[(&str, u32)] = &[
    ("/var/lib/firstboot/state.json", 0o600),
    ("/var/lib/firstboot/vault", 0o700),
    ("/var/lib/firstboot/vpn", 0o700),
    ("/etc/wireguard/wg0.conf", 0o600),
];

fn state_permissions(cx: &Cx) -> Item {
    let bad: Vec<String> = PRIVATE_PATHS
        .iter()
        .filter_map(|(p, want)| {
            let have = mode(&cx.path(p))?;
            (have & !want != 0).then(|| format!("{p} is {have:o}"))
        })
        .collect();
    if bad.is_empty() {
        item("state-permissions", Status::Pass, "private")
    } else {
        item("state-permissions", Status::Fail, bad.join(", "))
    }
}

fn mcp_tokens(cx: &Cx) -> Item {
    let reg: super::mcp::Registry = cx.read_json(super::mcp::REGISTRY).unwrap_or_default();
    let now = cx.now;
    let bad: Vec<String> = reg
        .clients
        .iter()
        .filter(|c| !c.revoked && c.expires_at.is_none_or(|e| e > now))
        .filter(|c| {
            c.expires_at
                .is_none_or(|e| e.saturating_sub(now) > 90 * 86_400)
                || c.scopes.iter().any(|s| s == "admin") && c.expires_at.is_none()
        })
        .map(|c| c.name.clone())
        .collect();
    if bad.is_empty() {
        item(
            "mcp-tokens",
            Status::Pass,
            format!(
                "{} active",
                reg.clients.iter().filter(|c| !c.revoked).count()
            ),
        )
    } else {
        item(
            "mcp-tokens",
            Status::Fail,
            format!("no expiry or longer than 90 days: {}", bad.join(", ")),
        )
    }
}

fn certificates(cx: &Cx) -> Item {
    // where FirstBoot's ACME client keeps `<name>/fullchain.pem` (steps 12 and 13)
    let dir = cx.path(super::proxy::CERT_DIR);
    let names: Vec<String> = std::fs::read_dir(&dir)
        .map(|d| {
            d.flatten()
                .filter(|e| e.path().join("fullchain.pem").is_file())
                .filter_map(|e| e.file_name().to_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if names.is_empty() {
        return item("certificates", Status::Skip, "no certificate yet");
    }
    let mut short = Vec::new();
    for n in &names {
        let f = dir.join(n).join("fullchain.pem");
        let ok = cx
            .query(
                Cmd::new("openssl")
                    .args(["x509", "-noout", "-checkend", "1209600", "-in"])
                    .arg(&f.to_string_lossy()),
            )
            .is_some_and(|o| o.ok());
        if !ok {
            short.push(n.clone());
        }
    }
    if short.is_empty() {
        item(
            "certificates",
            Status::Pass,
            format!("{} valid", names.len()),
        )
    } else {
        item(
            "certificates",
            Status::Fail,
            format!("expiring or unreadable: {}", short.join(", ")),
        )
    }
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    if let Some(id) = &opts.fix {
        return fix(cx, id);
    }
    let items = run_checks(cx);
    let mut failing = 0;
    for i in &items {
        let tag = match i.status {
            Status::Pass => Tag::Ok,
            Status::Skip => Tag::Skip,
            Status::Fail if i.weight >= 10 => Tag::Fail,
            Status::Fail => Tag::Warn,
        };
        if i.status == Status::Fail {
            failing += 1;
        }
        let ev = if i.status == Status::Fail {
            format!("{} · {}", i.evidence, i.why)
        } else {
            i.evidence.clone()
        };
        cx.emit(
            tag,
            i.title,
            Some(&ev),
            json!({"kind":"check","id":i.id,"status":match i.status {Status::Pass=>"pass",Status::Fail=>"fail",Status::Skip=>"skip"},
                   "weight":i.weight,"why":i.why,"detail":i.evidence,
                   "fix": (i.fixable && i.status == Status::Fail).then(|| format!("firstboot check --fix {}", i.id))}),
        );
    }
    let s = score(&items);
    cx.emit(
        if failing == 0 { Tag::Ok } else { Tag::Warn },
        &format!("Security score {s}/100"),
        Some(&format!("{failing} to look at")),
        json!({"kind":"score","score":s,"failing":failing}),
    );
    if let Some(f) = items.iter().find(|i| i.fixable && i.status == Status::Fail) {
        cx.next(&format!("firstboot check --fix {}", f.id));
    }
    i32::from(failing > 0)
}

fn recheck(cx: &mut Cx, id: &str) -> Option<Item> {
    run_checks(cx).into_iter().find(|i| i.id == id)
}

fn fix(cx: &mut Cx, id: &str) -> i32 {
    let Some(d) = def(id) else {
        let ids: Vec<&str> = DEFS.iter().filter(|d| d.fixable).map(|d| d.id).collect();
        cx.emit(
            Tag::Fail,
            &format!("there is no check named `{id}`"),
            Some(&format!("fixable ids: {}", ids.join(", "))),
            json!({"usage":true}),
        );
        return firstboot_core::exit::USAGE;
    };
    if !d.fixable {
        return cx.refuse(
            &format!("`{id}` has no automatic fix"),
            "it needs a decision; the report says what to do",
        );
    }
    let before = recheck(cx, id);
    if before.as_ref().is_some_and(|i| i.status == Status::Pass) {
        cx.ok(d.title, "already fine, nothing to change");
        return 0;
    }
    let code = match id {
        "ssh-root-login" => fix_ssh(cx, "PermitRootLogin prohibit-password", false),
        "ssh-password-login" => fix_ssh(cx, "PasswordAuthentication no", true),
        "defence-engine" => fix_defence(cx),
        "unattended-upgrades" => fix_unattended(cx),
        "time-sync" => {
            if cx.ctx.sandbox {
                return cx.refuse(
                    "the clock is not changed in sandbox mode",
                    "the container shares the host's time service",
                );
            }
            match cx.mutate(Cmd::new("timedatectl").args(["set-ntp", "true"])) {
                Some(o) if o.ok() => 0,
                Some(o) => cx.fail("cannot switch time synchronisation on", &o.reason()),
                None => cx.fail("timedatectl is not installed", ""),
            }
        }
        "state-permissions" => fix_permissions(cx),
        _ => 1,
    };
    if code != 0 {
        return code;
    }
    if cx.ctx.dry_run {
        return 0;
    }
    match recheck(cx, id) {
        Some(i) if i.status == Status::Pass => {
            cx.ok(d.title, "fixed");
            0
        }
        Some(i) => cx.fail(d.title, &format!("still not fine: {}", i.evidence)),
        None => 0,
    }
}

fn has_authorized_key(cx: &Cx) -> bool {
    let mut homes = vec![cx.path("/root")];
    if let Ok(d) = std::fs::read_dir(cx.path("/home")) {
        homes.extend(d.flatten().map(|e| e.path()));
    }
    homes.iter().any(|h| {
        std::fs::read_to_string(h.join(".ssh/authorized_keys")).is_ok_and(|t| {
            t.lines()
                .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
        })
    })
}

const SSH_DROPIN: &str = "/etc/ssh/sshd_config.d/01-firstboot-check.conf";

fn fix_ssh(cx: &mut Cx, line: &str, needs_key: bool) -> i32 {
    if needs_key && !has_authorized_key(cx) {
        return cx.refuse("no SSH key is installed for any account", "adding the line now would lock you out; first run: firstboot ssh add-key \"<your public key>\"");
    }
    crate::confirm!(
        cx,
        &format!("Set `{line}` for SSH? Keep this session open and test a new login afterwards.")
    );
    let current = cx
        .ctx
        .read(SSH_DROPIN)
        .ok()
        .flatten()
        .unwrap_or_else(|| "# Written by `firstboot check --fix`\n".into());
    let key = line.split_whitespace().next().unwrap_or("");
    let mut lines: Vec<&str> = current
        .lines()
        .filter(|l| !l.trim_start().starts_with(key))
        .collect();
    lines.push(line);
    let text = format!("{}\n", lines.join("\n"));
    if let Err(e) = cx.write(SSH_DROPIN, &text, 0o644) {
        return cx.fail("cannot write the SSH setting", &format!("{e:#}"));
    }
    if cx.ctx.dry_run {
        return 0;
    }
    match cx.query(Cmd::new("sshd").arg("-t")) {
        Some(o) if !o.ok() => {
            let _ = cx.ctx.restore_file(SSH_DROPIN);
            return cx.fail("sshd refuses the new setting, it was put back", &o.reason());
        }
        _ => {}
    }
    for unit in ["ssh", "sshd"] {
        if let Some(o) = cx.mutate(Cmd::new("systemctl").args(["reload", unit])) {
            if o.ok() {
                return 0;
            }
        }
    }
    cx.warn(
        "the setting is written but SSH was not reloaded",
        "run: systemctl reload ssh",
    );
    1
}

fn fix_defence(cx: &mut Cx) -> i32 {
    let mut code = 0;
    for unit in ["crowdsec", "crowdsec-firewall-bouncer"] {
        match common::unit_state(cx, unit) {
            common::UnitState::NotInstalled => {
                cx.warn(
                    &format!("{unit} is not installed"),
                    "install it with: firstboot setup",
                );
                code = 1;
            }
            common::UnitState::NoSystemd => return cx.fail("systemd is not available", ""),
            _ => match cx.mutate(Cmd::new("systemctl").args(["enable", "--now", unit])) {
                Some(o) if o.ok() => {}
                Some(o) => code = cx.fail(&format!("cannot start {unit}"), &o.reason()),
                None => code = 1,
            },
        }
    }
    code
}

fn fix_unattended(cx: &mut Cx) -> i32 {
    let installed = cx
        .query(Cmd::new("dpkg-query").args(["-W", "-f=${Status}", "unattended-upgrades"]))
        .is_some_and(|o| o.ok() && o.stdout.contains("install ok installed"));
    if !installed {
        crate::confirm!(cx, "Install the package unattended-upgrades?");
        match cx.mutate(
            Cmd::new("apt-get")
                .args(["install", "-y", "unattended-upgrades"])
                .env("DEBIAN_FRONTEND", "noninteractive"),
        ) {
            Some(o) if o.ok() => {}
            Some(o) => return cx.fail("cannot install unattended-upgrades", &o.reason()),
            None => {
                return cx.fail(
                    "apt-get is not available",
                    "this fix is for Debian and Ubuntu",
                )
            }
        }
    }
    match cx.write(
        "/etc/apt/apt.conf.d/20auto-upgrades",
        "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
        0o644,
    ) {
        Ok(_) => 0,
        Err(e) => cx.fail("cannot write the apt setting", &format!("{e:#}")),
    }
}

fn fix_permissions(cx: &mut Cx) -> i32 {
    for (p, want) in PRIVATE_PATHS {
        let path = cx.path(p);
        if mode(&path).is_some_and(|have| have & !want != 0) {
            if cx.ctx.dry_run {
                cx.line(Tag::Skip, &format!("would chmod {want:o} {p}"), None);
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(e) =
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(*want))
                {
                    return cx.fail(&format!("cannot change {p}"), &e.to_string());
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    fn healthy_sys() -> FakeSys {
        FakeSys::new()
            .on("sshd -T", Out::good("permitrootlogin prohibit-password\npasswordauthentication no\n"))
            .on("nft -j list ruleset", Out::good(crate::sys::nft::SAMPLE))
            .on("ss -H", Out::good("tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n"))
            .on("systemctl show -p LoadState,ActiveState --value", Out::good("loaded\nactive\n"))
            .on("wg show", Out::good("pubkey\n"))
            .on("dpkg-query", Out::good("install ok installed"))
            .on("apt-get -s", Out::good("Inst foo [1] (2 Ubuntu:24.04/noble-updates)\n"))
            .on("df -Pk", Out::good("Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/sda1 100 40 60 40% /\n"))
            .missing("docker")
            .missing("kiri")
    }

    #[test]
    fn score_is_the_weight_of_what_passes() {
        let items = vec![
            item("ssh-root-login", Status::Pass, ""),
            item("ssh-password-login", Status::Fail, ""),
            item("vpn-up", Status::Skip, ""),
        ];
        assert_eq!(score(&items), 40);
        assert_eq!(score(&[]), 0);
    }

    #[test]
    fn sshd_files_first_match_wins() {
        let m = parse_sshd_files(
            "PasswordAuthentication no\n# x\nPasswordAuthentication yes\nPermitRootLogin yes\n",
        );
        assert_eq!(m["passwordauthentication"], "no");
        assert_eq!(m["permitrootlogin"], "yes");
        assert_eq!(parse_sshd_files("")["passwordauthentication"], "yes");
    }

    #[test]
    fn a_report_names_failures_and_a_score() {
        let (mut cx, d, _s) = cx_with(healthy_sys());
        std::fs::create_dir_all(d.path().join("proc/sys/net/ipv4")).unwrap();
        let code = run(Opts { fix: None }, &mut cx);
        assert_eq!(code, 1, "backups were never run");
        let score = cx.records.iter().find(|r| r["kind"] == "score").unwrap();
        assert!(score["score"].as_u64().unwrap() > 40 && score["score"].as_u64().unwrap() < 100);
        let c = cx
            .records
            .iter()
            .find(|r| r["id"] == "backup-recent")
            .unwrap();
        assert_eq!(c["status"], "fail");
        assert!(c["why"].as_str().unwrap().contains("backup"));
        let ok = cx
            .records
            .iter()
            .find(|r| r["id"] == "ssh-password-login")
            .unwrap();
        assert_eq!(ok["status"], "pass");
        let up = cx
            .records
            .iter()
            .find(|r| r["id"] == "unattended-upgrades")
            .unwrap();
        assert_eq!(up["fix"], "firstboot check --fix unattended-upgrades");
    }

    #[test]
    fn password_fix_refuses_without_a_key() {
        let sys = FakeSys::new()
            .on(
                "sshd -T",
                Out::good("permitrootlogin no\npasswordauthentication yes\n"),
            )
            .missing("docker")
            .missing("kiri");
        let (mut cx, _d, _s) = cx_with(sys);
        cx.yes = true;
        assert_eq!(
            run(
                Opts {
                    fix: Some("ssh-password-login".into())
                },
                &mut cx
            ),
            4
        );
        assert!(has(&cx, "fail", "no SSH key"));
    }

    #[test]
    fn the_password_fix_writes_a_validated_drop_in() {
        let sys = FakeSys::new()
            .on(
                "sshd -T",
                Out::good("permitrootlogin no\npasswordauthentication yes\n"),
            )
            .missing("docker")
            .missing("kiri");
        let (mut cx, d, _s) = cx_with(sys);
        cx.yes = true;
        std::fs::create_dir_all(d.path().join("root/.ssh")).unwrap();
        std::fs::write(
            d.path().join("root/.ssh/authorized_keys"),
            "ssh-ed25519 AAAA test\n",
        )
        .unwrap();
        let _ = run(
            Opts {
                fix: Some("ssh-password-login".into()),
            },
            &mut cx,
        );
        let written = std::fs::read_to_string(
            d.path()
                .join("etc/ssh/sshd_config.d/01-firstboot-check.conf"),
        )
        .unwrap();
        assert!(written.contains("PasswordAuthentication no"));
    }

    #[test]
    fn unknown_and_unfixable_ids() {
        let (mut cx, _d, _s) = cx_with(FakeSys::new());
        assert_eq!(
            run(
                Opts {
                    fix: Some("nope".into())
                },
                &mut cx
            ),
            2
        );
        assert_eq!(
            run(
                Opts {
                    fix: Some("firewall-active".into())
                },
                &mut cx
            ),
            4
        );
    }

    #[test]
    fn a_dry_run_changes_nothing() {
        let sys = FakeSys::new()
            .on("sshd -T", Out::good("permitrootlogin yes\n"))
            .missing("docker")
            .missing("kiri");
        let (mut cx, d, _s) = cx_with(sys);
        cx.yes = true;
        cx.ctx.dry_run = true;
        let _ = run(
            Opts {
                fix: Some("ssh-root-login".into()),
            },
            &mut cx,
        );
        assert!(!d
            .path()
            .join("etc/ssh/sshd_config.d/01-firstboot-check.conf")
            .exists());
    }

    #[test]
    fn certificates_are_read_where_the_acme_client_keeps_them() {
        let (cx, d, _s) = cx_with(FakeSys::new());
        // the old, wrong place does not count
        let old = d.path().join("var/lib/firstboot/certs/old.example.com");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("fullchain.pem"), "x").unwrap();
        assert_eq!(certificates(&cx).status, Status::Skip);
        let dir = d
            .path()
            .join(firstboot_steps::proxy_api::CERTS_DIR.trim_start_matches('/'))
            .join("shop.example.com");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("fullchain.pem"), "x").unwrap();
        let i = certificates(&cx);
        assert_eq!((i.status, i.evidence.as_str()), (Status::Pass, "1 valid"));
        let (cx2, d2, _s2) =
            cx_with(FakeSys::new().on("openssl x509", Out::with(1, "", "certificate will expire")));
        let dir2 = d2.path().join("etc/firstboot/certs/shop.example.com");
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::write(dir2.join("fullchain.pem"), "x").unwrap();
        let i = certificates(&cx2);
        assert_eq!(i.status, Status::Fail);
        assert!(i.evidence.contains("shop.example.com"));
    }
}
