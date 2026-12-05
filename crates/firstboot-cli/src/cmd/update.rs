//! `firstboot update`: the components of plan section 4.7. Check, apply (backup, update, health check, automatic rollback),
//! roll back, and the update policy of each component.
//!
//! Package components (nginx, CrowdSec, restic, Kiri) are updated through the distribution's or the vendor's apt repository,
//! one at a time. Binary components (Blocky) and FirstBoot itself are updated from a signed release; that download path is
//! not built yet, so `apply` says so plainly instead of pretending.

use std::collections::BTreeMap;

use anyhow::Result;
use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::common::{self, UnitState};
use crate::cx::Cx;
use crate::sys::Cmd;
use crate::util;

const POLICY: &str = "/etc/firstboot/updates.json";
const HISTORY: &str = "/var/lib/firstboot/update-history.json";
const COMPONENTS_YML: &str = "/etc/firstboot/components.yml";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Package,
    Binary,
    SelfUpdate,
    Os,
}

struct Comp {
    id: &'static str,
    title: &'static str,
    kind: Kind,
    /// apt package, or the binary and its version arguments
    pkg: &'static str,
    version_args: &'static [&'static str],
    units: &'static [&'static str],
    /// folders saved before an update
    state: &'static [&'static str],
    critical: bool,
}

const COMPONENTS: &[Comp] = &[
    Comp {
        id: "firstboot",
        title: "FirstBoot (CLI, panel, MCP server)",
        kind: Kind::SelfUpdate,
        pkg: "firstboot",
        version_args: &["--version"],
        units: &[],
        state: &[],
        critical: true,
    },
    Comp {
        id: "kiri-lite",
        title: "Kiri (container engine)",
        kind: Kind::Package,
        pkg: "kiri-lite",
        version_args: &[],
        units: &["kiri"],
        state: &["/etc/kiri"],
        critical: true,
    },
    Comp {
        id: "nginx",
        title: "nginx (proxy)",
        kind: Kind::Package,
        pkg: "nginx",
        version_args: &[],
        units: &["nginx"],
        state: &["/etc/nginx"],
        critical: true,
    },
    Comp {
        id: "blocky",
        title: "Blocky (ad blocking)",
        kind: Kind::Binary,
        pkg: "blocky",
        version_args: &["version"],
        units: &["blocky"],
        state: &["/etc/blocky", "/etc/firstboot/blocky"],
        critical: false,
    },
    Comp {
        id: "crowdsec",
        title: "CrowdSec (defence)",
        kind: Kind::Package,
        pkg: "crowdsec",
        version_args: &[],
        units: &["crowdsec"],
        state: &["/etc/crowdsec"],
        critical: true,
    },
    Comp {
        id: "crowdsec-firewall-bouncer",
        title: "CrowdSec firewall bouncer",
        kind: Kind::Package,
        pkg: "crowdsec-firewall-bouncer-nftables",
        version_args: &[],
        units: &["crowdsec-firewall-bouncer"],
        state: &["/etc/crowdsec/bouncers"],
        critical: true,
    },
    Comp {
        id: "restic",
        title: "restic (backups)",
        kind: Kind::Package,
        pkg: "restic",
        version_args: &[],
        units: &[],
        state: &[],
        critical: false,
    },
    Comp {
        id: "rclone",
        title: "rclone (Google Drive, only if used)",
        kind: Kind::Package,
        pkg: "rclone",
        version_args: &[],
        units: &[],
        state: &[],
        critical: false,
    },
    Comp {
        id: "os",
        title: "Operating system (security updates)",
        kind: Kind::Os,
        pkg: "",
        version_args: &[],
        units: &[],
        state: &[],
        critical: false,
    },
];

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Policies {
    #[serde(default)]
    policy: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct History {
    #[serde(default)]
    entries: Vec<Entry>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Entry {
    component: String,
    from: String,
    to: String,
    at: u64,
    ok: bool,
    #[serde(default)]
    rolled_back: bool,
}

#[derive(Args, Debug)]
#[command(
    about = "Updates of FirstBoot and its components",
    long_about = "Every component of the server updates the same way: check, back up its settings, update, health check, automatic rollback on failure.\nTwo components are never updated at once, and a failed update never leaves the server without its VPN or SSH. Policies: notify\n(default: you are told), auto (patch releases of non-critical components), pin (never). Updates are paused during a lockdown.",
    after_long_help = "Examples:\n  firstboot update check\n  firstboot update apply nginx\n  firstboot update apply            every component that has an update\n  firstboot update rollback nginx\n  firstboot update policy nginx auto"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd2,
}

#[derive(Subcommand, Debug)]
enum Cmd2 {
    /// Which components have a newer version
    Check,
    /// Update one component, or every one that has an update
    Apply { component: Option<String> },
    /// Go back to the version before the last update
    Rollback { component: String },
    /// Show or set the policy: notify, auto or pin
    Policy {
        component: Option<String>,
        /// notify, auto or pin
        policy: Option<String>,
    },
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("update", |cx| {
        Ok(match opts.cmd {
            Cmd2::Check => check(cx),
            Cmd2::Apply { component } => apply(cx, component.as_deref())?,
            Cmd2::Rollback { component } => rollback(cx, &component)?,
            Cmd2::Policy { component, policy } => {
                policy_cmd(cx, component.as_deref(), policy.as_deref())?
            }
        })
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    UpToDate(String),
    Available {
        installed: String,
        candidate: String,
    },
    NotInstalled,
    Unknown(String),
}

fn pinned_versions(cx: &Cx) -> BTreeMap<String, String> {
    let Some(text) = cx.ctx.read(COMPONENTS_YML).ok().flatten() else {
        return BTreeMap::new();
    };
    let Ok(v) = serde_yaml_ng::from_str::<serde_json::Value>(&text) else {
        return BTreeMap::new();
    };
    v["components"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|c| {
                    Some((
                        c["id"].as_str()?.to_string(),
                        c["version"].as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn installed_version(cx: &Cx, c: &Comp) -> Option<String> {
    match c.kind {
        Kind::Package => {
            let o =
                cx.query(Cmd::new("dpkg-query").args(["-W", "-f=${Status}|${Version}", c.pkg]))?;
            let (status, ver) = o.stdout.split_once('|')?;
            (o.ok() && status.contains("install ok installed")).then(|| ver.trim().to_string())
        }
        Kind::Binary => {
            let o = cx.query(Cmd::new(c.pkg).args(c.version_args))?;
            o.ok()
                .then(|| util::first_version(&format!("{}{}", o.stdout, o.stderr)))
                .flatten()
        }
        Kind::SelfUpdate => Some(env!("CARGO_PKG_VERSION").to_string()),
        Kind::Os => Some(String::new()),
    }
}

fn apt_candidate(cx: &Cx, pkg: &str) -> Option<String> {
    let o = cx.query(Cmd::new("apt-cache").args(["policy", pkg]))?;
    let c = o
        .stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("Candidate:"))?
        .trim()
        .to_string();
    (c != "(none)").then_some(c)
}

fn state_of(cx: &Cx, c: &Comp, pinned: &BTreeMap<String, String>) -> State {
    match c.kind {
        Kind::Os => {
            match cx.query(Cmd::new("apt-get").args(["-s", "-o", "Debug::NoLocking=1", "upgrade"]))
            {
                Some(o) if o.ok() => {
                    let sec = o
                        .stdout
                        .lines()
                        .filter(|l| l.starts_with("Inst ") && l.contains("-security"))
                        .count();
                    if sec > 0 {
                        State::Available {
                            installed: "current".into(),
                            candidate: format!("{sec} security updates"),
                        }
                    } else if cx.exists("/var/run/reboot-required")
                        || cx.exists("/run/reboot-required")
                    {
                        State::Unknown("a reboot is required".into())
                    } else {
                        State::UpToDate("no security update waiting".into())
                    }
                }
                _ => State::Unknown("apt is not available".into()),
            }
        }
        Kind::SelfUpdate => match pinned.get(c.id) {
            Some(p) if p != env!("CARGO_PKG_VERSION") => State::Available {
                installed: env!("CARGO_PKG_VERSION").into(),
                candidate: p.clone(),
            },
            _ => State::UpToDate(env!("CARGO_PKG_VERSION").into()),
        },
        _ => {
            let Some(installed) = installed_version(cx, c) else {
                return State::NotInstalled;
            };
            let candidate = pinned.get(c.id).cloned().or_else(|| {
                if c.kind == Kind::Package {
                    apt_candidate(cx, c.pkg)
                } else {
                    None
                }
            });
            match candidate {
                Some(cand) if cand != installed => State::Available {
                    installed,
                    candidate: cand,
                },
                _ => State::UpToDate(installed),
            }
        }
    }
}

fn policy_of(cx: &Cx, id: &str) -> String {
    cx.read_json::<Policies>(POLICY)
        .ok()
        .and_then(|p| p.policy.get(id).cloned())
        .unwrap_or_else(|| "notify".into())
}

fn check(cx: &mut Cx) -> i32 {
    let pinned = pinned_versions(cx);
    let mut waiting = 0;
    for c in COMPONENTS {
        let st = state_of(cx, c, &pinned);
        let pol = policy_of(cx, c.id);
        match st {
            State::UpToDate(v) => cx.emit(
                Tag::Ok,
                c.title,
                Some(&format!("{v} · up to date · policy {pol}")),
                json!({"kind":"component","id":c.id,"installed":v,"update":false,"policy":pol}),
            ),
            State::Available {
                installed,
                candidate,
            } => {
                waiting += 1;
                cx.emit(
                    Tag::Warn,
                    c.title,
                    Some(&format!("{installed} → {candidate} · policy {pol}")),
                    json!({"kind":"component","id":c.id,"installed":installed,"candidate":candidate,"update":true,"policy":pol,"critical":c.critical}),
                );
            }
            State::NotInstalled => cx.emit(
                Tag::Skip,
                c.title,
                Some("not installed"),
                json!({"kind":"component","id":c.id,"installed":null,"update":false}),
            ),
            State::Unknown(why) => cx.emit(
                Tag::Skip,
                c.title,
                Some(&why),
                json!({"kind":"component","id":c.id,"note":why}),
            ),
        }
    }
    cx.info("Apps update one by one: firstboot app update <name>");
    if waiting > 0 {
        cx.next("firstboot update apply");
    }
    i32::from(waiting > 0)
}

fn health(cx: &mut Cx, c: &Comp) -> bool {
    if c.units.is_empty() {
        return true;
    }
    for _ in 0..15 {
        if c.units
            .iter()
            .all(|u| common::unit_state(cx, u) == UnitState::Active)
        {
            return true;
        }
        if cx.ctx.dry_run {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(if cfg!(test) {
            5
        } else {
            1000
        }));
    }
    false
}

fn backup_state(cx: &mut Cx, c: &Comp) -> Result<Option<String>> {
    let existing: Vec<&str> = c
        .state
        .iter()
        .copied()
        .filter(|p| cx.path(p).exists())
        .collect();
    if existing.is_empty() {
        return Ok(None);
    }
    let dir = format!("/var/lib/firstboot/component-backups/{}", c.id);
    let file = format!("{dir}/{}.tar.gz", cx.now);
    if !cx.ctx.dry_run {
        std::fs::create_dir_all(cx.path(&dir))?;
    }
    let mut cmd = Cmd::new("tar").args([
        "-czf",
        &cx.path(&file).to_string_lossy(),
        "-C",
        &cx.root_str(),
    ]);
    for p in existing {
        cmd = cmd.arg(p.trim_start_matches('/'));
    }
    match cx.mutate(cmd) {
        Some(o) if o.ok() => Ok(Some(file)),
        Some(o) => anyhow::bail!("cannot save the settings of {}: {}", c.id, o.reason()),
        None => anyhow::bail!("tar is not installed"),
    }
}

fn record(cx: &mut Cx, e: Entry) -> Result<()> {
    let mut h: History = cx.read_json(HISTORY)?;
    h.entries.push(e);
    let n = h.entries.len();
    if n > 200 {
        h.entries.drain(..n - 200);
    }
    cx.write_json(HISTORY, &h, 0o644)?;
    Ok(())
}

/// Puts a package back to `version`, together with the packages built from the same source at the version it has now
/// (`nginx` and `nginx-common` must move together, or apt refuses).
fn downgrade(cx: &mut Cx, c: &Comp, version: &str) -> Option<crate::sys::Out> {
    let mut names = vec![c.pkg.to_string()];
    if let Some(o) = cx.query(
        Cmd::new("dpkg-query").args(["-W", "-f=${Package}\t${Version}\t${source:Package}\n"]),
    ) {
        names = same_source(&o.stdout, c.pkg);
    }
    let specs: Vec<String> = names.iter().map(|n| format!("{n}={version}")).collect();
    cx.mutate(
        Cmd::new("apt-get")
            .args(["install", "-y", "--allow-downgrades"])
            .args(&specs)
            .env("DEBIAN_FRONTEND", "noninteractive"),
    )
}

/// The installed packages of the same source package and version as `pkg` (always including `pkg`).
fn same_source(listing: &str, pkg: &str) -> Vec<String> {
    let rows: Vec<Vec<&str>> = listing
        .lines()
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|r| r.len() == 3)
        .collect();
    let Some(me) = rows.iter().find(|r| r[0] == pkg) else {
        return vec![pkg.to_string()];
    };
    let mut v: Vec<String> = rows
        .iter()
        .filter(|r| r[2] == me[2] && r[1] == me[1])
        .map(|r| r[0].to_string())
        .collect();
    if !v.iter().any(|n| n == pkg) {
        v.push(pkg.to_string());
    }
    v.sort();
    v
}

/// Updates one package component. Returns the exit code.
fn update_one(cx: &mut Cx, c: &Comp, installed: &str, candidate: &str) -> Result<i32> {
    if let Some(f) = backup_state(cx, c)? {
        cx.ok(&format!("{}: settings saved", c.id), &f);
    }
    cx.emit(
        Tag::Run,
        &format!("Updating {}", c.id),
        Some(&format!("{installed} → {candidate}")),
        json!({"kind":"update","id":c.id}),
    );
    let o = cx.mutate(
        Cmd::new("apt-get")
            .args(["install", "-y", "--only-upgrade", c.pkg])
            .env("DEBIAN_FRONTEND", "noninteractive"),
    );
    let ok_install = o.as_ref().is_some_and(|o| o.ok());
    let mut healthy = ok_install;
    if ok_install {
        if c.id == "nginx"
            && !cx
                .mutate(Cmd::new("nginx").arg("-t"))
                .is_some_and(|o| o.ok())
        {
            healthy = false;
        }
        if !c.units.is_empty() {
            for u in c.units {
                cx.mutate(Cmd::new("systemctl").args(["restart", u]));
            }
        }
        healthy = healthy && health(cx, c);
    }
    if healthy {
        record(
            cx,
            Entry {
                component: c.id.into(),
                from: installed.into(),
                to: candidate.into(),
                at: cx.now,
                ok: true,
                rolled_back: false,
            },
        )?;
        cx.ok(
            &format!("{} updated", c.id),
            &format!("{candidate} · healthy"),
        );
        return Ok(exit::DONE);
    }
    let why = o
        .map(|o| {
            if o.ok() {
                "it did not come back healthy".to_string()
            } else {
                o.reason()
            }
        })
        .unwrap_or_else(|| "apt-get is not installed".into());
    cx.warn(&format!("{} failed to update: rolling back", c.id), &why);
    let back = downgrade(cx, c, installed);
    for u in c.units {
        cx.mutate(Cmd::new("systemctl").args(["restart", u]));
    }
    let restored = back.is_some_and(|o| o.ok()) && health(cx, c);
    record(
        cx,
        Entry {
            component: c.id.into(),
            from: installed.into(),
            to: candidate.into(),
            at: cx.now,
            ok: false,
            rolled_back: restored,
        },
    )?;
    if restored {
        Ok(cx.fail(
            &format!("{} was not updated", c.id),
            &format!("{why}; the previous version {installed} runs again"),
        ))
    } else {
        Ok(cx.fail(
            &format!("{} did not come back after the rollback", c.id),
            &format!(
                "{why}; check: systemctl status {}",
                c.units.first().copied().unwrap_or(c.id)
            ),
        ))
    }
}

fn apply(cx: &mut Cx, only: Option<&str>) -> Result<i32> {
    if cx.lockdown_active() {
        return Ok(cx.refuse(
            "lockdown is on",
            "updates are paused while the server is locked down",
        ));
    }
    if let Some(id) = only {
        if !COMPONENTS.iter().any(|c| c.id == id) {
            let ids: Vec<&str> = COMPONENTS.iter().map(|c| c.id).collect();
            cx.emit(
                Tag::Fail,
                &format!("there is no component named `{id}`"),
                Some(&format!("components: {}", ids.join(", "))),
                json!({"usage":true}),
            );
            return Ok(exit::USAGE);
        }
    }
    let pinned = pinned_versions(cx);
    let mut todo: Vec<(&Comp, String, String)> = Vec::new();
    for c in COMPONENTS.iter().filter(|c| only.is_none_or(|o| o == c.id)) {
        let pol = policy_of(cx, c.id);
        if let State::Available {
            installed,
            candidate,
        } = state_of(cx, c, &pinned)
        {
            if pol == "pin" && only.is_none() {
                cx.line(
                    Tag::Skip,
                    &format!("{} is pinned", c.id),
                    Some(&format!("{installed} stays")),
                );
                continue;
            }
            todo.push((c, installed, candidate));
        } else if only.is_some() {
            cx.ok(c.title, "nothing to update");
        }
    }
    if todo.is_empty() {
        if only.is_none() {
            cx.ok("everything is up to date", "");
        }
        return Ok(exit::DONE);
    }
    crate::confirm_r!(
        cx,
        &format!(
            "Update {}? Each one is backed up first and rolled back if it fails.",
            todo.iter().map(|t| t.0.id).collect::<Vec<_>>().join(", ")
        )
    );
    let mut worst = exit::DONE;
    for (c, installed, candidate) in todo {
        match c.kind {
            Kind::Package => {
                let code = update_one(cx, c, &installed, &candidate)?;
                if code != 0 {
                    // two critical components are never updated at once, and a failure stops the line
                    worst = code;
                    cx.warn("the other updates were not started", "fix this one first");
                    break;
                }
            }
            Kind::Os => {
                cx.warn(
                    "the operating system updates through unattended-upgrades",
                    "run: firstboot check --fix unattended-upgrades; reboot when asked",
                );
                worst = exit::FAILED;
            }
            Kind::Binary | Kind::SelfUpdate => {
                cx.warn(
                    &format!("{} comes with a signed FirstBoot release", c.id),
                    "verified downloads are not available yet: nothing was changed",
                );
                worst = exit::FAILED;
            }
        }
    }
    Ok(worst)
}

fn rollback(cx: &mut Cx, id: &str) -> Result<i32> {
    let Some(c) = COMPONENTS.iter().find(|c| c.id == id) else {
        cx.emit(
            Tag::Fail,
            &format!("there is no component named `{id}`"),
            None,
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    };
    if c.kind != Kind::Package {
        return Ok(cx.refuse(
            &format!("{id} is not an apt package"),
            "its previous version is kept by the release updater",
        ));
    }
    let h: History = cx.read_json(HISTORY)?;
    let Some(last) = h.entries.iter().rev().find(|e| e.component == id && e.ok) else {
        return Ok(cx.fail(
            &format!("{id} has no recorded update"),
            "nothing to go back to",
        ));
    };
    let from = last.from.clone();
    crate::confirm_r!(cx, &format!("Go back to {id} {from}?"));
    let o = downgrade(cx, c, &from);
    match o {
        Some(o) if o.ok() => {}
        Some(o) => return Ok(cx.fail(&format!("cannot install {from}"), &o.reason())),
        None => return Ok(cx.fail("apt-get is not available", "")),
    }
    for u in c.units {
        cx.mutate(Cmd::new("systemctl").args(["restart", u]));
    }
    if !health(cx, c) {
        return Ok(cx.fail(
            &format!("{id} is not healthy on {from}"),
            &format!(
                "check: systemctl status {}",
                c.units.first().copied().unwrap_or(id)
            ),
        ));
    }
    cx.ok(&format!("{id} is back on {from}"), "healthy");
    Ok(exit::DONE)
}

fn policy_cmd(cx: &mut Cx, comp: Option<&str>, pol: Option<&str>) -> Result<i32> {
    let mut p: Policies = cx.read_json(POLICY)?;
    let Some(id) = comp else {
        for c in COMPONENTS {
            let v = p
                .policy
                .get(c.id)
                .cloned()
                .unwrap_or_else(|| "notify".into());
            cx.emit(
                Tag::Ok,
                c.id,
                Some(&v),
                json!({"kind":"policy","id":c.id,"policy":v}),
            );
        }
        return Ok(exit::DONE);
    };
    let Some(c) = COMPONENTS.iter().find(|c| c.id == id) else {
        cx.emit(
            Tag::Fail,
            &format!("there is no component named `{id}`"),
            None,
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    };
    let Some(pol) = pol else {
        let v = p.policy.get(id).cloned().unwrap_or_else(|| "notify".into());
        cx.emit(
            Tag::Ok,
            id,
            Some(&v),
            json!({"kind":"policy","id":id,"policy":v}),
        );
        return Ok(exit::DONE);
    };
    if !matches!(pol, "notify" | "auto" | "pin") {
        cx.emit(
            Tag::Fail,
            &format!("`{pol}` is not a policy"),
            Some("use notify, auto or pin"),
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    }
    if pol == "auto" && c.critical {
        return Ok(cx.refuse(
            &format!("{id} is critical: it is never updated without you"),
            "automatic updates are for non-critical components; use notify",
        ));
    }
    p.policy.insert(id.into(), pol.into());
    cx.write_json(POLICY, &p, 0o644)?;
    cx.ok(&format!("{id}: policy {pol}"), "");
    Ok(exit::DONE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    fn sys() -> FakeSys {
        FakeSys::new()
            .on(
                "dpkg-query -W -f=${Status}|${Version} nginx",
                Out::good("install ok installed|1.24.0-1"),
            )
            .on(
                "apt-cache policy nginx",
                Out::good("nginx:\n  Installed: 1.24.0-1\n  Candidate: 1.24.0-2\n"),
            )
            .on("dpkg-query", Out::with(1, "", "no packages found"))
            .on(
                "systemctl show -p LoadState,ActiveState --value nginx",
                Out::good("loaded\nactive\n"),
            )
            .on("apt-get -s", Out::good(""))
    }

    #[test]
    fn a_package_moves_back_with_its_siblings() {
        let listing = "nginx\t1.24.0-2\tnginx\nnginx-common\t1.24.0-2\tnginx\nnginx-light\t1.24.0-2\tnginx\nlibc6\t2.39\tglibc\nnginx-extra\t1.20\tnginx\n";
        assert_eq!(
            same_source(listing, "nginx"),
            vec!["nginx", "nginx-common", "nginx-light"]
        );
        assert_eq!(same_source("", "nginx"), vec!["nginx"]);
    }

    #[test]
    fn check_finds_a_newer_package_and_skips_what_is_absent() {
        let (mut cx, _d, _s) = cx_with(sys());
        assert_eq!(check(&mut cx), 1);
        let n = cx.records.iter().find(|r| r["id"] == "nginx").unwrap();
        assert_eq!(
            (
                n["installed"].as_str(),
                n["candidate"].as_str(),
                n["update"].clone()
            ),
            (Some("1.24.0-1"), Some("1.24.0-2"), json!(true))
        );
        assert!(cx
            .records
            .iter()
            .any(|r| r["id"] == "crowdsec" && r["installed"].is_null()));
    }

    #[test]
    fn apply_backs_up_updates_checks_health_and_records() {
        let (mut cx, d, s) = cx_with(sys());
        std::fs::create_dir_all(d.path().join("etc/nginx")).unwrap();
        cx.yes = true;
        assert_eq!(apply(&mut cx, Some("nginx")).unwrap(), 0, "{:?}", tags(&cx));
        let calls = s.calls();
        let tar = calls
            .iter()
            .position(|c| c.starts_with("tar -czf"))
            .unwrap();
        let apt = calls
            .iter()
            .position(|c| c == "apt-get install -y --only-upgrade nginx")
            .unwrap();
        let test = calls.iter().position(|c| c == "nginx -t").unwrap();
        assert!(tar < apt && apt < test);
        assert!(
            std::fs::read_to_string(d.path().join("var/lib/firstboot/update-history.json"))
                .unwrap()
                .contains("1.24.0-2")
        );
    }

    #[test]
    fn a_failed_health_check_rolls_back_to_the_previous_version() {
        let (mut cx, _d, s) = cx_with(sys().on(
            "nginx -t",
            Out::with(1, "", "nginx: configuration file test failed"),
        ));
        cx.yes = true;
        assert_eq!(apply(&mut cx, Some("nginx")).unwrap(), 1);
        assert!(s.called("apt-get install -y --allow-downgrades nginx=1.24.0-1"));
        assert!(has(&cx, "warn", "rolling back"));
    }

    #[test]
    fn rollback_uses_the_recorded_version() {
        let (mut cx, _d, s) = cx_with(sys());
        cx.yes = true;
        apply(&mut cx, Some("nginx")).unwrap();
        assert_eq!(rollback(&mut cx, "nginx").unwrap(), 0);
        assert!(s.called("apt-get install -y --allow-downgrades nginx=1.24.0-1"));
        assert_eq!(rollback(&mut cx, "crowdsec").unwrap(), 1);
        assert_eq!(rollback(&mut cx, "blocky").unwrap(), 4);
    }

    #[test]
    fn policy_and_lockdown() {
        let (mut cx, _d, _s) = cx_with(sys());
        assert_eq!(
            policy_cmd(&mut cx, Some("nginx"), Some("auto")).unwrap(),
            4,
            "critical components are never automatic"
        );
        assert_eq!(
            policy_cmd(&mut cx, Some("restic"), Some("auto")).unwrap(),
            0
        );
        assert_eq!(
            policy_cmd(&mut cx, Some("restic"), Some("sometimes")).unwrap(),
            2
        );
        assert_eq!(policy_cmd(&mut cx, Some("nginx"), Some("pin")).unwrap(), 0);
        assert_eq!(policy_of(&cx, "restic"), "auto");
    }

    #[test]
    fn a_pinned_component_is_skipped_by_apply_all() {
        let (mut cx, _d, s) = cx_with(sys());
        policy_cmd(&mut cx, Some("nginx"), Some("pin")).unwrap();
        cx.yes = true;
        assert_eq!(apply(&mut cx, None).unwrap(), 0);
        assert!(!s.called("apt-get install"));
    }

    #[test]
    fn binary_components_are_honest_about_what_is_missing() {
        let (mut cx, _d, s) = cx_with(sys().on("blocky version", Out::good("blocky 0.24\n")));
        cx.yes = true;
        std::fs::create_dir_all(cx.path("/etc/firstboot")).unwrap();
        std::fs::write(
            cx.path("/etc/firstboot/components.yml"),
            "components:\n  - id: blocky\n    version: '0.25'\n",
        )
        .unwrap();
        assert_eq!(apply(&mut cx, Some("blocky")).unwrap(), 1);
        assert!(has(&cx, "warn", "signed FirstBoot release"));
        assert!(!s.called("apt-get"));
    }

    #[test]
    fn lockdown_pauses_updates() {
        let (mut cx, d, _s) = cx_with(sys());
        std::fs::create_dir_all(d.path().join("var/lib/firstboot")).unwrap();
        std::fs::write(d.path().join("var/lib/firstboot/lockdown.json"), "{}").unwrap();
        assert_eq!(apply(&mut cx, None).unwrap(), 4);
    }
}
