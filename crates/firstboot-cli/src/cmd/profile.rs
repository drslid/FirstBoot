//! `firstboot profile`: lite, standard or full, and what changing it means.
//!
//! One source of truth: step 00 records the profile it detected in `/var/lib/firstboot/facts.json`; `profile set` writes an
//! override to `/etc/firstboot/profile.json`, which the steps read as well (`firstboot_steps::profile_api`) and which wins.

use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use firstboot_steps::profile_api;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::common;
use crate::cx::Cx;
use crate::sys::proc;

const FILE: &str = profile_api::PROFILE_OVERRIDE;

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    #[serde(default)]
    profile: String,
    #[serde(default)]
    changed_at: u64,
}

struct Profile {
    id: &'static str,
    ram: &'static str,
    about: &'static str,
}

const PROFILES: &[Profile] = &[
    Profile {
        id: "lite",
        ram: "about 1 GB",
        about:
            "CrowdSec tuned to the minimum, Blocky with small lists, the most aggressive slimming",
    },
    Profile {
        id: "standard",
        ram: "2 GB",
        about: "CrowdSec and Blocky balanced; most of the memory stays free for apps",
    },
    Profile {
        id: "full",
        ram: "4 GB and more",
        about: "the larger block lists, everything on",
    },
];

fn rank(id: &str) -> usize {
    PROFILES.iter().position(|p| p.id == id).unwrap_or(1)
}

#[derive(Args, Debug)]
#[command(
    about = "lite, standard or full",
    long_about = "The profile sets how much memory the security stack may use: lite (about 1 GB machines), standard (2 GB), full (4 GB and more).\nStep 00 picks it from the machine's memory at install (recorded in /var/lib/firstboot/facts.json). `profile set` records your choice in\n/etc/firstboot/profile.json, which wins and which the installer's steps read; it refuses a profile the memory cannot carry, shows what\nit re-tunes and asks first. Apply it by running the steps again: firstboot setup.",
    after_long_help = "Examples:\n  firstboot profile show\n  firstboot profile set lite\n  firstboot profile set standard --dry-run"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd2,
}

#[derive(Subcommand, Debug)]
enum Cmd2 {
    /// The current profile, where it comes from, and what the machine suits
    Show,
    /// Change the profile (never above what the memory allows)
    Set {
        /// lite, standard or full
        profile: String,
    },
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("profile", |cx| {
        Ok(match opts.cmd {
            Cmd2::Show => show(cx),
            Cmd2::Set { profile } => set(cx, &profile)?,
        })
    })
}

fn show(cx: &mut Cx) -> i32 {
    let st = common::profile_state(cx);
    for p in PROFILES {
        let here = p.id == st.current;
        let fits = rank(p.id) <= rank(&st.fits);
        cx.emit(
            if here { Tag::Ok } else { Tag::Skip },
            &format!("{}{}", p.id, if here { " (current)" } else { "" }),
            Some(&format!(
                "{} · {}{}",
                p.ram,
                p.about,
                if fits { "" } else { " · too big for this machine" }
            )),
            json!({"kind":"profile","id":p.id,"current":here,"ram":p.ram,"fits":fits,
                   "detected":st.detected.as_deref() == Some(p.id),"override":st.overridden.as_deref() == Some(p.id)}),
        );
    }
    let mem = common::mem_total_kb(cx).map(|k| k / 1024);
    let source = match (&st.overridden, &st.detected) {
        (Some(_), Some(d)) => format!("your choice (step 00 detected `{d}`)"),
        (Some(_), None) => "your choice".to_string(),
        (None, Some(_)) => "what step 00 detected".to_string(),
        (None, None) => "a guess from the memory: the installer has not run".to_string(),
    };
    cx.info(&format!(
        "The profile is `{}`: {source}.{}",
        st.current,
        mem.map(|m| format!(" This machine has {m} MB and can carry `{}`.", st.fits))
            .unwrap_or_default()
    ));
    if rank(&st.current) > rank(&st.fits) {
        cx.warn(
            &format!(
                "`{}` is too big for this machine: `{}` fits",
                st.current, st.fits
            ),
            &format!("firstboot profile set {}", st.fits),
        );
        return exit::FAILED;
    }
    exit::DONE
}

/// What a change does to each component, from the memory budgets of `doctor --memory` and Blocky's default lists.
fn changes(from: &str, to: &str) -> Vec<(String, String, String)> {
    let (fi, ti) = (proc::profile_index(from), proc::profile_index(to));
    let mut out = Vec::new();
    for c in proc::COMPONENTS {
        let (a, b) = (c.budget_mb[fi], c.budget_mb[ti]);
        if a != b {
            out.push((c.label.to_string(), format!("{a} MiB"), format!("{b} MiB")));
        }
    }
    let (la, lb) = (
        profile_api::blocky_lists(from),
        profile_api::blocky_lists(to),
    );
    if la != lb {
        out.push(("Blocky block lists".into(), la.join(" + "), lb.join(" + ")));
    }
    out
}

fn set(cx: &mut Cx, profile: &str) -> anyhow::Result<i32> {
    let Some(p) = PROFILES.iter().find(|p| p.id == profile) else {
        cx.emit(
            Tag::Fail,
            &format!("`{profile}` is not a profile"),
            Some("use lite, standard or full"),
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    };
    let st = common::profile_state(cx);
    if rank(p.id) > rank(&st.fits) {
        let mem = common::mem_total_kb(cx).map(|k| k / 1024).unwrap_or(0);
        return Ok(cx.refuse(
            &format!("{profile} needs {}, this machine has {mem} MB", p.ram),
            &format!("`{}` is the largest this machine can carry; for more, move to a bigger VPS (restoring a backup there is manual for now: the `restic restore` steps in the docs)", st.fits),
        ));
    }
    if st.current == profile && (st.overridden.is_some() || st.detected.as_deref() == Some(profile))
    {
        cx.ok(&format!("the profile is already {profile}"), "");
        return Ok(exit::DONE);
    }
    cx.info(&format!("Changing {} to {profile} re-tunes:", st.current));
    for (what, from, to) in changes(&st.current, profile) {
        cx.emit(
            Tag::Run,
            &what,
            Some(&format!("{from} → {to}")),
            json!({"kind":"profile_change","component":what,"from":from,"to":to}),
        );
    }
    cx.info("The container engine's images and your apps do not change.");
    crate::confirm_r!(cx, &format!("Change the profile to {profile}?"));
    cx.write_json(
        FILE,
        &Saved {
            profile: profile.into(),
            changed_at: cx.now,
        },
        0o644,
    )?;
    cx.ok(
        &format!("the profile is now {profile}"),
        "saved in /etc/firstboot/profile.json; the installer's steps read it",
    );
    cx.next("firstboot setup");
    Ok(exit::DONE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;

    fn meminfo(d: &tempfile::TempDir, mb: u64) {
        let f = d.path().join("proc/meminfo");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, format!("MemTotal: {} kB\n", mb * 1024)).unwrap();
    }

    fn facts(d: &tempfile::TempDir, profile: &str) {
        let f = d.path().join("var/lib/firstboot/facts.json");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, format!("{{\"profile\":\"{profile}\"}}")).unwrap();
    }

    fn set_opts(p: &str) -> Opts {
        Opts {
            cmd: Cmd2::Set { profile: p.into() },
        }
    }

    #[test]
    fn the_profile_is_the_one_step_00_recorded() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        meminfo(&d, 4000);
        facts(&d, "full");
        assert_eq!(common::profile(&cx), "full");
        assert_eq!(run(Opts { cmd: Cmd2::Show }, &mut cx), 0);
        let cur = cx
            .records
            .iter()
            .find(|r| r["kind"] == "profile" && r["current"] == true)
            .unwrap();
        assert_eq!(
            (cur["id"].as_str(), cur["detected"].clone()),
            (Some("full"), json!(true))
        );
    }

    #[test]
    fn without_the_installer_the_profile_is_a_guess_from_the_memory() {
        let (cx, d, _s) = cx_with(FakeSys::new());
        meminfo(&d, 2000);
        assert_eq!(common::profile(&cx), "standard");
        meminfo(&d, 1000);
        assert_eq!(common::profile(&cx), "lite");
    }

    #[test]
    fn set_shows_the_changes_asks_and_writes_what_the_steps_read() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        meminfo(&d, 4000);
        facts(&d, "full");
        assert_eq!(
            run(set_opts("lite"), &mut cx),
            3,
            "no --yes and no terminal"
        );
        let shown: Vec<&str> = cx
            .records
            .iter()
            .filter(|r| r["kind"] == "profile_change")
            .map(|r| r["component"].as_str().unwrap())
            .collect();
        assert!(
            shown.contains(&"Defence (CrowdSec)")
                && shown.contains(&"DNS filter (Blocky)")
                && shown.contains(&"Blocky block lists"),
            "{shown:?}"
        );
        let crowdsec = cx
            .records
            .iter()
            .find(|r| r["component"] == "Defence (CrowdSec)")
            .unwrap();
        assert_eq!(
            (crowdsec["from"].as_str(), crowdsec["to"].as_str()),
            (Some("200 MiB"), Some("80 MiB"))
        );
        assert!(
            !d.path().join("etc/firstboot/profile.json").exists(),
            "nothing before the yes"
        );
        cx.yes = true;
        assert_eq!(run(set_opts("lite"), &mut cx), 0);
        assert!(
            std::fs::read_to_string(d.path().join("etc/firstboot/profile.json"))
                .unwrap()
                .contains("lite")
        );
        // the CLI and the steps now agree
        assert_eq!(common::profile(&cx), "lite");
        assert_eq!(
            firstboot_steps::profile_api::profile_override(&cx.ctx),
            Some("lite")
        );
        assert_eq!(
            firstboot_steps::profile_api::detected(&cx.ctx).as_deref(),
            Some("full"),
            "facts.json keeps what was detected"
        );
        assert_eq!(run(set_opts("lite"), &mut cx), 0, "already so");
    }

    #[test]
    fn a_profile_the_memory_cannot_carry_is_refused() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        meminfo(&d, 2000);
        facts(&d, "standard");
        cx.yes = true;
        assert_eq!(run(set_opts("full"), &mut cx), 4);
        assert!(!d.path().join("etc/firstboot/profile.json").exists());
        assert_eq!(run(set_opts("huge"), &mut cx), 2);
        assert_eq!(run(set_opts("lite"), &mut cx), 0);
    }

    #[test]
    fn a_dry_run_writes_nothing() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        meminfo(&d, 4000);
        facts(&d, "full");
        cx.ctx.dry_run = true;
        assert_eq!(run(set_opts("lite"), &mut cx), 0);
        assert!(!d.path().join("etc/firstboot/profile.json").exists());
    }
}
