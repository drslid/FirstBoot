//! `firstboot profile`: lite, standard or full, and what changing it means.

use clap::{Args, Subcommand};
use firstboot_core::{exit, sys, Tag};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::common;
use crate::cx::Cx;

const FILE: &str = "/etc/firstboot/profile.json";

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
    min_mb: u64,
    about: &'static str,
}

const PROFILES: &[Profile] = &[
    Profile {
        id: "lite",
        ram: "about 1 GB",
        min_mb: 900,
        about:
            "CrowdSec tuned to the minimum, Blocky with small lists, the most aggressive slimming",
    },
    Profile {
        id: "standard",
        ram: "2 GB",
        min_mb: 1800,
        about: "CrowdSec and Blocky balanced; most of the memory stays free for apps",
    },
    Profile {
        id: "full",
        ram: "4 GB and more",
        min_mb: 3600,
        about: "the larger block lists, everything on",
    },
];

#[derive(Args, Debug)]
#[command(
    about = "lite, standard or full",
    long_about = "The profile sets how much memory the security stack may use: lite (about 1 GB machines), standard (2 GB), full (4 GB and more).\nIt is picked from the machine's memory at install and can change later. Changing it shows what would be re-tuned and asks first;\nthe new profile is applied by re-running the installer's steps (firstboot setup).",
    after_long_help = "Examples:\n  firstboot profile show\n  firstboot profile set standard"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd2,
}

#[derive(Subcommand, Debug)]
enum Cmd2 {
    /// The current profile, and what the machine suits
    Show,
    /// Change the profile
    Set {
        /// lite, standard or full
        profile: String,
        /// Allow a profile that is too big for this machine's memory
        #[arg(long)]
        force: bool,
    },
}

fn suggested(mem_mb: u64) -> &'static str {
    PROFILES
        .iter()
        .rev()
        .find(|p| mem_mb >= p.min_mb)
        .map(|p| p.id)
        .unwrap_or("lite")
}

fn mem_mb(cx: &Cx) -> Option<u64> {
    let t = cx.ctx.read("/proc/meminfo").ok().flatten();
    match t {
        Some(t) => t
            .lines()
            .find(|l| l.starts_with("MemTotal:"))?
            .split_whitespace()
            .nth(1)?
            .parse::<u64>()
            .ok()
            .map(|k| k / 1024),
        None => sys::mem_total_kb().map(|k| k / 1024),
    }
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("profile", |cx| {
        Ok(match opts.cmd {
            Cmd2::Show => show(cx),
            Cmd2::Set { profile, force } => set(cx, &profile, force)?,
        })
    })
}

fn show(cx: &mut Cx) -> i32 {
    let cur = common::profile(cx);
    let mem = mem_mb(cx);
    for p in PROFILES {
        let here = p.id == cur;
        cx.emit(
            if here { Tag::Ok } else { Tag::Skip },
            &format!("{}{}", p.id, if here { " (current)" } else { "" }),
            Some(&format!("{} · {}", p.ram, p.about)),
            json!({"kind":"profile","id":p.id,"current":here,"ram":p.ram}),
        );
    }
    if let Some(m) = mem {
        let s = suggested(m);
        if s != cur {
            cx.warn(
                &format!("this machine has {m} MB: `{s}` would suit it"),
                &format!("firstboot profile set {s}"),
            );
            return exit::FAILED;
        }
        cx.info(&format!("This machine has {m} MB, which suits `{cur}`."));
    }
    exit::DONE
}

fn set(cx: &mut Cx, profile: &str, force: bool) -> anyhow::Result<i32> {
    let Some(p) = PROFILES.iter().find(|p| p.id == profile) else {
        cx.emit(
            Tag::Fail,
            &format!("`{profile}` is not a profile"),
            Some("use lite, standard or full"),
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    };
    let cur = common::profile(cx);
    if cur == profile && cx.exists(FILE) {
        cx.ok(&format!("the profile is already {profile}"), "");
        return Ok(exit::DONE);
    }
    if let Some(m) = mem_mb(cx) {
        if m < p.min_mb && !force {
            return Ok(cx.refuse(
                &format!("{profile} needs {}, this machine has {m} MB", p.ram),
                "pick a smaller profile, move to a bigger VPS (firstboot restore), or pass --force",
            ));
        }
    }
    cx.info(&format!("Changing {cur} to {profile} re-tunes:"));
    let (from, to) = (
        PROFILES.iter().position(|x| x.id == cur).unwrap_or(1),
        PROFILES.iter().position(|x| x.id == profile).unwrap_or(1),
    );
    for what in [
        "CrowdSec memory budget",
        "Blocky list size",
        "service memory limits",
    ] {
        cx.line(
            Tag::Run,
            what,
            Some(if to > from {
                "gets more room"
            } else {
                "is tightened"
            }),
        );
    }
    cx.info("The container engine and your apps do not change.");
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
        "saved; the steps apply it",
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

    #[test]
    fn the_suggestion_follows_the_memory() {
        assert_eq!(suggested(1000), "lite");
        assert_eq!(suggested(2000), "standard");
        assert_eq!(suggested(8000), "full");
        assert_eq!(suggested(400), "lite");
    }

    #[test]
    fn set_asks_saves_and_refuses_too_big_a_profile() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        meminfo(&d, 2000);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Set {
                        profile: "standard".into(),
                        force: false
                    }
                },
                &mut cx
            ),
            3
        );
        cx.yes = true;
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Set {
                        profile: "standard".into(),
                        force: false
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(
            std::fs::read_to_string(d.path().join("etc/firstboot/profile.json"))
                .unwrap()
                .contains("standard")
        );
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Set {
                        profile: "full".into(),
                        force: false
                    }
                },
                &mut cx
            ),
            4
        );
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Set {
                        profile: "huge".into(),
                        force: false
                    }
                },
                &mut cx
            ),
            2
        );
        assert_eq!(common::profile(&cx), "standard");
    }

    #[test]
    fn show_flags_a_mismatch() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        meminfo(&d, 4000);
        assert_eq!(run(Opts { cmd: Cmd2::Show }, &mut cx), 1);
        assert!(cx
            .records
            .iter()
            .any(|r| r["kind"] == "profile" && r["id"] == "standard" && r["current"] == true));
    }
}
