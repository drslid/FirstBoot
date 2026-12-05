//! `firstboot status`: what is running and what needs you.

use firstboot_core::{exit, State, StepStatus, Tag};
use serde_json::json;

use super::common::{self, UnitState};
use super::{app, backup};
use crate::cx::Cx;
use crate::sys::Cmd;
use crate::util;

/// (label, units to try in order, plain name of what it does)
const SERVICES: &[(&str, &[&str], &str)] = &[
    ("SSH", &["ssh", "sshd"], "so you can log in"),
    ("Firewall", &["nftables"], "what is open to the internet"),
    ("CrowdSec", &["crowdsec"], "bans attackers"),
    (
        "CrowdSec firewall bouncer",
        &["crowdsec-firewall-bouncer"],
        "applies the bans",
    ),
    ("VPN (WireGuard)", &["wg-quick@wg0"], "your private network"),
    (
        "Ad blocking (Blocky)",
        &["blocky"],
        "DNS filter for the VPN",
    ),
    (
        "Proxy (nginx)",
        &["nginx"],
        "certificates and your apps' names",
    ),
    ("Container engine", &["kiri", "docker"], "runs your apps"),
];

pub fn run(cx: &mut Cx) -> i32 {
    let mut attention = 0;
    let mut first_fix: Option<String> = None;
    let mut need = |attention: &mut i32, fix: &str| {
        *attention += 1;
        if first_fix.is_none() {
            first_fix = Some(fix.to_string());
        }
    };

    // the installer
    match State::load(&cx.ctx.state_path()) {
        Err(e) => {
            cx.warn("cannot read the state file", &format!("{e:#}"));
            need(&mut attention, "firstboot doctor");
        }
        Ok(state) if state.steps.is_empty() => {
            cx.emit(
                Tag::Warn,
                "FirstBoot has not run on this server yet",
                Some("run: firstboot setup"),
                json!({"kind":"installation","steps":0}),
            );
            need(&mut attention, "firstboot setup");
        }
        Ok(state) => {
            let titles: std::collections::HashMap<&'static str, &'static str> =
                firstboot_steps::all()
                    .iter()
                    .map(|s| (s.id(), s.title()))
                    .collect();
            let done = state
                .steps
                .values()
                .filter(|s| s.status == StepStatus::Done)
                .count();
            for (id, s) in &state.steps {
                let title = titles.get(id.as_str()).copied().unwrap_or(id.as_str());
                if s.status == StepStatus::Done {
                    continue;
                }
                need(&mut attention, "firstboot setup");
                let word = format!("{:?}", s.status).to_lowercase();
                cx.emit(
                    Tag::Warn,
                    title,
                    Some(&format!("{word}: {}", s.evidence)),
                    json!({"kind":"step","id":id,"status":word}),
                );
            }
            cx.emit(
                Tag::Ok,
                "Installation",
                Some(&format!("{done} of {} steps done", state.steps.len())),
                json!({"kind":"installation","steps":state.steps.len(),"done":done}),
            );
        }
    }

    // services
    for (label, units, what) in SERVICES {
        let mut st = UnitState::NotInstalled;
        for u in *units {
            st = common::unit_state(cx, u);
            if st != UnitState::NotInstalled {
                break;
            }
        }
        // the interface and the table are what count: they may have been brought up without the unit
        let alive = match *label {
            "VPN (WireGuard)" => cx
                .query(Cmd::new("wg").args(["show", common::WG_IFACE]))
                .is_some_and(|o| o.ok()),
            "Firewall" => cx
                .query(Cmd::new("nft").args(["list", "table", "inet", "firstboot"]))
                .is_some_and(|o| o.ok() && !o.stdout.trim().is_empty()),
            _ => false,
        };
        if alive && st != UnitState::Active {
            st = UnitState::Active;
        }
        let key = label.to_lowercase().replace(' ', "-");
        match st {
            UnitState::Active => cx.emit(
                Tag::Ok,
                label,
                Some(&format!("running · {what}")),
                json!({"kind":"service","id":key,"state":"active"}),
            ),
            UnitState::Inactive(s) => {
                need(&mut attention, "firstboot doctor");
                cx.emit(
                    Tag::Warn,
                    label,
                    Some(&format!("{s} · {what}")),
                    json!({"kind":"service","id":key,"state":s}),
                );
            }
            UnitState::NotInstalled => cx.emit(
                Tag::Skip,
                label,
                Some("not installed"),
                json!({"kind":"service","id":key,"state":"not-installed"}),
            ),
            UnitState::NoSystemd => cx.emit(
                Tag::Skip,
                label,
                Some("systemd is not available here"),
                json!({"kind":"service","id":key,"state":"unknown"}),
            ),
        }
    }

    // apps
    if !common::app_names(cx).is_empty() && app::list(cx) != 0 {
        need(&mut attention, "firstboot app list");
    }

    // backups
    let cfg: backup::Config = cx
        .read_json("/etc/firstboot/backup.json")
        .unwrap_or_default();
    let st = backup::load_status(cx);
    let now = cx.now;
    match (cfg.targets.is_empty(), st.last_success()) {
        (true, _) => {
            need(&mut attention, "firstboot backup targets add <name> sftp:user@host:/path");
            cx.emit(Tag::Warn, "Backups", Some("no target yet: nothing is backed up"), json!({"kind":"backup","targets":0}));
        }
        (false, Some(t)) if now.saturating_sub(t) < 2 * 86_400 => cx.emit(Tag::Ok, "Backups", Some(&format!("last one {}", util::ago(now, t))), json!({"kind":"backup","last_success":util::rfc3339(t),"age_seconds":now.saturating_sub(t)})),
        (false, Some(t)) => {
            need(&mut attention, "firstboot backup now");
            cx.emit(Tag::Warn, "Backups", Some(&format!("the last one was {}", util::ago(now, t))), json!({"kind":"backup","last_success":util::rfc3339(t),"age_seconds":now.saturating_sub(t)}));
        }
        (false, None) => {
            need(&mut attention, "firstboot backup now");
            cx.emit(Tag::Warn, "Backups", Some("a target is set but no backup has run"), json!({"kind":"backup","targets":cfg.targets.len(),"last_success":null}));
        }
    }

    if cx.lockdown_active() {
        need(&mut attention, "firstboot unlock");
        cx.emit(
            Tag::Warn,
            "Lockdown is on",
            Some("public ports are closed, assistants are off, updates are paused"),
            json!({"kind":"lockdown","active":true}),
        );
    }
    cx.emit(
        if attention == 0 { Tag::Ok } else { Tag::Warn },
        if attention == 0 {
            "Nothing needs you"
        } else {
            "Something needs you"
        },
        Some(&if attention == 0 {
            String::new()
        } else {
            format!("{attention} things to look at")
        }),
        json!({"kind":"summary","needs_attention":attention}),
    );
    if let Some(f) = first_fix {
        cx.next(&f);
    }
    if attention > 0 {
        exit::FAILED
    } else {
        exit::DONE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    #[test]
    fn a_fresh_machine_needs_the_installer() {
        let (mut cx, _d, _s) =
            cx_with(FakeSys::new().on("systemctl show", Out::good("not-found\ninactive\n")));
        assert_eq!(run(&mut cx), 1);
        assert!(has(&cx, "warn", "has not run on this server yet"));
        assert!(cx
            .records
            .iter()
            .any(|r| r["kind"] == "service" && r["state"] == "not-installed"));
        assert!(cx
            .records
            .iter()
            .any(|r| r["kind"] == "next" && r["message"] == "firstboot setup"));
    }

    #[test]
    fn a_healthy_server_needs_nothing() {
        let (mut cx, d, _s) =
            cx_with(FakeSys::new().on("systemctl show", Out::good("loaded\nactive\n")));
        let mut st = State::default();
        st.set("00", StepStatus::Done, "ok");
        st.save(&d.path().join("var/lib/firstboot/state.json"))
            .unwrap();
        cx.write(
            "/etc/firstboot/backup.json",
            r#"{"targets":[{"name":"main","kind":"local","repo":"/srv/bk"}]}"#,
            0o644,
        )
        .unwrap();
        cx.write(
            "/var/lib/firstboot/backup-status.json",
            &format!(
                r#"{{"targets":{{"main":{{"last_success":{}}}}}}}"#,
                cx.now - 3600
            ),
            0o644,
        )
        .unwrap();
        assert_eq!(run(&mut cx), 0, "{:?}", tags(&cx));
        assert!(has(&cx, "ok", "Nothing needs you"));
    }

    #[test]
    fn a_stopped_service_and_an_old_backup_are_named() {
        let (mut cx, d, _s) = cx_with(
            FakeSys::new()
                .on(
                    "systemctl show -p LoadState,ActiveState --value crowdsec",
                    Out::good("loaded\ninactive\n"),
                )
                .on("systemctl show", Out::good("loaded\nactive\n")),
        );
        let mut st = State::default();
        st.set("00", StepStatus::Done, "ok");
        st.set("05", StepStatus::Failed, "boom");
        st.save(&d.path().join("var/lib/firstboot/state.json"))
            .unwrap();
        cx.write(
            "/etc/firstboot/backup.json",
            r#"{"targets":[{"name":"main","kind":"local","repo":"/srv/bk"}]}"#,
            0o644,
        )
        .unwrap();
        cx.write(
            "/var/lib/firstboot/backup-status.json",
            &format!(
                r#"{{"targets":{{"main":{{"last_success":{}}}}}}}"#,
                cx.now - 5 * 86_400
            ),
            0o644,
        )
        .unwrap();
        assert_eq!(run(&mut cx), 1);
        assert!(has(&cx, "warn", "CrowdSec"));
        assert!(has(&cx, "warn", "Backups"));
        assert!(cx
            .records
            .iter()
            .any(|r| r["kind"] == "step" && r["id"] == "05"));
    }
}
