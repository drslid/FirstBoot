//! `firstboot lockdown` and `firstboot unlock`: the emergency brake of plan section 11.
//!
//! Lockdown adds the table `inet firstboot_lockdown` in front of everything else: it keeps established connections
//! (yours stays open), loopback, the VPN interface, the WireGuard port and the address-assignment traffic of the network,
//! and drops the rest, including published container ports. It also switches the MCP assistants off and pauses deploys and
//! automatic updates (they refuse while `/var/lib/firstboot/lockdown.json` exists). A dead-man's timer lifts it unless
//! it is confirmed with `--keep`.

use clap::Args;
use firstboot_core::{exit, Tag};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::common::{self, WG_IFACE};
use super::fw::{self, LOCKDOWN};
use super::mcp;
use crate::cx::Cx;
use crate::sys::Cmd;
use crate::util;

const STATE: &str = "/var/lib/firstboot/lockdown.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct State {
    pub since: u64,
    pub wg_port: u16,
    #[serde(default)]
    pub permanent: bool,
    #[serde(default)]
    pub deadman_minutes: u32,
    /// MCP was on before, so `unlock` switches it on again.
    #[serde(default)]
    pub mcp_was_on: bool,
}

#[derive(Args, Debug)]
#[command(
    about = "Close everything public but the VPN, now",
    long_about = "Incident mode. Every public port closes except WireGuard; connections that are already open (yours) stay up; the VPN keeps working,\nSSH included, through it. AI assistants are switched off, and deploys and automatic updates are paused.\n\nA dead-man's timer lifts the lockdown after 10 minutes unless you confirm with --keep, so a mistake cannot lock you out.\nRefused when there is no VPN to come back through (unless --allow-no-vpn).",
    after_long_help = "Examples:\n  firstboot lockdown                 close now, 10 minutes to check the VPN works\n  firstboot lockdown --keep          you checked: make it permanent\n  firstboot lockdown --minutes 30    a longer window\n  firstboot unlock                   open again"
)]
pub struct Opts {
    /// Make it permanent (cancel the dead-man's timer)
    #[arg(long)]
    keep: bool,
    /// Minutes before the lockdown lifts itself
    #[arg(long, default_value_t = 10, value_name = "MINUTES")]
    minutes: u32,
    /// Go on although there is no working VPN (the console of your provider is then the only way in)
    #[arg(long)]
    allow_no_vpn: bool,
}

#[derive(Args, Debug)]
#[command(
    about = "Undo the lockdown",
    long_about = "Opens the public ports again, switches the AI assistants back on (if the lockdown switched them off) and resumes deploys and updates."
)]
pub struct UnlockOpts {}

pub fn rules(wg_port: u16) -> String {
    format!(
        "  chain input {{\n    type filter hook input priority -150; policy accept;\n    ct state established,related accept\n    iifname \"lo\" accept\n    iifname \"{wg}\" accept\n    udp dport {port} accept\n    udp sport 67 udp dport 68 accept\n    udp sport 547 udp dport 546 accept\n    icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert }} accept\n    drop\n  }}\n  chain forward {{\n    type filter hook forward priority -150; policy accept;\n    ct state established,related accept\n    iifname \"{wg}\" accept\n    oifname \"{wg}\" accept\n    ct status dnat drop\n  }}\n",
        wg = WG_IFACE,
        port = wg_port
    )
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("lockdown", |cx| lockdown(cx, opts))
}

fn lockdown(cx: &mut Cx, opts: Opts) -> anyhow::Result<i32> {
    let existing: Option<State> = cx
        .ctx
        .read(STATE)?
        .and_then(|t| serde_json::from_str(&t).ok());
    if let Some(st) = existing {
        if opts.keep {
            if !fw::exists(cx, &LOCKDOWN) && !cx.ctx.dry_run {
                return Ok(cx.fail(
                    "the lockdown rules are not loaded any more",
                    "start again: firstboot unlock, then firstboot lockdown",
                ));
            }
            fw::make_permanent(cx, &LOCKDOWN)?;
            let mut st = st;
            st.permanent = true;
            cx.write_json(STATE, &st, 0o600)?;
            cx.ok(
                "The lockdown is permanent",
                "it survives a reboot; firstboot unlock lifts it",
            );
            return Ok(exit::DONE);
        }
        cx.emit(
            Tag::Ok,
            "the server is already in lockdown",
            Some(&format!(
                "since {}{}",
                util::fmt_date(st.since),
                if st.permanent {
                    ""
                } else {
                    " · lifts itself unless you run: firstboot lockdown --keep"
                }
            )),
            json!({"kind":"lockdown","active":true,"permanent":st.permanent}),
        );
        return Ok(exit::DONE);
    }
    if opts.keep {
        return Ok(cx.fail(
            "the server is not in lockdown",
            "start it with: firstboot lockdown",
        ));
    }
    if !(1..=240).contains(&opts.minutes) {
        cx.emit(
            Tag::Fail,
            "the window is between 1 and 240 minutes",
            None,
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    }
    if !cx.sys.which("nft") {
        cx.warn(
            "nftables is not installed",
            "nothing was changed; run: firstboot setup",
        );
        return Ok(exit::FAILED);
    }
    let wg = common::wg_server(cx);
    let wg_up = cx
        .query(Cmd::new("wg").args(["show", WG_IFACE]))
        .is_some_and(|o| o.ok());
    if (wg.is_none() || !wg_up) && !opts.allow_no_vpn {
        return Ok(cx.refuse(
            "there is no working VPN to come back through",
            "SSH would be closed and only your provider's console would remain; set up WireGuard (firstboot vpn add) or pass --allow-no-vpn",
        ));
    }
    let wg_port = wg.map(|w| w.port).unwrap_or(51820);
    crate::confirm_r!(cx, &format!("Close every public port except WireGuard ({wg_port}/udp)? Open connections stay up; it lifts itself in {} minutes unless you confirm.", opts.minutes));
    match fw::apply(
        cx,
        &LOCKDOWN,
        &rules(wg_port),
        &["unlock", "--yes"],
        opts.minutes,
    )? {
        Ok(()) => {}
        Err(e) => return Ok(cx.fail("the lockdown was not applied", &e)),
    }
    let mut reg: mcp::Registry = cx.read_json(mcp::REGISTRY)?;
    let mcp_was_on = !reg.disabled;
    if mcp_was_on {
        mcp::set_disabled(cx, &mut reg, true, "lockdown")?;
    }
    cx.write_json(
        STATE,
        &State {
            since: cx.now,
            wg_port,
            permanent: false,
            deadman_minutes: opts.minutes,
            mcp_was_on,
        },
        0o600,
    )?;
    cx.emit(
        Tag::Ok,
        "Lockdown: every public port is closed but WireGuard",
        Some(&format!(
            "{wg_port}/udp stays open · open connections stay up"
        )),
        json!({"kind":"lockdown","active":true,"wg_port":wg_port}),
    );
    cx.ok("Deploys and automatic updates are paused", "");
    cx.emit(
        Tag::Warn,
        &format!("It lifts itself in {} minutes", opts.minutes),
        Some("check that you can reach the server through the VPN, then confirm"),
        json!({"kind":"deadman","minutes":opts.minutes}),
    );
    cx.next("firstboot lockdown --keep");
    Ok(exit::DONE)
}

pub fn unlock(_o: UnlockOpts, cx: &mut Cx) -> i32 {
    cx.guard("unlock", |cx| {
        let st: Option<State> = cx
            .ctx
            .read(STATE)?
            .and_then(|t| serde_json::from_str(&t).ok());
        let loaded = fw::exists(cx, &LOCKDOWN);
        let Some(st) = st else {
            if loaded {
                fw::remove(cx, &LOCKDOWN)?;
                cx.ok("A stray lockdown table was removed", "");
            } else {
                cx.ok("the server is not in lockdown", "");
            }
            return Ok(exit::DONE);
        };
        fw::remove(cx, &LOCKDOWN)?;
        cx.ok(
            "Public ports are open again",
            "the lockdown table was removed",
        );
        let mut reg: mcp::Registry = cx.read_json(mcp::REGISTRY)?;
        if st.mcp_was_on && reg.disabled && reg.disabled_by.as_deref() == Some("lockdown") {
            mcp::set_disabled(cx, &mut reg, false, "lockdown")?;
        }
        if !cx.ctx.dry_run {
            let _ = std::fs::remove_file(cx.path(STATE));
        }
        cx.ok("Deploys and automatic updates resume", "");
        cx.next("firstboot check");
        Ok(exit::DONE)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    fn sys() -> FakeSys {
        FakeSys::new()
            .on("wg show wg0", Out::good("interface: wg0\n"))
            .on(
                "nft list table inet firstboot_lockdown",
                Out::good("table inet firstboot_lockdown {}\n"),
            )
    }

    fn with_wg(d: &tempfile::TempDir) {
        let f = d.path().join("etc/wireguard/wg0.conf");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(
            f,
            "[Interface]\nAddress = 10.44.0.1/24\nListenPort = 51821\n",
        )
        .unwrap();
    }

    fn opts() -> Opts {
        Opts {
            keep: false,
            minutes: 10,
            allow_no_vpn: false,
        }
    }

    #[test]
    fn the_rules_keep_only_wireguard_and_the_vpn() {
        let r = rules(51821);
        for needle in [
            "ct state established,related accept",
            "iifname \"wg0\" accept",
            "udp dport 51821 accept",
            "ct status dnat drop",
            "    drop\n",
        ] {
            assert!(r.contains(needle), "{needle}");
        }
        assert!(!r.contains("dport 22") && !r.contains("dport 80") && !r.contains("dport 443"));
    }

    #[test]
    fn lockdown_loads_rules_arms_the_timer_and_pauses_things() {
        let (mut cx, d, s) = cx_with(sys());
        with_wg(&d);
        cx.yes = true;
        let mut reg = mcp::Registry::default();
        reg.clients.push(mcp::Client {
            name: "x".into(),
            ..mcp::Client::default()
        });
        cx.write_json(mcp::REGISTRY, &reg, 0o600).unwrap();
        assert_eq!(run(opts(), &mut cx), 0, "{:?}", tags(&cx));
        let file =
            std::fs::read_to_string(d.path().join("etc/firstboot/nft/lockdown.nft")).unwrap();
        assert!(
            file.contains("udp dport 51821 accept")
                && file.starts_with("table inet firstboot_lockdown\ndelete table")
        );
        assert!(s
            .calls()
            .iter()
            .any(|c| c.contains("--on-active=10min") && c.ends_with("unlock --yes")));
        assert!(cx.lockdown_active());
        let reg: mcp::Registry = serde_json::from_str(
            &std::fs::read_to_string(d.path().join("etc/firstboot/mcp/clients.json")).unwrap(),
        )
        .unwrap();
        assert!(reg.disabled && reg.disabled_by.as_deref() == Some("lockdown"));
        // a second run is a no-op
        let n = s.calls().len();
        assert_eq!(run(opts(), &mut cx), 0);
        assert_eq!(s.calls().len(), n);
    }

    #[test]
    fn keep_makes_it_permanent_and_unlock_reverses_everything() {
        let (mut cx, d, s) = cx_with(sys());
        with_wg(&d);
        cx.yes = true;
        run(opts(), &mut cx);
        assert_eq!(
            run(
                Opts {
                    keep: true,
                    ..opts()
                },
                &mut cx
            ),
            0
        );
        assert!(s.called("systemctl enable firstboot-lockdown.service"));
        assert!(d
            .path()
            .join("etc/systemd/system/firstboot-lockdown.service")
            .exists());
        assert_eq!(unlock(UnlockOpts {}, &mut cx), 0);
        assert!(!cx.lockdown_active());
        assert!(s.called("nft delete table inet firstboot_lockdown"));
        assert!(!d.path().join("etc/firstboot/nft/lockdown.nft").exists());
        let reg: mcp::Registry = serde_json::from_str(
            &std::fs::read_to_string(d.path().join("etc/firstboot/mcp/clients.json")).unwrap(),
        )
        .unwrap();
        assert!(!reg.disabled);
    }

    #[test]
    fn no_vpn_means_refused() {
        let (mut cx, _d, s) =
            cx_with(FakeSys::new().on("wg show", Out::with(1, "", "no such device")));
        cx.yes = true;
        assert_eq!(run(opts(), &mut cx), 4);
        assert!(!s.called("nft -f") && !s.called("systemd-run"));
        assert_eq!(
            run(
                Opts {
                    allow_no_vpn: true,
                    ..opts()
                },
                &mut cx
            ),
            0
        );
    }

    #[test]
    fn a_confirmation_is_needed_and_nftables_must_exist() {
        let (mut cx, d, _s) = cx_with(sys());
        with_wg(&d);
        assert_eq!(run(opts(), &mut cx), 3);
        assert!(!cx.lockdown_active());
        let (mut cx2, _d2, _s2) = cx_with(FakeSys::new().missing("nft"));
        assert_eq!(run(opts(), &mut cx2), 1);
        assert!(has(&cx2, "warn", "nftables is not installed"));
    }
}
