//! `firstboot trust`: addresses that are never banned. One list (`/etc/firstboot/exceptions.json`), applied to CrowdSec's allowlist.

use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use serde_json::json;

use super::common::{self, Entry, Exceptions, EXCEPTIONS};
use crate::cx::Cx;
use crate::sys::Cmd;
use crate::util::{self, Net};

pub const ALLOWLIST: &str = "firstboot";
const MAX_ENTRIES: usize = 64;

#[derive(Args, Debug)]
#[command(
    about = "Addresses that are never banned",
    long_about = "Trusted addresses are never banned by CrowdSec and never rate-limited. The server's own addresses, the VPN network and\nloopback are always trusted. Add your home or office address so that a typo cannot ban you. An entry can expire.\nNever wider than a /16 (IPv4) or a /48 (IPv6); at most 64 entries.",
    after_long_help = "Examples:\n  firstboot trust list\n  firstboot trust add 203.0.113.7 --for 30d --reason \"home\"\n  firstboot trust add 198.51.100.0/24 --name office\n  firstboot trust remove 203.0.113.7"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd2,
}

#[derive(Subcommand, Debug)]
enum Cmd2 {
    /// List trusted addresses
    List,
    /// Trust an address or a network
    #[command(
        after_long_help = "Examples:\n  firstboot trust add 203.0.113.7 --for 30d --reason \"home\"\n  firstboot trust add 198.51.100.0/24 --name office"
    )]
    Add {
        /// An address (203.0.113.7) or a network (198.51.100.0/24)
        address: String,
        /// For how long (7d, 24h); no expiry by default
        #[arg(long = "for", value_name = "DURATION")]
        duration: Option<String>,
        /// Why (shown in the list)
        #[arg(long)]
        reason: Option<String>,
        /// A name for the entry
        #[arg(long)]
        name: Option<String>,
    },
    /// Stop trusting an address
    Remove { address: String },
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("trust", |cx| {
        let writes = !matches!(opts.cmd, Cmd2::List);
        let body = |cx: &mut Cx| -> anyhow::Result<i32> {
            Ok(match opts.cmd {
                Cmd2::List => list(cx)?,
                Cmd2::Add {
                    address,
                    duration,
                    reason,
                    name,
                } => add(cx, &address, duration.as_deref(), reason, name)?,
                Cmd2::Remove { address } => remove(cx, &address)?,
            })
        };
        // exceptions.json is read, changed and written back: one process at a time
        if writes {
            common::locked(cx, "exceptions", body)?
        } else {
            body(cx)
        }
    })
}

/// The addresses that are always trusted: this machine, loopback and the VPN network.
pub fn automatic(cx: &Cx) -> Vec<(String, &'static str)> {
    let mut v: Vec<(String, &'static str)> = common::host_addresses(cx)
        .iter()
        .map(|a| (a.to_string(), "an address of this server"))
        .collect();
    if let Some(n) = common::vpn_net(cx) {
        v.push((n.to_string(), "the VPN network"));
    }
    if !v.iter().any(|(a, _)| a == "127.0.0.1") {
        v.push(("127.0.0.1".into(), "loopback"));
    }
    v
}

/// Every network that must never be banned, expired entries left out.
pub fn trusted_nets(cx: &Cx) -> Vec<Net> {
    let mut nets: Vec<Net> = automatic(cx)
        .iter()
        .filter_map(|(a, _)| Net::parse(a))
        .collect();
    if let Ok(ex) = common::load_exceptions(cx) {
        nets.extend(
            ex.entries
                .iter()
                .filter(|e| e.enabled && e.expires_at.is_none_or(|t| t > cx.now))
                .filter_map(|e| Net::parse(&e.address)),
        );
    }
    nets
}

fn list(cx: &mut Cx) -> anyhow::Result<i32> {
    let auto = automatic(cx);
    for (addr, why) in auto {
        cx.emit(
            Tag::Ok,
            &addr,
            Some(&format!("automatic · {why}")),
            json!({"kind":"trusted","address":addr,"automatic":true,"reason":why}),
        );
    }
    let ex = common::load_exceptions(cx)?;
    let now = cx.now;
    for e in &ex.entries {
        let expired = e.expires_at.is_some_and(|t| t <= now);
        let ev = format!(
            "{}{}{}",
            if e.reason.is_empty() {
                "no reason given"
            } else {
                &e.reason
            },
            e.expires_at
                .map(|t| if t > now {
                    format!(" · ends in {}", util::fmt_duration(t - now))
                } else {
                    " · expired".to_string()
                })
                .unwrap_or_default(),
            if e.added_by.is_empty() {
                String::new()
            } else {
                format!(" · added by {}", e.added_by)
            }
        );
        cx.emit(
            if expired || !e.enabled { Tag::Skip } else { Tag::Ok },
            &e.address,
            Some(&ev),
            json!({"kind":"trusted","address":e.address,"name":e.name,"automatic":false,"reason":e.reason,"added_by":e.added_by,
                   "added_at":util::rfc3339(e.added_at),"expires_at":e.expires_at.map(util::rfc3339),"enabled":e.enabled,"expired":expired}),
        );
    }
    if ex.entries.is_empty() {
        cx.info("No address was added by hand. Add yours with: firstboot trust add <address>");
    }
    Ok(exit::DONE)
}

/// Runs cscli. `Err(code)` when it is missing or too old, with the message already printed.
pub fn cscli(cx: &mut Cx, args: &[&str], mutating: bool) -> Result<crate::sys::Out, i32> {
    let cmd = Cmd::new("cscli").args(args);
    let out = if mutating {
        cx.mutate(cmd)
    } else {
        cx.query(cmd)
    };
    match out {
        None => {
            cx.warn(
                "CrowdSec is not installed",
                "install it with: firstboot setup",
            );
            Err(exit::FAILED)
        }
        Some(o)
            if !o.ok()
                && (o.stderr.contains("unknown command") || o.stderr.contains("unknown flag")) =>
        {
            cx.warn(
                "this CrowdSec is too old for this command",
                "allowlists need CrowdSec 1.6.8 or newer",
            );
            Err(exit::FAILED)
        }
        Some(o) => Ok(o),
    }
}

fn who() -> String {
    std::env::var("SUDO_USER")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "cli".into())
}

fn add(
    cx: &mut Cx,
    address: &str,
    duration: Option<&str>,
    reason: Option<String>,
    name: Option<String>,
) -> anyhow::Result<i32> {
    let Some(net) = Net::parse(address) else {
        cx.emit(
            Tag::Fail,
            &format!("`{address}` is not an address"),
            Some("write 203.0.113.7 or 198.51.100.0/24"),
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    };
    if net.too_wide() {
        return Ok(cx.refuse(
            &format!("{net} is too wide to trust"),
            "a trusted network is a /16 (IPv4) or a /48 (IPv6) at most",
        ));
    }
    if common::unattended(cx) && common::too_wide_unattended(&net) {
        return Ok(cx.refuse(
            &format!("{net} is too wide to trust without a person at a terminal"),
            "from the panel, MCP or a script a trusted network is a /24 (IPv4) or a /64 (IPv6) at most",
        ));
    }
    let expires = match duration {
        None => None,
        Some(d) => match util::parse_duration(d).filter(|s| *s >= 60) {
            Some(s) => Some(cx.now + s),
            None => {
                cx.emit(
                    Tag::Fail,
                    &format!("`{d}` is not a duration"),
                    Some("try 24h or 30d"),
                    json!({"usage":true}),
                );
                return Ok(exit::USAGE);
            }
        },
    };
    let mut ex: Exceptions = common::load_exceptions(cx)?;
    let key = net.to_string();
    let existing = ex
        .entries
        .iter()
        .position(|e| Net::parse(&e.address).map(|n| n.to_string()) == Some(key.clone()));
    if existing.is_none() && ex.entries.len() >= MAX_ENTRIES {
        return Ok(cx.refuse(
            "the list is full",
            "at most 64 trusted entries: remove one first",
        ));
    }
    let entry = Entry {
        address: key.clone(),
        name: name.unwrap_or_default(),
        reason: reason.unwrap_or_else(|| "added by hand".into()),
        added_by: who(),
        added_at: cx.now,
        expires_at: expires,
        enabled: true,
    };
    match existing {
        Some(i) => ex.entries[i] = entry.clone(),
        None => ex.entries.push(entry.clone()),
    }
    cx.write_json(EXCEPTIONS, &ex, 0o644)?;
    cx.ok(
        &format!("{key} is trusted"),
        &format!(
            "{}{}",
            entry.reason,
            expires
                .map(|t| format!(" · for {}", util::fmt_duration(t - cx.now)))
                .unwrap_or_default()
        ),
    );

    // CrowdSec's own allowlist; `create` fails when it already exists, which is fine
    let created = cscli(
        cx,
        &[
            "allowlists",
            "create",
            ALLOWLIST,
            "-d",
            "FirstBoot trusted addresses",
        ],
        true,
    );
    let Ok(_) = created else {
        return Ok(exit::FAILED);
    };
    let mut args: Vec<String> = ["allowlists", "add", ALLOWLIST, &key]
        .iter()
        .map(|s| s.to_string())
        .collect();
    if let Some(t) = expires {
        args.push("-e".into());
        args.push(format!("{}s", t - cx.now));
    }
    args.push("-d".into());
    args.push(entry.reason.clone());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match cscli(cx, &refs, true) {
        Ok(o) if o.ok() => {
            cx.ok("CrowdSec will never ban it", "added to the allowlist");
            Ok(exit::DONE)
        }
        Ok(o) => Ok(cx.fail("CrowdSec refused the entry", &o.reason())),
        Err(c) => Ok(c),
    }
}

fn remove(cx: &mut Cx, address: &str) -> anyhow::Result<i32> {
    let Some(net) = Net::parse(address) else {
        cx.emit(
            Tag::Fail,
            &format!("`{address}` is not an address"),
            None,
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    };
    let key = net.to_string();
    if automatic(cx)
        .iter()
        .any(|(a, _)| Net::parse(a).map(|n| n.to_string()) == Some(key.clone()))
    {
        return Ok(cx.refuse(&format!("{key} cannot be removed"), "it is an address of this server, the VPN or loopback: banning it could cut the server off from itself"));
    }
    let mut ex = common::load_exceptions(cx)?;
    let before = ex.entries.len();
    ex.entries
        .retain(|e| Net::parse(&e.address).map(|n| n.to_string()) != Some(key.clone()));
    if ex.entries.len() == before {
        return Ok(cx.fail(
            &format!("{key} is not in the trusted list"),
            "see: firstboot trust list",
        ));
    }
    crate::confirm_r!(
        cx,
        &format!("Stop trusting {key}? CrowdSec may ban it from now on.")
    );
    cx.write_json(EXCEPTIONS, &ex, 0o644)?;
    cx.ok(
        &format!("{key} is no longer trusted"),
        "removed from the list",
    );
    match cscli(cx, &["allowlists", "remove", ALLOWLIST, &key], true) {
        Ok(_) => Ok(exit::DONE),
        Err(c) => Ok(c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    fn sys() -> FakeSys {
        FakeSys::new().on("ip -o addr", Out::good("1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 203.0.113.5/24 scope global eth0\n"))
    }

    fn add_args(addr: &str, d: Option<&str>) -> Opts {
        Opts {
            cmd: Cmd2::Add {
                address: addr.into(),
                duration: d.map(String::from),
                reason: Some("home".into()),
                name: None,
            },
        }
    }

    #[test]
    fn add_writes_the_list_and_the_allowlist() {
        let (mut cx, d, s) = cx_with(sys());
        assert_eq!(run(add_args("198.51.100.7", Some("30d")), &mut cx), 0);
        let ex: Exceptions = serde_json::from_str(
            &std::fs::read_to_string(d.path().join("etc/firstboot/exceptions.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(ex.entries[0].address, "198.51.100.7");
        assert_eq!(ex.entries[0].expires_at, Some(1_800_000_000 + 30 * 86_400));
        assert!(s.called("cscli allowlists create firstboot"));
        assert!(s
            .calls()
            .iter()
            .any(|c| c
                .starts_with("cscli allowlists add firstboot 198.51.100.7 -e 2592000s -d home")));
        assert_eq!(run(add_args("198.51.100.7", None), &mut cx), 0);
        let ex: Exceptions = serde_json::from_str(
            &std::fs::read_to_string(d.path().join("etc/firstboot/exceptions.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(ex.entries.len(), 1, "adding twice updates the entry");
    }

    #[test]
    fn wide_networks_and_junk_are_refused() {
        let (mut cx, _d, _s) = cx_with(sys());
        assert_eq!(run(add_args("10.0.0.0/8", None), &mut cx), 4);
        assert_eq!(
            run(add_args("198.51.0.0/16", None), &mut cx),
            4,
            "wider than a /24 needs a person at a terminal"
        );
        assert_eq!(run(add_args("not-an-ip", None), &mut cx), 2);
        assert_eq!(run(add_args("198.51.100.7", Some("soon")), &mut cx), 2);
    }

    #[test]
    fn without_crowdsec_the_list_is_kept_and_the_exit_is_1() {
        let (mut cx, d, _s) = cx_with(sys().missing("cscli"));
        assert_eq!(run(add_args("198.51.100.7", None), &mut cx), 1);
        assert!(has(&cx, "warn", "CrowdSec is not installed"));
        assert!(d.path().join("etc/firstboot/exceptions.json").exists());
    }

    #[test]
    fn the_list_is_capped_at_64() {
        let (mut cx, d, _s) = cx_with(sys());
        let entries: Vec<Entry> = (0..64)
            .map(|i| Entry {
                address: format!("198.51.100.{i}"),
                enabled: true,
                ..Entry::default()
            })
            .collect();
        std::fs::create_dir_all(d.path().join("etc/firstboot")).unwrap();
        std::fs::write(
            d.path().join("etc/firstboot/exceptions.json"),
            serde_json::to_string(&Exceptions { entries }).unwrap(),
        )
        .unwrap();
        assert_eq!(run(add_args("192.0.2.9", None), &mut cx), 4);
    }

    #[test]
    fn automatic_entries_cannot_be_removed() {
        let (mut cx, _d, _s) = cx_with(sys());
        cx.yes = true;
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Remove {
                        address: "203.0.113.5".into()
                    }
                },
                &mut cx
            ),
            4
        );
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Remove {
                        address: "192.0.2.9".into()
                    }
                },
                &mut cx
            ),
            1
        );
    }

    #[test]
    fn list_shows_automatic_and_manual_entries() {
        let (mut cx, _d, _s) = cx_with(sys());
        run(add_args("198.51.100.7", None), &mut cx);
        cx.records.clear();
        assert_eq!(run(Opts { cmd: Cmd2::List }, &mut cx), 0);
        assert!(cx
            .records
            .iter()
            .any(|r| r["address"] == "203.0.113.5" && r["automatic"] == true));
        assert!(cx
            .records
            .iter()
            .any(|r| r["address"] == "198.51.100.7" && r["automatic"] == false));
    }
}
