//! `firstboot ban`: blocked addresses, through CrowdSec's decisions.

use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use serde_json::json;

use super::{common, trust};
use crate::cx::Cx;
use crate::sys::cscli;
use crate::util::{self, Net};

#[derive(Args, Debug)]
#[command(
    about = "Blocked addresses",
    long_about = "Lists, adds and removes bans (CrowdSec decisions). A ban is refused when it would cut you or the server off: trusted\naddresses, the server's own addresses and the address you are connected from are never banned. Without a person at a terminal (the\npanel, MCP, a script, --json) the address you connect from is unknown, so a ban is a /24 (IPv4) or a /64 (IPv6) at most.",
    after_long_help = "Examples:\n  firstboot ban list\n  firstboot ban add 198.51.100.4 --for 1d --reason \"scanning\"\n  firstboot ban why 198.51.100.4\n  firstboot ban remove 198.51.100.4"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd2,
}

#[derive(Subcommand, Debug)]
enum Cmd2 {
    /// List active bans
    List {
        /// Include the shared community lists (thousands of lines)
        #[arg(long, short = 'a')]
        all: bool,
    },
    /// Ban an address or a network
    #[command(
        after_long_help = "Examples:\n  firstboot ban add 198.51.100.4\n  firstboot ban add 198.51.100.4 --for 7d --reason \"scanning\"\n  firstboot ban add 198.51.100.0/24 --for 12h"
    )]
    Add {
        address: String,
        /// For how long (1d by default)
        #[arg(long = "for", value_name = "DURATION", default_value = "1d")]
        duration: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Lift a ban
    Remove { address: String },
    /// Why is this address blocked (or not)?
    Why { address: String },
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("ban", |cx| {
        Ok(match opts.cmd {
            Cmd2::List { all } => list(cx, all),
            Cmd2::Add {
                address,
                duration,
                reason,
            } => add(cx, &address, &duration, reason),
            Cmd2::Remove { address } => remove(cx, &address),
            Cmd2::Why { address } => why(cx, &address),
        })
    })
}

fn list(cx: &mut Cx, all: bool) -> i32 {
    let mut args = vec!["decisions", "list", "-o", "json"];
    if all {
        args.push("-a");
    }
    let o = match trust::cscli(cx, &args, false) {
        Ok(o) => o,
        Err(c) => return c,
    };
    if !o.ok() {
        return cx.fail("cannot read the bans", &o.reason());
    }
    let ds = cscli::parse_decisions(&o.stdout);
    if ds.is_empty() {
        cx.ok("no address is banned right now", "");
    }
    for d in ds {
        cx.emit(
            Tag::Ok,
            &d.value,
            Some(&format!("{} · {} · {} left", d.kind, cscli::explain_origin(&d), d.duration)),
            json!({"kind":"decision","address":d.value,"scope":d.scope,"type":d.kind,"origin":d.origin,"scenario":d.scenario,"duration":d.duration,"id":d.id}),
        );
    }
    exit::DONE
}

fn add(cx: &mut Cx, address: &str, duration: &str, reason: Option<String>) -> i32 {
    let Some(net) = Net::parse(address) else {
        cx.emit(
            Tag::Fail,
            &format!("`{address}` is not an address"),
            Some("write 198.51.100.4 or 198.51.100.0/24"),
            json!({"usage":true}),
        );
        return exit::USAGE;
    };
    let Some(secs) = util::parse_duration(duration).filter(|s| *s >= 60) else {
        cx.emit(
            Tag::Fail,
            &format!("`{duration}` is not a duration"),
            Some("try 1d or 12h"),
            json!({"usage":true}),
        );
        return exit::USAGE;
    };
    if net.too_wide() {
        return cx.refuse(
            &format!("{net} is too wide to ban"),
            "a ban is a /16 (IPv4) or a /48 (IPv6) at most",
        );
    }
    if common::unattended(cx) && common::too_wide_unattended(&net) {
        return cx.refuse(
            &format!("{net} is too wide to ban without a person at a terminal"),
            "from the panel, MCP or a script a ban is a /24 (IPv4) or a /64 (IPv6) at most: the address you connect from cannot be checked",
        );
    }
    if let Some(t) = trust::trusted_nets(cx).iter().find(|t| t.overlaps(&net)) {
        return cx.refuse(
            &format!("{net} overlaps the trusted address {t}"),
            "trusted addresses are never banned; see: firstboot trust list",
        );
    }
    if let Some((client, _)) = common::ssh_client() {
        if net.contains(client) {
            return cx.refuse(
                &format!("{net} is the address you are connected from"),
                "banning it would cut you off",
            );
        }
    }
    let flag = if net.addr.is_ipv4() && net.prefix == 32 || net.addr.is_ipv6() && net.prefix == 128
    {
        "--ip"
    } else {
        "--range"
    };
    let key = net.to_string();
    let dur = format!("{secs}s");
    let why = reason.unwrap_or_else(|| "banned by hand with firstboot".into());
    match trust::cscli(
        cx,
        &[
            "decisions",
            "add",
            flag,
            &key,
            "--duration",
            &dur,
            "--reason",
            &why,
            "--type",
            "ban",
        ],
        true,
    ) {
        Ok(o) if o.ok() => {
            cx.ok(
                &format!("{key} is banned"),
                &format!("for {} · {why}", util::fmt_duration(secs)),
            );
            cx.next(&format!("firstboot ban why {key}"));
            exit::DONE
        }
        Ok(o) => cx.fail(&format!("CrowdSec refused to ban {key}"), &o.reason()),
        Err(c) => c,
    }
}

fn remove(cx: &mut Cx, address: &str) -> i32 {
    let Some(net) = Net::parse(address) else {
        cx.emit(
            Tag::Fail,
            &format!("`{address}` is not an address"),
            None,
            json!({"usage":true}),
        );
        return exit::USAGE;
    };
    let key = net.to_string();
    let flag = if net.prefix == 32 || net.prefix == 128 {
        "--ip"
    } else {
        "--range"
    };
    match trust::cscli(cx, &["decisions", "delete", flag, &key], true) {
        Ok(o) if o.ok() => {
            cx.ok(&format!("{key} is no longer banned"), "the ban was lifted");
            cx.info(
                "CrowdSec may ban it again if it attacks again. To stop that: firstboot trust add.",
            );
            exit::DONE
        }
        Ok(o) => cx.fail(&format!("cannot lift the ban on {key}"), &o.reason()),
        Err(c) => c,
    }
}

fn why(cx: &mut Cx, address: &str) -> i32 {
    let Some(net) = Net::parse(address) else {
        cx.emit(
            Tag::Fail,
            &format!("`{address}` is not an address"),
            None,
            json!({"usage":true}),
        );
        return exit::USAGE;
    };
    let key = net.to_string();
    let trusted = trust::trusted_nets(cx)
        .into_iter()
        .find(|t| t.contains(net.addr));
    let o = match trust::cscli(
        cx,
        &["decisions", "list", "--ip", &key, "-a", "-o", "json"],
        false,
    ) {
        Ok(o) => o,
        Err(c) => return c,
    };
    let ds = cscli::parse_decisions(&o.stdout);
    let allow = cx
        .query(crate::sys::Cmd::new("cscli").args(["allowlists", "check", &key]))
        .and_then(|o| cscli::allowlisted(&format!("{}{}", o.stdout, o.stderr)));
    if ds.is_empty() {
        cx.ok(&format!("{key} is not banned"), "no decision exists for it");
    }
    for d in &ds {
        cx.emit(
            Tag::Warn,
            &format!("{key} is banned"),
            Some(&format!("{} · {} left", cscli::explain_origin(d), d.duration)),
            json!({"kind":"decision","address":d.value,"origin":d.origin,"scenario":d.scenario,"duration":d.duration,"type":d.kind}),
        );
    }
    if let Some(t) = trusted {
        cx.ok(
            &format!("{key} is covered by the trusted address {t}"),
            "CrowdSec never bans it",
        );
    }
    if let Some(a) = allow {
        cx.ok("CrowdSec's allowlist covers it", &a);
    }
    if !ds.is_empty() {
        cx.next(&format!(
            "firstboot ban remove {key}   or   firstboot trust add {key}"
        ));
        return exit::FAILED;
    }
    exit::DONE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    fn sys() -> FakeSys {
        FakeSys::new().on(
            "ip -o addr",
            Out::good("2: eth0    inet 203.0.113.5/24 scope global eth0\n"),
        )
    }

    fn add_args(a: &str) -> Opts {
        Opts {
            cmd: Cmd2::Add {
                address: a.into(),
                duration: "1d".into(),
                reason: None,
            },
        }
    }

    #[test]
    fn a_ban_goes_to_cscli() {
        let (mut cx, _d, s) = cx_with(sys());
        assert_eq!(run(add_args("198.51.100.4"), &mut cx), 0);
        assert!(s
            .calls()
            .iter()
            .any(|c| c.starts_with("cscli decisions add --ip 198.51.100.4 --duration 86400s")));
        assert_eq!(run(add_args("198.51.100.0/24"), &mut cx), 0);
        assert!(s
            .calls()
            .iter()
            .any(|c| c.contains("--range 198.51.100.0/24")));
    }

    #[test]
    fn nothing_trusted_can_be_banned() {
        let (mut cx, _d, s) = cx_with(sys());
        assert_eq!(
            run(add_args("203.0.113.5"), &mut cx),
            4,
            "the server's own address"
        );
        assert_eq!(
            run(add_args("203.0.113.0/24"), &mut cx),
            4,
            "a network that holds it"
        );
        assert_eq!(run(add_args("127.0.0.1"), &mut cx), 4);
        assert_eq!(run(add_args("10.0.0.0/8"), &mut cx), 4, "too wide");
        assert_eq!(
            run(add_args("198.51.100.0/23"), &mut cx),
            4,
            "wider than a /24 needs a person at a terminal (the test has none)"
        );
        assert!(!s.called("cscli decisions add"));
    }

    #[test]
    fn list_and_why_read_the_decisions() {
        let j = r#"[{"id":5,"scenario":"crowdsecurity/ssh-bf","decisions":[{"id":9,"value":"198.51.100.4","scope":"Ip","type":"ban","origin":"crowdsec","duration":"3h59m"}]}]"#;
        let (mut cx, _d, _s) = cx_with(sys().on("cscli decisions list", Out::good(j)));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::List { all: false }
                },
                &mut cx
            ),
            0
        );
        assert!(cx
            .records
            .iter()
            .any(|r| r["kind"] == "decision" && r["address"] == "198.51.100.4"));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Why {
                        address: "198.51.100.4".into()
                    }
                },
                &mut cx
            ),
            1
        );
        assert!(has(&cx, "warn", "198.51.100.4 is banned"));
    }

    #[test]
    fn without_crowdsec_it_says_so_and_does_not_crash() {
        let (mut cx, _d, _s) = cx_with(sys().missing("cscli"));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::List { all: false }
                },
                &mut cx
            ),
            1
        );
        assert!(has(&cx, "warn", "CrowdSec is not installed"));
        assert_eq!(run(add_args("198.51.100.4"), &mut cx), 1);
    }
}
