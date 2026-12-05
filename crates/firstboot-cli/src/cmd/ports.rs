//! `firstboot ports`: what the internet sees, and why each entry is open.

use clap::Args;
use firstboot_core::{exit, Tag};
use serde_json::json;

use super::common;
use crate::cx::Cx;
use crate::sys::docker::Published;
use crate::sys::nft::{Ruleset, Verdict};
use crate::sys::ss::{self, Listener, Reach};
use crate::sys::Cmd;
use crate::util::Net;

#[derive(Args, Debug)]
#[command(
    about = "What the internet sees, and why each entry is open",
    long_about = "Lists every port the machine listens on that the internet can reach: what is listening, why it is open,\nand whether the firewall lets connections through. Reads `ss`, the nftables rules and the ports published by containers.\nAnything open that FirstBoot does not expect is a warning and the exit code is 1.",
    after_long_help = "Examples:\n  firstboot ports            only what the internet can reach\n  firstboot ports --all      also what is private, on the VPN or on this machine only\n  firstboot ports --json     for scripts"
)]
pub struct Opts {
    /// Also list ports that only this machine or the VPN can reach
    #[arg(long, short = 'a')]
    all: bool,
}

impl Opts {
    pub fn all() -> Opts {
        Opts { all: true }
    }
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub proto: String,
    pub port: u16,
    pub addr: String,
    pub process: Option<String>,
    pub reach: Reach,
    /// None when the firewall rules could not be read.
    pub verdict: Option<Verdict>,
    pub container: Option<String>,
    pub why: String,
    pub expected: bool,
}

impl Entry {
    /// True when a connection from the internet gets through.
    pub fn exposed(&self) -> bool {
        self.reach == Reach::Any
            && !matches!(
                self.verdict,
                Some(Verdict::Closed) | Some(Verdict::Interface(_))
            )
    }

    pub fn state_text(&self) -> String {
        match (&self.reach, &self.verdict) {
            (Reach::Local, _) => "this machine only".into(),
            (Reach::Private, _) => "private network only".into(),
            (_, None) => "firewall rules not readable".into(),
            (_, Some(Verdict::Open)) if self.container.is_some() => {
                "open (container ports skip the input rules)".into()
            }
            (_, Some(Verdict::Open)) => "open to the internet".into(),
            (_, Some(Verdict::Closed)) => "blocked by the firewall".into(),
            (_, Some(Verdict::Interface(i))) => format!("only through {i}"),
            (_, Some(Verdict::Limited)) => "open to some addresses only".into(),
        }
    }
}

pub struct Inputs<'a> {
    pub listeners: Vec<Listener>,
    pub rules: Option<&'a Ruleset>,
    pub published: Vec<Published>,
    /// Ports the owner confirmed for apps (`/etc/firstboot/ports.json`).
    pub declared: Vec<common::OpenPort>,
    pub vpn_net: Option<Net>,
    pub wg_port: u16,
}

pub fn build(inp: &Inputs) -> Vec<Entry> {
    let mut out = Vec::new();
    for l in &inp.listeners {
        let reach = l.reach(inp.vpn_net.as_ref());
        let docker = inp
            .published
            .iter()
            .find(|p| {
                p.host_port == l.port
                    && p.proto == l.proto
                    && (l.process.as_deref() == Some("docker-proxy")
                        || l.process.is_none()
                        || p.host_ip == l.addr
                        || p.host_ip == "0.0.0.0")
            })
            .filter(|_| {
                matches!(
                    l.process.as_deref(),
                    Some("docker-proxy")
                        | Some("rootlesskit")
                        | Some("dockerd")
                        | Some("kiri")
                        | None
                )
            });
        let verdict = match (reach, inp.rules) {
            (Reach::Any, Some(rs)) => Some(match &docker {
                Some(_) if !rs.forward_guarded() => Verdict::Open,
                Some(_) => Verdict::Closed,
                None => rs.input_verdict(&l.proto, l.port),
            }),
            _ => None,
        };
        let (why, expected) = explain(l, docker.map(|p| p.container.as_str()), inp);
        out.push(Entry {
            proto: l.proto.clone(),
            port: l.port,
            addr: l.addr.clone(),
            process: l.process.clone(),
            reach,
            verdict,
            container: docker.map(|p| p.container.clone()),
            why,
            expected,
        });
    }
    out.sort_by_key(|e| (e.reach != Reach::Any, e.port, e.proto.clone()));
    // an IPv4 and an IPv6 listener of the same service are one line
    out.dedup_by(|b, a| {
        let same =
            a.proto == b.proto && a.port == b.port && a.process == b.process && a.reach == b.reach;
        if same && a.addr != b.addr {
            a.addr = format!("{} and {}", a.addr, b.addr);
        }
        same
    });
    out
}

fn explain(l: &Listener, container: Option<&str>, inp: &Inputs) -> (String, bool) {
    let proc = l.process.as_deref().unwrap_or("");
    // true when the internet cannot reach it: nothing needs explaining
    let internal = l.reach(inp.vpn_net.as_ref()) != Reach::Any;
    if let Some(c) = container {
        let app = c
            .strip_prefix("fb-")
            .and_then(|r| r.rsplit_once('-'))
            .and_then(|(r, _)| r.rsplit_once('-'))
            .map(|(a, _)| a.to_string());
        let declared = inp
            .declared
            .iter()
            .any(|d| d.port == l.port && d.protocol == l.proto);
        return match (app, declared) {
            (Some(app), true) => (
                format!("the app {app} asked for this port and you confirmed it"),
                true,
            ),
            (Some(app), false) => (
                format!(
                    "the app {app} published it on every address; use `firstboot app hide {app}`"
                ),
                internal,
            ),
            (None, _) => (
                format!("container {c} published it; apps should stay behind the proxy"),
                internal,
            ),
        };
    }
    if l.proto == "udp" && l.port == inp.wg_port && (proc.is_empty() || proc.contains("wg")) {
        return ("WireGuard, your private network".into(), true);
    }
    if inp
        .declared
        .iter()
        .any(|d| d.port == l.port && d.protocol == l.proto)
    {
        return (
            "an app port you confirmed (firstboot app port)".into(),
            true,
        );
    }
    match (l.proto.as_str(), l.port, proc) {
        ("tcp", _, "sshd") | ("tcp", 22, _) => ("SSH, so you can log in (keys only)".into(), true),
        ("tcp", 80, "nginx") | ("tcp", 80, "") => ("web: certificate checks and the redirect to https".into(), true),
        ("tcp", 443, "nginx") | ("tcp", 443, "") => ("web: your apps over https".into(), true),
        (_, _, "nginx") => ("a web listener of nginx that is not on 80 or 443".into(), internal),
        (_, 53, p) if p.contains("systemd-resolve") => ("this machine's own DNS cache".into(), internal),
        (_, 53, _) => ("a DNS resolver: reachable from the internet it can be abused; it should listen on the VPN address only".into(), internal),
        ("tcp", 4000, "blocky") => ("the ad blocker's control API; it should stay on the VPN".into(), internal),
        (_, _, "crowdsec") => ("CrowdSec's local API; it should stay on this machine".into(), internal),
        (_, _, "blocky") => ("the ad blocker".into(), internal),
        (_, _, "systemd-resolve") | (_, _, "chronyd") | (_, _, "systemd-timesyn") => ("a system service on this machine".into(), internal),
        (_, _, "") => ("unknown: the process is not visible (run as root to see it)".into(), internal),
        (_, _, p) if internal => (format!("{p}: only this machine or the private network can reach it"), true),
        (_, _, p) => (format!("{p}: FirstBoot did not set this up; close it unless you know why it is open"), false),
    }
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    let entries = match collect(cx) {
        Ok((e, notes)) => {
            for n in notes {
                cx.warn(&n, "");
            }
            e
        }
        Err(e) => return cx.fail("cannot list the listening ports", &e),
    };
    let mut attention = 0;
    let mut shown = 0;
    for e in &entries {
        if !opts.all && e.reach != Reach::Any {
            continue;
        }
        shown += 1;
        let tag = if e.reach != Reach::Any || !e.exposed() || e.expected {
            Tag::Ok
        } else {
            attention += 1;
            Tag::Warn
        };
        let who = e.process.clone().unwrap_or_else(|| "?".into());
        let msg = format!("{}/{} {} ({})", e.proto, e.port, who, e.addr);
        let ev = format!("{} · {}", e.state_text(), e.why);
        cx.emit(
            tag,
            &msg,
            Some(&ev),
            json!({"kind":"port","protocol":e.proto,"port":e.port,"address":e.addr,"process":e.process,
                   "reach": match e.reach { Reach::Local=>"local", Reach::Private=>"private", Reach::Any=>"any" },
                   "firewall": match &e.verdict { None=>"unknown".to_string(), Some(Verdict::Open)=>"open".into(), Some(Verdict::Closed)=>"closed".into(), Some(Verdict::Interface(i))=>format!("interface:{i}"), Some(Verdict::Limited)=>"limited".into() },
                   "internet": e.exposed(), "container": e.container, "why": e.why, "expected": e.expected}),
        );
    }
    if shown == 0 {
        cx.ok(
            "nothing is open to the internet",
            "no listening port is reachable",
        );
    }
    if attention > 0 {
        cx.next("firstboot check");
        exit::FAILED
    } else {
        exit::DONE
    }
}

/// Reads the machine: listeners, firewall, published ports. The second value holds notes about what could not be read.
pub fn collect(cx: &mut Cx) -> Result<(Vec<Entry>, Vec<String>), String> {
    let out = cx
        .query(Cmd::new("ss").args(["-H", "-ltnup"]))
        .ok_or("`ss` is not installed (package iproute2)")?;
    if !out.ok() {
        return Err(out.reason());
    }
    let listeners = ss::parse_ss(&out.stdout);
    let mut notes = Vec::new();
    let rules = match common::nft_ruleset(cx) {
        Ok(r) => Some(r),
        Err(e) => {
            notes.push(format!(
                "the firewall rules cannot be read ({e}); results show what is listening only"
            ));
            None
        }
    };
    let published = match crate::sys::docker::detect(cx) {
        Some(rt) => crate::sys::docker::published(cx, &rt).unwrap_or_default(),
        None => vec![],
    };
    let wg_port = common::wg_server(cx).map(|s| s.port).unwrap_or(51820);
    let inp = Inputs {
        listeners,
        rules: rules.as_ref(),
        published,
        declared: common::open_ports(cx),
        vpn_net: common::vpn_net(cx),
        wg_port,
    };
    Ok((build(&inp), notes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::{nft, Out};

    fn inputs<'a>(
        ss_text: &str,
        rules: Option<&'a Ruleset>,
        published: Vec<Published>,
    ) -> Inputs<'a> {
        Inputs {
            listeners: ss::parse_ss(ss_text),
            rules,
            published,
            declared: vec![],
            vpn_net: None,
            wg_port: 51820,
        }
    }

    #[test]
    fn open_expected_and_blocked() {
        let rs = nft::parse(nft::SAMPLE).unwrap();
        let ss_text = "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=82,fd=3))\n\
                       tcp LISTEN 0 4096 0.0.0.0:3306 0.0.0.0:* users:((\"mysqld\",pid=90,fd=3))\n\
                       udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\n\
                       tcp LISTEN 0 4096 127.0.0.1:631 0.0.0.0:*\n";
        let e = build(&inputs(ss_text, Some(&rs), vec![]));
        let ssh = e.iter().find(|e| e.port == 22).unwrap();
        assert!(ssh.expected && ssh.exposed());
        let my = e.iter().find(|e| e.port == 3306).unwrap();
        assert!(!my.exposed(), "the firewall blocks mysql");
        assert_eq!(my.verdict, Some(Verdict::Closed));
        let wg = e.iter().find(|e| e.port == 51820).unwrap();
        assert!(wg.expected && wg.why.contains("WireGuard"));
        assert_eq!(e.last().unwrap().reach, Reach::Local);
    }

    #[test]
    fn a_docker_port_skips_the_input_rules() {
        let rs = nft::parse(r#"{"nftables":[{"chain":{"family":"inet","table":"fb","name":"input","hook":"input","prio":0,"policy":"drop"}}]}"#).unwrap();
        let published = vec![Published {
            container: "fb-blog-web-1".into(),
            host_ip: "0.0.0.0".into(),
            host_port: 8081,
            container_port: 80,
            proto: "tcp".into(),
        }];
        let ss_text =
            "tcp LISTEN 0 4096 0.0.0.0:8081 0.0.0.0:* users:((\"docker-proxy\",pid=5,fd=4))\n";
        let e = build(&inputs(ss_text, Some(&rs), published));
        assert_eq!(e[0].container.as_deref(), Some("fb-blog-web-1"));
        assert!(e[0].exposed() && !e[0].expected);
        assert!(e[0].why.contains("blog"));
    }

    #[test]
    fn the_command_lists_what_it_finds_and_exits_1_on_surprises() {
        let sys = FakeSys::new()
            .on("ss -H -ltnup", Out::good("tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\ntcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:((\"redis-server\",pid=2,fd=6))\n"))
            .on("nft -j list ruleset", Out::good(nft::SAMPLE))
            .missing("docker")
            .missing("kiri");
        let (mut cx, _d, _s) = cx_with(sys);
        let code = run(Opts { all: false }, &mut cx);
        // redis is not allowed by the sample rules: closed, so only ssh shows as open and nothing needs attention
        assert_eq!(code, 0, "{:?}", tags(&cx));
        assert!(cx
            .records
            .iter()
            .any(|r| r["kind"] == "port" && r["port"] == 22 && r["internet"] == true));
    }

    #[test]
    fn an_unexpected_open_port_needs_attention() {
        let open_all = r#"{"nftables":[{"table":{"family":"inet","name":"t"}}]}"#;
        let sys = FakeSys::new()
            .on("ss -H", Out::good("tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:((\"redis-server\",pid=2,fd=6))\n"))
            .on("nft", Out::good(open_all))
            .missing("docker")
            .missing("kiri");
        let (mut cx, _d, _s) = cx_with(sys);
        assert_eq!(run(Opts { all: false }, &mut cx), 1);
        assert!(has(&cx, "warn", "tcp/6379"));
    }

    #[test]
    fn missing_tools_are_said_plainly() {
        let (mut cx, _d, _s) = cx_with(FakeSys::new().missing("ss"));
        assert_eq!(run(Opts { all: false }, &mut cx), 1);
        assert!(has(&cx, "fail", "cannot list"));
    }
}
