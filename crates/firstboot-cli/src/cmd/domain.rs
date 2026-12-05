//! `firstboot domain`: names and certificates. FirstBoot tells you what to enter at your DNS provider, verifies it,
//! and points the proxy and the certificate request at it (HTTP-01: FirstBoot never needs access to your DNS).

use std::net::IpAddr;

use anyhow::Result;
use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{app as app_fn, common, proxy};
use crate::cx::Cx;
use crate::stack;
use crate::sys::Cmd;
use crate::util;

const DOMAINS: &str = "/etc/firstboot/domains.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Domain {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default)]
    pub added_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Domains {
    #[serde(default)]
    pub domains: Vec<Domain>,
}

#[derive(Args, Debug)]
#[command(
    about = "Names and certificates",
    long_about = "Gives apps a name. `domain add` prints the two DNS records to create at your provider (the name and a wildcard, both pointing\nto this server) and checks them; `domain check` says what the name resolves to; `domain attach` puts an app behind a name\nand asks for its certificate. No DNS token and no delegation: certificates use HTTP-01 through nginx on port 80.",
    after_long_help = "Examples:\n  firstboot domain add example.com\n  firstboot domain check example.com\n  firstboot domain attach shop shop.example.com\n  firstboot domain list\n  firstboot domain remove shop.example.com"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd2,
}

#[derive(Subcommand, Debug)]
enum Cmd2 {
    /// Names, which app uses them, and their certificates
    List,
    /// Add a domain: the DNS records to create, then a check
    Add {
        name: String,
        /// This server's public address, when it cannot be found (NAT, a private address behind a public one)
        #[arg(long, value_name = "ADDRESS")]
        server_ip: Vec<String>,
    },
    /// Does the name point to this server?
    Check {
        name: String,
        #[arg(long, value_name = "ADDRESS")]
        server_ip: Vec<String>,
        /// Also check a random name under the wildcard (for a domain you added whole)
        #[arg(long)]
        wildcard: bool,
    },
    /// Put an app behind a name and ask for its certificate
    Attach {
        app: String,
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Stop using a name
    Remove { name: String },
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("domain", |cx| {
        Ok(match opts.cmd {
            Cmd2::List => list(cx)?,
            Cmd2::Add { name, server_ip } => add(cx, &name, &server_ip)?,
            Cmd2::Check {
                name,
                server_ip,
                wildcard,
            } => check(cx, &name, &server_ip, wildcard, true)?.0,
            Cmd2::Attach { app, names } => attach(cx, &app, names)?,
            Cmd2::Remove { name } => remove(cx, &name)?,
        })
    })
}

fn load(cx: &Cx) -> Result<Domains> {
    cx.read_json(DOMAINS)
}

pub fn register(cx: &mut Cx, name: &str, app: Option<&str>) -> Result<()> {
    if let Some(a) = app {
        if let Some(owner) = claimed_by_other(cx, name, a)? {
            anyhow::bail!("{name} already belongs to {owner}");
        }
    }
    let mut d = load(cx)?;
    match d.domains.iter_mut().find(|x| x.name == name) {
        Some(x) => {
            if app.is_some() {
                x.app = app.map(String::from);
            }
        }
        None => d.domains.push(Domain {
            name: name.into(),
            app: app.map(String::from),
            added_at: cx.now,
        }),
    }
    cx.write_json(DOMAINS, &d, 0o644)?;
    Ok(())
}

pub fn unregister_app(cx: &mut Cx, app: &str) -> Result<()> {
    let mut d = load(cx)?;
    let before = d.domains.len();
    d.domains.retain(|x| x.app.as_deref() != Some(app));
    if d.domains.len() != before {
        cx.write_json(DOMAINS, &d, 0o644)?;
    }
    Ok(())
}

pub fn clean(name: &str) -> Option<String> {
    let n = name.trim().trim_end_matches('.').to_lowercase();
    util::valid_domain(&n).then_some(n)
}

/// The name the panel and the MCP endpoint hang from (`/var/lib/firstboot/domain.json`), when there is one.
fn server_domain(cx: &Cx) -> Option<String> {
    let t = cx
        .ctx
        .read("/var/lib/firstboot/domain.json")
        .ok()
        .flatten()?;
    let v: serde_json::Value = serde_json::from_str(&t).ok()?;
    clean(v.get("name")?.as_str()?)
}

/// Who holds a name that `app` may not take: another app, the panel, the MCP endpoint or the server's own domain. A
/// name belongs to one app, and the certificate in `/etc/firstboot/certs/<name>` goes with it.
pub fn claimed_by_other(cx: &Cx, name: &str, app: &str) -> Result<Option<String>> {
    let n = name.trim().trim_end_matches('.').to_lowercase();
    if let Some(d) = server_domain(cx) {
        for (reserved, who) in [
            (d.clone(), "the server's own domain"),
            (format!("panel.{d}"), "the panel"),
            (format!("mcp.{d}"), "the MCP endpoint"),
        ] {
            if n == reserved {
                return Ok(Some(who.into()));
            }
        }
    }
    if let Some(a) = load(cx)?
        .domains
        .iter()
        .find(|x| x.name.eq_ignore_ascii_case(&n))
        .and_then(|x| x.app.as_deref())
        .filter(|a| *a != app)
    {
        return Ok(Some(format!("the app {a}")));
    }
    for other in common::app_names(cx).into_iter().filter(|o| o != app) {
        if let Some(d) = common::load_stack(cx, &other)? {
            if stack::x_of(&d)
                .public
                .is_some_and(|p| p.domains.iter().any(|d| d.eq_ignore_ascii_case(&n)))
            {
                return Ok(Some(format!("the app {other}")));
            }
        }
    }
    Ok(None)
}

/// Refuses (exit code 4) when one of the names belongs to someone else.
pub fn refuse_claimed(cx: &mut Cx, names: &[String], app: &str) -> Result<Option<i32>> {
    for n in names {
        if let Some(owner) = claimed_by_other(cx, n, app)? {
            let hint = if owner.starts_with("the app") {
                format!("firstboot domain remove {n} first")
            } else {
                "pick another name".to_string()
            };
            return Ok(Some(
                cx.refuse(&format!("{n} already belongs to {owner}"), &hint),
            ));
        }
    }
    Ok(None)
}

/// This server's own public addresses: the ones given, else the global addresses of its interfaces.
fn server_addrs(cx: &Cx, given: &[String]) -> Vec<IpAddr> {
    if !given.is_empty() {
        return given.iter().filter_map(|a| a.parse().ok()).collect();
    }
    common::host_addresses(cx)
        .into_iter()
        .filter(|a| !a.is_loopback() && !util::is_private(*a) && !a.is_unspecified())
        .filter(|a| match a {
            IpAddr::V6(v) => (v.segments()[0] & 0xe000) == 0x2000,
            IpAddr::V4(_) => true,
        })
        .collect()
}

fn records_text(name: &str, ips: &[IpAddr]) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for ip in ips {
        let t = if ip.is_ipv4() { "A" } else { "AAAA" };
        v.push((format!("{name}.  {t}  {ip}"), t.to_string()));
        v.push((format!("*.{name}.  {t}  {ip}"), t.to_string()));
    }
    v
}

fn add(cx: &mut Cx, name: &str, given: &[String]) -> Result<i32> {
    let Some(n) = clean(name) else {
        cx.emit(
            Tag::Fail,
            &format!("`{name}` is not a domain name"),
            Some("write a name such as example.com"),
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    };
    let ips = server_addrs(cx, given);
    if ips.is_empty() {
        cx.warn("this server's public address is unknown", "its interfaces only have private addresses (a NAT?); pass it: firstboot domain add <name> --server-ip <address>");
        return Ok(exit::WAITING);
    }
    register(cx, &n, None)?;
    cx.info(&format!("At your DNS provider, create these records for {n} (TTL 300 is fine, no token and no delegation needed):"));
    for (line, t) in records_text(&n, &ips) {
        cx.emit(
            Tag::Run,
            &line,
            Some(if line.starts_with('*') {
                "so every later app resolves without a new record"
            } else {
                "the name itself"
            }),
            json!({"kind":"dns_record","type":t,"record":line}),
        );
    }
    cx.info("Optional: a CAA record `0 issue \"letsencrypt.org\"`.");
    let (code, _) = check(cx, &n, given, true, false)?;
    if code == exit::WAITING {
        cx.next(&format!("firstboot domain check {n} --wildcard"));
    } else {
        cx.next(&format!("firstboot domain attach <app> app.{n}"));
    }
    Ok(code)
}

/// Returns the exit code and whether everything matched.
fn check(
    cx: &mut Cx,
    name: &str,
    given: &[String],
    wildcard: bool,
    with_next: bool,
) -> Result<(i32, bool)> {
    let Some(n) = clean(name) else {
        cx.emit(
            Tag::Fail,
            &format!("`{name}` is not a domain name"),
            None,
            json!({"usage":true}),
        );
        return Ok((exit::USAGE, false));
    };
    let expected = server_addrs(cx, given);
    if expected.is_empty() {
        cx.warn(
            "this server's public address is unknown",
            "pass it: --server-ip <address>",
        );
        return Ok((exit::WAITING, false));
    }
    let mut ok = true;
    let probe = |cx: &mut Cx, host: &str, label: &str| {
        let seen = cx.sys.resolve(host);
        let seen4: Vec<IpAddr> = seen.iter().copied().filter(|a| a.is_ipv4()).collect();
        let want4: Vec<&IpAddr> = expected.iter().filter(|a| a.is_ipv4()).collect();
        let good =
            !want4.is_empty() && !seen4.is_empty() && seen4.iter().all(|s| want4.contains(&s))
                || want4.is_empty() && seen.iter().any(|s| expected.contains(s));
        let seen_text = if seen.is_empty() {
            "nothing (the record is missing or not published yet)".to_string()
        } else {
            seen.iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        if good {
            cx.emit(Tag::Ok, &format!("{host} points here"), Some(&seen_text), json!({"kind":"dns_check","host":host,"ok":true,"seen":seen.iter().map(|a| a.to_string()).collect::<Vec<_>>()}));
        } else {
            cx.emit(
                Tag::Warn,
                &format!("{host} does not point here"),
                Some(&format!("it resolves to {seen_text}; expected {}", expected.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "))),
                json!({"kind":"dns_check","host":host,"ok":false,"seen":seen.iter().map(|a| a.to_string()).collect::<Vec<_>>(),"expected":expected.iter().map(|a| a.to_string()).collect::<Vec<_>>(),"label":label}),
            );
        }
        good
    };
    ok &= probe(cx, &n, "name");
    if wildcard {
        let rnd = format!("fb-check-{}.{n}", util::random_hex(4)?);
        ok &= probe(cx, &rnd, "wildcard");
    }
    if !ok {
        if with_next {
            cx.info("DNS changes can take a few minutes. Run the check again later.");
        }
        return Ok((exit::WAITING, false));
    }
    if with_next {
        cx.next(&format!("firstboot domain attach <app> {n}"));
    }
    Ok((exit::DONE, true))
}

fn attach(cx: &mut Cx, app: &str, names: Vec<String>) -> Result<i32> {
    let mut domains = Vec::new();
    for n in &names {
        match clean(n) {
            Some(c) => domains.push(c),
            None => {
                cx.emit(
                    Tag::Fail,
                    &format!("`{n}` is not a domain name"),
                    None,
                    json!({"usage":true}),
                );
                return Ok(exit::USAGE);
            }
        }
    }
    let Some(mut doc) = common::load_stack(cx, app)? else {
        return Ok(cx.fail(
            &format!("there is no app named {app}"),
            "see: firstboot app list",
        ));
    };
    let mut x = stack::x_of(&doc);
    let Some(public) = x.public.as_mut() else {
        return Ok(cx.fail(
            &format!("{app} has no web port"),
            "a name needs a web service: deploy it with --port",
        ));
    };
    // a name belongs to one app
    if let Some(code) = refuse_claimed(cx, &domains, app)? {
        return Ok(code);
    }
    for n in &domains {
        if !public.domains.contains(n) {
            public.domains.push(n.clone());
        }
        // a quiet look: the result is only said when the name does not point here
        let (code, _) = cx.capture(|cx| match check(cx, n, &[], false, false) {
            Ok((_, true)) => 0,
            _ => 1,
        });
        let good = code == 0;
        if !good {
            cx.info(&format!(
                "The name does not point here yet; the certificate waits for it ({n})."
            ));
        }
    }
    x.vpn_only = None;
    stack::set_x(&mut doc, &x);
    let text = format!("# Managed by FirstBoot: a Compose file plus the x-firstboot block. Edit with `firstboot app ...`.\n{}", stack::dump(&doc)?);
    cx.write(&format!("{}/stack.yml", common::app_dir(app)), &text, 0o644)?;
    // the port may need to move from the VPN to the loopback when a hidden app becomes public
    app_fn::ensure_public_binding(cx, app, &mut doc, &x)?;
    for n in &x
        .public
        .as_ref()
        .map(|p| p.domains.clone())
        .unwrap_or_default()
    {
        register(cx, n, Some(app))?;
    }
    app_fn::finish_domains(cx, app, &x, "127.0.0.1")
}

fn remove(cx: &mut Cx, name: &str) -> Result<i32> {
    let Some(n) = clean(name) else {
        cx.emit(
            Tag::Fail,
            &format!("`{name}` is not a domain name"),
            None,
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    };
    let mut found = false;
    let mut d = load(cx)?;
    let before = d.domains.len();
    d.domains.retain(|x| x.name != n);
    found |= d.domains.len() != before;
    let apps = common::app_names(cx);
    let mut touched = Vec::new();
    for a in &apps {
        let Some(mut doc) = common::load_stack(cx, a)? else {
            continue;
        };
        let mut x = stack::x_of(&doc);
        if let Some(p) = x.public.as_mut() {
            if p.domains.contains(&n) {
                touched.push((
                    a.clone(),
                    p.domains
                        .iter()
                        .filter(|d| **d != n)
                        .cloned()
                        .collect::<Vec<_>>(),
                ));
                p.domains.retain(|d| *d != n);
                stack::set_x(&mut doc, &x);
                found = true;
                // written below once confirmed
                let _ = &doc;
            }
        }
    }
    if !found {
        return Ok(cx.fail(&format!("{n} is not in use"), "see: firstboot domain list"));
    }
    crate::confirm_r!(
        cx,
        &format!("Stop serving {n}? The apps using it become unreachable under that name.")
    );
    for (a, left) in touched {
        let Some(mut doc) = common::load_stack(cx, &a)? else {
            continue;
        };
        let mut x = stack::x_of(&doc);
        if let Some(p) = x.public.as_mut() {
            p.domains = left.clone();
        }
        stack::set_x(&mut doc, &x);
        let text = format!("# Managed by FirstBoot: a Compose file plus the x-firstboot block. Edit with `firstboot app ...`.\n{}", stack::dump(&doc)?);
        cx.write(&format!("{}/stack.yml", common::app_dir(&a)), &text, 0o644)?;
        if left.is_empty() {
            proxy::detach(cx, &a)?;
        } else if let Some(p) = &x.public {
            proxy::attach(
                cx,
                &a,
                &left,
                &format!("127.0.0.1:{}", p.host_port.unwrap_or(p.port)),
            )?;
        }
    }
    cx.write_json(DOMAINS, &d, 0o644)?;
    cx.ok(&format!("{n} was removed"), "the proxy file was updated");
    Ok(exit::DONE)
}

fn list(cx: &mut Cx) -> Result<i32> {
    let mut seen: Vec<(String, Option<String>)> = Vec::new();
    for a in common::app_names(cx) {
        if let Some(d) = common::load_stack(cx, &a)? {
            if let Some(p) = stack::x_of(&d).public {
                seen.extend(p.domains.into_iter().map(|n| (n, Some(a.clone()))));
            }
        }
    }
    for d in load(cx)?.domains {
        if !seen.iter().any(|(n, _)| *n == d.name) {
            seen.push((d.name, d.app));
        }
    }
    if seen.is_empty() {
        cx.info("No domain yet. Start with: firstboot domain add example.com");
        return Ok(exit::DONE);
    }
    let mut attention = false;
    for (n, app) in seen {
        let cert = proxy::has_cert(cx, &n);
        let valid = cert
            && cx
                .query(
                    Cmd::new("openssl")
                        .args(["x509", "-noout", "-checkend", "1209600", "-in"])
                        .arg(
                            &cx.path(&format!("{}/{n}/fullchain.pem", proxy::CERT_DIR))
                                .to_string_lossy(),
                        ),
                )
                .is_none_or(|o| o.ok());
        let (tag, ev) = match (&app, cert, valid) {
            (Some(a), true, true) => (Tag::Ok, format!("app {a} · certificate valid")),
            (Some(a), true, false) => (
                Tag::Warn,
                format!("app {a} · certificate expires within 2 weeks"),
            ),
            (Some(a), false, _) => (Tag::Warn, format!("app {a} · no certificate yet")),
            (None, _, _) => (Tag::Skip, "not attached to an app".to_string()),
        };
        attention |= tag == Tag::Warn;
        cx.emit(tag, &n, Some(&ev), json!({"kind":"domain","name":n,"app":app,"certificate":cert,"certificate_valid":valid}));
    }
    Ok(i32::from(attention))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    fn sys() -> FakeSys {
        FakeSys::new().on("ip -o addr", Out::good("2: eth0    inet 203.0.113.5/24 scope global eth0\n1: lo    inet 127.0.0.1/8 scope host lo\n")).dns("example.com", &["203.0.113.5"])
    }

    #[test]
    fn add_prints_the_records_and_waits_for_dns() {
        let (mut cx, d, _s) = cx_with(sys());
        let code = run(
            Opts {
                cmd: Cmd2::Add {
                    name: "Example.com".into(),
                    server_ip: vec![],
                },
            },
            &mut cx,
        );
        assert_eq!(code, 3, "the wildcard is missing: {:?}", tags(&cx));
        let recs: Vec<_> = cx
            .records
            .iter()
            .filter(|r| r["kind"] == "dns_record")
            .map(|r| r["record"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            recs,
            vec![
                "example.com.  A  203.0.113.5".to_string(),
                "*.example.com.  A  203.0.113.5".to_string()
            ]
        );
        assert!(has(&cx, "warn", "does not point here"));
        assert!(
            std::fs::read_to_string(d.path().join("etc/firstboot/domains.json"))
                .unwrap()
                .contains("example.com")
        );
    }

    #[test]
    fn check_compares_what_the_name_resolves_to() {
        let (mut cx, _d, _s) = cx_with(sys());
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Check {
                        name: "example.com".into(),
                        server_ip: vec![],
                        wildcard: false
                    }
                },
                &mut cx
            ),
            0
        );
        let (mut cx, _d, _s) = cx_with(sys().dns("other.com", &["198.51.100.9"]));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Check {
                        name: "other.com".into(),
                        server_ip: vec![],
                        wildcard: false
                    }
                },
                &mut cx
            ),
            3
        );
        let r = cx
            .records
            .iter()
            .find(|r| r["kind"] == "dns_check")
            .unwrap();
        assert_eq!(r["seen"][0], "198.51.100.9");
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Check {
                        name: "nothing.example".into(),
                        server_ip: vec![],
                        wildcard: false
                    }
                },
                &mut cx
            ),
            3
        );
    }

    #[test]
    fn a_private_server_address_asks_for_server_ip() {
        let (mut cx, _d, _s) = cx_with(FakeSys::new().on(
            "ip -o addr",
            Out::good("2: eth0    inet 10.0.0.5/24 scope global eth0\n"),
        ));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Add {
                        name: "example.com".into(),
                        server_ip: vec![]
                    }
                },
                &mut cx
            ),
            3
        );
        assert!(has(&cx, "warn", "public address is unknown"));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Check {
                        name: "bad name".into(),
                        server_ip: vec!["203.0.113.5".into()],
                        wildcard: false
                    }
                },
                &mut cx
            ),
            2
        );
    }

    #[test]
    fn attach_and_remove_an_app_name() {
        let (mut cx, d, _s) = cx_with(sys());
        let stack = "services:\n  app:\n    image: x/y:1\n    ports: ['127.0.0.1:18001:80']\nx-firstboot:\n  public: { service: app, port: 80, host_port: 18001 }\n";
        std::fs::create_dir_all(d.path().join("srv/apps/shop")).unwrap();
        std::fs::write(d.path().join("srv/apps/shop/stack.yml"), stack).unwrap();
        let code = run(
            Opts {
                cmd: Cmd2::Attach {
                    app: "shop".into(),
                    names: vec!["shop.example.com".into()],
                },
            },
            &mut cx,
        );
        assert_eq!(code, 1, "no certificate yet: {:?}", tags(&cx));
        assert!(std::fs::read_to_string(
            d.path().join("etc/nginx/conf.d/firstboot-apps/shop.conf")
        )
        .unwrap()
        .contains("shop.example.com"));
        assert!(
            std::fs::read_to_string(d.path().join("srv/apps/shop/stack.yml"))
                .unwrap()
                .contains("shop.example.com")
        );
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Remove {
                        name: "shop.example.com".into()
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
                    cmd: Cmd2::Remove {
                        name: "shop.example.com".into()
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(!d
            .path()
            .join("etc/nginx/conf.d/firstboot-apps/shop.conf")
            .exists());
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Attach {
                        app: "ghost".into(),
                        names: vec!["a.example.com".into()]
                    }
                },
                &mut cx
            ),
            1
        );
    }
}
