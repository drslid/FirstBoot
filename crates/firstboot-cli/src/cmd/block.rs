//! `firstboot block`: ad blocking through Blocky's HTTP API and its list files.

use std::io::{Read, Seek, SeekFrom};

use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use serde_json::json;

use super::common::{self, UnitState};
use crate::cx::Cx;
use crate::sys::blocky::{self, BlockyConf};
use crate::util;

// The same files and config that step 10 renders; Blocky reads the lists and `/api/lists/refresh` reloads them.
const ALLOW: &str = firstboot_steps::blocky_api::ALLOW_FILE;
const DENY: &str = firstboot_steps::blocky_api::DENY_FILE;
const CONFIG_FILES: &[&str] = &[
    firstboot_steps::blocky_api::CONFIG,
    "/etc/blocky/config.yml",
    "/etc/blocky/config.yaml",
];
const DEFAULT_LOG_DIR: &str = "/var/log/blocky";

#[derive(Args, Debug)]
#[command(
    about = "Ad blocking: pause, allow, block, why a site is blocked",
    long_about = "Controls Blocky, the DNS ad blocker every VPN device uses. Pause it for a while, allow a site that breaks, block one that\nshould not load, and ask why a name is blocked. The API address is read from /etc/blocky/blocky.yml (or FIRSTBOOT_BLOCKY_API). Your own allow and block entries live in\n/etc/blocky/lists/custom-allow.txt and custom-deny.txt, the files the installer set up; Blocky reloads them as soon as you change them.",
    after_long_help = "Examples:\n  firstboot block status\n  firstboot block pause 30m\n  firstboot block why ads.example.net\n  firstboot block allow cdn.example.com\n  firstboot block deny tracker.example.org\n  firstboot block lists\n  firstboot block log -f"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd2,
}

#[derive(Subcommand, Debug)]
enum Cmd2 {
    /// Is blocking on?
    Status,
    /// Switch blocking off for a while (5m by default, 24h at most)
    Pause {
        #[arg(default_value = "5m")]
        duration: String,
    },
    /// Switch blocking on again
    Resume,
    /// Always allow a domain
    #[command(
        after_long_help = "Examples:\n  firstboot block allow cdn.example.com\n  firstboot block allow cdn.example.com --remove"
    )]
    Allow {
        domain: String,
        /// Stop allowing it
        #[arg(long)]
        remove: bool,
    },
    /// Always block a domain
    Deny {
        domain: String,
        /// Stop blocking it
        #[arg(long)]
        remove: bool,
    },
    /// Why is this domain blocked (or not)?
    #[command(after_long_help = "Examples:\n  firstboot block why ads.example.net")]
    Why { domain: String },
    /// The block lists and their groups
    Lists,
    /// The latest DNS queries
    Log {
        /// Keep watching
        #[arg(short = 'f', long)]
        follow: bool,
        /// How many lines
        #[arg(short = 'n', long, default_value_t = 20)]
        lines: usize,
        /// Only this device
        #[arg(long)]
        client: Option<String>,
    },
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("ad blocking", |cx| {
        Ok(match opts.cmd {
            Cmd2::Status => status(cx),
            Cmd2::Pause { duration } => pause(cx, &duration),
            Cmd2::Resume => resume(cx),
            Cmd2::Allow { domain, remove } => edit(cx, &domain, true, !remove)?,
            Cmd2::Deny { domain, remove } => edit(cx, &domain, false, !remove)?,
            Cmd2::Why { domain } => why(cx, &domain),
            Cmd2::Lists => lists(cx),
            Cmd2::Log {
                follow,
                lines,
                client,
            } => log(cx, follow, lines, client.as_deref(), None),
        })
    })
}

pub fn conf(cx: &Cx) -> Option<BlockyConf> {
    CONFIG_FILES
        .iter()
        .find_map(|f| cx.ctx.read(f).ok().flatten())
        .and_then(|t| blocky::parse_conf(&t))
}

fn api_addr(cx: &Cx) -> String {
    std::env::var("FIRSTBOOT_BLOCKY_API")
        .ok()
        .filter(|a| !a.is_empty())
        .or_else(|| conf(cx).map(|c| c.http))
        .unwrap_or_else(|| blocky::DEFAULT_HTTP.to_string())
}

/// Calls the API. `Err(code)` when Blocky is absent or silent, with the explanation printed.
fn api(cx: &mut Cx, method: &str, path: &str, body: Option<&str>) -> Result<String, i32> {
    let addr = api_addr(cx);
    match cx.sys.http(method, &addr, path, body) {
        Ok((s, b)) if (200..300).contains(&s) => Ok(b),
        Ok((s, b)) => Err(cx.fail(
            "Blocky refused the request",
            &format!(
                "HTTP {s} {}",
                b.trim().chars().take(120).collect::<String>()
            ),
        )),
        Err(e) => {
            let msg = match common::unit_state(cx, "blocky") {
                UnitState::NotInstalled => "Blocky is not installed".to_string(),
                UnitState::Inactive(s) => format!("Blocky is {s}"),
                _ => format!("Blocky does not answer at {addr}"),
            };
            cx.warn(&msg, &format!("{e} · try: systemctl status blocky"));
            Err(exit::FAILED)
        }
    }
}

fn status(cx: &mut Cx) -> i32 {
    let body = match api(cx, "GET", "/api/blocking/status", None) {
        Ok(b) => b,
        Err(c) => return c,
    };
    let Some(s) = blocky::parse_status(&body) else {
        return cx.fail("Blocky answered something unexpected", "");
    };
    if s.enabled {
        cx.emit(
            Tag::Ok,
            "Ad blocking is on",
            None,
            json!({"kind":"blocking","enabled":true}),
        );
        exit::DONE
    } else {
        let ev = if s.auto_enable_in > 0 {
            format!("back on in {}", util::fmt_duration(s.auto_enable_in))
        } else {
            "until: firstboot block resume".into()
        };
        cx.emit(Tag::Warn, "Ad blocking is paused", Some(&ev), json!({"kind":"blocking","enabled":false,"auto_enable_in":s.auto_enable_in,"groups":s.disabled_groups}));
        exit::FAILED
    }
}

fn pause(cx: &mut Cx, duration: &str) -> i32 {
    let Some(secs) = util::parse_duration(duration).filter(|s| *s >= 10) else {
        cx.emit(
            Tag::Fail,
            &format!("`{duration}` is not a duration"),
            Some("try 30m or 1h"),
            json!({"usage":true}),
        );
        return exit::USAGE;
    };
    if secs > 86_400 {
        return cx.refuse(
            "a pause lasts 24 hours at most",
            "use `firstboot block resume` when you are done",
        );
    }
    if cx.ctx.dry_run {
        cx.line(
            Tag::Skip,
            &format!("would pause ad blocking for {}", util::fmt_duration(secs)),
            None,
        );
        return exit::DONE;
    }
    match api(
        cx,
        "GET",
        &format!("/api/blocking/disable?duration={secs}s"),
        None,
    ) {
        Ok(_) => {
            cx.ok(
                &format!("Ad blocking is paused for {}", util::fmt_duration(secs)),
                "it comes back by itself",
            );
            cx.next("firstboot block resume");
            exit::DONE
        }
        Err(c) => c,
    }
}

fn resume(cx: &mut Cx) -> i32 {
    if cx.ctx.dry_run {
        cx.line(Tag::Skip, "would switch ad blocking on", None);
        return exit::DONE;
    }
    match api(cx, "GET", "/api/blocking/enable", None) {
        Ok(_) => {
            cx.ok("Ad blocking is on", "");
            exit::DONE
        }
        Err(c) => c,
    }
}

fn clean_domain(d: &str) -> Option<String> {
    let d = d.trim().trim_end_matches('.').to_lowercase();
    let host = d.strip_prefix("*.").unwrap_or(&d);
    util::valid_domain(host).then_some(d)
}

fn edit(cx: &mut Cx, domain: &str, allow: bool, add: bool) -> anyhow::Result<i32> {
    let Some(d) = clean_domain(domain) else {
        cx.emit(
            Tag::Fail,
            &format!("`{domain}` is not a domain name"),
            Some("write a name such as ads.example.net"),
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    };
    let (mine, other, mine_name, other_name) = if allow {
        (ALLOW, DENY, "allow", "block")
    } else {
        (DENY, ALLOW, "block", "allow")
    };
    let text = cx.ctx.read(mine)?.unwrap_or_default();
    let (new, changed) = blocky::edit_list(&text, &d, add);
    if changed {
        cx.write(mine, &new, 0o644)?;
    }
    if add {
        let other_text = cx.ctx.read(other)?.unwrap_or_default();
        let (o, ch) = blocky::edit_list(&other_text, &d, false);
        if ch {
            cx.write(other, &o, 0o644)?;
            cx.ok(&format!("{d} was taken off the {other_name} list"), "");
        }
    }
    let verb = match (allow, add) {
        (true, true) => "is always allowed",
        (true, false) => "is no longer on the allow list",
        (false, true) => "is always blocked",
        (false, false) => "is no longer on the block list",
    };
    cx.ok(
        &format!("{d} {verb}"),
        if changed {
            "list updated"
        } else {
            "it was already so"
        },
    );
    // Blocky reads the custom lists when it refreshes
    if !cx.ctx.dry_run {
        match cx
            .sys
            .http("POST", &api_addr(cx), "/api/lists/refresh", None)
        {
            Ok((s, _)) if (200..300).contains(&s) => cx.ok("Blocky reloaded its lists", ""),
            Ok((s, _)) => cx.warn("Blocky did not reload its lists", &format!("HTTP {s}")),
            Err(e) => cx.warn(
                "Blocky is not answering, so the change is saved but not live yet",
                &e,
            ),
        }
    }
    if let Some(c) = conf(cx) {
        let wanted = mine;
        let listed = c
            .allowlists
            .iter()
            .chain(c.denylists.iter())
            .any(|(_, l)| l.iter().any(|x| x == wanted));
        if !listed {
            cx.warn(
                &format!("Blocky's configuration does not use {wanted}"),
                &format!("add it as a custom {mine_name} list so the change has an effect"),
            );
            return Ok(exit::FAILED);
        }
    }
    cx.next(&format!("firstboot block why {d}"));
    Ok(exit::DONE)
}

fn why(cx: &mut Cx, domain: &str) -> i32 {
    let Some(d) = clean_domain(domain) else {
        cx.emit(
            Tag::Fail,
            &format!("`{domain}` is not a domain name"),
            None,
            json!({"usage":true}),
        );
        return exit::USAGE;
    };
    let body = json!({"query": d, "type": "A"}).to_string();
    let resp = match api(cx, "POST", "/api/query", Some(&body)) {
        Ok(b) => b,
        Err(c) => return c,
    };
    let Some(a) = blocky::parse_query(&resp) else {
        return cx.fail("Blocky answered something unexpected", "");
    };
    let on_deny = cx
        .ctx
        .read(DENY)
        .ok()
        .flatten()
        .is_some_and(|t| t.lines().any(|l| l.trim().eq_ignore_ascii_case(&d)));
    let on_allow = cx
        .ctx
        .read(ALLOW)
        .ok()
        .flatten()
        .is_some_and(|t| t.lines().any(|l| l.trim().eq_ignore_ascii_case(&d)));
    let blocked = a.kind.eq_ignore_ascii_case("BLOCKED");
    if blocked {
        let (group, matched) = blocky::blocked_detail(&a.reason).unwrap_or(("a list", None));
        let source = if on_deny {
            "you blocked it by hand".to_string()
        } else {
            let lists = conf(cx)
                .map(|c| {
                    c.denylists
                        .iter()
                        .filter(|(g, _)| g == group)
                        .flat_map(|(_, l)| l.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            format!(
                "{}it is on the block list group `{group}`{}",
                matched
                    .map(|m| format!("the rule `{m}` matched; "))
                    .unwrap_or_default(),
                if lists.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", lists.join(", "))
                }
            )
        };
        cx.emit(Tag::Warn, &format!("{d} is blocked"), Some(&source), json!({"kind":"why","domain":d,"blocked":true,"reason":a.reason,"group":group,"custom":on_deny}));
        cx.next(&format!("firstboot block allow {d}"));
    } else {
        let ev = format!(
            "{}{}",
            a.reason,
            if on_allow {
                " · you allowed it by hand"
            } else {
                ""
            }
        );
        cx.emit(Tag::Ok, &format!("{d} is not blocked"), Some(&ev), json!({"kind":"why","domain":d,"blocked":false,"reason":a.reason,"answer":a.response,"custom":on_allow}));
    }
    exit::DONE
}

fn lists(cx: &mut Cx) -> i32 {
    let Some(c) = conf(cx) else {
        cx.warn(
            "Blocky's configuration was not found",
            "looked in /etc/blocky/blocky.yml",
        );
        return exit::FAILED;
    };
    if c.denylists.is_empty() {
        cx.warn("no block list is configured", "");
    }
    for (group, items) in &c.denylists {
        cx.emit(
            Tag::Ok,
            &format!("block group {group}"),
            Some(&format!("{} sources", items.len())),
            json!({"kind":"list","type":"deny","group":group,"sources":items}),
        );
    }
    for (group, items) in &c.allowlists {
        cx.emit(
            Tag::Ok,
            &format!("allow group {group}"),
            Some(&format!("{} sources", items.len())),
            json!({"kind":"list","type":"allow","group":group,"sources":items}),
        );
    }
    for (name, path) in [("allowed by hand", ALLOW), ("blocked by hand", DENY)] {
        let n = cx
            .ctx
            .read(path)
            .ok()
            .flatten()
            .map(|t| {
                t.lines()
                    .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                    .count()
            })
            .unwrap_or(0);
        cx.emit(
            Tag::Ok,
            name,
            Some(&format!("{n} domains")),
            json!({"kind":"list","type":"custom","path":path,"count":n}),
        );
    }
    exit::DONE
}

fn newest_log_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files: Vec<(std::time::SystemTime, std::path::PathBuf)> = std::fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .filter(|e| e.path().is_file())
                .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
                .collect()
        })
        .unwrap_or_default();
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    files.into_iter().take(40).map(|f| f.1).collect()
}

fn read_tail(path: &std::path::Path, max_lines: usize) -> Vec<String> {
    let Ok(mut f) = std::fs::File::open(path) else {
        return vec![];
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(256 * 1024);
    let _ = f.seek(SeekFrom::Start(start));
    let mut text = String::new();
    let _ = f.read_to_string(&mut text);
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    let n = lines.len();
    lines.split_off(n.saturating_sub(max_lines))
}

fn emit_row(cx: &mut Cx, r: &blocky::LogRow) {
    let blocked = r.kind.eq_ignore_ascii_case("BLOCKED");
    let who = if r.client_name.is_empty() || r.client_name == r.client {
        r.client.clone()
    } else {
        r.client_name.clone()
    };
    let msg = format!("{} {} {} {}", r.time, who, r.qtype, r.domain);
    // the domain is text from the network: marked untrusted in JSON
    let extra = json!({"time":r.time,"client":r.client,"client_name":r.client_name,"domain":r.domain,"type":r.qtype,"status":r.kind,"reason":r.reason,"answer":r.answer});
    if cx.json() {
        cx.data("dns_query", &msg, true, extra);
    } else {
        let tag = if blocked { "BLOCKED" } else { "ok     " };
        println!("{} {} {:<28} {} {}", r.time, tag, who, r.qtype, r.domain);
        cx.records
            .push(json!({"tag":"data","kind":"dns_query","message":msg,"untrusted":true}));
    }
}

/// `max_polls` stops the follow loop in tests; None follows until the user interrupts.
pub fn log(
    cx: &mut Cx,
    follow: bool,
    lines: usize,
    client: Option<&str>,
    max_polls: Option<u32>,
) -> i32 {
    let dir = conf(cx)
        .and_then(|c| c.log_dir)
        .unwrap_or_else(|| DEFAULT_LOG_DIR.to_string());
    if conf(cx).is_some_and(|c| c.log_dir.is_none() && c.log_type.is_none()) {
        cx.warn(
            "Blocky has no query log configured",
            "set queryLog.type to csv-client",
        );
        return exit::FAILED;
    }
    let dir = cx.path(&dir);
    if !dir.is_dir() {
        cx.warn(
            "no DNS log was found",
            &format!("{} does not exist yet", dir.display()),
        );
        return exit::FAILED;
    }
    let mut rows: Vec<blocky::LogRow> = Vec::new();
    for f in newest_log_files(&dir) {
        rows.extend(
            read_tail(&f, lines)
                .iter()
                .filter_map(|l| blocky::parse_log_line(l)),
        );
    }
    if let Some(c) = client {
        rows.retain(|r| r.client_name == c || r.client == c);
    }
    rows.sort_by(|a, b| a.time.cmp(&b.time));
    let skip = rows.len().saturating_sub(lines);
    for r in &rows[skip..] {
        emit_row(cx, r);
    }
    if rows.is_empty() {
        cx.info("No query yet.");
    }
    if !follow {
        return exit::DONE;
    }
    let mut last = rows.last().map(|r| r.time.clone()).unwrap_or_default();
    let mut polls = 0;
    loop {
        if max_polls.is_some_and(|m| polls >= m) {
            return exit::DONE;
        }
        polls += 1;
        std::thread::sleep(std::time::Duration::from_millis(if max_polls.is_some() {
            10
        } else {
            1000
        }));
        let mut fresh: Vec<blocky::LogRow> = Vec::new();
        for f in newest_log_files(&dir).into_iter().take(10) {
            fresh.extend(
                read_tail(&f, 200)
                    .iter()
                    .filter_map(|l| blocky::parse_log_line(l)),
            );
        }
        if let Some(c) = client {
            fresh.retain(|r| r.client_name == c || r.client == c);
        }
        fresh.retain(|r| r.time > last);
        fresh.sort_by(|a, b| a.time.cmp(&b.time));
        for r in &fresh {
            emit_row(cx, r);
            last = r.time.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;

    const CONF: &str = "ports:\n  http: 10.44.0.1:4000\nblocking:\n  denylists:\n    ads:\n      - https://example.org/hosts\n      - /etc/blocky/lists/custom-deny.txt\n  allowlists:\n    ads:\n      - /etc/blocky/lists/custom-allow.txt\nqueryLog:\n  type: csv-client\n  target: /var/log/blocky\n";

    fn setup(d: &tempfile::TempDir) {
        let f = d.path().join("etc/blocky/blocky.yml");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, CONF).unwrap();
    }

    fn sys() -> FakeSys {
        FakeSys::new()
            .on_http("GET /api/blocking/status", 200, r#"{"enabled":true,"disabledGroups":null,"autoEnableInSec":0}"#)
            .on_http("GET /api/blocking/disable", 200, "")
            .on_http("GET /api/blocking/enable", 200, "")
            .on_http("POST /api/lists/refresh", 200, "")
            .on_http("POST /api/query", 200, r#"{"reason":"BLOCKED (ads)","response":"NXDOMAIN","responseType":"BLOCKED","returnCode":"NOERROR"}"#)
    }

    #[test]
    fn status_pause_resume_use_the_api_address_of_the_config() {
        let (mut cx, d, s) = cx_with(sys());
        setup(&d);
        assert_eq!(run(Opts { cmd: Cmd2::Status }, &mut cx), 0);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Pause {
                        duration: "30m".into()
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(s
            .calls()
            .iter()
            .any(|c| c == "HTTP GET 10.44.0.1:4000/api/blocking/disable?duration=1800s"));
        assert_eq!(run(Opts { cmd: Cmd2::Resume }, &mut cx), 0);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Pause {
                        duration: "2d".into()
                    }
                },
                &mut cx
            ),
            4
        );
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Pause {
                        duration: "soon".into()
                    }
                },
                &mut cx
            ),
            2
        );
    }

    #[test]
    fn a_paused_blocker_needs_attention() {
        let (mut cx, d, _s) = cx_with(FakeSys::new().on_http(
            "GET /api/blocking/status",
            200,
            r#"{"enabled":false,"disabledGroups":["ads"],"autoEnableInSec":900}"#,
        ));
        setup(&d);
        assert_eq!(run(Opts { cmd: Cmd2::Status }, &mut cx), 1);
        assert!(cx
            .records
            .iter()
            .any(|r| r["kind"] == "blocking" && r["auto_enable_in"] == 900));
    }

    #[test]
    fn allow_and_deny_edit_the_files_and_refresh_blocky() {
        let (mut cx, d, s) = cx_with(sys());
        setup(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Deny {
                        domain: "Tracker.Example.org".into(),
                        remove: false
                    }
                },
                &mut cx
            ),
            0,
            "{:?}",
            tags(&cx)
        );
        assert_eq!(
            std::fs::read_to_string(d.path().join("etc/blocky/lists/custom-deny.txt")).unwrap(),
            "tracker.example.org\n"
        );
        assert!(s.called("HTTP POST 10.44.0.1:4000/api/lists/refresh"));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Allow {
                        domain: "tracker.example.org".into(),
                        remove: false
                    }
                },
                &mut cx
            ),
            0
        );
        assert_eq!(
            std::fs::read_to_string(d.path().join("etc/blocky/lists/custom-deny.txt")).unwrap(),
            ""
        );
        assert_eq!(
            std::fs::read_to_string(d.path().join("etc/blocky/lists/custom-allow.txt")).unwrap(),
            "tracker.example.org\n"
        );
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Allow {
                        domain: "not a domain".into(),
                        remove: false
                    }
                },
                &mut cx
            ),
            2
        );
    }

    #[test]
    fn why_explains_a_block() {
        let (mut cx, d, _s) = cx_with(sys());
        setup(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Why {
                        domain: "ads.example.net".into()
                    }
                },
                &mut cx
            ),
            0
        );
        let r = cx.records.iter().find(|r| r["kind"] == "why").unwrap();
        assert_eq!(
            (r["blocked"].clone(), r["group"].clone()),
            (json!(true), json!("ads"))
        );
        assert!(has(&cx, "warn", "ads.example.net is blocked"));
        assert!(cx.records.iter().any(|r| r["kind"] == "next"
            && r["message"]
                .as_str()
                .unwrap()
                .contains("block allow ads.example.net")));
    }

    #[test]
    fn a_missing_or_silent_blocky_is_explained() {
        let (mut cx, _d, _s) =
            cx_with(FakeSys::new().on("systemctl show", Out::good("not-found\ninactive\n")));
        assert_eq!(run(Opts { cmd: Cmd2::Status }, &mut cx), 1);
        assert!(has(&cx, "warn", "Blocky is not installed"));
    }

    use crate::sys::Out;

    #[test]
    fn the_log_is_read_newest_first_and_marked_untrusted() {
        let (mut cx, d, _s) = cx_with(sys());
        setup(&d);
        let dir = d.path().join("var/log/blocky");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("phone_2026-12-05.log"),
            "2026-12-05 14:00:01\t10.44.0.2\tphone\t12\tRESOLVED (udp:1.1.1.1:53)\texample.com.\tA (93.184.216.34)\tNOERROR\tRESOLVED\tA\n2026-12-05 14:00:05\t10.44.0.2\tphone\t1\tBLOCKED (ads)\tads.example.net.\tNXDOMAIN\tNXDOMAIN\tBLOCKED\tA\n",
        )
        .unwrap();
        assert_eq!(log(&mut cx, false, 10, None, None), 0);
        let rows: Vec<_> = cx
            .records
            .iter()
            .filter(|r| r["kind"] == "dns_query")
            .collect();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r["untrusted"] == true));
        assert_eq!(rows[1]["status"], "BLOCKED");
        assert_eq!(log(&mut cx, true, 10, Some("nobody"), Some(2)), 0);
    }
}
