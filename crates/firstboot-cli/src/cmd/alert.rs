//! `firstboot alert`: where notifications go (ntfy, e-mail), quiet hours, and a test of each channel.
//!
//! Settings are in `/etc/firstboot/alerts.json` (0600: an ntfy topic works like a password). A notification carries counts and
//! names the owner chose, never a secret and never a visited domain. The ntfy address is passed to curl on its standard input so
//! that the topic never shows in the process list.

use anyhow::Result;
use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::cx::Cx;
use crate::sys::Cmd;
use crate::util;

const CONFIG: &str = "/etc/firstboot/alerts.json";
const QUEUE: &str = "/var/lib/firstboot/alert-queue.jsonl";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ntfy {
    pub server: String,
    pub topic: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntfy: Option<Ntfy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// `22:00-08:00`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet: Option<String>,
}

#[derive(Args, Debug)]
#[command(
    about = "Notifications: test, quiet hours, channels",
    long_about = "Alerts reach you by ntfy (a push to your phone, no account needed on the public server) and by e-mail. Critical alerts always go\nthrough; the others wait for the end of the quiet hours (22:00-08:00 by default). Notifications never carry a secret or a visited domain.",
    after_long_help = "Examples:\n  firstboot alert status\n  firstboot alert set ntfy --random-topic\n  firstboot alert set email --to me@example.com\n  firstboot alert test\n  firstboot alert quiet 22:00-08:00\n  firstboot alert quiet off"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd2,
}

#[derive(Subcommand, Debug)]
enum Cmd2 {
    /// Which channels are set, and the quiet hours
    Status,
    /// Send a test message to every channel (or one)
    Test {
        /// ntfy or email
        #[arg(long)]
        channel: Option<String>,
    },
    /// Quiet hours such as 22:00-08:00, or `off`
    Quiet { range: String },
    /// Set up a channel
    Set {
        #[command(subcommand)]
        channel: SetCmd,
    },
    /// Send a message (what the timers call); non-critical ones wait for the quiet hours to end
    Send {
        message: String,
        #[arg(long)]
        critical: bool,
        #[arg(long, default_value = "FirstBoot")]
        title: String,
    },
    /// Send what was held during the quiet hours
    Flush,
}

#[derive(Subcommand, Debug)]
enum SetCmd {
    /// ntfy: a topic on ntfy.sh or on your own server
    Ntfy {
        #[arg(long, default_value = "https://ntfy.sh")]
        server: String,
        #[arg(long)]
        topic: Option<String>,
        /// Make up a hard-to-guess topic (shown once)
        #[arg(long)]
        random_topic: bool,
    },
    /// E-mail through msmtp
    Email {
        #[arg(long)]
        to: String,
    },
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("alert", |cx| {
        let cfg: Config = cx.read_json(CONFIG)?;
        Ok(match opts.cmd {
            Cmd2::Status => status(cx, &cfg),
            Cmd2::Test { channel } => test(cx, &cfg, channel.as_deref()),
            Cmd2::Quiet { range } => quiet(cx, cfg, &range)?,
            Cmd2::Set { channel } => set(cx, cfg, channel)?,
            Cmd2::Send {
                message,
                critical,
                title,
            } => send(cx, &cfg, &message, critical, &title)?,
            Cmd2::Flush => flush(cx, &cfg)?,
        })
    })
}

/// `22:00-08:00` to start and end in minutes after midnight.
pub fn parse_range(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once('-')?;
    let m = |t: &str| -> Option<u32> {
        let (h, mi) = t.trim().split_once(':')?;
        let (h, mi): (u32, u32) = (h.parse().ok()?, mi.parse().ok()?);
        (h < 24 && mi < 60).then_some(h * 60 + mi)
    };
    let (s, e) = (m(a)?, m(b)?);
    (s != e).then_some((s, e))
}

/// True when `minute` (after midnight) is inside the quiet range, which may cross midnight.
pub fn in_quiet(range: (u32, u32), minute: u32) -> bool {
    let (s, e) = range;
    if s < e {
        minute >= s && minute < e
    } else {
        minute >= s || minute < e
    }
}

/// Local time as minutes after midnight, from `date`; falls back to UTC.
fn minute_of_day(cx: &Cx) -> u32 {
    cx.query(Cmd::new("date").arg("+%H:%M"))
        .filter(|o| o.ok())
        .and_then(|o| {
            let t = o.stdout.trim().to_string();
            let (h, m) = t.split_once(':')?;
            Some(h.parse::<u32>().ok()? * 60 + m.parse::<u32>().ok()?)
        })
        .unwrap_or(((cx.now % 86_400) / 60) as u32)
}

fn quiet_now(cx: &Cx, cfg: &Config) -> bool {
    parse_range(cfg.quiet.as_deref().unwrap_or("22:00-08:00"))
        .is_some_and(|r| in_quiet(r, minute_of_day(cx)))
        && cfg.quiet.as_deref() != Some("off")
}

fn status(cx: &mut Cx, cfg: &Config) -> i32 {
    let mut any = false;
    match &cfg.ntfy {
        Some(n) => {
            any = true;
            cx.emit(
                Tag::Ok,
                "ntfy",
                Some(&format!("{} · topic set (hidden)", n.server)),
                json!({"kind":"channel","channel":"ntfy","server":n.server,"configured":true}),
            );
        }
        None => cx.emit(
            Tag::Skip,
            "ntfy",
            Some("not set: firstboot alert set ntfy --random-topic"),
            json!({"kind":"channel","channel":"ntfy","configured":false}),
        ),
    }
    match &cfg.email {
        Some(e) => {
            any = true;
            cx.emit(
                Tag::Ok,
                "e-mail",
                Some(&format!(
                    "to {}",
                    e.split('@')
                        .next()
                        .map(|_| "an address you set")
                        .unwrap_or("")
                )),
                json!({"kind":"channel","channel":"email","configured":true}),
            );
        }
        None => cx.emit(
            Tag::Skip,
            "e-mail",
            Some("not set: firstboot alert set email --to you@example.com"),
            json!({"kind":"channel","channel":"email","configured":false}),
        ),
    }
    let q = cfg.quiet.clone().unwrap_or_else(|| "22:00-08:00".into());
    cx.emit(
        Tag::Ok,
        "Quiet hours",
        Some(if q == "off" { "off" } else { &q }),
        json!({"kind":"quiet","range":q}),
    );
    if !any {
        cx.warn(
            "no channel is set, so nothing can reach you",
            "set one up first",
        );
        return exit::FAILED;
    }
    exit::DONE
}

fn msg_ntfy(
    cx: &mut Cx,
    n: &Ntfy,
    title: &str,
    message: &str,
    critical: bool,
) -> std::result::Result<(), String> {
    let url = format!("{}/{}", n.server.trim_end_matches('/'), n.topic);
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', " ")
    };
    let mut conf = format!(
        "url = \"{}\"\nheader = \"Title: {}\"\ndata = \"{}\"\n",
        esc(&url),
        esc(title),
        esc(message)
    );
    if critical {
        conf.push_str("header = \"Priority: urgent\"\n");
    }
    let c = Cmd::new("curl")
        .args(["-fsS", "--max-time", "15", "-K", "-"])
        .stdin(conf);
    match cx.mutate(c) {
        Some(o) if o.ok() => Ok(()),
        Some(o) => Err(o.reason().replace(&n.topic, "[topic]")),
        None => Err("curl is not installed".into()),
    }
}

fn msg_email(cx: &mut Cx, to: &str, title: &str, message: &str) -> std::result::Result<(), String> {
    let body = format!("To: {to}\nSubject: {title}\n\n{message}\n");
    match cx.mutate(Cmd::new("msmtp").args(["-t"]).stdin(body)) {
        Some(o) if o.ok() => Ok(()),
        Some(o) => Err(o.reason()),
        None => Err("msmtp is not installed (apt install msmtp)".into()),
    }
}

fn test(cx: &mut Cx, cfg: &Config, only: Option<&str>) -> i32 {
    let mut tried = 0;
    let mut bad = 0;
    for ch in ["ntfy", "email"] {
        if only.is_some_and(|o| o != ch) {
            continue;
        }
        let res = match ch {
            "ntfy" => cfg.ntfy.as_ref().map(|n| {
                msg_ntfy(
                    cx,
                    n,
                    "FirstBoot test",
                    "This is a test from your server. If you read it, the channel works.",
                    false,
                )
            }),
            _ => cfg.email.clone().map(|e| {
                msg_email(
                    cx,
                    &e,
                    "FirstBoot test",
                    "This is a test from your server. If you read it, the channel works.",
                )
            }),
        };
        match res {
            None if only.is_some() => {
                cx.warn(&format!("{ch} is not set"), "see: firstboot alert status");
                return exit::FAILED;
            }
            None => {}
            Some(Ok(())) => {
                tried += 1;
                cx.emit(
                    Tag::Ok,
                    &format!("Test sent to {ch}"),
                    Some("check your phone or inbox"),
                    json!({"kind":"alert_test","channel":ch,"ok":true}),
                );
            }
            Some(Err(e)) => {
                tried += 1;
                bad += 1;
                cx.emit(
                    Tag::Fail,
                    &format!("Test to {ch} failed"),
                    Some(&e),
                    json!({"kind":"alert_test","channel":ch,"ok":false}),
                );
            }
        }
    }
    if tried == 0 {
        cx.warn(
            "no channel is set, so nothing can reach you",
            "firstboot alert set ntfy --random-topic",
        );
        return exit::FAILED;
    }
    i32::from(bad > 0)
}

fn quiet(cx: &mut Cx, mut cfg: Config, range: &str) -> Result<i32> {
    if range == "off" {
        cfg.quiet = Some("off".into());
    } else if parse_range(range).is_some() {
        cfg.quiet = Some(range.to_string());
    } else {
        cx.emit(
            Tag::Fail,
            &format!("`{range}` is not a time range"),
            Some("write 22:00-08:00, or off"),
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    }
    cx.write_json(CONFIG, &cfg, 0o600)?;
    cx.ok(
        "Quiet hours",
        &format!(
            "{} · critical alerts still come through",
            cfg.quiet.clone().unwrap_or_default()
        ),
    );
    Ok(exit::DONE)
}

fn set(cx: &mut Cx, mut cfg: Config, ch: SetCmd) -> Result<i32> {
    match ch {
        SetCmd::Ntfy {
            server,
            topic,
            random_topic,
        } => {
            if !server.starts_with("https://")
                && !server.starts_with("http://127.")
                && !server.starts_with("http://10.")
            {
                return Ok(cx.refuse(
                    "the ntfy server must use https",
                    "a message and its topic would travel in clear text",
                ));
            }
            let (topic, generated) = match (topic, random_topic) {
                (Some(t), _)
                    if t.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                        && !t.is_empty() =>
                {
                    (t, false)
                }
                (Some(_), _) => {
                    cx.emit(
                        Tag::Fail,
                        "a topic is letters, digits, dashes and underscores",
                        None,
                        json!({"usage":true}),
                    );
                    return Ok(exit::USAGE);
                }
                (None, true) => (format!("firstboot-{}", util::random_hex(12)?), true),
                (None, false) => {
                    cx.emit(
                        Tag::Fail,
                        "which topic?",
                        Some("--topic <name> or --random-topic"),
                        json!({"usage":true}),
                    );
                    return Ok(exit::USAGE);
                }
            };
            cfg.ntfy = Some(Ntfy {
                server: server.clone(),
                topic: topic.clone(),
            });
            cx.write_json(CONFIG, &cfg, 0o600)?;
            cx.ok("ntfy is set", &server);
            if generated {
                if cx.json() {
                    cx.emit(
                        Tag::Ok,
                        "topic",
                        Some("shown once"),
                        json!({"kind":"secret_hidden"}),
                    );
                } else {
                    cx.emit(
                        Tag::Warn,
                        "Your topic (shown once: subscribe to it in the ntfy app)",
                        Some(&topic),
                        json!({"kind":"secret_hidden"}),
                    );
                }
            }
            cx.next("firstboot alert test");
        }
        SetCmd::Email { to } => {
            if !to.contains('@')
                || to.contains(char::is_whitespace)
                || to.contains(['\n', '\r', ',', ';'])
            {
                cx.emit(
                    Tag::Fail,
                    "that is not an e-mail address",
                    None,
                    json!({"usage":true}),
                );
                return Ok(exit::USAGE);
            }
            cfg.email = Some(to);
            cx.write_json(CONFIG, &cfg, 0o600)?;
            cx.ok(
                "E-mail is set",
                "it sends through msmtp: configure your SMTP relay in /etc/msmtprc",
            );
            cx.next("firstboot alert test --channel email");
        }
    }
    Ok(exit::DONE)
}

fn deliver(cx: &mut Cx, cfg: &Config, title: &str, message: &str, critical: bool) -> (u32, u32) {
    let (mut ok, mut bad) = (0, 0);
    if let Some(n) = cfg.ntfy.clone() {
        match msg_ntfy(cx, &n, title, message, critical) {
            Ok(()) => ok += 1,
            Err(e) => {
                bad += 1;
                cx.warn("ntfy failed", &e);
            }
        }
    }
    if let Some(e) = cfg.email.clone() {
        match msg_email(cx, &e, title, message) {
            Ok(()) => ok += 1,
            Err(e) => {
                bad += 1;
                cx.warn("e-mail failed", &e);
            }
        }
    }
    (ok, bad)
}

fn send(cx: &mut Cx, cfg: &Config, message: &str, critical: bool, title: &str) -> Result<i32> {
    if cfg.ntfy.is_none() && cfg.email.is_none() {
        cx.warn(
            "no channel is set, so nothing can reach you",
            "firstboot alert set ntfy --random-topic",
        );
        return Ok(exit::FAILED);
    }
    if !critical && quiet_now(cx, cfg) {
        let mut q = cx.ctx.read(QUEUE)?.unwrap_or_default();
        q.push_str(&serde_json::to_string(
            &json!({"at":cx.now,"title":title,"message":message}),
        )?);
        q.push('\n');
        cx.write(QUEUE, &q, 0o600)?;
        cx.emit(
            Tag::Skip,
            "Held until the quiet hours end",
            Some("critical alerts are never held"),
            json!({"kind":"alert","held":true}),
        );
        return Ok(exit::DONE);
    }
    let (ok, bad) = deliver(cx, cfg, title, message, critical);
    cx.emit(
        if bad == 0 { Tag::Ok } else { Tag::Warn },
        "Alert sent",
        Some(&format!("{ok} channels")),
        json!({"kind":"alert","sent":ok,"failed":bad}),
    );
    Ok(i32::from(bad > 0 && ok == 0))
}

fn flush(cx: &mut Cx, cfg: &Config) -> Result<i32> {
    if quiet_now(cx, cfg) {
        cx.line(Tag::Skip, "still in the quiet hours", None);
        return Ok(exit::DONE);
    }
    let q = cx.ctx.read(QUEUE)?.unwrap_or_default();
    let items: Vec<serde_json::Value> = q
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    if items.is_empty() {
        cx.ok("nothing was held", "");
        return Ok(exit::DONE);
    }
    // grouped in one message, as the plan says
    let body = items
        .iter()
        .filter_map(|i| i["message"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let (ok, bad) = deliver(
        cx,
        cfg,
        &format!("FirstBoot: {} notices", items.len()),
        &body,
        false,
    );
    if bad == 0 && ok > 0 {
        cx.write(QUEUE, "", 0o600)?;
    }
    cx.emit(
        if bad == 0 { Tag::Ok } else { Tag::Warn },
        "Held alerts sent",
        Some(&format!("{} notices", items.len())),
        json!({"kind":"alert","sent":ok,"failed":bad}),
    );
    Ok(i32::from(bad > 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    fn configured(d: &tempfile::TempDir) {
        let f = d.path().join("etc/firstboot/alerts.json");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, r#"{"ntfy":{"server":"https://ntfy.sh","topic":"s3cretTopic"},"email":"me@example.com","quiet":"22:00-08:00"}"#).unwrap();
    }

    #[test]
    fn ranges_and_midnight() {
        assert_eq!(parse_range("22:00-08:00"), Some((1320, 480)));
        assert_eq!(parse_range("8:5-9:00"), Some((485, 540)));
        assert_eq!(parse_range("25:00-08:00"), None);
        assert_eq!(parse_range("10:00-10:00"), None);
        assert!(
            in_quiet((1320, 480), 23 * 60)
                && in_quiet((1320, 480), 60)
                && !in_quiet((1320, 480), 12 * 60)
        );
        assert!(in_quiet((60, 120), 90) && !in_quiet((60, 120), 120));
    }

    #[test]
    fn the_ntfy_topic_goes_on_stdin_never_on_the_command_line() {
        let (mut cx, d, s) = cx_with(FakeSys::new());
        configured(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Test {
                        channel: Some("ntfy".into())
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(!s.calls().join(" ").contains("s3cretTopic"));
        let stdins = s.stdins.borrow();
        assert!(stdins[0]
            .1
            .contains("url = \"https://ntfy.sh/s3cretTopic\""));
        assert!(!cx
            .records
            .iter()
            .any(|r| r.to_string().contains("s3cretTopic")));
    }

    #[test]
    fn a_failure_does_not_echo_the_topic() {
        let (mut cx, d, _s) = cx_with(FakeSys::new().on(
            "curl",
            Out::with(
                22,
                "",
                "curl: (22) The requested URL returned error: 404 https://ntfy.sh/s3cretTopic",
            ),
        ));
        configured(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Test {
                        channel: Some("ntfy".into())
                    }
                },
                &mut cx
            ),
            1
        );
        assert!(!cx
            .records
            .iter()
            .any(|r| r.to_string().contains("s3cretTopic")));
    }

    #[test]
    fn quiet_hours_hold_normal_alerts_but_not_critical_ones() {
        let (mut cx, d, s) = cx_with(FakeSys::new().on("date", Out::good("23:30\n")));
        configured(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Send {
                        message: "disk 85%".into(),
                        critical: false,
                        title: "FirstBoot".into()
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(!s.called("curl"));
        assert!(
            std::fs::read_to_string(d.path().join("var/lib/firstboot/alert-queue.jsonl"))
                .unwrap()
                .contains("disk 85%")
        );
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Send {
                        message: "ssh down".into(),
                        critical: true,
                        title: "FirstBoot".into()
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(s.called("curl"));
        let s2 = std::rc::Rc::new(FakeSys::new().on("date", Out::good("09:00\n")));
        cx.sys = Box::new(s2.clone());
        assert_eq!(run(Opts { cmd: Cmd2::Flush }, &mut cx), 0);
        assert!(s2.called("curl") && s2.called("msmtp"));
        assert_eq!(
            std::fs::read_to_string(d.path().join("var/lib/firstboot/alert-queue.jsonl")).unwrap(),
            ""
        );
    }

    #[test]
    fn set_and_quiet_validate_their_input() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Quiet {
                        range: "late".into()
                    }
                },
                &mut cx
            ),
            2
        );
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Quiet {
                        range: "21:00-07:00".into()
                    }
                },
                &mut cx
            ),
            0
        );
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Set {
                        channel: SetCmd::Ntfy {
                            server: "http://evil.example".into(),
                            topic: Some("x".into()),
                            random_topic: false
                        }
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
                        channel: SetCmd::Ntfy {
                            server: "https://ntfy.sh".into(),
                            topic: None,
                            random_topic: true
                        }
                    }
                },
                &mut cx
            ),
            0
        );
        let saved = std::fs::read_to_string(d.path().join("etc/firstboot/alerts.json")).unwrap();
        assert!(saved.contains("firstboot-") && saved.contains("21:00-07:00"));
        assert!(!cx
            .records
            .iter()
            .any(|r| r.to_string().contains("firstboot-") && r["kind"] != "secret_hidden"));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Set {
                        channel: SetCmd::Email {
                            to: "a@b.c\nBcc: x@y.z".into()
                        }
                    }
                },
                &mut cx
            ),
            2
        );
    }

    #[test]
    fn nothing_set_is_said_plainly() {
        let (mut cx, _d, _s) = cx_with(FakeSys::new());
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Test { channel: None }
                },
                &mut cx
            ),
            1
        );
        assert_eq!(run(Opts { cmd: Cmd2::Status }, &mut cx), 1);
    }
}
