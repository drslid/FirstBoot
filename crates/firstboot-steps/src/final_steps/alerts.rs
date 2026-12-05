//! Step 17: alerts. A random ntfy topic, e-mail through msmtp, quiet hours, a weekly summary, and an outside heartbeat.
//!
//! Compatible with `firstboot alert` (`crates/firstboot-cli/src/cmd/alert.rs`): the settings are in
//! `/etc/firstboot/alerts.json` (0600: an ntfy topic works like a password) as `{"ntfy": {"server", "topic"}, "email",
//! "quiet"}`, so `firstboot alert status|test|send|flush` work on what this step writes.
//!
//! Answers (in `extra`): `ntfy` (`random`, or `on`) or `ntfy_topic`, `ntfy_server`; `alert_email` with
//! `smtp_host`, `smtp_port`, `smtp_user`, `smtp_password`, `smtp_from`, `smtp_tls` (`starttls`, `tls`, `off`);
//! `alert_quiet` (`22:00-08:00` or `off`); `heartbeat_url` (an https address that is pinged every 5 minutes).
//! With nothing given the step is skipped, with a note.

use anyhow::{anyhow, Result};
use firstboot_core::{Ctx, Risk, Step, StepError, Tag};
use serde_json::{json, Value};

use super::util::{self, extra, LIB_DIR};

pub const CONFIG: &str = "/etc/firstboot/alerts.json";
const MSMTPRC: &str = "/etc/msmtprc";
const HEARTBEAT_ENV: &str = "/etc/firstboot/heartbeat.env";
const HEARTBEAT_SERVICE: &str = "/etc/systemd/system/firstboot-heartbeat.service";
const HEARTBEAT_TIMER_FILE: &str = "/etc/systemd/system/firstboot-heartbeat.timer";
const HEARTBEAT_TIMER: &str = "firstboot-heartbeat.timer";
const WEEKLY_SCRIPT: &str = "/usr/local/lib/firstboot/weekly-summary.sh";
const WEEKLY_SERVICE: &str = "/etc/systemd/system/firstboot-weekly-summary.service";
const WEEKLY_TIMER_FILE: &str = "/etc/systemd/system/firstboot-weekly-summary.timer";
const WEEKLY_TIMER: &str = "firstboot-weekly-summary.timer";
const FLUSH_SERVICE: &str = "/etc/systemd/system/firstboot-alert-flush.service";
const FLUSH_TIMER_FILE: &str = "/etc/systemd/system/firstboot-alert-flush.timer";
const FLUSH_TIMER: &str = "firstboot-alert-flush.timer";
const DEFAULT_QUIET: &str = "22:00-08:00";

// ---------------------------------------------------------------------------------------------------------------------
// Pure logic

/// `22:00-08:00` to start and end in minutes after midnight (the same rule as `firstboot alert quiet`).
pub fn parse_range(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once('-')?;
    let minutes = |t: &str| -> Option<u32> {
        let (h, m) = t.trim().split_once(':')?;
        let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
        (h < 24 && m < 60).then_some(h * 60 + m)
    };
    let (s, e) = (minutes(a)?, minutes(b)?);
    (s != e).then_some((s, e))
}

pub fn valid_topic(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 64
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// The rule of `firstboot alert set ntfy`: a topic and its messages must not travel in clear text.
pub fn valid_ntfy_server(s: &str) -> bool {
    let plain_ok = s.starts_with("http://127.") || s.starts_with("http://10.");
    (s.starts_with("https://") || plain_ok)
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '"')
}

pub fn valid_email(a: &str) -> bool {
    a.contains('@') && !a.contains(char::is_whitespace) && !a.contains(['\n', '\r', ',', ';'])
}

pub fn valid_heartbeat(u: &str) -> bool {
    u.starts_with("https://")
        && !u
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "\"'\\$`".contains(c))
}

/// What the answers ask for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    /// `Some(None)`: a random topic; `Some(Some(t))`: this topic.
    pub ntfy: Option<Option<String>>,
    pub ntfy_server: String,
    pub email: Option<String>,
    pub quiet: Option<String>,
    pub heartbeat: Option<String>,
}

pub fn wanted(ctx: &Ctx) -> Result<Wanted, String> {
    let mut w = Wanted {
        ntfy_server: "https://ntfy.sh".into(),
        ..Wanted::default()
    };
    if let Some(s) = extra(ctx, "ntfy_server") {
        if !valid_ntfy_server(s) {
            return Err("the ntfy server must use https (a message and its topic would travel in clear text)".into());
        }
        w.ntfy_server = s.trim_end_matches('/').to_string();
    }
    if let Some(t) = extra(ctx, "ntfy_topic") {
        if !valid_topic(t) {
            return Err("a topic is letters, digits, dashes and underscores".into());
        }
        w.ntfy = Some(Some(t.to_string()));
    } else if matches!(
        extra(ctx, "ntfy").map(str::to_ascii_lowercase).as_deref(),
        Some("random" | "on" | "true" | "yes")
    ) {
        w.ntfy = Some(None);
    }
    if let Some(e) = extra(ctx, "alert_email") {
        if !valid_email(e) {
            return Err(format!("`{e}` is not an e-mail address"));
        }
        w.email = Some(e.to_string());
    }
    if let Some(q) = extra(ctx, "alert_quiet") {
        if q != "off" && parse_range(q).is_none() {
            return Err(format!(
                "`{q}` is not a time range: write 22:00-08:00, or off"
            ));
        }
        w.quiet = Some(q.to_string());
    }
    if let Some(u) = extra(ctx, "heartbeat_url") {
        if !valid_heartbeat(u) {
            return Err(
                "the heartbeat address must be an https URL without spaces or quotes".into(),
            );
        }
        w.heartbeat = Some(u.to_string());
    }
    Ok(w)
}

/// The settings file after this step. The existing topic is kept, so a second run never changes it.
pub fn merge_alerts(existing: Option<&str>, w: &Wanted, new_topic: &str) -> Result<String> {
    let mut v: Value = match existing {
        Some(t) if !t.trim().is_empty() => {
            serde_json::from_str(t).map_err(|e| anyhow!("{CONFIG} is not valid JSON: {e}"))?
        }
        _ => json!({}),
    };
    let obj = v
        .as_object_mut()
        .ok_or_else(|| anyhow!("{CONFIG} is not a JSON object"))?;
    if let Some(choice) = &w.ntfy {
        let current = obj
            .get("ntfy")
            .and_then(|n| n.get("topic"))
            .and_then(Value::as_str)
            .map(String::from);
        let topic = match (choice, current) {
            (Some(t), _) => t.clone(),
            (None, Some(c)) => c,
            (None, None) => new_topic.to_string(),
        };
        obj.insert(
            "ntfy".into(),
            json!({"server": w.ntfy_server, "topic": topic}),
        );
    }
    if let Some(e) = &w.email {
        obj.insert("email".into(), json!(e));
    }
    let has_channel = obj.contains_key("ntfy") || obj.contains_key("email");
    if let Some(q) = &w.quiet {
        obj.insert("quiet".into(), json!(q));
    } else if has_channel && !obj.contains_key("quiet") {
        obj.insert("quiet".into(), json!(DEFAULT_QUIET));
    }
    let mut text = serde_json::to_string_pretty(&v)?;
    text.push('\n');
    Ok(text)
}

fn ntfy_topic_in(text: &str) -> Option<String> {
    serde_json::from_str::<Value>(text)
        .ok()?
        .get("ntfy")?
        .get("topic")?
        .as_str()
        .map(String::from)
}

fn has_channel(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .map(|v| v.get("ntfy").is_some() || v.get("email").is_some())
        .unwrap_or(false)
}

/// The SMTP answers as an msmtp configuration, or `None` when no host was given.
pub fn render_msmtprc(ctx: &Ctx) -> Result<Option<String>, String> {
    let Some(host) = extra(ctx, "smtp_host") else {
        return Ok(None);
    };
    let port = extra(ctx, "smtp_port").unwrap_or("587");
    if !port.chars().all(|c| c.is_ascii_digit()) {
        return Err("`smtp_port` is not a port number".into());
    }
    let tls = extra(ctx, "smtp_tls").unwrap_or("starttls");
    let (tls_on, starttls) = match tls {
        "starttls" => ("on", "on"),
        "tls" => ("on", "off"),
        "off" => ("off", "off"),
        other => return Err(format!("`smtp_tls` is starttls, tls or off, not `{other}`")),
    };
    for (k, v) in [
        ("host", Some(host)),
        ("user", extra(ctx, "smtp_user")),
        ("from", extra(ctx, "smtp_from")),
        ("password", extra(ctx, "smtp_password")),
    ] {
        if v.is_some_and(|v| v.contains(['\n', '\r'])) {
            return Err(format!("the SMTP {k} has a line break"));
        }
    }
    let mut c = String::from(
        "# Written by FirstBoot (step 17). The SMTP relay used by `firstboot alert` for e-mail.\ndefaults\n",
    );
    c.push_str(&format!("auth {}\ntls {tls_on}\ntls_starttls {starttls}\ntls_trust_file /etc/ssl/certs/ca-certificates.crt\nsyslog on\n\naccount default\nhost {host}\nport {port}\n", if extra(ctx, "smtp_user").is_some() { "on" } else { "off" }));
    if let Some(f) = extra(ctx, "smtp_from") {
        c.push_str(&format!("from {f}\n"));
    }
    if let Some(u) = extra(ctx, "smtp_user") {
        c.push_str(&format!("user {u}\n"));
    }
    if let Some(p) = extra(ctx, "smtp_password") {
        c.push_str(&format!("password {p}\n"));
    }
    Ok(Some(c))
}

pub fn render_weekly_script() -> String {
    "#!/bin/sh\n\
# Written by FirstBoot (step 17). The weekly summary: a few counts, no secret and no visited domain.\n\
fb=/usr/local/bin/firstboot\n\
check=$($fb --json --plain check 2>/dev/null)\n\
score=$(printf '%s\\n' \"$check\" | grep '\"kind\":\"score\"' | sed -n 's/.*\"score\":\\([0-9][0-9]*\\).*/\\1/p' | head -n 1)\n\
failing=$(printf '%s\\n' \"$check\" | grep '\"kind\":\"score\"' | sed -n 's/.*\"failing\":\\([0-9][0-9]*\\).*/\\1/p' | head -n 1)\n\
targets=$($fb --json --plain backup targets 2>/dev/null | grep -c '\"kind\":\"target\"')\n\
exec $fb --plain alert send --title \"FirstBoot weekly summary\" \"Security score ${score:-unknown}/100, ${failing:-0} to look at. Backup targets: ${targets:-0}. Open the panel for the details.\"\n"
        .to_string()
}

fn timer(description: &str, calendar: &str, delay: &str) -> String {
    format!(
        "# Written by FirstBoot (step 17).\n[Unit]\nDescription={description}\n\n[Timer]\nOnCalendar={calendar}\nRandomizedDelaySec={delay}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
    )
}

pub fn render_weekly_service() -> String {
    format!(
        "# Written by FirstBoot (step 17).\n[Unit]\nDescription=FirstBoot weekly summary\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart={WEEKLY_SCRIPT}\nNice=10\n"
    )
}

pub fn render_weekly_timer() -> String {
    timer("FirstBoot weekly summary", "Mon 08:30", "30min")
}

pub fn render_flush_service() -> String {
    "# Written by FirstBoot (step 17). Sends what was held during the quiet hours, once they are over.\n[Unit]\nDescription=FirstBoot: send held alerts\n\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/firstboot --plain alert flush\n".to_string()
}

pub fn render_flush_timer() -> String {
    "# Written by FirstBoot (step 17). Every 15 minutes.\n[Unit]\nDescription=FirstBoot: send held alerts\n\n[Timer]\nOnCalendar=*:0/15\nPersistent=false\n\n[Install]\nWantedBy=timers.target\n".to_string()
}

/// The address goes in a root-only file and is read by curl from its standard input, so it never shows in the process list.
pub fn render_heartbeat_service() -> String {
    format!(
        "# Written by FirstBoot (step 17). The ping carries no data. The address is in {HEARTBEAT_ENV} (root only).\n\
[Unit]\n\
Description=FirstBoot outside heartbeat\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=oneshot\n\
EnvironmentFile={HEARTBEAT_ENV}\n\
ExecStart=/bin/sh -c 'printf \"url = %%s\\n\" \"$$URL\" | /usr/bin/curl -fsS -m 15 --retry 2 -o /dev/null -K -'\n\
NoNewPrivileges=yes\n\
ProtectSystem=strict\n\
ProtectHome=yes\n\
PrivateTmp=yes\n\
PrivateDevices=yes\n\
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n\
MemoryMax=32M\n"
    )
}

pub fn render_heartbeat_timer() -> String {
    "# Written by FirstBoot (step 17). Every 5 minutes: when the pings stop, the outside service tells you.\n[Unit]\nDescription=FirstBoot outside heartbeat\n\n[Timer]\nOnBootSec=1min\nOnUnitActiveSec=5min\nAccuracySec=30s\n\n[Install]\nWantedBy=timers.target\n".to_string()
}

// ---------------------------------------------------------------------------------------------------------------------
// The step

pub struct Alerts;

fn current(ctx: &Ctx) -> Result<Option<String>> {
    ctx.read(CONFIG)
}

impl Step for Alerts {
    fn id(&self) -> &'static str {
        "17"
    }
    fn title(&self) -> &'static str {
        "Alerts"
    }
    fn risk(&self) -> Risk {
        Risk::Safe
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let Ok(w) = wanted(ctx) else { return Ok(None) };
        let existing = current(ctx)?;
        let configured = existing.as_deref().map(has_channel).unwrap_or(false);
        let asked = w.ntfy.is_some() || w.email.is_some() || w.heartbeat.is_some();
        if !asked && !configured {
            return Ok(Some(
                "skipped: no channel was given; add one later with `firstboot alert set ntfy --random-topic`".into(),
            ));
        }
        // The merge with a placeholder topic: everything but a topic that does not exist yet must already be on disk.
        let placeholder = "x".repeat(8);
        let want = merge_alerts(existing.as_deref(), &w, &placeholder)?;
        let on_disk = existing.unwrap_or_default();
        let same = if w.ntfy.is_some() && existing_topic_missing(&on_disk) {
            false
        } else {
            normalised(&want, &on_disk)
        };
        if !same || util::mode_of(&ctx.path(CONFIG)) != Some(0o600) {
            return Ok(None);
        }
        if let Some(rc) = render_msmtprc(ctx).map_err(StepError::Refused)? {
            if !util::file_is(ctx, MSMTPRC, &rc, 0o600) {
                return Ok(None);
            }
        }
        let mut files: Vec<(&str, String, u32)> = Vec::new();
        let channel = has_channel(&on_disk);
        if channel {
            files.extend([
                (WEEKLY_SCRIPT, render_weekly_script(), 0o755),
                (WEEKLY_SERVICE, render_weekly_service(), 0o644),
                (WEEKLY_TIMER_FILE, render_weekly_timer(), 0o644),
                (FLUSH_SERVICE, render_flush_service(), 0o644),
                (FLUSH_TIMER_FILE, render_flush_timer(), 0o644),
            ]);
        }
        if let Some(u) = &w.heartbeat {
            files.extend([
                (HEARTBEAT_ENV, format!("URL={u}\n"), 0o600),
                (HEARTBEAT_SERVICE, render_heartbeat_service(), 0o644),
                (HEARTBEAT_TIMER_FILE, render_heartbeat_timer(), 0o644),
            ]);
        }
        if files.iter().any(|(p, c, m)| !util::file_is(ctx, p, c, *m)) {
            return Ok(None);
        }
        let mut timers = Vec::new();
        if channel {
            timers.extend([WEEKLY_TIMER, FLUSH_TIMER]);
        }
        if w.heartbeat.is_some() {
            timers.push(HEARTBEAT_TIMER);
        }
        if timers.iter().any(|t| !util::unit_active(ctx, t)) {
            return Ok(None);
        }
        Ok(Some(summary(&on_disk, w.heartbeat.is_some())))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let w = wanted(ctx).map_err(StepError::Refused)?;
        let rc = render_msmtprc(ctx).map_err(StepError::Refused)?;
        let existing = current(ctx)?;

        let new_topic = format!("firstboot-{}", util::random_hex(12)?);
        let before_topic = existing.as_deref().and_then(ntfy_topic_in);
        let text = merge_alerts(existing.as_deref(), &w, &new_topic)?;
        ctx.write_file(CONFIG, &text, 0o600)?;
        let topic = ntfy_topic_in(&text);
        if let (Some(t), None) = (&topic, &before_topic) {
            if w.ntfy == Some(None) {
                ctx.ui.note("");
                ctx.ui.line(
                    Tag::Warn,
                    "ntfy topic (shown once: subscribe to it in the ntfy app)",
                    Some(t),
                );
                ctx.ui.note("");
            }
        }

        if w.email.is_some() {
            util::apt_install(ctx, &["msmtp"])?;
            match &rc {
                Some(rc) => {
                    ctx.write_file(MSMTPRC, rc, 0o600)?;
                }
                None if !ctx.path(MSMTPRC).exists() => ctx.ui.line(
                    Tag::Warn,
                    "e-mail",
                    Some("the address is set; add your SMTP relay with the answers smtp_host, smtp_user, smtp_password, or edit /etc/msmtprc"),
                ),
                None => {}
            }
        }

        util::create_dir_mode(&ctx.path(LIB_DIR), 0o755)?;
        let mut changed = false;
        let mut timers: Vec<&str> = Vec::new();
        if has_channel(&text) {
            for (p, c, m) in [
                (WEEKLY_SCRIPT, render_weekly_script(), 0o755),
                (WEEKLY_SERVICE, render_weekly_service(), 0o644),
                (WEEKLY_TIMER_FILE, render_weekly_timer(), 0o644),
                (FLUSH_SERVICE, render_flush_service(), 0o644),
                (FLUSH_TIMER_FILE, render_flush_timer(), 0o644),
            ] {
                changed |= ctx.write_file(p, &c, m)?;
            }
            timers.extend([WEEKLY_TIMER, FLUSH_TIMER]);
        }
        if let Some(u) = &w.heartbeat {
            changed |= ctx.write_file(HEARTBEAT_ENV, &format!("URL={u}\n"), 0o600)?;
            changed |= ctx.write_file(HEARTBEAT_SERVICE, &render_heartbeat_service(), 0o644)?;
            changed |= ctx.write_file(HEARTBEAT_TIMER_FILE, &render_heartbeat_timer(), 0o644)?;
            timers.push(HEARTBEAT_TIMER);
        }
        if changed {
            util::daemon_reload(ctx)?;
        }
        for t in timers {
            util::enable_now(ctx, t, false)?;
        }
        Ok(summary(&text, w.heartbeat.is_some()))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let text = current(ctx)?.unwrap_or_default();
        serde_json::from_str::<Value>(&text)
            .map_err(|e| anyhow!("{CONFIG} is not valid JSON: {e}"))?;
        if util::mode_of(&ctx.path(CONFIG)) != Some(0o600) {
            return Err(StepError::Failed(anyhow!(
                "{CONFIG} must be mode 0600: the topic works like a password"
            )));
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        for t in [WEEKLY_TIMER, FLUSH_TIMER, HEARTBEAT_TIMER] {
            util::stop_disable(ctx, t);
        }
        for f in [
            CONFIG,
            MSMTPRC,
            HEARTBEAT_ENV,
            HEARTBEAT_SERVICE,
            HEARTBEAT_TIMER_FILE,
            WEEKLY_SCRIPT,
            WEEKLY_SERVICE,
            WEEKLY_TIMER_FILE,
            FLUSH_SERVICE,
            FLUSH_TIMER_FILE,
        ] {
            ctx.restore_file(f)?;
        }
        util::daemon_reload(ctx)?;
        Ok(())
    }
}

fn existing_topic_missing(on_disk: &str) -> bool {
    ntfy_topic_in(on_disk).is_none()
}

/// Two settings files are the same when they hold the same JSON (the placeholder topic is only used when none exists).
fn normalised(want: &str, have: &str) -> bool {
    let (Ok(a), Ok(b)) = (
        serde_json::from_str::<Value>(want),
        serde_json::from_str::<Value>(have),
    ) else {
        return false;
    };
    a == b
}

fn summary(text: &str, heartbeat: bool) -> String {
    let v: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    let mut parts = Vec::new();
    if v.get("ntfy").is_some() {
        parts.push("ntfy".to_string());
    }
    if v.get("email").is_some() {
        parts.push("e-mail".into());
    }
    if heartbeat {
        parts.push("outside heartbeat every 5 min".into());
    }
    let quiet = v.get("quiet").and_then(Value::as_str).unwrap_or("-");
    format!(
        "{}; quiet hours {quiet}; weekly summary on Mondays",
        parts.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use firstboot_core::Ui;

    fn ctx_with(pairs: &[(&str, &str)]) -> (tempfile::TempDir, Ctx) {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        for (k, v) in pairs {
            ctx.answers.extra.insert((*k).into(), (*v).into());
        }
        (dir, ctx)
    }

    #[test]
    fn nothing_given_means_skipped_with_a_note() {
        let (_d, mut ctx) = ctx_with(&[]);
        let note = Alerts.check(&mut ctx).unwrap().unwrap();
        assert!(note.starts_with("skipped: no channel"), "{note}");
        assert!(ctx.commands.is_empty());
    }

    #[test]
    fn the_answers_are_checked_like_the_cli_checks_its_arguments() {
        assert!(
            wanted(&ctx_with(&[("ntfy_server", "http://ntfy.example.com")]).1).is_err(),
            "no clear text on the internet"
        );
        assert!(wanted(&ctx_with(&[("ntfy_server", "http://10.44.0.1:8080")]).1).is_ok());
        assert!(wanted(&ctx_with(&[("ntfy_topic", "a b")]).1).is_err());
        assert!(wanted(&ctx_with(&[("alert_email", "a@b.c,d@e.f")]).1).is_err());
        assert!(wanted(&ctx_with(&[("alert_quiet", "25:00-08:00")]).1).is_err());
        assert!(wanted(&ctx_with(&[("alert_quiet", "off")]).1).is_ok());
        assert!(
            wanted(&ctx_with(&[("heartbeat_url", "http://hc.example.com/x")]).1).is_err(),
            "https only"
        );
        assert!(
            wanted(&ctx_with(&[("heartbeat_url", "https://hc-ping.com/abc\"; reboot")]).1).is_err()
        );
        assert_eq!(parse_range("22:00-08:00"), Some((1320, 480)));
        assert_eq!(parse_range("08:00-08:00"), None);
    }

    #[test]
    fn a_random_topic_is_made_once_and_kept() {
        let w = Wanted {
            ntfy: Some(None),
            ntfy_server: "https://ntfy.sh".into(),
            ..Wanted::default()
        };
        let first = merge_alerts(None, &w, "firstboot-aaaa").unwrap();
        assert_eq!(ntfy_topic_in(&first).as_deref(), Some("firstboot-aaaa"));
        assert!(
            first.contains("\"quiet\": \"22:00-08:00\""),
            "quiet hours default once a channel exists"
        );
        let second = merge_alerts(Some(&first), &w, "firstboot-bbbb").unwrap();
        assert_eq!(second, first, "a second run keeps the topic");
        let own = Wanted {
            ntfy: Some(Some("mine".into())),
            ..w.clone()
        };
        assert_eq!(
            ntfy_topic_in(&merge_alerts(Some(&first), &own, "x").unwrap()).as_deref(),
            Some("mine")
        );
    }

    #[test]
    fn settings_written_by_the_cli_are_kept() {
        let existing = r#"{"email":"me@example.org","quiet":"off","extra":true}"#;
        let w = Wanted {
            ntfy: Some(None),
            ntfy_server: "https://ntfy.sh".into(),
            ..Wanted::default()
        };
        let v: Value =
            serde_json::from_str(&merge_alerts(Some(existing), &w, "firstboot-cc").unwrap())
                .unwrap();
        assert_eq!(v["email"], "me@example.org");
        assert_eq!(v["quiet"], "off");
        assert_eq!(v["extra"], true);
        assert_eq!(v["ntfy"]["topic"], "firstboot-cc");
    }

    #[test]
    fn msmtp_gets_the_relay_and_no_secret_goes_elsewhere() {
        let (_d, ctx) = ctx_with(&[
            ("smtp_host", "smtp.example.org"),
            ("smtp_user", "u"),
            ("smtp_password", "pw"),
            ("smtp_from", "fb@example.org"),
        ]);
        let rc = render_msmtprc(&ctx).unwrap().unwrap();
        for want in [
            "host smtp.example.org",
            "port 587",
            "tls_starttls on",
            "auth on",
            "user u",
            "password pw",
            "from fb@example.org",
        ] {
            assert!(rc.contains(want), "{want}\n{rc}");
        }
        assert_eq!(render_msmtprc(&ctx_with(&[]).1).unwrap(), None);
        assert!(render_msmtprc(&ctx_with(&[("smtp_host", "h"), ("smtp_tls", "maybe")]).1).is_err());
        assert!(
            render_msmtprc(&ctx_with(&[("smtp_host", "h"), ("smtp_password", "a\nb")]).1).is_err()
        );
    }

    #[test]
    fn the_heartbeat_address_stays_out_of_the_unit_and_the_process_list() {
        let s = render_heartbeat_service();
        assert!(s.contains("EnvironmentFile=/etc/firstboot/heartbeat.env") && s.contains("-K -"));
        assert!(
            !s.contains("https://"),
            "the address is in the root-only file"
        );
        assert!(render_heartbeat_timer().contains("OnUnitActiveSec=5min"));
    }

    #[test]
    fn the_weekly_summary_and_the_flush_timer_exist() {
        assert!(
            render_weekly_script().contains("alert send")
                && render_weekly_script().starts_with("#!/bin/sh")
        );
        assert!(render_weekly_timer().contains("OnCalendar=Mon 08:30"));
        assert!(render_flush_timer().contains("OnCalendar=*:0/15"));
        assert!(render_flush_service().contains("alert flush"));
    }
}
