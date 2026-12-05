//! The production backend: every question and action is a `firstboot --json` child process.
//!
//! The contract is `crates/firstboot-cli/README-api.md`: one JSON object per output line with a
//! `tag` (`ok run warn fail skip info data`), a `message`, an optional `evidence` and `kind`, and
//! exit codes 0 done, 1 failed or needs attention, 2 usage, 3 waiting for the user, 4 refused by a
//! safety rule. The panel owns the confirmation (the UI asks, or offers Undo), so actions pass
//! `--yes`; only `vpn add` passes `--reveal`, because the panel shows that secret once to a signed-in
//! owner. A command that does not exist yet answers "not implemented": the panel reports the
//! screen as unavailable instead of inventing data.

use super::{Action, Backend, BackendError, BackendResult, Outcome, Query};
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(120);

pub struct CliBackend {
    bin: PathBuf,
}

struct Run {
    code: i32,
    lines: Vec<Value>,
}

impl Run {
    fn records(&self, kind: &str) -> impl Iterator<Item = &Value> {
        let kind = kind.to_string();
        self.lines
            .iter()
            .filter(move |l| l["kind"] == kind.as_str())
    }

    fn first_problem(&self) -> String {
        self.lines
            .iter()
            .find(|l| matches!(l["tag"].as_str(), Some("fail" | "warn")))
            .or_else(|| self.lines.last())
            .and_then(|l| l["message"].as_str())
            .unwrap_or("the command did not finish")
            .to_string()
    }
}

fn state(tag: &Value) -> &'static str {
    match tag.as_str() {
        Some("ok") => "ok",
        Some("run") => "run",
        Some("warn") => "warn",
        Some("fail") => "fail",
        _ => "skip",
    }
}

fn pick(v: &Value, keys: &[&str]) -> Value {
    keys.iter()
        .map(|k| &v[*k])
        .find(|x| !x.is_null())
        .cloned()
        .unwrap_or(Value::Null)
}

impl CliBackend {
    pub fn new(bin: PathBuf) -> Self {
        Self { bin }
    }

    fn run(&self, args: &[&str], stdin: Option<&str>) -> BackendResult<Run> {
        let mut cmd = Command::new(&self.bin);
        cmd.arg("--json")
            .arg("--plain")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        cmd.stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        let mut child = cmd
            .spawn()
            .map_err(|e| BackendError::Unavailable(format!("cannot start firstboot: {e}")))?;
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            let _ = pipe.write_all(text.as_bytes());
        }
        // Read on this thread, kill on timeout from a watchdog.
        let pid = child.id();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = done.clone();
        let started = Instant::now();
        std::thread::spawn(move || {
            while started.elapsed() < TIMEOUT {
                if flag.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            let _ = Command::new("kill").arg(pid.to_string()).status();
        });
        let out = child
            .wait_with_output()
            .map_err(|e| BackendError::Failed(e.to_string()));
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        let out = out?;
        let lines = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                serde_json::from_str(l).unwrap_or_else(|_| json!({"tag": "info", "message": l}))
            })
            .collect();
        Ok(Run {
            code: out.status.code().unwrap_or(1),
            lines,
        })
    }

    /// For reads: exit 1 means "something needs attention", which is data, not an error.
    fn read(&self, args: &[&str]) -> BackendResult<Run> {
        let r = self.run(args, None)?;
        match r.code {
            0 | 1
                if !r.lines.iter().any(|l| {
                    l["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("not implemented"))
                }) =>
            {
                Ok(r)
            }
            _ => Err(BackendError::Unavailable(format!(
                "firstboot {}: {}",
                args.join(" "),
                r.first_problem()
            ))),
        }
    }

    fn change(&self, args: &[&str], stdin: Option<&str>) -> BackendResult<Run> {
        let r = self.run(args, stdin)?;
        match r.code {
            0 => Ok(r),
            2 => Err(BackendError::Invalid(r.first_problem())),
            3 | 4 => Err(BackendError::Refused(r.first_problem())),
            127 => Err(BackendError::Unavailable(r.first_problem())),
            _ => Err(BackendError::Failed(r.first_problem())),
        }
    }

    fn steps(r: &Run) -> Value {
        json!(r
            .lines
            .iter()
            .filter(|l| l["tag"].is_string() && l["kind"] != "next")
            .map(|l| json!({"state": state(&l["tag"]), "kind": "raw", "params": {"message": l["message"]}, "evidence": l["evidence"]}))
            .collect::<Vec<_>>())
    }
}

fn app_from(v: &Value) -> Value {
    json!({
        "name": pick(v, &["name", "app"]), "state": state(&v["tag"]), "domain": v["domain"],
        "exposure": if v["public"] == false || v["exposure"] == "vpn" { "vpn" } else { "public" },
        "source": v["source"], "image": v["image"], "tag": v["version"], "digest": v["digest"],
        "mem_mb": v["mem_mb"], "mem_limit_mb": v["mem_limit_mb"], "cpu_pct": v["cpu_pct"],
        "spark": v["spark"].as_array().cloned().unwrap_or_default(), "marker": Value::Null,
        "update": v["update"], "can_rollback": v["can_rollback"] == true,
        "warnings": v["warnings"].as_array().cloned().unwrap_or_default(), "cert": v["cert"], "started_at": v["started_at"],
    })
}

fn device_from(v: &Value) -> Value {
    json!({
        "id": pick(v, &["id", "name"]), "name": v["name"], "owner": v["owner"], "group": pick(v, &["group"]),
        "address": v["address"], "tunnel": if v["full_tunnel"] == true { "full" } else { "split" },
        "last_handshake": v["last_handshake"], "online": v["online"] == true,
        "rx_bytes": v["rx_bytes"].as_u64().unwrap_or(0), "tx_bytes": v["tx_bytes"].as_u64().unwrap_or(0),
        "spark": v["spark"].as_array().cloned().unwrap_or_default(), "guest_ends_at": v["guest_expires_at"],
        "level": pick(&v.clone(), &["level"]).as_str().unwrap_or("domains"),
    })
}

fn strings(v: &Value) -> Value {
    json!(v
        .as_array()
        .map(|a| a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect::<Vec<_>>())
        .unwrap_or_default())
}

impl Backend for CliBackend {
    fn name(&self) -> &'static str {
        "firstboot"
    }

    fn query(&self, q: &Query) -> BackendResult<Value> {
        match q {
            Query::Home => {
                let st = self.read(&["status"])?;
                let apps = self
                    .read(&["app", "list"])
                    .map(|r| r.records("app").map(app_from).collect::<Vec<_>>())
                    .unwrap_or_default();
                let devices = self
                    .read(&["vpn", "list"])
                    .map(|r| r.records("peer").map(device_from).collect::<Vec<_>>())
                    .unwrap_or_default();
                let check = self.read(&["check"]).ok();
                let score = check
                    .as_ref()
                    .and_then(|c| c.lines.iter().find_map(|l| l["score"].as_u64()));
                let mut attention = vec![];
                let mut components = vec![];
                for (i, l) in st
                    .lines
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| l["tag"].is_string() && l["kind"] != "next")
                {
                    let s = state(&l["tag"]);
                    components.push(json!({"name": l["message"], "state": s, "mem_mb": l["mem_mb"], "detail": l["evidence"]}));
                    if matches!(s, "warn" | "fail") {
                        attention.push(json!({"id": format!("status-{i}"), "state": s, "kind": "raw",
                            "params": {"message": l["message"], "evidence": l["evidence"]}, "at": Value::Null, "at_kind": "none", "action": Value::Null}));
                    }
                }
                Ok(json!({
                    "host": pick(&st.lines.first().cloned().unwrap_or_default(), &["host"]), "os": Value::Null, "ram_mb": Value::Null,
                    "uptime_s": Value::Null, "profile": Value::Null, "version": Value::Null, "checked_at": Value::Null, "score": score,
                    "attention": attention, "apps": apps, "devices": devices, "components": components,
                    "memory": Value::Null, "disk": Value::Null, "backup": {"last_at": Value::Null, "last_test_at": Value::Null}, "updates_waiting": 0,
                }))
            }
            Query::Apps => Ok(
                json!({"apps": self.read(&["app", "list"])?.records("app").map(app_from).collect::<Vec<_>>()}),
            ),
            Query::App { name } => {
                let r = self.read(&["app", "list"])?;
                let found = r
                    .records("app")
                    .find(|a| a["name"] == name.as_str())
                    .map(app_from);
                found.ok_or_else(|| BackendError::NotFound(format!("no app named {name}")))
            }
            Query::AppLogs { name, lines } => {
                let n = lines.to_string();
                let r = self.read(&["app", "logs", name, "--lines", &n])?;
                Ok(
                    json!({"lines": r.lines.iter().filter(|l| l["tag"] == "data").map(|l| json!({"at": l["at"], "level": l["level"], "text": l["message"], "untrusted": true})).collect::<Vec<_>>()}),
                )
            }
            Query::Catalogue => {
                let r = self.read(&["app", "catalogue"])?;
                Ok(
                    json!({"items": r.records("template").map(|t| json!({"id": t["id"], "name": pick(t, &["name", "message"]), "description": t["description"], "image": t["image"], "mem_mb": t["mem_mb"]})).collect::<Vec<_>>()}),
                )
            }
            Query::Devices => {
                let r = self.read(&["vpn", "list"])?;
                Ok(
                    json!({"devices": r.records("peer").map(device_from).collect::<Vec<_>>(),
                    "groups": [{"id": "default", "name": "Default"}, {"id": "kids", "name": "Kids"}, {"id": "guests", "name": "Guests"}]}),
                )
            }
            Query::DeviceActivity { id } => self
                .read(&["vpn", "activity", id])
                .map(|r| r.lines.into_iter().next().unwrap_or(Value::Null)),
            Query::Blocking => {
                let r = self.read(&["block", "status"])?;
                let head = r.lines.first().cloned().unwrap_or_default();
                Ok(json!({
                    "enabled": head["enabled"] != false, "paused_until": head["paused_until"], "paused_device": Value::Null,
                    "lists": r.records("list").map(|l| json!({"id": l["id"], "name": pick(l, &["name", "message"]), "category": l["category"], "entries": l["entries"], "enabled": l["enabled"] != false,
                        "last_refresh": l["last_refresh"], "mem_mb": l["mem_mb"], "hits_24h": l["hits_24h"], "url": l["url"]})).collect::<Vec<_>>(),
                    "rules": r.records("rule").map(|x| json!({"id": x["id"], "kind": x["action"], "domain": x["domain"], "expires_at": x["expires_at"], "created_at": x["created_at"]})).collect::<Vec<_>>(),
                    "groups": [], "catalogue": [], "total_entries": head["entries"], "est_mem_mb": head["mem_mb"], "upstream": head["upstream"],
                }))
            }
            Query::QueryLog(f) => {
                let limit = f.limit.to_string();
                let mut args = vec!["block", "log", "--limit", limit.as_str()];
                let (device, status, text) = (f.device.clone(), f.status.clone(), f.text.clone());
                for (flag, v) in [
                    ("--device", &device),
                    ("--status", &status),
                    ("--search", &text),
                ] {
                    if let Some(v) = v {
                        args.push(flag);
                        args.push(v);
                    }
                }
                let r = self.read(&args)?;
                let rows: Vec<Value> = r
                    .records("query")
                    .map(|x| json!({"id": x["id"], "at": x["at"], "device": x["device"], "device_name": pick(x, &["device_name", "device"]), "domain": x["domain"],
                        "type": x["qtype"], "status": x["status"], "list": x["list"], "answer": x["answer"], "upstream": x["upstream"], "ms": x["ms"], "untrusted": true}))
                    .collect();
                Ok(json!({"rows": rows, "has_more": rows.len() >= f.limit}))
            }
            Query::Stats { range, device } => {
                let mut args = vec!["block", "stats", "--range", range.as_str()];
                if let Some(d) = device {
                    args.push("--device");
                    args.push(d);
                }
                self.read(&args)
                    .map(|r| r.lines.into_iter().next().unwrap_or(Value::Null))
            }
            Query::Why { domain, device } => {
                let mut args = vec!["block", "why", domain.as_str()];
                if let Some(d) = device {
                    args.extend(["--device", d]);
                }
                let r = self.read(&args)?;
                let l = r.lines.first().cloned().unwrap_or_default();
                Ok(
                    json!({"domain": domain, "blocked": l["blocked"] == true, "list": l["list"], "allowed_by_rule": l["allowed_by_rule"] == true, "answer": l["answer"]}),
                )
            }
            Query::Exposure => {
                let r = self.read(&["ports"])?;
                Ok(json!({"entries": r.records("port").map(|p| json!({
                    "id": pick(p, &["id", "name"]), "name": pick(p, &["name", "message"]), "port": p["port"], "proto": p["protocol"], "open": p["open"] != false,
                    "state": state(&p["tag"]), "can_close": p["can_close"] != false, "unexpected": p["unexpected"] == true, "why": p["why"], "protected_by": strings(&p["protected_by"])}))
                    .collect::<Vec<_>>()}))
            }
            Query::Blocked => {
                let r = self.read(&["ban", "list"])?;
                Ok(
                    json!({"bans": r.records("decision").map(|d| json!({"address": d["address"], "reason": pick(d, &["reason", "message"]), "scenario": d["scenario"],
                    "source": d["origin"], "since": d["since"], "expires_at": d["expires_at"]})).collect::<Vec<_>>(), "community": {"entries": Value::Null, "hits_today": Value::Null}}),
                )
            }
            Query::Trusted => {
                let r = self.read(&["trust", "list"])?;
                Ok(
                    json!({"trusted": r.records("exception").chain(r.records("trusted")).map(|t| json!({"address": t["address"], "reason": t["reason"],
                    "added_at": t["added_at"], "expires_at": t["expires_at"], "yours": t["name"] == "installer" || t["yours"] == true})).collect::<Vec<_>>(),
                    "your_address": Value::Null}),
                )
            }
            Query::Check => {
                let r = self.read(&["check"])?;
                let findings: Vec<Value> = r
                    .records("check")
                    .filter(|c| matches!(c["tag"].as_str(), Some("warn" | "fail")))
                    .map(|c| json!({"id": c["id"], "state": state(&c["tag"]), "kind": "raw", "params": {"message": c["message"], "evidence": c["evidence"]},
                        "points": c["points"], "fix": if c["fixable"] == true { json!({"safe": true}) } else { Value::Null }}))
                    .collect();
                let score = r.lines.iter().find_map(|l| l["score"].as_u64());
                Ok(
                    json!({"score": score, "previous": Value::Null, "trend": [], "passed": r.records("check").filter(|c| c["tag"] == "ok").count(),
                    "total": r.records("check").count(), "checked_at": Value::Null, "findings": findings}),
                )
            }
            Query::Updates => {
                let r = self.read(&["update", "check"])?;
                Ok(
                    json!({"components": r.records("component").map(|c| json!({"id": pick(c, &["id", "name"]), "name": pick(c, &["name", "message"]), "installed": c["installed"],
                    "available": c["available"], "tested": c["tested"] == true, "policy": c["policy"], "can_rollback": c["can_rollback"] == true})).collect::<Vec<_>>(),
                    "history": [], "checked_at": Value::Null, "window": Value::Null, "os": {"packages": Value::Null, "security": Value::Null, "reboot_required": false}}),
                )
            }
            Query::Backups => {
                let r = self.read(&["backup", "targets"])?;
                Ok(
                    json!({"targets": r.records("target").map(|t| json!({"id": pick(t, &["id", "name"]), "name": pick(t, &["name", "message"]), "kind": t["type"], "schedule": t["schedule"],
                    "retention": t["retention"], "last_run": t["last_run"], "last_test": t["last_test"]})).collect::<Vec<_>>(), "encryption_reminder": true}),
                )
            }
            Query::Alerts => {
                let r = self.read(&["alert", "status"])?;
                let head = r.lines.first().cloned().unwrap_or_default();
                Ok(
                    json!({"channels": r.records("channel").map(|c| json!({"id": c["id"], "kind": c["id"], "enabled": c["enabled"] == true, "detail": c["evidence"]})).collect::<Vec<_>>(),
                    "quiet": {"from": head["quiet_from"], "to": head["quiet_to"]}, "weekly": true, "heartbeat": head["heartbeat"]}),
                )
            }
            Query::Profile => {
                let r = self.read(&["profile", "show"])?;
                let head = r.lines.first().cloned().unwrap_or_default();
                Ok(
                    json!({"current": head["profile"], "ram_mb": head["ram_mb"], "options": head["options"].as_array().cloned().unwrap_or_default()}),
                )
            }
            Query::McpClients => {
                let r = self.read(&["mcp", "clients"])?;
                Ok(
                    json!({"enabled": r.lines.first().is_none_or(|l| l["disabled"] != true), "endpoint": Value::Null,
                    "clients": r.records("client").filter(|c| c["revoked"] != true).map(|c| json!({"id": c["id"], "name": c["name"], "scopes": strings(&c["scopes"]),
                        "last_used_at": c["last_used_at"], "granted_at": c["created_at"], "via": c["via"]})).collect::<Vec<_>>()}),
                )
            }
        }
    }

    fn act(&self, a: &Action) -> BackendResult<Outcome> {
        a.validate()?;
        let m = |x: u32| format!("{x}m");
        let d = |x: u32| format!("{x}d");
        let done = |r: Run| Outcome::done(json!({"steps": Self::steps(&r)}));
        let undoable = |r: Run, label| Outcome::undoable(json!({"steps": Self::steps(&r)}), label);
        Ok(match a {
            Action::AppDeploy(s) => {
                let mut args = vec!["app".to_string(), "deploy".into(), s.name.clone()];
                let mut stdin = None;
                match s.source.as_str() {
                    "catalogue" => args.extend([
                        "--template".into(),
                        s.catalogue_id.clone().unwrap_or_default(),
                    ]),
                    "image" => args.extend(["--image".into(), s.image.clone().unwrap_or_default()]),
                    _ => {
                        args.extend(["--compose".into(), "-".into()]);
                        stdin = s.compose.clone();
                    }
                }
                if s.public {
                    args.push("--expose".into());
                }
                if let Some(domain) = s.domain.as_ref().filter(|x| !x.is_empty()) {
                    args.extend(["--domain".into(), domain.clone()]);
                }
                args.push("--yes".into());
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let r = self.change(&refs, stdin.as_deref())?;
                let steps = Self::steps(&r);
                Outcome::done(json!({"app": {"name": s.name}, "steps": steps}))
            }
            Action::AppUpdate { name } => {
                done(self.change(&["app", "update", name, "--yes"], None)?)
            }
            Action::AppRollback { name } => {
                done(self.change(&["app", "rollback", name, "--yes"], None)?)
            }
            Action::AppRestart { name } => {
                done(self.change(&["app", "restart", name, "--yes"], None)?)
            }
            Action::AppExposure { name, public } => {
                let verb = if *public { "expose" } else { "hide" };
                undoable(
                    self.change(&["app", verb, name, "--yes"], None)?,
                    if *public { "app_exposed" } else { "app_hidden" },
                )
            }
            Action::DeviceAdd(dev) => {
                let mut args = vec![
                    "vpn".to_string(),
                    "add".into(),
                    dev.name.clone(),
                    "--reveal".into(),
                    "--yes".into(),
                    "--group".into(),
                    dev.group.clone(),
                ];
                if dev.tunnel == "full" {
                    args.push("--full-tunnel".into());
                }
                if let Some(o) = dev.owner.as_ref().filter(|o| !o.is_empty()) {
                    args.extend(["--owner".into(), o.clone()]);
                }
                if let Some(h) = dev.guest_hours {
                    args.extend([
                        "--guest".into(),
                        if h % 24 == 0 {
                            d(h / 24)
                        } else {
                            format!("{h}h")
                        },
                    ]);
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let r = self.change(&refs, None)?;
                let rec = r.records("peer").next().cloned().unwrap_or_default();
                let config = r
                    .lines
                    .iter()
                    .find_map(|l| l["config"].as_str())
                    .unwrap_or_default()
                    .to_string();
                if config.is_empty() {
                    return Err(BackendError::Failed(
                        "firstboot did not return the device file".into(),
                    ));
                }
                let filename = format!("{}.conf", dev.name.to_lowercase().replace(' ', "-"));
                Outcome::done(
                    json!({"device": device_from(&rec), "config": config, "filename": filename}),
                )
            }
            Action::DeviceRevoke { id } => undoable(
                self.change(&["vpn", "revoke", id, "--yes"], None)?,
                "device_revoked",
            ),
            Action::DeviceLevel { id, level } => {
                done(self.change(&["vpn", "level", id, level, "--yes"], None)?)
            }
            Action::BlockingPause { minutes, device } => {
                let t = m(*minutes);
                let mut args = vec!["block", "pause", t.as_str()];
                if let Some(dev) = device {
                    args.extend(["--device", dev]);
                }
                args.push("--yes");
                undoable(self.change(&args, None)?, "blocking_paused")
            }
            Action::BlockingResume => done(self.change(&["block", "resume", "--yes"], None)?),
            Action::ListToggle { id, enabled } => undoable(
                self.change(
                    &[
                        "block",
                        "lists",
                        if *enabled { "enable" } else { "disable" },
                        id,
                        "--yes",
                    ],
                    None,
                )?,
                "list_toggled",
            ),
            Action::ListAdd {
                name,
                url,
                catalogue_id,
            } => {
                let target = catalogue_id
                    .clone()
                    .or_else(|| url.clone())
                    .unwrap_or_default();
                let mut args = vec!["block", "lists", "add", target.as_str()];
                if let Some(nm) = name {
                    args.extend(["--name", nm]);
                }
                args.push("--yes");
                undoable(self.change(&args, None)?, "list_added")
            }
            Action::ListRemove { id } => undoable(
                self.change(&["block", "lists", "remove", id, "--yes"], None)?,
                "list_removed",
            ),
            Action::ListsRefresh => {
                done(self.change(&["block", "lists", "refresh", "--yes"], None)?)
            }
            Action::RuleAdd {
                kind,
                domain,
                minutes,
            } => {
                let t = minutes.map(m);
                let mut args = vec!["block", kind.as_str(), domain.as_str()];
                if let Some(t) = &t {
                    args.extend(["--for", t]);
                }
                args.push("--yes");
                undoable(self.change(&args, None)?, "rule_added")
            }
            Action::RuleRemove { id } => undoable(
                self.change(&["block", "rules", "remove", id, "--yes"], None)?,
                "rule_removed",
            ),
            Action::ExposureSet { id, open } => undoable(
                self.change(
                    &["ports", if *open { "open" } else { "close" }, id, "--yes"],
                    None,
                )?,
                if *open { "port_opened" } else { "port_closed" },
            ),
            Action::BanAdd {
                address,
                minutes,
                reason,
            } => {
                let t = m(*minutes);
                let mut args = vec!["ban", "add", address.as_str(), "--for", t.as_str()];
                if let Some(r) = reason {
                    args.extend(["--reason", r]);
                }
                args.push("--yes");
                undoable(self.change(&args, None)?, "ban_added")
            }
            Action::BanRemove { address } => undoable(
                self.change(&["ban", "remove", address, "--yes"], None)?,
                "ban_removed",
            ),
            Action::TrustAdd {
                address,
                reason,
                days,
            } => {
                let t = days.map(d);
                let mut args = vec!["trust", "add", address.as_str()];
                if let Some(t) = &t {
                    args.extend(["--for", t]);
                }
                if let Some(r) = reason {
                    args.extend(["--reason", r]);
                }
                args.push("--yes");
                undoable(self.change(&args, None)?, "trust_added")
            }
            Action::TrustRemove { address } => undoable(
                self.change(&["trust", "remove", address, "--yes"], None)?,
                "trust_removed",
            ),
            Action::CheckFix { id } => undoable(
                self.change(&["check", "--fix", id, "--yes"], None)?,
                "fix_applied",
            ),
            Action::UpdateCheck => done(self.change(&["update", "check"], None)?),
            Action::UpdateApply { component } => {
                done(self.change(&["update", "apply", component, "--yes"], None)?)
            }
            Action::UpdateRollback { component } => {
                done(self.change(&["update", "rollback", component, "--yes"], None)?)
            }
            Action::BackupNow { target } => {
                let mut args = vec!["backup", "now"];
                if let Some(t) = target {
                    args.extend(["--target", t]);
                }
                args.push("--yes");
                done(self.change(&args, None)?)
            }
            Action::BackupTest { target } => {
                done(self.change(&["backup", "test", "--target", target, "--yes"], None)?)
            }
            Action::AlertTest { channel } => {
                done(self.change(&["alert", "test", channel, "--yes"], None)?)
            }
            Action::AlertQuiet { from, to } => {
                done(self.change(&["alert", "quiet", &format!("{from}-{to}"), "--yes"], None)?)
            }
            Action::ProfileSet { profile } => {
                done(self.change(&["profile", "set", profile, "--yes"], None)?)
            }
            Action::McpRevoke { id } => undoable(
                self.change(&["mcp", "revoke", id, "--yes"], None)?,
                "mcp_revoked",
            ),
        })
    }

    fn undo(&self) -> BackendResult<()> {
        self.change(&["undo", "--yes"], None).map(|_| ())
    }
}
