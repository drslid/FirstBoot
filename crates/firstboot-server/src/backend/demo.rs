//! Fixture data for `--demo`, the UI tests and the screenshots. It behaves like a small
//! server: changes stick, and the last reversible one can be undone.

use super::{
    Action, Backend, BackendError, BackendResult, DeploySpec, Outcome, Query, QueryFilter,
};
use crate::auth::unix_now;
use serde_json::{json, Value};
use std::sync::Mutex;

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

fn seed_of(s: &str) -> u64 {
    s.bytes().fold(1469598103934665603u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(1099511628211)
    })
}

/// 24 hourly points, newest last. `bump` puts a spike at that index.
fn spark(seed: &str, base: f64, noise: f64, drift: f64, bump: Option<(usize, f64)>) -> Vec<f64> {
    let mut r = Rng(seed_of(seed));
    (0..24)
        .map(|i| {
            let v = base + drift * i as f64 + (r.below(1000) as f64 / 1000.0 - 0.5) * noise;
            let v = match bump {
                Some((at, h)) if i >= at => v + h * (-0.45 * (i - at) as f64).exp(),
                _ => v,
            };
            (v.max(0.0) * 10.0).round() / 10.0
        })
        .collect()
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[derive(Clone)]
struct State {
    apps: Vec<Value>,
    devices: Vec<Value>,
    lists: Vec<Value>,
    rules: Vec<Value>,
    paused: Option<(u64, Option<String>)>,
    exposure: Vec<Value>,
    bans: Vec<Value>,
    trusted: Vec<Value>,
    findings: Vec<Value>,
    score_trend: Vec<u32>,
    components: Vec<Value>,
    history: Vec<Value>,
    updates_checked_at: u64,
    targets: Vec<Value>,
    channels: Vec<Value>,
    quiet: (String, String),
    profile: String,
    mcp: Vec<Value>,
    next_device: u32,
}

struct Inner {
    st: State,
    snapshot: Option<State>,
    log: Vec<Value>,
    next_id: u64,
    last_gen: u64,
    rng: Rng,
}

pub struct DemoBackend {
    inner: Mutex<Inner>,
}

const ALLOWED: [&str; 18] = [
    "www.google.com",
    "api.github.com",
    "cdn.jsdelivr.net",
    "signal.org",
    "music.apple.com",
    "fonts.gstatic.com",
    "www.lemonde.fr",
    "status.example.com",
    "shop.example.com",
    "play.googleapis.com",
    "i.ytimg.com",
    "en.wikipedia.org",
    "registry.npmjs.org",
    "images.unsplash.com",
    "mastodon.social",
    "update.microsoft.com",
    "ocsp.digicert.com",
    "www.netflix.com",
];

const TRACKERS: [(&str, &str); 10] = [
    ("doubleclick.net", "Ads and trackers"),
    ("googleads.g.doubleclick.net", "Ads and trackers"),
    ("app-measurement.com", "Ads and trackers"),
    ("graph.facebook.com", "Social trackers"),
    ("telemetry.microsoft.com", "Telemetry"),
    ("ads.example.net", "Ads and trackers"),
    ("metrics.icloud.com", "Telemetry"),
    ("secure.adnxs.com", "Ads and trackers"),
    ("malware-c2.example.org", "Malware"),
    ("tracking.example.io", "Ads and trackers"),
];

#[allow(clippy::too_many_arguments)]
fn device(
    id: &str,
    name: &str,
    owner: &str,
    group: &str,
    addr: &str,
    online_ago: u64,
    mb: u64,
    guest_ends: Option<u64>,
    seed: &str,
) -> Value {
    let now = unix_now();
    let rx = mb * 1_000_000 * 3 / 4;
    json!({
        "id": id, "name": name, "owner": owner, "group": group, "address": addr, "tunnel": "split",
        "last_handshake": now - online_ago, "online": online_ago < 180,
        "rx_bytes": rx, "tx_bytes": mb * 1_000_000 - rx,
        "spark": spark(seed, if online_ago < 180 { 6.0 } else { 0.4 }, 4.0, 0.0, None),
        "guest_ends_at": guest_ends, "level": "domains",
        "seen_from": {"address": "198.51.100.23", "country": "FR", "new_place": id == "tablet"},
    })
}

fn app(
    name: &str,
    domain: Option<&str>,
    image: &str,
    tag: &str,
    mem: u32,
    limit: u32,
    spark: Vec<f64>,
) -> Value {
    json!({
        "name": name, "state": "ok", "domain": domain, "exposure": if domain.is_some() { "public" } else { "vpn" },
        "source": "catalogue", "image": image, "tag": tag,
        "digest": format!("sha256:{:x}{:x}", seed_of(name), seed_of(tag)),
        "mem_mb": mem, "mem_limit_mb": limit, "cpu_pct": 1.5 + (seed_of(name) % 40) as f64 / 10.0,
        "spark": spark, "marker": null, "update": null, "can_rollback": false, "warnings": [],
        "cert": domain.map(|_| json!({"expires_at": unix_now() + 61 * DAY})),
        "started_at": unix_now() - 9 * DAY,
    })
}

fn initial_state() -> State {
    let now = unix_now();
    let mut shop = app(
        "shop",
        Some("shop.example.com"),
        "ghcr.io/example/shop",
        "2.4.1",
        318,
        512,
        spark("shop", 2.0, 0.6, 0.0, Some((17, 14.0))),
    );
    shop["marker"] = json!({"index": 17, "pct": 212});
    shop["can_rollback"] = json!(true);
    shop["warnings"] = json!([{"kind": "published_port", "params": {"port": 5432}}]);
    let mut n8n = app(
        "n8n",
        None,
        "docker.n8n.io/n8nio/n8n",
        "1.94.0",
        226,
        512,
        spark("n8n", 1.0, 0.4, 0.0, None),
    );
    n8n["update"] = json!({"tag": "1.94.1", "digest": "sha256:9a31c0de77e2"});
    let kuma = app(
        "uptime-kuma",
        Some("status.example.com"),
        "louislam/uptime-kuma",
        "1.23.16",
        142,
        256,
        spark("kuma", 5.0, 1.2, 0.08, None),
    );

    let guest_ends = now + 3 * HOUR;
    State {
        apps: vec![kuma, shop, n8n],
        devices: vec![
            device(
                "phone", "Phone", "Alex", "default", "10.8.0.2", 12, 84, None, "phone",
            ),
            device(
                "laptop", "Laptop", "Alex", "default", "10.8.0.3", 60, 1200, None, "laptop",
            ),
            device(
                "tablet",
                "Tablet",
                "Alex",
                "kids",
                "10.8.0.4",
                2 * DAY,
                0,
                None,
                "tablet",
            ),
            device(
                "guest-lea",
                "Guest · Léa",
                "Léa",
                "guests",
                "10.8.0.5",
                5 * HOUR,
                310,
                Some(guest_ends),
                "lea",
            ),
        ],
        lists: vec![
            json!({"id": "ads", "name": "Ads and trackers", "category": "ads", "entries": 98_412, "enabled": true, "last_refresh": now - 5 * HOUR, "mem_mb": 11.0, "hits_24h": 1_204, "url": "https://lists.example.net/ads.txt"}),
            json!({"id": "malware", "name": "Malware and phishing", "category": "malware", "entries": 41_870, "enabled": true, "last_refresh": now - 5 * HOUR, "mem_mb": 5.0, "hits_24h": 12, "url": "https://lists.example.net/malware.txt"}),
            json!({"id": "telemetry", "name": "Telemetry", "category": "telemetry", "entries": 6_204, "enabled": true, "last_refresh": now - 5 * HOUR, "mem_mb": 1.0, "hits_24h": 255, "url": "https://lists.example.net/telemetry.txt"}),
            json!({"id": "social", "name": "Social trackers", "category": "social", "entries": 3_190, "enabled": false, "last_refresh": now - 3 * DAY, "mem_mb": 0.0, "hits_24h": 0, "url": "https://lists.example.net/social.txt"}),
        ],
        rules: vec![
            json!({"id": "r1", "kind": "allow", "domain": "tracking.example.io", "expires_at": null, "created_at": now - 6 * DAY}),
            json!({"id": "r2", "kind": "deny", "domain": "ads.example.net", "expires_at": null, "created_at": now - 12 * DAY}),
            json!({"id": "r3", "kind": "allow", "domain": "metrics.icloud.com", "expires_at": now + 25 * 60, "created_at": now - 5 * 60}),
        ],
        paused: None,
        exposure: vec![
            json!({"id": "ssh", "name": "SSH", "port": 22, "proto": "tcp", "open": true, "state": "ok", "can_close": true, "unexpected": false,
                "why": "So you can sign in from anywhere with your key.", "protected_by": ["Keys only, no root login", "CrowdSec"]}),
            json!({"id": "wireguard", "name": "VPN", "port": 51820, "proto": "udp", "open": true, "state": "ok", "can_close": false, "unexpected": false,
                "why": "So your devices can connect. It is how you reach this panel.", "protected_by": ["WireGuard keys", "Silent to strangers"]}),
            json!({"id": "http", "name": "Web, redirect", "port": 80, "proto": "tcp", "open": true, "state": "ok", "can_close": false, "unexpected": false,
                "why": "Sends visitors to https and renews certificates.", "protected_by": ["nginx limits", "CrowdSec"]}),
            json!({"id": "https", "name": "Web, apps", "port": 443, "proto": "tcp", "open": true, "state": "ok", "can_close": true, "unexpected": false,
                "why": "Serves shop.example.com and status.example.com.", "protected_by": ["Certificates", "nginx limits", "CrowdSec"]}),
            json!({"id": "mcp", "name": "AI assistants", "port": 443, "proto": "tcp", "open": false, "state": "skip", "can_close": true, "unexpected": false,
                "why": "Lets an assistant you approved act on this server. Off until you turn it on.", "protected_by": ["Signed grants", "Rate limits"]}),
        ],
        bans: vec![
            json!({"address": "185.220.101.4", "reason": "SSH password guessing", "scenario": "crowdsecurity/ssh-bf", "source": "this server", "since": now - 2 * HOUR, "expires_at": now + 22 * HOUR}),
            json!({"address": "45.155.205.233", "reason": "Probing for web admin pages", "scenario": "crowdsecurity/http-probing", "source": "this server", "since": now - 5 * HOUR, "expires_at": now + 19 * HOUR}),
            json!({"address": "193.32.162.157", "reason": "Known scanner", "scenario": "community list", "source": "CrowdSec community", "since": now - DAY, "expires_at": now + 3 * DAY}),
            json!({"address": "91.240.118.172", "reason": "SSH password guessing", "scenario": "crowdsecurity/ssh-bf", "source": "this server", "since": now - 9 * HOUR, "expires_at": now + 15 * HOUR}),
            json!({"address": "2a0b:7280:100::/48", "reason": "Web exploit attempts", "scenario": "crowdsecurity/http-cve", "source": "CrowdSec community", "since": now - 2 * DAY, "expires_at": now + 2 * DAY}),
        ],
        trusted: vec![
            json!({"address": "198.51.100.23", "reason": "Your address when you installed", "added_at": now - 12 * DAY, "expires_at": null, "yours": true}),
            json!({"address": "203.0.113.0/28", "reason": "Office", "added_at": now - 40 * DAY, "expires_at": null, "yours": false}),
        ],
        findings: vec![
            json!({"id": "shop_published_port", "state": "warn", "kind": "published_port", "params": {"app": "shop", "port": 5432}, "points": 3, "fix": {"safe": true}}),
            json!({"id": "restore_test_old", "state": "warn", "kind": "restore_test_old", "params": {"days": 34}, "points": 3, "fix": {"safe": true}}),
            json!({"id": "image_vulns", "state": "warn", "kind": "image_vulns", "params": {"app": "uptime-kuma", "count": 2}, "points": 2, "fix": null}),
        ],
        score_trend: vec![84, 86, 88, 89, 89, 90, 92],
        components: vec![
            json!({"id": "firstboot", "name": "FirstBoot", "installed": "1.0.0", "available": null, "tested": true, "policy": "auto", "can_rollback": false}),
            json!({"id": "nginx", "name": "nginx", "installed": "1.29.2", "available": "1.29.3", "tested": true, "policy": "auto", "can_rollback": true}),
            json!({"id": "kiri-lite", "name": "kiri-lite", "installed": "0.3.0", "available": "0.3.1", "tested": true, "policy": "manual", "can_rollback": true}),
            json!({"id": "blocky", "name": "Blocky", "installed": "0.26.2", "available": null, "tested": true, "policy": "auto", "can_rollback": true}),
            json!({"id": "crowdsec", "name": "CrowdSec", "installed": "1.6.8", "available": null, "tested": true, "policy": "auto", "can_rollback": true}),
            json!({"id": "wireguard-tools", "name": "wireguard-tools", "installed": "1.0.20210914", "available": null, "tested": true, "policy": "auto", "can_rollback": false}),
        ],
        history: vec![
            json!({"state": "ok", "kind": "updated", "params": {"name": "Blocky", "from": "0.26.1", "to": "0.26.2"}, "at": now - 3 * DAY}),
            json!({"state": "ok", "kind": "updated", "params": {"name": "CrowdSec", "from": "1.6.7", "to": "1.6.8"}, "at": now - 9 * DAY}),
            json!({"state": "warn", "kind": "rolled_back", "params": {"name": "nginx", "from": "1.29.1", "to": "1.29.0"}, "at": now - 16 * DAY}),
            json!({"state": "ok", "kind": "updated", "params": {"name": "FirstBoot", "from": "0.9.4", "to": "1.0.0"}, "at": now - 21 * DAY}),
        ],
        updates_checked_at: now - 40,
        targets: vec![
            json!({"id": "drive", "name": "Google Drive", "kind": "drive", "schedule": "Every night at 03:00", "retention": "30 daily, 8 weekly",
                "last_run": {"state": "fail", "at": now - 11 * HOUR, "size_mb": null, "reason": "storage quota reached"},
                "last_test": {"state": "ok", "at": now - 6 * DAY}}),
            json!({"id": "sftp", "name": "SFTP · nas.example.net", "kind": "sftp", "schedule": "Every 6 hours", "retention": "14 daily",
                "last_run": {"state": "ok", "at": now - 2 * HOUR, "size_mb": 412, "reason": null},
                "last_test": {"state": "ok", "at": now - 34 * DAY}}),
            json!({"id": "r2", "name": "Cloudflare R2", "kind": "r2", "schedule": "Not set up", "retention": "",
                "last_run": null, "last_test": null}),
        ],
        channels: vec![
            json!({"id": "webpush", "kind": "webpush", "enabled": true, "detail": "2 devices"}),
            json!({"id": "ntfy", "kind": "ntfy", "enabled": true, "detail": "ntfy.sh · topic kept secret"}),
            json!({"id": "email", "kind": "email", "enabled": false, "detail": ""}),
        ],
        quiet: ("22:00".into(), "08:00".into()),
        profile: "standard".into(),
        mcp: vec![
            json!({"id": "claude", "name": "Claude", "scopes": ["read", "deploy"], "last_used_at": now - 3 * HOUR, "granted_at": now - 20 * DAY, "via": "VPN"}),
            json!({"id": "chatgpt", "name": "ChatGPT", "scopes": ["read"], "last_used_at": now - 2 * DAY, "granted_at": now - 8 * DAY, "via": "public endpoint"}),
        ],
        next_device: 6,
    }
}

impl DemoBackend {
    pub fn new() -> Self {
        let mut inner = Inner {
            st: initial_state(),
            snapshot: None,
            log: Vec::new(),
            next_id: 1,
            last_gen: unix_now(),
            rng: Rng(7),
        };
        let now = unix_now();
        let n = 720u64;
        for i in 0..n {
            let at = now - DAY + i * DAY / n;
            inner.gen_row(at);
        }
        Self {
            inner: Mutex::new(inner),
        }
    }
}

impl Default for DemoBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Inner {
    fn gen_row(&mut self, at: u64) {
        let r = &mut self.rng;
        let devices: [(&str, &str, u64); 4] = [
            ("phone", "Phone", 38),
            ("laptop", "Laptop", 44),
            ("tablet", "Tablet", 2),
            ("guest-lea", "Guest · Léa", 16),
        ];
        let total: u64 = devices.iter().map(|d| d.2).sum();
        let mut roll = r.below(total);
        let mut dev = devices[0];
        for d in devices {
            if roll < d.2 {
                dev = d;
                break;
            }
            roll -= d.2;
        }
        let kind = *r.pick(&["A", "A", "A", "AAAA", "HTTPS"]);
        let dice = r.below(100);
        let (domain, status, list, answer, ms): (String, &str, Option<&str>, String, u64) =
            if dice < 18 {
                let (d, l) = *r.pick(&TRACKERS);
                (d.to_string(), "blocked", Some(l), "0.0.0.0".into(), 0)
            } else if dice < 20 {
                (
                    "shop.example.com".into(),
                    "rewritten",
                    None,
                    "10.8.0.1".into(),
                    1,
                )
            } else if dice < 21 {
                (
                    format!("nxdomain-{}.example", r.below(900)),
                    "error",
                    None,
                    "NXDOMAIN".into(),
                    31 + r.below(40),
                )
            } else if dice < 44 {
                let d = *r.pick(&ALLOWED);
                (
                    d.into(),
                    "cached",
                    None,
                    format!("142.250.{}.{}", r.below(200), r.below(250)),
                    0,
                )
            } else {
                let d = *r.pick(&ALLOWED);
                (
                    d.into(),
                    "allowed",
                    None,
                    format!("104.{}.{}.{}", 16 + r.below(8), r.below(250), r.below(250)),
                    8 + r.below(60),
                )
            };
        let upstream = if matches!(status, "allowed" | "error") {
            "1.1.1.1 (DNS over TLS)"
        } else {
            "-"
        };
        let id = self.next_id;
        self.next_id += 1;
        self.log.push(json!({
            "id": id, "at": at, "device": dev.0, "device_name": dev.1, "domain": domain, "type": kind,
            "status": status, "list": list, "answer": answer, "upstream": upstream, "ms": ms,
        }));
        if self.log.len() > 3000 {
            self.log.remove(0);
        }
    }

    fn live(&mut self) {
        let now = unix_now();
        if now >= self.last_gen + 2 {
            self.last_gen = now;
            for _ in 0..1 + self.rng.below(2) {
                self.gen_row(now);
            }
        }
    }

    fn app_mut(&mut self, name: &str) -> BackendResult<&mut Value> {
        self.st
            .apps
            .iter_mut()
            .find(|a| a["name"] == name)
            .ok_or_else(|| BackendError::NotFound(format!("no app named {name}")))
    }

    fn save_undo(&mut self) {
        self.snapshot = Some(self.st.clone());
    }
}

fn row_matches(r: &Value, f: &QueryFilter) -> bool {
    let eq =
        |key: &str, want: &Option<String>| want.as_ref().is_none_or(|w| r[key].as_str() == Some(w));
    let id = r["id"].as_u64().unwrap_or(0);
    eq("device", &f.device)
        && eq("status", &f.status)
        && eq("type", &f.kind)
        && f.list.as_ref().is_none_or(|l| {
            r["list"]
                .as_str()
                .is_some_and(|x| x.to_lowercase().contains(&l.to_lowercase()))
        })
        && f.text.as_ref().is_none_or(|t| {
            r["domain"]
                .as_str()
                .is_some_and(|d| d.contains(&t.to_lowercase()))
        })
        && f.after.is_none_or(|a| id > a)
        && f.before.is_none_or(|b| id < b)
}

fn top(rows: &[&Value], key: &str, n: usize) -> Vec<(String, u64)> {
    let mut m: std::collections::HashMap<String, u64> = Default::default();
    for r in rows {
        if let Some(k) = r[key].as_str() {
            *m.entry(k.to_string()).or_default() += 1;
        }
    }
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

impl Inner {
    fn stats(&self, range: &str, device: Option<&str>) -> Value {
        let now = unix_now();
        let rows: Vec<&Value> = self
            .log
            .iter()
            .filter(|r| {
                r["at"].as_u64().unwrap_or(0) + DAY > now && device.is_none_or(|d| r["device"] == d)
            })
            .collect();
        let factor: u64 = match range {
            "7d" => 6,
            "30d" => 26,
            _ => 1,
        };
        let total = rows.len() as u64;
        let blocked = rows.iter().filter(|r| r["status"] == "blocked").count() as u64;
        let ms: Vec<u64> = rows
            .iter()
            .filter(|r| r["ms"].as_u64().unwrap_or(0) > 0)
            .filter_map(|r| r["ms"].as_u64())
            .collect();
        let avg = if ms.is_empty() {
            0.0
        } else {
            ms.iter().sum::<u64>() as f64 / ms.len() as f64
        };
        let (buckets, span) = match range {
            "7d" => (7u64, DAY),
            "30d" => (30, DAY),
            _ => (24, HOUR),
        };
        let mut series = vec![(0u64, 0u64); buckets as usize];
        let mut jitter = Rng(seed_of(range));
        for (i, s) in series.iter_mut().enumerate() {
            if range == "24h" {
                let lo = now - (buckets - i as u64) * span;
                let hi = lo + span;
                for r in &rows {
                    let at = r["at"].as_u64().unwrap_or(0);
                    if at >= lo && at < hi {
                        if r["status"] == "blocked" {
                            s.1 += 1;
                        } else {
                            s.0 += 1;
                        }
                    }
                }
            } else {
                let per_bucket = (total * factor / buckets) as f64;
                let t = per_bucket * (0.75 + jitter.below(50) as f64 / 100.0);
                s.1 = (t * blocked as f64 / total.max(1) as f64) as u64;
                s.0 = t as u64 - s.1;
            }
        }
        let hours: Vec<u64> = (0..24)
            .map(|h| {
                rows.iter()
                    .filter(|r| (r["at"].as_u64().unwrap_or(0) / HOUR) % 24 == h)
                    .count() as u64
                    * factor
                    / if factor > 1 { 6 } else { 1 }
            })
            .collect();
        let clients = |_: ()| -> Vec<Value> {
            let names: Vec<(String, u64)> = top(&rows, "device", 6);
            names
                .into_iter()
                .map(|(id, count)| {
                    let name = self
                        .st
                        .devices
                        .iter()
                        .find(|d| d["id"] == id.as_str())
                        .map_or(id.clone(), |d| d["name"].as_str().unwrap_or("").to_string());
                    let b = rows
                        .iter()
                        .filter(|r| r["device"] == id.as_str() && r["status"] == "blocked")
                        .count() as u64;
                    json!({"id": id, "name": name, "count": count * factor, "blocked": b * factor})
                })
                .collect()
        };
        let blocked_rows: Vec<&Value> = rows
            .iter()
            .copied()
            .filter(|r| r["status"] == "blocked")
            .collect();
        let top_blocked: Vec<Value> = top(&blocked_rows, "domain", 8)
            .into_iter()
            .map(|(d, c)| {
                let list = blocked_rows
                    .iter()
                    .find(|r| r["domain"] == d.as_str())
                    .and_then(|r| r["list"].as_str())
                    .unwrap_or("");
                json!({"domain": d, "count": c * factor, "list": list})
            })
            .collect();
        json!({
            "range": range, "total": total * factor, "blocked": blocked * factor,
            "ratio": if total == 0 { 0.0 } else { blocked as f64 / total as f64 },
            "avg_ms": (avg * 10.0).round() / 10.0,
            "series": series.iter().enumerate().map(|(i, (a, b))| json!({"t": now - (buckets - 1 - i as u64) * span, "allowed": a, "blocked": b})).collect::<Vec<_>>(),
            "busiest_hours": hours,
            "top_clients": clients(()),
            "top_domains": top(&rows, "domain", 8).into_iter().map(|(d, c)| json!({"domain": d, "count": c * factor})).collect::<Vec<_>>(),
            "top_blocked": top_blocked,
            "top_upstreams": [{"name": "1.1.1.1 (DNS over TLS)", "count": total * factor * 52 / 100}, {"name": "Local cache", "count": total * factor * 25 / 100}],
            "per_list": self.st.lists.iter().map(|l| json!({"name": l["name"], "hits": l["hits_24h"].as_u64().unwrap_or(0) * factor, "enabled": l["enabled"]})).collect::<Vec<_>>(),
            "new_domains_today": 14,
        })
    }

    fn home(&self) -> Value {
        let now = unix_now();
        let st = &self.st;
        let mut attention: Vec<Value> = vec![];
        for t in &st.targets {
            if t["last_run"]["state"] == "fail" {
                attention.push(json!({"id": format!("backup-{}", t["id"].as_str().unwrap_or("")), "state": "warn", "kind": "backup_failed",
                    "params": {"target": t["name"], "reason": t["last_run"]["reason"]}, "at": t["last_run"]["at"], "at_kind": "time",
                    "action": {"id": "retry_backup", "target": t["id"]}}));
            }
        }
        let waiting: Vec<String> = st
            .components
            .iter()
            .filter(|c| !c["available"].is_null())
            .map(|c| {
                format!(
                    "{} {}{}",
                    c["name"].as_str().unwrap_or(""),
                    c["available"].as_str().unwrap_or(""),
                    if c["tested"] == true { " (tested)" } else { "" }
                )
            })
            .collect();
        if !waiting.is_empty() {
            attention.push(json!({"id": "updates", "state": "warn", "kind": "updates_waiting", "params": {"count": waiting.len(), "list": waiting.join(", ")},
                "at": now - 3 * HOUR - 20 * 60, "at_kind": "since", "action": {"id": "review_updates"}}));
        }
        for e in st
            .exposure
            .iter()
            .filter(|e| e["unexpected"] == true && e["open"] == true)
        {
            attention.push(json!({"id": format!("port-{}", e["id"].as_str().unwrap_or("")), "state": "fail", "kind": "unexpected_port",
                "params": {"port": e["port"]}, "at": now - HOUR, "at_kind": "since", "action": {"id": "review_ports"}}));
        }
        for a in st.apps.iter().filter(|a| a["state"] == "fail") {
            attention.push(json!({"id": format!("app-{}", a["name"].as_str().unwrap_or("")), "state": "fail", "kind": "app_down",
                "params": {"name": a["name"]}, "at": now - 20 * 60, "at_kind": "since", "action": {"id": "open_app", "name": a["name"]}}));
        }
        attention.sort_by_key(|a| if a["state"] == "fail" { 0 } else { 1 });
        let apps_mb: u64 = st
            .apps
            .iter()
            .map(|a| a["mem_mb"].as_u64().unwrap_or(0))
            .sum();
        let last_ok = st
            .targets
            .iter()
            .filter(|t| t["last_run"]["state"] == "ok")
            .filter_map(|t| t["last_run"]["at"].as_u64())
            .max();
        let last_test = st
            .targets
            .iter()
            .filter_map(|t| t["last_test"]["at"].as_u64())
            .max();
        let open_findings: u32 = st
            .findings
            .iter()
            .map(|f| f["points"].as_u64().unwrap_or(0) as u32)
            .sum();
        json!({
            "host": "srv-paris-01", "os": "Ubuntu 24.04", "ram_mb": 1940, "uptime_s": 12 * DAY + 4 * HOUR + 17 * 60,
            "profile": st.profile, "version": "1.0.0", "checked_at": now - 40, "score": 100 - open_findings,
            "attention": attention,
            "apps": st.apps.iter().map(|a| json!({"name": a["name"], "domain": a["domain"], "state": a["state"], "mem_mb": a["mem_mb"], "exposure": a["exposure"], "spark": a["spark"], "marker": a["marker"]})).collect::<Vec<_>>(),
            "devices": st.devices.iter().map(|d| json!({"id": d["id"], "name": d["name"], "online": d["online"], "last_handshake": d["last_handshake"],
                "bytes": d["rx_bytes"].as_u64().unwrap_or(0) + d["tx_bytes"].as_u64().unwrap_or(0), "guest_ends_at": d["guest_ends_at"]})).collect::<Vec<_>>(),
            "memory": {"total_mb": 1940, "used_mb": 214 + apps_mb + 284, "stack_mb": 214, "apps_mb": apps_mb, "system_mb": 284},
            "components": [
                {"name": "FirstBoot", "state": "ok", "mem_mb": 11, "detail": "panel and helper"},
                {"name": "CrowdSec", "state": "ok", "mem_mb": 96, "detail": "15 212 community addresses"},
                {"name": "Blocky", "state": "ok", "mem_mb": 62, "detail": "148 476 blocked names"},
                {"name": "nginx", "state": "ok", "mem_mb": 9, "detail": "2 listeners"},
                {"name": "WireGuard", "state": "ok", "mem_mb": 0, "detail": "in the kernel"},
            ],
            "disk": {"used_gb": 14.2, "total_gb": 38},
            "backup": {"last_at": last_ok, "last_test_at": last_test},
            "updates_waiting": waiting.len(),
        })
    }

    fn device_activity(&self, id: &str) -> BackendResult<Value> {
        let d = self
            .st
            .devices
            .iter()
            .find(|d| d["id"] == id)
            .ok_or_else(|| BackendError::NotFound("no such device".into()))?;
        let now = unix_now();
        let rows: Vec<&Value> = self.log.iter().filter(|r| r["device"] == id).collect();
        let blocked: Vec<&Value> = rows
            .iter()
            .copied()
            .filter(|r| r["status"] == "blocked")
            .collect();
        let seed = seed_of(id);
        let mut r = Rng(seed);
        let online = d["online"] == true;
        let sessions: Vec<Value> = (0..5)
            .map(|i| {
                let end = now - (i as u64) * 9 * HOUR - if online && i == 0 { 0 } else { 2 * HOUR };
                let len = 20 * 60 + r.below(3 * HOUR);
                json!({"from": end - len, "to": if online && i == 0 { Value::Null } else { json!(end) }, "bytes": (len / 60) * (20_000 + r.below(300_000))})
            })
            .collect();
        let days: Vec<Value> = (0..7)
            .map(|i| {
                let rx = if d["rx_bytes"].as_u64() == Some(0) {
                    0
                } else {
                    5_000_000 + r.below(90_000_000)
                };
                json!({"day": now - (6 - i) * DAY, "rx": rx, "tx": rx / 5})
            })
            .collect();
        let fmt = |v: Vec<(String, u64)>| {
            v.into_iter()
                .map(|(d, c)| json!({"domain": d, "count": c}))
                .collect::<Vec<_>>()
        };
        Ok(json!({
            "device": d, "queries": rows.len(), "blocked": blocked.len(), "sessions": sessions, "traffic_days": days,
            "top_domains": fmt(top(&rows, "domain", 6)), "top_blocked": fmt(top(&blocked, "domain", 6)),
            "new_domains": [{"domain": "cdn.new-example.com", "first_seen": now - 3 * HOUR}, {"domain": "api.fresh-example.org", "first_seen": now - 6 * HOUR}],
            "first_query": rows.first().map(|r| r["at"].clone()), "last_query": rows.last().map(|r| r["at"].clone()),
            "bypass_dns": d["id"] == "tablet",
        }))
    }
}

fn catalogue() -> Value {
    json!({"items": [
        {"id": "uptime-kuma", "name": "Uptime Kuma", "description": "Watches your sites and tells you when one is down.", "image": "louislam/uptime-kuma:1", "mem_mb": 140},
        {"id": "vaultwarden", "name": "Vaultwarden", "description": "A small, private password manager.", "image": "vaultwarden/server:1.34.1", "mem_mb": 45},
        {"id": "n8n", "name": "n8n", "description": "Connects your tools with automations.", "image": "docker.n8n.io/n8nio/n8n:1.94.0", "mem_mb": 220},
        {"id": "forgejo", "name": "Forgejo", "description": "Your own Git hosting, light on memory.", "image": "codeberg.org/forgejo/forgejo:11", "mem_mb": 160},
        {"id": "static-site", "name": "Static site", "description": "Serves a folder of HTML files.", "image": "nginx:1.29-alpine", "mem_mb": 12},
        {"id": "postgres", "name": "Postgres", "description": "A database with a nightly dump included.", "image": "postgres:17-alpine", "mem_mb": 90},
    ]})
}

fn app_logs(name: &str, lines: usize) -> Value {
    let now = unix_now();
    let mut r = Rng(seed_of(name));
    let templates: &[(&str, &str)] = match name {
        "shop" => &[
            ("info", "GET /products?page=2 200 41ms"),
            ("info", "GET /api/cart 200 12ms"),
            ("info", "POST /api/checkout 201 188ms"),
            ("info", "GET /static/app.css 304 1ms"),
            ("warn", "slow query: orders by customer, 612ms"),
            ("info", "worker: sent 3 order e-mails"),
        ],
        "n8n" => &[
            ("info", "Workflow \"Nightly export\" finished in 4.2s"),
            ("info", "Webhook received: /webhook/orders"),
            ("info", "Queue: 0 waiting, 1 running"),
            ("warn", "Credential \"Slack\" expires in 6 days"),
        ],
        _ => &[
            ("info", "Monitor \"shop.example.com\" is up (212 ms)"),
            ("info", "Monitor \"api.example.com\" is up (96 ms)"),
            (
                "info",
                "Certificate for status.example.com valid for 61 days",
            ),
            (
                "warn",
                "Monitor \"old.example.com\" answered slowly (2 140 ms)",
            ),
        ],
    };
    let out: Vec<Value> = (0..lines.min(200))
        .map(|i| {
            let (lvl, text) = *r.pick(templates);
            json!({"at": now - (lines.min(200) - i) as u64 * 7, "level": lvl, "text": text})
        })
        .collect();
    json!({"lines": out})
}

impl Backend for DemoBackend {
    fn name(&self) -> &'static str {
        "demo"
    }

    fn query(&self, q: &Query) -> BackendResult<Value> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let st = &g.st;
        let now = unix_now();
        Ok(match q {
            Query::Home => g.home(),
            Query::Apps => json!({"apps": st.apps}),
            Query::App { name } => st
                .apps
                .iter()
                .find(|a| a["name"] == name.as_str())
                .cloned()
                .ok_or_else(|| BackendError::NotFound(format!("no app named {name}")))?,
            Query::AppLogs { name, lines } => {
                if !st.apps.iter().any(|a| a["name"] == name.as_str()) {
                    return Err(BackendError::NotFound(format!("no app named {name}")));
                }
                app_logs(name, *lines)
            }
            Query::Catalogue => catalogue(),
            Query::Devices => json!({"devices": st.devices, "groups": [
                {"id": "default", "name": "Default"}, {"id": "kids", "name": "Kids"}, {"id": "guests", "name": "Guests"}]}),
            Query::DeviceActivity { id } => g.device_activity(id)?,
            Query::Blocking => {
                let paused = st.paused.as_ref().filter(|p| p.0 > now);
                let entries: u64 = st
                    .lists
                    .iter()
                    .filter(|l| l["enabled"] == true)
                    .map(|l| l["entries"].as_u64().unwrap_or(0))
                    .sum();
                let mem: f64 = st
                    .lists
                    .iter()
                    .map(|l| l["mem_mb"].as_f64().unwrap_or(0.0))
                    .sum();
                json!({
                    "enabled": paused.is_none(), "paused_until": paused.map(|p| p.0), "paused_device": paused.and_then(|p| p.1.clone()),
                    "lists": st.lists, "rules": st.rules.iter().filter(|r| r["expires_at"].as_u64().is_none_or(|e| e > now)).collect::<Vec<_>>(),
                    "groups": [{"id": "default", "name": "Default", "devices": 2}, {"id": "kids", "name": "Kids", "devices": 1}, {"id": "guests", "name": "Guests", "devices": 1}],
                    "catalogue": [
                        {"id": "oisd-small", "name": "OISD small", "category": "ads", "entries": 56_000, "description": "Ads and trackers, few false alarms."},
                        {"id": "phishing-army", "name": "Phishing Army", "category": "phishing", "entries": 152_000, "description": "Pages that imitate banks and shops."},
                        {"id": "adult", "name": "Adult sites", "category": "adult", "entries": 410_000, "description": "For kids and guests groups."},
                        {"id": "smart-tv", "name": "Smart TV telemetry", "category": "telemetry", "entries": 4_800, "description": "Stops TVs from phoning home."},
                    ],
                    "total_entries": entries, "est_mem_mb": mem, "upstream": {"kind": "dot", "host": "1.1.1.1"},
                })
            }
            Query::QueryLog(f) => {
                if f.after.is_some() {
                    g.live();
                }
                let rows: Vec<&Value> = g
                    .log
                    .iter()
                    .rev()
                    .filter(|r| row_matches(r, f))
                    .take(f.limit.max(1))
                    .collect();
                json!({"rows": rows, "has_more": rows.len() >= f.limit})
            }
            Query::Stats { range, device } => g.stats(range, device.as_deref()),
            Query::Why { domain, .. } => {
                let hit = TRACKERS
                    .iter()
                    .find(|(d, _)| domain == d || domain.ends_with(&format!(".{d}")));
                let allowed = st
                    .rules
                    .iter()
                    .any(|r| r["kind"] == "allow" && r["domain"] == domain.as_str());
                json!({"domain": domain, "blocked": hit.is_some() && !allowed, "list": hit.map(|h| h.1), "allowed_by_rule": allowed,
                    "answer": if hit.is_some() && !allowed { "0.0.0.0" } else { "104.18.32.7" }})
            }
            Query::Exposure => json!({"entries": st.exposure}),
            Query::Blocked => {
                json!({"bans": st.bans.iter().filter(|b| b["expires_at"].as_u64().is_none_or(|e| e > now)).collect::<Vec<_>>(),
                "community": {"entries": 15_212, "hits_today": 1_471}})
            }
            Query::Trusted => json!({"trusted": st.trusted, "your_address": "198.51.100.23"}),
            Query::Check => {
                let points: u64 = st
                    .findings
                    .iter()
                    .map(|f| f["points"].as_u64().unwrap_or(0))
                    .sum();
                let score = 100 - points;
                let mut trend: Vec<u64> = st.score_trend.iter().map(|&x| u64::from(x)).collect();
                if let Some(last) = trend.last_mut() {
                    *last = score;
                }
                json!({"score": score, "previous": trend.get(trend.len().saturating_sub(2)), "trend": trend, "passed": 38, "total": 38 + st.findings.len(), "checked_at": now - 40, "findings": st.findings})
            }
            Query::Updates => json!({
                "components": st.components, "history": st.history, "checked_at": st.updates_checked_at, "window": "03:00 to 05:00",
                "os": {"packages": 6, "security": 0, "reboot_required": false},
            }),
            Query::Backups => json!({"targets": st.targets, "encryption_reminder": true}),
            Query::Alerts => {
                json!({"channels": st.channels, "quiet": {"from": st.quiet.0, "to": st.quiet.1}, "weekly": true,
                "heartbeat": {"host": "hc-ping.com", "last_ping_at": now - 3 * 60, "ok": true}})
            }
            Query::Profile => json!({"current": st.profile, "ram_mb": 1940, "options": [
                {"id": "lite", "ram": "1 GB", "memory_mb": 150, "summary": "Smallest footprint",
                 "changes": [{"op": "reconfigure", "what": "CrowdSec to its minimum"}, {"op": "reconfigure", "what": "Blocky with the small lists"}, {"op": "remove", "what": "Larger ad lists (about 12 MB)"}]},
                {"id": "standard", "ram": "2 GB", "memory_mb": 300, "summary": "Balanced, the default for 2 GB",
                 "changes": [{"op": "reconfigure", "what": "CrowdSec to the balanced budget"}, {"op": "install", "what": "Larger ad lists (about 12 MB)"}]},
                {"id": "full", "ram": "4 GB and more", "memory_mb": 480, "summary": "Everything on",
                 "changes": [{"op": "install", "what": "The biggest lists and 90 days of activity"}, {"op": "reconfigure", "what": "CrowdSec with every scenario"}]},
            ]}),
            Query::McpClients => {
                json!({"enabled": true, "endpoint": "mcp.example.com", "clients": st.mcp})
            }
        })
    }

    fn act(&self, a: &Action) -> BackendResult<Outcome> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = unix_now();
        let missing = |what: &str| BackendError::NotFound(format!("no such {what}"));
        match a {
            Action::AppDeploy(spec) => {
                if g.st.apps.iter().any(|x| x["name"] == spec.name.as_str()) {
                    return Err(BackendError::Refused(format!(
                        "an app named {} already exists",
                        spec.name
                    )));
                }
                let (image, tag, mem) = deploy_image(spec)?;
                let mut warnings = vec![];
                if tag == "latest" {
                    warnings.push(json!({"kind": "latest_tag", "params": {}}));
                }
                if spec
                    .compose
                    .as_deref()
                    .is_some_and(|c| c.contains("privileged: true"))
                {
                    warnings.push(json!({"kind": "privileged", "params": {}}));
                }
                let domain = spec.public.then(|| {
                    spec.domain
                        .clone()
                        .filter(|d| !d.is_empty())
                        .unwrap_or_else(|| format!("{}.example.com", spec.name))
                });
                let mut app = app(
                    &spec.name,
                    domain.as_deref(),
                    &image,
                    &tag,
                    mem,
                    256,
                    spark(&spec.name, 1.0, 0.2, 0.0, None),
                );
                app["source"] = json!(spec.source);
                app["warnings"] = json!(warnings);
                app["started_at"] = json!(now);
                g.save_undo();
                g.st.apps.push(app.clone());
                let mut steps = vec![
                    json!({"state": "ok", "kind": "pull", "params": {"image": format!("{image}:{tag}")}, "evidence": "9 s"}),
                    json!({"state": "ok", "kind": "limits", "params": {"mem": 256}, "evidence": "256 MB"}),
                    json!({"state": "ok", "kind": "start", "params": {}, "evidence": "1 s"}),
                    json!({"state": "ok", "kind": "health", "params": {}, "evidence": "3 of 3"}),
                ];
                if let Some(d) = &domain {
                    steps.push(json!({"state": "ok", "kind": "certificate", "params": {"domain": d}, "evidence": "12 s"}));
                }
                for w in &warnings {
                    steps.push(
                        json!({"state": "warn", "kind": w["kind"], "params": {}, "evidence": ""}),
                    );
                }
                Ok(Outcome::done(json!({"app": app, "steps": steps})))
            }
            Action::AppUpdate { name } => {
                let app = g.app_mut(name)?;
                let Some(up) = app["update"].take().as_object().cloned() else {
                    return Ok(Outcome::done(
                        json!({"steps": [{"state": "ok", "kind": "up_to_date", "params": {}, "evidence": ""}]}),
                    ));
                };
                app["previous"] = json!({"tag": app["tag"], "digest": app["digest"]});
                app["tag"] = up["tag"].clone();
                app["digest"] = up["digest"].clone();
                app["can_rollback"] = json!(true);
                Ok(Outcome::done(json!({"steps": [
                    {"state": "ok", "kind": "pull", "params": {"image": up["tag"].as_str().unwrap_or("")}, "evidence": "7 s"},
                    {"state": "ok", "kind": "start", "params": {}, "evidence": "2 s"},
                    {"state": "ok", "kind": "health", "params": {}, "evidence": "3 of 3"}]})))
            }
            Action::AppRollback { name } => {
                let app = g.app_mut(name)?;
                if app["can_rollback"] != true {
                    return Err(BackendError::Refused(
                        "there is no earlier version to go back to".into(),
                    ));
                }
                let current = json!({"tag": app["tag"], "digest": app["digest"]});
                if let Some(prev) = app["previous"].take().as_object().cloned() {
                    app["tag"] = prev["tag"].clone();
                    app["digest"] = prev["digest"].clone();
                } else {
                    app["tag"] = json!("2.4.0");
                }
                app["update"] = current;
                app["can_rollback"] = json!(false);
                Ok(Outcome::done(
                    json!({"steps": [{"state": "ok", "kind": "start", "params": {}, "evidence": "2 s"}, {"state": "ok", "kind": "health", "params": {}, "evidence": "3 of 3"}]}),
                ))
            }
            Action::AppRestart { name } => {
                g.app_mut(name)?;
                Ok(Outcome::done(
                    json!({"steps": [{"state": "ok", "kind": "start", "params": {}, "evidence": "2 s"}]}),
                ))
            }
            Action::AppExposure { name, public } => {
                g.save_undo();
                let app = g.app_mut(name)?;
                if *public && app["domain"].is_null() {
                    app["domain"] = json!(format!("{name}.example.com"));
                    app["cert"] = json!({"expires_at": now + 89 * DAY});
                }
                app["exposure"] = json!(if *public { "public" } else { "vpn" });
                Ok(Outcome::undoable(
                    json!({"exposure": app["exposure"]}),
                    if *public { "app_exposed" } else { "app_hidden" },
                ))
            }
            Action::DeviceAdd(d) => {
                let n = g.st.next_device;
                g.st.next_device += 1;
                let addr = format!("10.8.0.{n}");
                let id = format!(
                    "{}-{n}",
                    d.name
                        .to_lowercase()
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .collect::<String>()
                );
                let mut dev = device(
                    &id,
                    &d.name,
                    d.owner.as_deref().unwrap_or(""),
                    &d.group,
                    &addr,
                    10 * DAY,
                    0,
                    d.guest_hours.map(|h| now + u64::from(h) * HOUR),
                    &id,
                );
                dev["tunnel"] = json!(d.tunnel);
                dev["last_handshake"] = Value::Null;
                dev["online"] = json!(false);
                g.st.devices.push(dev.clone());
                let allowed = if d.tunnel == "full" {
                    "0.0.0.0/0, ::/0"
                } else {
                    "10.8.0.0/24"
                };
                let config = format!(
                    "[Interface]\nPrivateKey = {}\nAddress = {addr}/32\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = {}\nEndpoint = 203.0.113.10:51820\nAllowedIPs = {allowed}\nPersistentKeepalive = 25\n",
                    b64(&crate::auth::random_bytes::<32>()),
                    b64(&crate::auth::random_bytes::<32>())
                );
                Ok(Outcome::done(
                    json!({"device": dev, "config": config, "filename": format!("{id}.conf")}),
                ))
            }
            Action::DeviceRevoke { id } => {
                g.save_undo();
                let before = g.st.devices.len();
                g.st.devices.retain(|d| d["id"] != id.as_str());
                if g.st.devices.len() == before {
                    g.snapshot = None;
                    return Err(missing("device"));
                }
                Ok(Outcome::undoable(json!({"id": id}), "device_revoked"))
            }
            Action::DeviceLevel { id, level } => {
                let d =
                    g.st.devices
                        .iter_mut()
                        .find(|d| d["id"] == id.as_str())
                        .ok_or_else(|| missing("device"))?;
                d["level"] = json!(level);
                Ok(Outcome::done(json!({"level": level})))
            }
            Action::BlockingPause { minutes, device } => {
                g.save_undo();
                g.st.paused = Some((now + u64::from(*minutes) * 60, device.clone()));
                Ok(Outcome::undoable(
                    json!({"until": now + u64::from(*minutes) * 60}),
                    "blocking_paused",
                ))
            }
            Action::BlockingResume => {
                g.st.paused = None;
                Ok(Outcome::done(json!({})))
            }
            Action::ListToggle { id, enabled } => {
                g.save_undo();
                let l =
                    g.st.lists
                        .iter_mut()
                        .find(|l| l["id"] == id.as_str())
                        .ok_or_else(|| missing("list"))?;
                l["enabled"] = json!(enabled);
                Ok(Outcome::undoable(json!({}), "list_toggled"))
            }
            Action::ListAdd {
                name,
                url,
                catalogue_id,
            } => {
                g.save_undo();
                let (id, label) = match (catalogue_id, url) {
                    (Some(c), _) => (
                        c.clone(),
                        name.clone().unwrap_or_else(|| c.replace('-', " ")),
                    ),
                    (None, Some(u)) => {
                        let host = u
                            .trim_start_matches("https://")
                            .split('/')
                            .next()
                            .unwrap_or("list")
                            .to_string();
                        (
                            format!("custom-{:x}", seed_of(u) % 0xffff),
                            name.clone().unwrap_or(host),
                        )
                    }
                    _ => {
                        return Err(BackendError::Invalid(
                            "give a URL or a catalogue entry".into(),
                        ))
                    }
                };
                if g.st.lists.iter().any(|l| l["id"] == id.as_str()) {
                    g.snapshot = None;
                    return Err(BackendError::Refused("that list is already added".into()));
                }
                let entries = 8_000 + seed_of(&id) % 60_000;
                g.st.lists.push(json!({"id": id, "name": label, "category": "custom", "entries": entries, "enabled": true, "last_refresh": now,
                    "mem_mb": (entries as f64 / 9_000.0).round(), "hits_24h": 0, "url": url}));
                Ok(Outcome::undoable(json!({"id": id}), "list_added"))
            }
            Action::ListRemove { id } => {
                g.save_undo();
                let before = g.st.lists.len();
                g.st.lists.retain(|l| l["id"] != id.as_str());
                if before == g.st.lists.len() {
                    g.snapshot = None;
                    return Err(missing("list"));
                }
                Ok(Outcome::undoable(json!({}), "list_removed"))
            }
            Action::ListsRefresh => {
                for l in &mut g.st.lists {
                    l["last_refresh"] = json!(now);
                }
                Ok(Outcome::done(json!({"refreshed": g.st.lists.len()})))
            }
            Action::RuleAdd {
                kind,
                domain,
                minutes,
            } => {
                g.save_undo();
                if g.st
                    .rules
                    .iter()
                    .any(|r| r["domain"] == domain.as_str() && r["kind"] == kind.as_str())
                {
                    g.snapshot = None;
                    return Err(BackendError::Refused("that rule exists already".into()));
                }
                let id = format!("r{}", g.next_id + seed_of(domain) % 997);
                g.st.rules.insert(0, json!({"id": id, "kind": kind, "domain": domain, "expires_at": minutes.map(|m| now + u64::from(m) * 60), "created_at": now}));
                Ok(Outcome::undoable(json!({"id": id}), "rule_added"))
            }
            Action::RuleRemove { id } => {
                g.save_undo();
                let before = g.st.rules.len();
                g.st.rules.retain(|r| r["id"] != id.as_str());
                if before == g.st.rules.len() {
                    g.snapshot = None;
                    return Err(missing("rule"));
                }
                Ok(Outcome::undoable(json!({}), "rule_removed"))
            }
            Action::ExposureSet { id, open } => {
                g.save_undo();
                let e =
                    g.st.exposure
                        .iter_mut()
                        .find(|e| e["id"] == id.as_str())
                        .ok_or_else(|| missing("entry"))?;
                if !open && e["can_close"] != true {
                    g.snapshot = None;
                    return Err(BackendError::Refused("this entry has to stay open: closing it would cut you off or stop certificates".into()));
                }
                e["open"] = json!(open);
                e["state"] = json!(if *open { "ok" } else { "skip" });
                Ok(Outcome::undoable(
                    json!({}),
                    if *open { "port_opened" } else { "port_closed" },
                ))
            }
            Action::BanAdd {
                address,
                minutes,
                reason,
            } => {
                g.save_undo();
                g.st.bans.insert(0, json!({"address": address, "reason": reason.clone().unwrap_or_else(|| "Blocked by you".into()), "scenario": "manual", "source": "you",
                    "since": now, "expires_at": now + u64::from(*minutes) * 60}));
                Ok(Outcome::undoable(json!({}), "ban_added"))
            }
            Action::BanRemove { address } => {
                g.save_undo();
                let before = g.st.bans.len();
                g.st.bans.retain(|b| b["address"] != address.as_str());
                if before == g.st.bans.len() {
                    g.snapshot = None;
                    return Err(missing("address"));
                }
                Ok(Outcome::undoable(json!({}), "ban_removed"))
            }
            Action::TrustAdd {
                address,
                reason,
                days,
            } => {
                g.save_undo();
                g.st.bans.retain(|b| b["address"] != address.as_str());
                g.st.trusted.push(json!({"address": address, "reason": reason.clone().unwrap_or_default(), "added_at": now,
                    "expires_at": days.map(|d| now + u64::from(d) * DAY), "yours": false}));
                Ok(Outcome::undoable(json!({}), "trust_added"))
            }
            Action::TrustRemove { address } => {
                g.save_undo();
                if g.st
                    .trusted
                    .iter()
                    .any(|t| t["address"] == address.as_str() && t["yours"] == true)
                {
                    g.snapshot = None;
                    return Err(BackendError::Refused(
                        "your own address stays trusted, so you cannot lock yourself out".into(),
                    ));
                }
                let before = g.st.trusted.len();
                g.st.trusted.retain(|t| t["address"] != address.as_str());
                if before == g.st.trusted.len() {
                    g.snapshot = None;
                    return Err(missing("address"));
                }
                Ok(Outcome::undoable(json!({}), "trust_removed"))
            }
            Action::CheckFix { id } => {
                g.save_undo();
                let before = g.st.findings.len();
                if g.st
                    .findings
                    .iter()
                    .any(|f| f["id"] == id.as_str() && f["fix"].is_null())
                {
                    g.snapshot = None;
                    return Err(BackendError::Refused(
                        "this one has no safe automatic fix".into(),
                    ));
                }
                g.st.findings.retain(|f| f["id"] != id.as_str());
                if before == g.st.findings.len() {
                    g.snapshot = None;
                    return Err(missing("finding"));
                }
                if id == "shop_published_port" {
                    if let Ok(app) = g.app_mut("shop") {
                        app["warnings"] = json!([]);
                    }
                }
                if id == "restore_test_old" {
                    for t in &mut g.st.targets {
                        if t["kind"] == "sftp" {
                            t["last_test"] = json!({"state": "ok", "at": now});
                        }
                    }
                }
                Ok(Outcome::undoable(json!({}), "fix_applied"))
            }
            Action::UpdateCheck => {
                g.st.updates_checked_at = now;
                let n =
                    g.st.components
                        .iter()
                        .filter(|c| !c["available"].is_null())
                        .count();
                Ok(Outcome::done(json!({"waiting": n})))
            }
            Action::UpdateApply { component } => {
                let c =
                    g.st.components
                        .iter_mut()
                        .find(|c| c["id"] == component.as_str())
                        .ok_or_else(|| missing("component"))?;
                let Some(new) = c["available"].take().as_str().map(str::to_string) else {
                    return Ok(Outcome::done(
                        json!({"steps": [{"state": "ok", "kind": "up_to_date", "params": {}, "evidence": ""}]}),
                    ));
                };
                let old = c["installed"].as_str().unwrap_or("").to_string();
                let name = c["name"].as_str().unwrap_or("").to_string();
                c["previous"] = json!(old);
                c["installed"] = json!(new);
                c["can_rollback"] = json!(true);
                g.st.history.insert(0, json!({"state": "ok", "kind": "updated", "params": {"name": name, "from": old, "to": new}, "at": now}));
                Ok(Outcome::done(
                    json!({"steps": [{"state": "ok", "kind": "download", "params": {}, "evidence": "4 s"}, {"state": "ok", "kind": "start", "params": {}, "evidence": "1 s"}, {"state": "ok", "kind": "health", "params": {}, "evidence": ""}]}),
                ))
            }
            Action::UpdateRollback { component } => {
                let c =
                    g.st.components
                        .iter_mut()
                        .find(|c| c["id"] == component.as_str())
                        .ok_or_else(|| missing("component"))?;
                if c["can_rollback"] != true {
                    return Err(BackendError::Refused(
                        "there is no earlier version to go back to".into(),
                    ));
                }
                let now_v = c["installed"].as_str().unwrap_or("").to_string();
                let prev = c["previous"].as_str().unwrap_or("1.29.1").to_string();
                let name = c["name"].as_str().unwrap_or("").to_string();
                c["installed"] = json!(prev);
                c["available"] = json!(now_v);
                c["can_rollback"] = json!(false);
                g.st.history.insert(0, json!({"state": "warn", "kind": "rolled_back", "params": {"name": name, "from": now_v, "to": prev}, "at": now}));
                Ok(Outcome::done(json!({})))
            }
            Action::BackupNow { target } => {
                let mut ran = 0;
                for t in &mut g.st.targets {
                    let wanted = target.as_deref().map_or(
                        t["last_run"].is_object() && t["last_run"]["state"] != "ok",
                        |id| t["id"] == id,
                    );
                    if wanted && t["kind"] != "r2" {
                        t["last_run"] =
                            json!({"state": "ok", "at": now, "size_mb": 408, "reason": null});
                        ran += 1;
                    }
                }
                if ran == 0 && target.is_some() {
                    return Err(missing("target"));
                }
                Ok(Outcome::done(json!({"ran": ran})))
            }
            Action::BackupTest { target } => {
                let t =
                    g.st.targets
                        .iter_mut()
                        .find(|t| t["id"] == target.as_str())
                        .ok_or_else(|| missing("target"))?;
                t["last_test"] = json!({"state": "ok", "at": now});
                Ok(Outcome::done(json!({"state": "ok"})))
            }
            Action::AlertTest { channel } => {
                let c =
                    g.st.channels
                        .iter()
                        .find(|c| c["id"] == channel.as_str())
                        .ok_or_else(|| missing("channel"))?;
                if c["enabled"] != true {
                    return Err(BackendError::Refused("that channel is not set up".into()));
                }
                Ok(Outcome::done(json!({"sent": true})))
            }
            Action::AlertQuiet { from, to } => {
                g.st.quiet = (from.clone(), to.clone());
                Ok(Outcome::done(json!({})))
            }
            Action::ProfileSet { profile } => {
                g.st.profile = profile.clone();
                Ok(Outcome::done(json!({"profile": profile})))
            }
            Action::McpRevoke { id } => {
                g.save_undo();
                let before = g.st.mcp.len();
                g.st.mcp.retain(|c| c["id"] != id.as_str());
                if before == g.st.mcp.len() {
                    g.snapshot = None;
                    return Err(missing("client"));
                }
                Ok(Outcome::undoable(json!({}), "mcp_revoked"))
            }
        }
    }

    fn undo(&self) -> BackendResult<()> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match g.snapshot.take() {
            Some(s) => {
                g.st = s;
                Ok(())
            }
            None => Err(BackendError::Refused("nothing to undo".into())),
        }
    }
}

fn deploy_image(spec: &DeploySpec) -> BackendResult<(String, String, u32)> {
    match spec.source.as_str() {
        "catalogue" => {
            let id = spec.catalogue_id.clone().unwrap_or_default();
            let cat = catalogue();
            let item = cat["items"]
                .as_array()
                .and_then(|i| i.iter().find(|x| x["id"] == id.as_str()))
                .ok_or_else(|| BackendError::NotFound("no such catalogue entry".into()))?;
            let full = item["image"].as_str().unwrap_or("");
            let (image, tag) = full.rsplit_once(':').unwrap_or((full, "latest"));
            Ok((
                image.into(),
                tag.into(),
                item["mem_mb"].as_u64().unwrap_or(100) as u32,
            ))
        }
        "image" => {
            let full = spec.image.clone().unwrap_or_default();
            let (image, tag) = match full.rsplit_once(':') {
                Some((i, t)) if !t.contains('/') => (i.to_string(), t.to_string()),
                _ => (full, "latest".to_string()),
            };
            Ok((image, tag, 64))
        }
        _ => {
            let c = spec.compose.clone().unwrap_or_default();
            let line = c
                .lines()
                .find_map(|l| l.trim().strip_prefix("image:"))
                .map(|s| s.trim().trim_matches('"').to_string());
            let full = line.ok_or_else(|| {
                BackendError::Invalid("the compose file needs an image: line".into())
            })?;
            let (image, tag) = match full.rsplit_once(':') {
                Some((i, t)) if !t.contains('/') => (i.to_string(), t.to_string()),
                _ => (full, "latest".to_string()),
            };
            Ok((image, tag, 96))
        }
    }
}
