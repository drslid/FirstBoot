//! The application definition of plan section 12: a Compose file plus the `x-firstboot` block, its safety analysis,
//! the defaults FirstBoot adds, and the nginx vhost it generates.

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Public {
    pub service: String,
    pub port: u16,
    #[serde(default)]
    pub domains: Vec<String>,
    /// The loopback (or VPN) port the proxy talks to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_port: Option<u16>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct PortDecl {
    pub service: String,
    pub port: u16,
    #[serde(default = "tcp")]
    pub protocol: String,
}

fn tcp() -> String {
    "tcp".into()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Resources {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Health {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub interval: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct BackupDecl {
    #[serde(default)]
    pub paths: Vec<String>,
    /// A command run inside the first service before the backup (a database dump).
    #[serde(default)]
    pub pre: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Follow {
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_attestation: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct XFirstboot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public: Option<Public>,
    #[serde(default, rename = "vpn-only", skip_serializing_if = "Option::is_none")]
    pub vpn_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortDecl>,
    #[serde(default)]
    pub resources: Resources,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<Health>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupDecl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow: Option<Follow>,
}

pub fn parse(text: &str) -> Result<Value> {
    let mut y: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(text).context("this is not valid YAML")?;
    y.apply_merge().ok();
    let v: Value =
        serde_json::to_value(&y).context("this YAML cannot be read as a Compose file")?;
    if !v.is_object()
        || !v["services"].is_object()
        || v["services"].as_object().is_some_and(|s| s.is_empty())
    {
        bail!("a Compose file needs a `services:` block with at least one service");
    }
    Ok(v)
}

pub fn dump(doc: &Value) -> Result<String> {
    Ok(serde_yaml_ng::to_string(doc)?)
}

pub fn x_of(doc: &Value) -> XFirstboot {
    serde_json::from_value(doc["x-firstboot"].clone()).unwrap_or_default()
}

pub fn set_x(doc: &mut Value, x: &XFirstboot) {
    doc["x-firstboot"] = serde_json::to_value(x).unwrap_or(Value::Null);
}

/// `256m`, `1g`, `512` (bytes) to MiB.
pub fn memory_mib(s: &str) -> Option<u64> {
    let s = s.trim().to_lowercase();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse().ok()?;
    match unit.trim_end_matches('b') {
        "m" | "" if unit.is_empty() => Some(n / (1024 * 1024)),
        "m" => Some(n),
        "g" => Some(n * 1024),
        "k" => Some(n / 1024),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Stops the deploy unless `--allow-unsafe`.
    Refuse,
    Warn,
    /// Done for the owner.
    Fixed,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub level: Level,
    pub id: &'static str,
    pub text: String,
}

fn finding(level: Level, id: &'static str, text: impl Into<String>) -> Finding {
    Finding {
        level,
        id,
        text: text.into(),
    }
}

/// A compose `ports:` entry as (host ip, host port, container port, protocol); the host ip is empty when not given.
pub fn parse_port_entry(p: &Value) -> Option<(String, u16, u16, String)> {
    match p {
        Value::String(s) => {
            let (body, proto) = s.split_once('/').unwrap_or((s, "tcp"));
            let parts: Vec<&str> = body.rsplitn(3, ':').collect();
            match parts.as_slice() {
                [c] => Some((String::new(), 0, c.parse().ok()?, proto.into())),
                [c, h] => Some((
                    String::new(),
                    h.parse().ok()?,
                    c.parse().ok()?,
                    proto.into(),
                )),
                [c, h, ip] => Some((
                    ip.trim_matches(['[', ']']).into(),
                    h.parse().ok()?,
                    c.parse().ok()?,
                    proto.into(),
                )),
                _ => None,
            }
        }
        Value::Number(n) => Some((String::new(), 0, n.as_u64()? as u16, "tcp".into())),
        Value::Object(o) => Some((
            o.get("host_ip")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
            o.get("published")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .unwrap_or(0) as u16,
            o.get("target").and_then(|v| v.as_u64())? as u16,
            o.get("protocol")
                .and_then(|v| v.as_str())
                .unwrap_or("tcp")
                .into(),
        )),
        _ => None,
    }
}

fn volume_entries(svc: &Value) -> Vec<(String, String)> {
    svc["volumes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| match v {
                    Value::String(s) => {
                        let mut it = s.splitn(3, ':');
                        let src = it.next()?.to_string();
                        let dst = it.next().unwrap_or("").to_string();
                        Some((src, dst))
                    }
                    Value::Object(o) => Some((
                        o.get("source")?.as_str()?.to_string(),
                        o.get("target")
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_string(),
                    )),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn secret_like(key: &str) -> bool {
    let k = key.to_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "private_key",
    ]
    .iter()
    .any(|w| k.contains(w))
}

/// The import analysis of plan 8.2: what a stack asks for that FirstBoot refuses, warns about or fixes.
pub fn analyse(doc: &Value, stack_dir: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(services) = doc["services"].as_object() else {
        return out;
    };
    let declared: Vec<(String, u16)> = x_of(doc)
        .ports
        .iter()
        .map(|p| (p.service.clone(), p.port))
        .collect();
    for (name, svc) in services {
        if svc["privileged"].as_bool() == Some(true) {
            out.push(finding(
                Level::Refuse,
                "privileged",
                format!("{name}: `privileged: true` gives the container the whole machine"),
            ));
        }
        for key in ["network_mode", "pid", "ipc", "userns_mode"] {
            if svc[key].as_str() == Some("host") {
                out.push(finding(
                    Level::Refuse,
                    "host-namespace",
                    format!("{name}: `{key}: host` shares the host's {key}"),
                ));
            }
        }
        if let Some(caps) = svc["cap_add"].as_array() {
            if caps.iter().any(|c| {
                matches!(
                    c.as_str(),
                    Some("ALL" | "SYS_ADMIN" | "SYS_PTRACE" | "NET_ADMIN" | "SYS_MODULE")
                )
            }) {
                out.push(finding(
                    Level::Refuse,
                    "capabilities",
                    format!("{name}: a powerful capability is added (cap_add)"),
                ));
            }
        }
        if svc["security_opt"].as_array().is_some_and(|a| {
            a.iter()
                .any(|o| o.as_str().is_some_and(|s| s.contains("unconfined")))
        }) {
            out.push(finding(
                Level::Refuse,
                "unconfined",
                format!("{name}: a security profile is switched off (unconfined)"),
            ));
        }
        for (src, _) in volume_entries(svc) {
            if src.ends_with("docker.sock")
                || src.ends_with("kiri/docker.sock")
                || src.contains("/run/kiri")
            {
                out.push(finding(
                    Level::Refuse,
                    "engine-socket",
                    format!("{name}: mounts the container engine socket (root on this server)"),
                ));
            } else if src == "/"
                || src.starts_with("/etc")
                || src.starts_with("/proc")
                || src.starts_with("/sys")
                || src.starts_with("/root")
                || src.starts_with("/var/lib/firstboot")
            {
                out.push(finding(
                    Level::Refuse,
                    "host-mount",
                    format!("{name}: mounts {src} from the host"),
                ));
            } else if src.starts_with('/') && !src.starts_with(stack_dir) {
                out.push(finding(
                    Level::Refuse,
                    "host-mount",
                    format!("{name}: mounts {src}: bind mounts must stay under {stack_dir}"),
                ));
            } else if src.starts_with("..") {
                out.push(finding(
                    Level::Refuse,
                    "host-mount",
                    format!("{name}: the mount {src} leaves the stack folder"),
                ));
            }
        }
        for p in svc["ports"].as_array().into_iter().flatten() {
            if let Some((ip, host, cont, proto)) = parse_port_entry(p) {
                if (ip.is_empty() || ip == "0.0.0.0" || ip == "::")
                    && !declared.iter().any(|(s, port)| s == name && *port == cont)
                {
                    let _ = (host, proto);
                    out.push(finding(Level::Fixed, "public-port", format!("{name}: port {cont} was published on every address; it now stays on this machine behind the proxy")));
                }
            }
        }
        if let Some(img) = svc["image"].as_str() {
            let (repo_tag, digest) = img
                .split_once('@')
                .map_or((img, None), |(a, b)| (a, Some(b)));
            let last_segment = repo_tag.rsplit('/').next().unwrap_or(repo_tag);
            let tag = last_segment.split_once(':').map(|(_, t)| t);
            if digest.is_none() && matches!(tag, None | Some("latest")) {
                out.push(finding(Level::Warn, "latest-tag", format!("{name}: the image has no fixed version (`{img}`); it will be pinned by digest at deploy")));
            }
        } else if svc["build"].is_object() || svc["build"].is_string() {
            out.push(finding(Level::Warn, "build", format!("{name}: builds on this server; a build can exhaust memory on a small VPS (prefer an image)")));
        } else {
            out.push(finding(
                Level::Refuse,
                "no-image",
                format!("{name}: has no image"),
            ));
        }
        let env_pairs: Vec<(String, bool)> = match &svc["environment"] {
            Value::Object(o) => o
                .iter()
                .map(|(k, v)| (k.clone(), !v.is_null() && v.as_str() != Some("")))
                .collect(),
            Value::Array(a) => a
                .iter()
                .filter_map(|e| e.as_str())
                .map(|e| {
                    (
                        e.split('=').next().unwrap_or("").to_string(),
                        e.contains('=') && !e.ends_with('='),
                    )
                })
                .collect(),
            _ => vec![],
        };
        for (k, has_value) in env_pairs {
            if has_value && secret_like(&k) {
                out.push(finding(Level::Warn, "plain-secret", format!("{name}: {k} holds a secret in the stack file; move it with `firstboot app env <app> set {k}`")));
            }
        }
        if svc["mem_limit"].is_null() && svc["deploy"]["resources"]["limits"]["memory"].is_null() {
            out.push(finding(
                Level::Fixed,
                "limits",
                format!("{name}: no memory limit was set; the default is applied"),
            ));
        }
    }
    out
}

/// Adds the defaults of plan 12 to every service: limits, restart policy, `no-new-privileges`, bind mounts instead of
/// named volumes, and published ports kept on `bind_ip` (the loopback, or the VPN address for a private app).
pub fn normalise(doc: &mut Value, x: &XFirstboot, bind_ip: &str) {
    let mem = x.resources.memory.clone().unwrap_or_else(|| "256m".into());
    let pids = x.resources.pids.unwrap_or(128);
    let cpus = x.resources.cpus.unwrap_or(0.5);
    let public = x.public.clone();
    let declared = x.ports.clone();
    let mut named_volumes: Vec<String> = Vec::new();
    let top_volumes: Vec<String> = doc["volumes"]
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    let Some(services) = doc["services"].as_object_mut() else {
        return;
    };
    for (name, svc) in services.iter_mut() {
        let Some(s) = svc.as_object_mut() else {
            continue;
        };
        s.entry("restart").or_insert(json!("unless-stopped"));
        if !s.contains_key("mem_limit") {
            s.insert("mem_limit".into(), json!(mem));
        }
        let m = s["mem_limit"].clone();
        s.entry("memswap_limit").or_insert(m);
        s.entry("pids_limit").or_insert(json!(pids));
        s.entry("cpus").or_insert(json!(cpus));
        let mut opts: Vec<Value> = s
            .get("security_opt")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if !opts.iter().any(|o| {
            o.as_str()
                .is_some_and(|t| t.starts_with("no-new-privileges"))
        }) {
            opts.push(json!("no-new-privileges:true"));
        }
        s.insert("security_opt".into(), Value::Array(opts));
        if let Some(vols) = s.get_mut("volumes").and_then(|v| v.as_array_mut()) {
            for v in vols.iter_mut() {
                if let Some(text) = v.as_str() {
                    let src = text.split(':').next().unwrap_or("");
                    let rest = text[src.len()..].to_string();
                    if !src.is_empty()
                        && !src.starts_with(['.', '/', '~'])
                        && top_volumes.iter().any(|t| t == src)
                    {
                        named_volumes.push(src.to_string());
                        *v = json!(format!("./data/{src}{rest}"));
                    }
                }
            }
        }
        let is_public = public.as_ref().is_some_and(|p| &p.service == name);
        let mut ports: Vec<Value> = Vec::new();
        if is_public {
            let p = public.as_ref().unwrap();
            ports.push(json!(format!(
                "{bind_ip}:{}:{}",
                p.host_port.unwrap_or(p.port),
                p.port
            )));
        }
        for decl in declared.iter().filter(|d| &d.service == name) {
            ports.push(json!(format!("{0}:{0}/{1}", decl.port, decl.protocol)));
        }
        if let Some(existing) = s.get("ports").and_then(|v| v.as_array()).cloned() {
            for e in existing {
                let Some((ip, host, cont, proto)) = parse_port_entry(&e) else {
                    continue;
                };
                if is_public && public.as_ref().is_some_and(|p| p.port == cont)
                    || declared
                        .iter()
                        .any(|d| &d.service == name && d.port == cont)
                {
                    continue;
                }
                let ip = if ip.is_empty() || ip == "0.0.0.0" || ip == "::" {
                    "127.0.0.1".to_string()
                } else {
                    ip
                };
                let host = if host == 0 { cont } else { host };
                ports.push(json!(format!("{ip}:{host}:{cont}/{proto}")));
            }
        }
        if ports.is_empty() {
            s.remove("ports");
        } else {
            s.insert("ports".into(), Value::Array(ports));
        }
    }
    if let Some(top) = doc.get_mut("volumes").and_then(|v| v.as_object_mut()) {
        for n in &named_volumes {
            top.remove(n);
        }
        if top.is_empty() {
            doc.as_object_mut().map(|d| d.remove("volumes"));
        }
    }
}

/// `repo:tag@sha256:...` from a tag reference and a digest.
pub fn pin_image(image: &str, digest: &str) -> String {
    format!("{}@{digest}", unpin(image))
}

pub fn unpin(image: &str) -> String {
    image.split('@').next().unwrap_or(image).to_string()
}

pub fn images(doc: &Value) -> BTreeMap<String, String> {
    doc["services"]
        .as_object()
        .map(|s| {
            s.iter()
                .filter_map(|(k, v)| v["image"].as_str().map(|i| (k.clone(), i.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// The web service of a stack that exposes exactly one port.
pub fn infer_public(doc: &Value) -> Option<(String, u16)> {
    let mut found = Vec::new();
    for (name, svc) in doc["services"].as_object()? {
        let mut ports: Vec<u16> = svc["ports"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(parse_port_entry)
            .map(|p| p.2)
            .collect();
        ports.extend(
            svc["expose"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| {
                    p.as_u64()
                        .or_else(|| p.as_str().and_then(|s| s.parse().ok()))
                })
                .map(|p| p as u16),
        );
        ports.sort();
        ports.dedup();
        for p in ports {
            found.push((name.clone(), p));
        }
    }
    if found.len() == 1 {
        found.pop()
    } else {
        None
    }
}

/// A loopback port for the proxy that no other app and no listener uses.
pub fn pick_host_port(name: &str, taken: &[u16]) -> u16 {
    let seed: u32 = name
        .bytes()
        .fold(7u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32));
    let mut p = 18_000 + (seed % 1000) as u16;
    while taken.contains(&p) {
        p = if p >= 18_999 { 18_000 } else { p + 1 };
    }
    p
}

/// The file nginx reads for an app: port 80 always (the certificate challenge), port 443 once the certificate exists.
pub fn render_vhost(app: &str, domains: &[String], upstream: &str, tls: bool) -> String {
    let names = domains.join(" ");
    let cert_dir = format!(
        "/var/lib/firstboot/certs/{}",
        domains.first().map(String::as_str).unwrap_or(app)
    );
    let mut s = format!("# Managed by FirstBoot for the app {app}. Changes are overwritten: use `firstboot domain attach`.\n");
    s.push_str(&format!(
        "server {{\n    listen 80;\n    listen [::]:80;\n    server_name {names};\n\n    location /.well-known/acme-challenge/ {{\n        root /var/lib/firstboot/acme;\n    }}\n\n"
    ));
    if tls {
        s.push_str("    location / {\n        return 301 https://$host$request_uri;\n    }\n}\n\n");
        s.push_str(&format!(
            "server {{\n    listen 443 ssl http2;\n    listen [::]:443 ssl http2;\n    server_name {names};\n\n    ssl_certificate {cert_dir}/fullchain.pem;\n    ssl_certificate_key {cert_dir}/privkey.pem;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_session_cache shared:fbssl:2m;\n    ssl_session_timeout 1d;\n    ssl_session_tickets off;\n\n    add_header Strict-Transport-Security \"max-age=63072000\" always;\n    add_header X-Content-Type-Options nosniff always;\n    add_header Referrer-Policy strict-origin-when-cross-origin always;\n\n"
        ));
        s.push_str(&proxy_location(upstream));
        s.push_str("}\n");
    } else {
        s.push_str(&proxy_location(upstream));
        s.push_str("}\n");
    }
    s
}

fn proxy_location(upstream: &str) -> String {
    format!(
        "    location / {{\n        proxy_pass http://{upstream};\n        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n        proxy_read_timeout 300s;\n    }}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMPOSE: &str = "
services:
  web:
    image: ghcr.io/me/app:latest
    environment:
      PORT: '3000'
      DB_PASSWORD: hunter2
    ports: ['8080:3000']
    volumes: ['data:/app/data', './conf:/conf:ro']
  worker:
    image: ghcr.io/me/app:1.2.3
    privileged: true
    volumes: ['/var/run/docker.sock:/var/run/docker.sock']
volumes:
  data: {}
";

    #[test]
    fn the_analysis_refuses_and_warns() {
        let doc = parse(COMPOSE).unwrap();
        let f = analyse(&doc, "/srv/apps/blog");
        let ids: Vec<_> = f.iter().map(|f| (f.level, f.id)).collect();
        assert!(ids.contains(&(Level::Refuse, "privileged")));
        assert!(ids.contains(&(Level::Refuse, "engine-socket")));
        assert!(ids.contains(&(Level::Warn, "latest-tag")));
        assert!(ids.contains(&(Level::Warn, "plain-secret")));
        assert!(ids.contains(&(Level::Fixed, "public-port")));
        assert!(
            !f.iter().any(|f| f.text.contains("hunter2")),
            "a secret value is never repeated"
        );
    }

    #[test]
    fn normalising_adds_limits_and_keeps_ports_off_the_internet() {
        let mut doc = parse(COMPOSE).unwrap();
        let x = XFirstboot {
            public: Some(Public {
                service: "web".into(),
                port: 3000,
                domains: vec![],
                host_port: Some(18080),
            }),
            ..XFirstboot::default()
        };
        normalise(&mut doc, &x, "127.0.0.1");
        let web = &doc["services"]["web"];
        assert_eq!(web["mem_limit"], "256m");
        assert_eq!(web["restart"], "unless-stopped");
        assert_eq!(web["security_opt"][0], "no-new-privileges:true");
        assert_eq!(web["ports"][0], "127.0.0.1:18080:3000");
        assert_eq!(web["ports"].as_array().unwrap().len(), 1);
        assert_eq!(web["volumes"][0], "./data/data:/app/data");
        assert!(doc.get("volumes").is_none());
        let again = serde_json::to_string(&doc).unwrap();
        normalise(&mut doc, &x, "127.0.0.1");
        assert_eq!(
            again,
            serde_json::to_string(&doc).unwrap(),
            "normalising twice changes nothing"
        );
    }

    #[test]
    fn declared_ports_are_the_only_public_ones() {
        let mut doc =
            parse("services:\n  game:\n    image: x/game:1\n    ports: ['25565:25565']\n").unwrap();
        let x = XFirstboot {
            ports: vec![PortDecl {
                service: "game".into(),
                port: 25565,
                protocol: "tcp".into(),
            }],
            ..XFirstboot::default()
        };
        set_x(&mut doc, &x);
        assert!(!analyse(&doc, "/srv/apps/g")
            .iter()
            .any(|f| f.id == "public-port"));
        normalise(&mut doc, &x, "127.0.0.1");
        assert_eq!(doc["services"]["game"]["ports"][0], "25565:25565/tcp");
    }

    #[test]
    fn helpers() {
        assert_eq!(memory_mib("256m"), Some(256));
        assert_eq!(memory_mib("1g"), Some(1024));
        assert_eq!(memory_mib("268435456"), Some(256));
        assert_eq!(
            pin_image("louislam/uptime-kuma:1@sha256:aa", "sha256:bb"),
            "louislam/uptime-kuma:1@sha256:bb"
        );
        let doc = parse("services:\n  a:\n    image: x:1\n    ports: ['8080:80']\n").unwrap();
        assert_eq!(infer_public(&doc), Some(("a".into(), 80)));
        assert_eq!(pick_host_port("a", &[]), pick_host_port("a", &[]));
        assert_ne!(
            pick_host_port("a", &[]),
            pick_host_port("a", &[pick_host_port("a", &[])])
        );
        assert!(parse("nothing: here").is_err());
        assert!(parse("services: {}").is_err());
    }

    #[test]
    fn the_vhost_has_the_challenge_and_only_proxies_locally() {
        let v = render_vhost(
            "shop",
            &["shop.example.com".into()],
            "127.0.0.1:18001",
            false,
        );
        assert!(
            v.contains("acme-challenge")
                && v.contains("proxy_pass http://127.0.0.1:18001")
                && !v.contains("443")
        );
        let t = render_vhost(
            "shop",
            &["shop.example.com".into()],
            "127.0.0.1:18001",
            true,
        );
        assert!(
            t.contains("listen 443 ssl")
                && t.contains("certs/shop.example.com/fullchain.pem")
                && t.contains("return 301")
        );
    }

    #[test]
    fn x_block_round_trips() {
        let mut doc = parse("services:\n  a:\n    image: x:1\nx-firstboot:\n  public: { service: a, port: 80, domains: [a.example.com] }\n  update: auto\n").unwrap();
        let mut x = x_of(&doc);
        assert_eq!(x.public.as_ref().unwrap().domains, vec!["a.example.com"]);
        x.vpn_only = Some(true);
        set_x(&mut doc, &x);
        assert_eq!(doc["x-firstboot"]["vpn-only"], true);
        assert_eq!(x_of(&doc).update.as_deref(), Some("auto"));
    }
}
