//! Step 12: the reverse proxy. nginx from the distribution, configured by generated files under `/etc/nginx/conf.d/`
//! (`firstboot*.conf`) and `/etc/nginx/snippets/` (`firstboot-*.conf`), an ACME webroot on port 80, TLS 1.2 and 1.3
//! only, security headers, and an admin listener that answers on the VPN address only.
//!
//! The same renderer writes the site of a name (`render_site`) for the domain wizard and for the app generator.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use firstboot_core::{Ctx, Risk, Step, StepError};

use super::util::{self, extra, Profile, Subnet};
use super::wireguard;

pub const MAIN_CONF: &str = "/etc/nginx/conf.d/firstboot.conf";
pub const ADMIN_CONF: &str = "/etc/nginx/conf.d/firstboot-admin.conf";
pub const SNIPPET_ACME: &str = "/etc/nginx/snippets/firstboot-acme.conf";
pub const SNIPPET_VPN_ONLY: &str = "/etc/nginx/snippets/firstboot-vpn-only.conf";
pub const SNIPPET_HEADERS: &str = "/etc/nginx/snippets/firstboot-security-headers.conf";
pub const SNIPPET_HSTS: &str = "/etc/nginx/snippets/firstboot-hsts.conf";
const NGINX_CONF: &str = "/etc/nginx/nginx.conf";
const DEFAULT_SITE: &str = "/etc/nginx/sites-enabled/default";
const DROPIN: &str = "/etc/systemd/system/nginx.service.d/firstboot.conf";
const SYSCTL: &str = "/etc/sysctl.d/60-firstboot-nginx.conf";
pub const WEBROOT: &str = "/var/www/firstboot-acme";
pub const PLACEHOLDER_ROOT: &str = "/var/www/firstboot";
const PLACEHOLDER_PAGE: &str = "/var/www/firstboot/index.html";
pub const CERTS_DIR: &str = "/etc/firstboot/certs";
const UNIT: &str = "nginx.service";

// ---------------------------------------------------------------------------------------------------------------------
// Rendering (pure)

pub struct Settings {
    pub vpn_address: Ipv4Addr,
    pub vpn_subnet: Subnet,
    pub ipv6: bool,
    pub http3: bool,
    pub profile: Profile,
}

fn listen6(on: bool, line: &str) -> String {
    if on {
        format!("    {line}\n")
    } else {
        String::new()
    }
}

/// HTTP-level settings and the two default servers: port 80 answers only the ACME path, port 443 refuses names it has
/// no site for before any certificate is sent.
pub fn render_main(s: &Settings) -> String {
    let mut c =
        String::from("# Written by FirstBoot (step 12). Sites are in firstboot-site-*.conf. Do not edit by hand.\n");
    c.push_str(
        "server_tokens off;\n\
\n\
# TLS: 1.2 and 1.3 only, the \"intermediate\" profile of Mozilla's guide. No OCSP stapling: Let's Encrypt turned OCSP off.\n\
ssl_protocols TLSv1.2 TLSv1.3;\n\
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n\
ssl_prefer_server_ciphers off;\n\
ssl_session_timeout 1d;\n\
ssl_session_cache shared:FBSSL:10m;\n\
ssl_session_tickets off;\n\
\n\
# Small buffers and timeouts, and limits that sites opt in to with `limit_req zone=fb_req burst=40 nodelay;`.\n\
limit_req_zone $binary_remote_addr zone=fb_req:10m rate=20r/s;\n\
limit_conn_zone $binary_remote_addr zone=fb_conn:10m;\n\
\n\
client_header_buffer_size 2k;\n\
large_client_header_buffers 4 8k;\n\
client_body_buffer_size 16k;\n\
client_header_timeout 15s;\n\
client_body_timeout 30s;\n\
send_timeout 30s;\n\
keepalive_timeout 30s;\n\
\n\
gzip on;\n\
gzip_vary on;\n\
gzip_min_length 1024;\n\
gzip_types text/plain text/css text/xml application/json application/javascript application/xml image/svg+xml;\n\
\n",
    );
    c.push_str(&format!(
        "# Who is on the VPN. `return` runs before allow/deny in nginx, so the vpn-only snippet tests this variable too.\ngeo $firstboot_vpn {{\n    default 0;\n    {} 1;\n    127.0.0.1 1;\n    ::1 1;\n}}\n\n",
        s.vpn_subnet.cidr()
    ));
    c.push_str("# Port 80: the ACME path for every name, and nothing else for a name without a site.\nserver {\n    listen 80 default_server;\n");
    c.push_str(&listen6(s.ipv6, "listen [::]:80 default_server;"));
    c.push_str("    server_name _;\n    include snippets/firstboot-acme.conf;\n    location / { return 444; }\n}\n\n");
    c.push_str("# Port 443: a name without a site gets no certificate and no answer.\nserver {\n    listen 443 ssl default_server;\n");
    c.push_str(&listen6(s.ipv6, "listen [::]:443 ssl default_server;"));
    if s.http3 {
        c.push_str("    listen 443 quic reuseport;\n");
        c.push_str(&listen6(s.ipv6, "listen [::]:443 quic reuseport;"));
    }
    c.push_str("    server_name _;\n    ssl_reject_handshake on;\n}\n");
    // WebSocket upgrades for the sites of apps; `Connection` stays empty otherwise so the pool to the app is reused.
    c.push_str("\nmap $http_upgrade $connection_upgrade {\n    default upgrade;\n    '' '';\n}\n");
    // Sites of apps deployed with `firstboot app deploy --domain`.
    c.push_str("\ninclude /etc/nginx/conf.d/firstboot-apps/*.conf;\n");
    c
}

pub fn render_admin(s: &Settings) -> String {
    format!(
        "# Written by FirstBoot (step 12). The admin listener: the VPN address only, never the public one.\n\
server {{\n\
\x20   listen {addr}:80;\n\
\x20   server_name _;\n\
\x20   include snippets/firstboot-vpn-only.conf;\n\
\x20   include snippets/firstboot-security-headers.conf;\n\
\x20   location = /healthz {{ default_type text/plain; return 200 \"firstboot admin listener\\n\"; }}\n\
\x20   location / {{ default_type text/plain; return 503 \"The panel is not installed yet (step 14).\\n\"; }}\n\
}}\n",
        addr = s.vpn_address
    )
}

pub fn render_snippet_acme() -> String {
    format!(
        "# Written by FirstBoot (step 12). Include it in the port 80 server of every name: certificates are issued by HTTP-01.\n\
location ^~ /.well-known/acme-challenge/ {{\n\
\x20   root {WEBROOT};\n\
\x20   default_type text/plain;\n\
\x20   try_files $uri =404;\n\
\x20   access_log off;\n\
}}\n"
    )
}

/// Reusable: put `include snippets/firstboot-vpn-only.conf;` in a server or location and only the VPN answers.
pub fn render_snippet_vpn_only(s: &Settings) -> String {
    format!(
        "# Written by FirstBoot (step 12). Only the VPN subnet and this machine may use what includes this file.\n\
# `return` and `rewrite` run before allow/deny, so the `if` is what protects them (it uses `geo $firstboot_vpn`).\n\
if ($firstboot_vpn = 0) {{ return 403; }}\n\
allow {};\n\
allow 127.0.0.1;\n\
allow ::1;\n\
deny all;\n",
        s.vpn_subnet.cidr()
    )
}

/// `add_header` in a location replaces the ones of the server: include this file again inside such a location.
pub fn render_snippet_headers() -> String {
    "# Written by FirstBoot (step 12).\n\
add_header X-Content-Type-Options \"nosniff\" always;\n\
add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\
add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;\n"
        .to_string()
}

pub fn render_snippet_hsts() -> String {
    "# Written by FirstBoot (step 12). Only for servers that listen with TLS.\n\
add_header Strict-Transport-Security \"max-age=31536000\" always;\n"
        .to_string()
}

pub fn render_dropin(profile: Profile) -> String {
    let (high, max) = match profile {
        Profile::Lite => ("96M", "128M"),
        Profile::Standard => ("150M", "200M"),
        Profile::Full => ("256M", "384M"),
    };
    format!(
        "# Written by FirstBoot (step 12).\n\
[Unit]\n\
After=wg-quick@wg0.service\n\
\n\
[Service]\n\
Restart=on-failure\n\
RestartSec=3\n\
MemoryHigh={high}\n\
MemoryMax={max}\n"
    )
}

pub fn render_sysctl() -> String {
    "# Written by FirstBoot (step 12). nginx binds the VPN address even when WireGuard comes up a moment later.\n\
net.ipv4.ip_nonlocal_bind = 1\n"
        .to_string()
}

pub fn render_placeholder_page() -> String {
    "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>FirstBoot</title></head>\n\
<body style=\"font-family:monospace;background:#0b0f0d;color:#4fe3a1;padding:2rem\">\n\
<p>[ OK ] This server is set up by FirstBoot. Nothing is deployed here yet.</p>\n</body></html>\n"
        .to_string()
}

/// The http-level directives that `firstboot.conf` sets. nginx refuses a second value for most of them, so the
/// distribution's own lines are commented out.
const OWNED_DIRECTIVES: &[&str] = &[
    "server_tokens",
    "ssl_protocols",
    "ssl_ciphers",
    "ssl_prefer_server_ciphers",
    "ssl_session_timeout",
    "ssl_session_cache",
    "ssl_session_tickets",
    "client_header_buffer_size",
    "large_client_header_buffers",
    "client_body_buffer_size",
    "client_header_timeout",
    "client_body_timeout",
    "send_timeout",
    "keepalive_timeout",
    "gzip",
    "gzip_vary",
    "gzip_min_length",
    "gzip_types",
];

/// Adapts the distribution's `nginx.conf`: `worker_processes` (one on `lite`, two otherwise) and the http-level lines
/// that `firstboot.conf` now owns. Returns `None` when the file has no `worker_processes` line (not an nginx.conf).
pub fn adapt_main_conf(conf: &str, profile: Profile) -> Option<String> {
    let workers = if profile == Profile::Lite { 1 } else { 2 };
    let mut found = false;
    let mut stack: Vec<bool> = Vec::new(); // true for the http block
    let mut out: Vec<String> = Vec::new();
    for line in conf.lines() {
        let code = line.split('#').next().unwrap_or("");
        let t = code.trim();
        let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
        let first = t
            .split(|c: char| c.is_whitespace() || c == ';')
            .next()
            .unwrap_or("");
        let mut replaced: Option<String> = None;
        if stack.is_empty() && first == "worker_processes" && t.ends_with(';') {
            found = true;
            replaced = Some(format!("worker_processes {workers};"));
        } else if stack == [true] && OWNED_DIRECTIVES.contains(&first) && t.ends_with(';') {
            replaced = Some(format!(
                "{indent}# FirstBoot (conf.d/firstboot.conf sets this): {}",
                line.trim()
            ));
        }
        for ch in code.chars() {
            match ch {
                '{' => stack.push(first == "http"),
                '}' => {
                    stack.pop();
                }
                _ => {}
            }
        }
        out.push(replaced.unwrap_or_else(|| line.to_string()));
    }
    found.then(|| out.join("\n") + if conf.ends_with('\n') { "\n" } else { "" })
}

/// `nginx version: nginx/1.24.0 (Ubuntu)` gives (1, 24, 0).
pub fn parse_nginx_version(text: &str) -> Option<(u32, u32, u32)> {
    let v = text
        .split("nginx/")
        .nth(1)?
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .next()?;
    let mut p = v.split('.').map(|x| x.parse::<u32>().ok());
    Some((p.next()??, p.next()??, p.next().flatten().unwrap_or(0)))
}

pub enum Body {
    /// Serve a directory.
    Static { root: String },
    /// Forward to an application on this machine, for example `127.0.0.1:3000`. Used by the app generator (plan 12).
    #[allow(dead_code)]
    Proxy { upstream: String },
}

pub struct Site {
    /// The first name is the certificate's name (`/etc/firstboot/certs/<name>/`).
    pub names: Vec<String>,
    pub body: Body,
    pub hsts: bool,
    pub vpn_only: bool,
}

/// A name's two servers: port 80 (the ACME path and a redirect) and port 443 with its certificate.
pub fn render_site(site: &Site, s: &Settings, version: (u32, u32, u32)) -> Result<String> {
    let name = site
        .names
        .first()
        .ok_or_else(|| anyhow!("a site needs at least one name"))?;
    for n in &site.names {
        firstboot_acme::valid_name(n)?;
    }
    let names = site.names.join(" ");
    let (listen_h2, h2_line) = if version >= (1, 25, 1) {
        ("", "    http2 on;\n")
    } else {
        (" http2", "")
    };
    let mut c = format!("# Written by FirstBoot. Site for {names}.\nserver {{\n    listen 80;\n");
    c.push_str(&listen6(s.ipv6, "listen [::]:80;"));
    c.push_str(&format!("    server_name {names};\n    include snippets/firstboot-acme.conf;\n    location / {{ return 301 https://$host$request_uri; }}\n}}\n\n"));
    c.push_str(&format!("server {{\n    listen 443 ssl{listen_h2};\n"));
    c.push_str(&listen6(
        s.ipv6,
        &format!("listen [::]:443 ssl{listen_h2};"),
    ));
    if s.http3 {
        c.push_str("    listen 443 quic;\n");
        c.push_str(&listen6(s.ipv6, "listen [::]:443 quic;"));
        c.push_str("    http3 on;\n    add_header Alt-Svc 'h3=\":443\"; ma=86400' always;\n");
    }
    c.push_str(h2_line);
    c.push_str(&format!(
        "    server_name {names};\n    ssl_certificate {CERTS_DIR}/{name}/fullchain.pem;\n    ssl_certificate_key {CERTS_DIR}/{name}/privkey.pem;\n    include snippets/firstboot-security-headers.conf;\n"
    ));
    if site.hsts {
        c.push_str("    include snippets/firstboot-hsts.conf;\n");
    }
    if site.vpn_only {
        c.push_str("    include snippets/firstboot-vpn-only.conf;\n");
    }
    match &site.body {
        Body::Static { root } => {
            if !root.starts_with('/') || root.contains(['\n', ';', '{', '}', ' ']) {
                bail!("`{root}` is not a safe directory");
            }
            c.push_str(&format!(
                "    root {root};\n    index index.html;\n    location / {{ try_files $uri $uri/ =404; }}\n"
            ));
        }
        Body::Proxy { upstream } => {
            if upstream.is_empty()
                || !upstream
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ".:-_[]".contains(ch))
            {
                bail!("`{upstream}` is not a safe upstream address");
            }
            c.push_str(&format!(
                "    location / {{\n        proxy_pass http://{};\n        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $remote_addr;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection $connection_upgrade;\n    }}\n",
                upstream_id(name)
            ));
        }
    }
    c.push_str("}\n");
    if let Body::Proxy { upstream } = &site.body {
        // A pool of kept-alive connections to the app: without it every request opens a new one (ADR 0002 measured
        // 600 requests/s collapsing at 400 connections). `Connection` stays empty unless the client upgrades.
        c = format!(
            "upstream {} {{\n    server {upstream};\n    keepalive 64;\n}}\n\n{c}",
            upstream_id(name)
        );
    }
    Ok(c)
}

/// The nginx `upstream` name of a site: `fb_up_` and the certificate name with every non-alphanumeric turned into `_`.
fn upstream_id(name: &str) -> String {
    let safe: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("fb_up_{safe}")
}

/// What an app's site needs from the machine, for `firstboot app deploy --domain` and `firstboot domain attach`.
pub struct AppSite<'a> {
    pub names: &'a [String],
    pub upstream: &'a str,
    pub vpn_only: bool,
}

/// The full site (ports 80 and 443, certificate, headers, a kept-alive pool to the app). The certificate must exist.
pub fn app_site_conf(ctx: &Ctx, app: &AppSite<'_>) -> Result<String> {
    let s = settings(ctx)?;
    let version = nginx_version(ctx).unwrap_or((1, 24, 0));
    render_site(
        &Site {
            names: app.names.to_vec(),
            body: Body::Proxy {
                upstream: app.upstream.to_string(),
            },
            hsts: true,
            vpn_only: app.vpn_only,
        },
        &s,
        version,
    )
}

/// A site that only answers the ACME challenge on port 80, written while the certificate is requested
/// (nginx cannot load a site whose certificate does not exist yet).
pub fn acme_only_conf(names: &[String]) -> Result<String> {
    for n in names {
        firstboot_acme::valid_name(n)?;
    }
    Ok(format!(
        "# Written by FirstBoot. Waiting for the certificate of {n}.\nserver {{\n    listen 80;\n    listen [::]:80;\n    server_name {n};\n    include snippets/firstboot-acme.conf;\n    location / {{ return 503; }}\n}}\n",
        n = names.join(" ")
    ))
}

/// The ACME client settings (`acme_directory`, `acme_ca_file` and `email` answers select a test CA such as Pebble).
pub fn acme_config(ctx: &Ctx) -> firstboot_acme::Config {
    super::domain::acme_config(ctx, true)
}

pub fn site_path(name: &str) -> String {
    format!("/etc/nginx/conf.d/firstboot-site-{name}.conf")
}

/// Who listens on port 80 or 443 where nginx would bind (the wildcard address or the VPN address), other than nginx.
pub fn busy_ports(ss: &str, vpn: Ipv4Addr) -> Vec<String> {
    ss.lines()
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            let local = cols
                .iter()
                .find(|c| c.ends_with(":80") || c.ends_with(":443"))?;
            let (ip, _) = local.rsplit_once(':')?;
            let covers = matches!(ip, "*" | "0.0.0.0" | "[::]")
                || ip.parse::<Ipv4Addr>().map(|a| a == vpn).unwrap_or(false);
            let owner = cols.last().copied().unwrap_or("");
            (covers && !owner.contains("\"nginx\""))
                .then(|| format!("{local} {owner}").trim().to_string())
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// Talking to the running nginx (verification)

/// One plain HTTP request over TCP. Returns the status code and the body.
pub fn raw_http(addr: SocketAddr, host: &str, path: &str) -> Result<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(4))
        .with_context(|| format!("connecting to {addr}"))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(
        s,
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).context("reading the answer")?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| anyhow!("no HTTP answer (the connection was closed)"))?;
    Ok((
        status,
        text.split("\r\n\r\n").nth(1).unwrap_or("").to_string(),
    ))
}

// ---------------------------------------------------------------------------------------------------------------------
// The step

pub struct Proxy;

fn ipv6_available(ctx: &Ctx) -> bool {
    ctx.path("/proc/net/if_inet6").exists()
}

pub fn settings(ctx: &Ctx) -> Result<Settings> {
    let reg = wireguard::load_registry(ctx)?;
    let subnet = match &reg {
        Some(r) => Subnet::parse(&r.subnet)?,
        None => Subnet::of(ctx)?,
    };
    let http3 = matches!(extra(ctx, "http3"), Some("on" | "1" | "true" | "yes"));
    Ok(Settings {
        vpn_address: subnet.server(),
        vpn_subnet: subnet,
        ipv6: ipv6_available(ctx),
        http3,
        profile: Profile::of(ctx),
    })
}

pub fn nginx_version(ctx: &Ctx) -> Option<(u32, u32, u32)> {
    // `nginx -v` prints to stderr.
    ctx.query("nginx", &["-v"])
        .ok()
        .and_then(|o| parse_nginx_version(&format!("{}{}", o.stdout, o.stderr)))
}

/// Every file of this step with its content and mode.
fn files(ctx: &Ctx, s: &Settings) -> Result<Vec<(&'static str, String, u32)>> {
    let mut v = vec![
        (MAIN_CONF, render_main(s), 0o644),
        (ADMIN_CONF, render_admin(s), 0o644),
        (SNIPPET_ACME, render_snippet_acme(), 0o644),
        (SNIPPET_VPN_ONLY, render_snippet_vpn_only(s), 0o644),
        (SNIPPET_HEADERS, render_snippet_headers(), 0o644),
        (SNIPPET_HSTS, render_snippet_hsts(), 0o644),
        (DROPIN, render_dropin(s.profile), 0o644),
        (SYSCTL, render_sysctl(), 0o644),
        (PLACEHOLDER_PAGE, render_placeholder_page(), 0o644),
    ];
    if let Some(conf) = ctx.read(NGINX_CONF)? {
        if let Some(new) = adapt_main_conf(&conf, s.profile) {
            v.push((NGINX_CONF, new, 0o644));
        }
    }
    Ok(v)
}

fn default_site_off(ctx: &Ctx) -> Result<bool> {
    Ok(match ctx.read(DEFAULT_SITE)? {
        None => true,
        Some(t) => t.starts_with("# FirstBoot"),
    })
}

const DEFAULT_SITE_TEXT: &str =
    "# FirstBoot: the distribution's default site is replaced by /etc/nginx/conf.d/firstboot.conf\n";

impl Step for Proxy {
    fn id(&self) -> &'static str {
        "12"
    }
    fn title(&self) -> &'static str {
        "Reverse proxy"
    }
    fn risk(&self) -> Risk {
        Risk::Careful
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let Some(version) = nginx_version(ctx) else {
            return Ok(None);
        };
        let s = settings(ctx)?;
        for (path, content, _) in files(ctx, &s)? {
            if ctx.read(path)?.as_deref() != Some(content.as_str()) {
                return Ok(None);
            }
        }
        if !default_site_off(ctx)? {
            return Ok(None);
        }
        if !util::unit_active(ctx, UNIT) {
            return Ok(None);
        }
        let h3 = if s.http3 { "on" } else { "off" };
        Ok(Some(format!(
            "nginx {}.{}.{}, :80 and {}:80, TLS 1.2+, HTTP/3 {h3}",
            version.0, version.1, version.2, s.vpn_address
        )))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let s = settings(ctx)?;
        let ss = ctx
            .query("ss", &["-H", "-ltnp"])
            .ok()
            .map(|o| o.stdout)
            .unwrap_or_default();
        let busy = busy_ports(&ss, s.vpn_address);
        if !busy.is_empty() {
            return Err(StepError::Refused(format!(
                "port 80 or 443 is already used by {}: stop it first (nginx must own them, and Kiri's own routers must be moved: step 11 does that)",
                busy.join(", ")
            )));
        }
        util::apt_install(ctx, &["nginx", "ca-certificates"])?;
        std::fs::create_dir_all(ctx.path("/etc/nginx/conf.d/firstboot-apps"))
            .map_err(anyhow::Error::from)?;
        let version = nginx_version(ctx)
            .ok_or_else(|| anyhow!("nginx is installed but `nginx -v` gives no version"))?;
        if s.http3 {
            let build = ctx
                .query("nginx", &["-V"])
                .map(|o| format!("{}{}", o.stdout, o.stderr))
                .unwrap_or_default();
            if version < (1, 25, 0) || !build.contains("http_v3_module") {
                return Err(StepError::Refused(format!(
                    "HTTP/3 needs nginx 1.25 or later built with the QUIC module; this is {}.{}.{}. Leave `http3` off, or use nginx.org's mainline package.",
                    version.0, version.1, version.2
                )));
            }
        }

        util::create_dir_mode(&ctx.path(WEBROOT), 0o755)?;
        util::create_dir_mode(&ctx.path(PLACEHOLDER_ROOT), 0o755)?;
        util::create_dir_mode(&ctx.path(CERTS_DIR), 0o755)?;
        let mut unit_changed = false;
        let mut sysctl_changed = false;
        for (path, content, mode) in files(ctx, &s)? {
            let changed = ctx.write_file(path, &content, mode)?;
            unit_changed |= changed && path == DROPIN;
            sysctl_changed |= changed && path == SYSCTL;
        }
        if !default_site_off(ctx)? {
            ctx.write_file(DEFAULT_SITE, DEFAULT_SITE_TEXT, 0o644)?;
        }
        if sysctl_changed
            || ctx
                .read("/proc/sys/net/ipv4/ip_nonlocal_bind")?
                .map(|v| v.trim() != "1")
                .unwrap_or(true)
        {
            // A setting of this machine's own network namespace, also inside the sandbox container.
            ctx.run_ok("sysctl", &["-q", "-w", "net.ipv4.ip_nonlocal_bind=1"])?;
        }
        if unit_changed {
            util::daemon_reload(ctx)?;
        }

        // nginx checks its own configuration before it is loaded.
        let t = ctx.query("nginx", &["-t"])?;
        if !t.ok() {
            return Err(StepError::Failed(anyhow!(
                "`nginx -t` rejects the generated configuration: {}",
                t.stderr.trim()
            )));
        }
        if util::unit_active(ctx, UNIT) {
            ctx.run_ok("systemctl", &["reload", UNIT])?;
        } else {
            util::enable_now(ctx, UNIT, false)?;
        }
        // Web ports are public: visitors and the ACME challenge (port 80) come from the internet.
        crate::base::firewall::open_ports(ctx, "web", &[80, 443], &[])?;
        if s.http3 {
            crate::base::firewall::open_ports(ctx, "http3", &[], &[443])?;
        }
        Ok(format!(
            "nginx {}.{}.{} on :80 and {}:80, TLS 1.2+, HTTP/3 {}",
            version.0,
            version.1,
            version.2,
            s.vpn_address,
            if s.http3 { "on" } else { "off" }
        ))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let s = settings(ctx)?;
        let local: SocketAddr = "127.0.0.1:80".parse().map_err(|e| anyhow!("{e}"))?;
        if !util::wait_until(15, || {
            TcpStream::connect_timeout(&local, Duration::from_secs(1)).is_ok()
        }) {
            return Err(StepError::Failed(anyhow!(
                "nginx does not listen on port 80"
            )));
        }
        // 1. The ACME path serves what is in the webroot, for any name.
        let probe = "firstboot-selftest";
        let dir = ctx.path(&format!("{WEBROOT}/.well-known/acme-challenge"));
        std::fs::create_dir_all(&dir).map_err(anyhow::Error::from)?;
        util::set_mode(&dir, 0o755)?;
        std::fs::write(dir.join(probe), "ok\n").map_err(anyhow::Error::from)?;
        let got = raw_http(
            local,
            "anything.example",
            &format!("/.well-known/acme-challenge/{probe}"),
        );
        let _ = std::fs::remove_file(dir.join(probe));
        match got {
            Ok((200, body)) if body.trim() == "ok" => {}
            other => {
                return Err(StepError::Failed(anyhow!(
                    "the ACME path does not serve the webroot: {other:?}"
                )))
            }
        }
        // 2. Anything else on port 80, for a name without a site, is closed without an answer.
        if let Ok((code, _)) = raw_http(local, "anything.example", "/") {
            return Err(StepError::Failed(anyhow!(
                "port 80 answered {code} for an unknown name; it must close the connection"
            )));
        }
        // 3. A name without a site gets no certificate.
        let tls = ctx.query(
            "curl",
            &[
                "-sk",
                "--noproxy",
                "*",
                "--max-time",
                "5",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--resolve",
                "unknown.example:443:127.0.0.1",
                "https://unknown.example/",
            ],
        )?;
        if tls.ok() {
            return Err(StepError::Failed(anyhow!(
                "port 443 completed a TLS handshake for an unknown name"
            )));
        }
        // 4. The admin listener answers on the VPN address (once wg0 holds it) and is not reachable by the public one.
        let on_vpn = ctx
            .query("ip", &["-4", "-o", "addr", "show"])
            .map(|o| o.stdout.contains(&format!("{}/", s.vpn_address)))
            .unwrap_or(false);
        if on_vpn {
            let admin = SocketAddr::new(s.vpn_address.into(), 80);
            match raw_http(admin, &s.vpn_address.to_string(), "/healthz") {
                Ok((200, _)) => {}
                other => {
                    return Err(StepError::Failed(anyhow!(
                        "the admin listener on {} does not answer: {other:?}",
                        s.vpn_address
                    )))
                }
            }
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let paths: Vec<&str> = vec![
            MAIN_CONF,
            ADMIN_CONF,
            SNIPPET_ACME,
            SNIPPET_VPN_ONLY,
            SNIPPET_HEADERS,
            SNIPPET_HSTS,
            DROPIN,
            SYSCTL,
            PLACEHOLDER_PAGE,
            NGINX_CONF,
            DEFAULT_SITE,
        ];
        for p in paths {
            ctx.restore_file(p)?;
        }
        util::daemon_reload(ctx)?;
        if util::unit_active(ctx, UNIT) {
            // Back to the distribution's configuration; if even that does not load, nginx is stopped rather than left half done.
            let t = ctx.query("nginx", &["-t"])?;
            if t.ok() {
                let _ = ctx.run("systemctl", &["reload", UNIT]);
            } else {
                let _ = ctx.run("systemctl", &["stop", UNIT]);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s() -> Settings {
        Settings {
            vpn_address: Ipv4Addr::new(10, 44, 0, 1),
            vpn_subnet: Subnet::DEFAULT,
            ipv6: true,
            http3: false,
            profile: Profile::Standard,
        }
    }

    #[test]
    fn main_conf_is_tls12_up_with_no_stapling_and_no_http3_by_default() {
        let c = render_main(&s());
        assert!(
            c.contains("ssl_protocols TLSv1.2 TLSv1.3;")
                && c.contains("ssl_session_tickets off;")
                && c.contains("server_tokens off;")
        );
        assert!(
            !c.contains("ssl_stapling on") && !c.contains("TLSv1 ") && !c.contains("TLSv1.1"),
            "no OCSP stapling, no old TLS"
        );
        assert!(
            !c.contains("quic") && !c.contains("Alt-Svc"),
            "HTTP/3 is off by default"
        );
        assert!(c.contains("ssl_reject_handshake on;") && c.contains("location / { return 444; }"));
        assert!(!c.contains("RC4") && !c.contains("CBC") && !c.contains("3DES"));
        let h3 = render_main(&Settings { http3: true, ..s() });
        assert!(h3.contains("listen 443 quic reuseport;"));
    }

    #[test]
    fn ipv6_listeners_only_when_the_machine_has_ipv6() {
        assert!(render_main(&s()).contains("listen [::]:80 default_server;"));
        assert!(!render_main(&Settings { ipv6: false, ..s() }).contains("[::]"));
    }

    #[test]
    fn admin_listener_is_bound_to_the_vpn_address_and_restricted() {
        let a = render_admin(&s());
        assert!(
            a.contains("listen 10.44.0.1:80;")
                && a.contains("include snippets/firstboot-vpn-only.conf;")
        );
        assert!(!a.contains("listen 80") && !a.contains("0.0.0.0"));
        let v = render_snippet_vpn_only(&s());
        assert!(v.contains("allow 10.44.0.0/24;") && v.trim_end().ends_with("deny all;"));
        assert!(
            v.contains("if ($firstboot_vpn = 0) { return 403; }"),
            "return would otherwise bypass allow/deny"
        );
        assert!(
            render_main(&s()).contains("geo $firstboot_vpn {\n    default 0;\n    10.44.0.0/24 1;")
        );
    }

    #[test]
    fn acme_snippet_serves_only_the_challenge_path_from_the_webroot() {
        let a = render_snippet_acme();
        assert!(
            a.contains("location ^~ /.well-known/acme-challenge/")
                && a.contains("root /var/www/firstboot-acme;")
        );
    }

    const UBUNTU_CONF: &str = "user www-data;\nworker_processes auto;\npid /run/nginx.pid;\nevents {\n\tworker_connections 768;\n}\nhttp {\n\tsendfile on;\n\t# server_tokens off;\n\tssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # Dropping SSLv3\n\tssl_prefer_server_ciphers on;\n\tgzip on;\n\t# gzip_vary on;\n\tinclude /etc/nginx/conf.d/*.conf;\n\tserver {\n\t\tgzip off;\n\t\tssl_protocols TLSv1.3;\n\t}\n}\n";

    #[test]
    fn the_distributions_main_conf_is_adapted_without_touching_other_blocks() {
        let out = adapt_main_conf(UBUNTU_CONF, Profile::Lite).unwrap();
        assert!(out.contains("worker_processes 1;") && !out.contains("worker_processes auto"));
        assert!(
            out.contains(
                "# FirstBoot (conf.d/firstboot.conf sets this): ssl_protocols TLSv1 TLSv1.1"
            ),
            "{out}"
        );
        assert!(out.contains(
            "# FirstBoot (conf.d/firstboot.conf sets this): ssl_prefer_server_ciphers on;"
        ));
        assert!(out.contains("# FirstBoot (conf.d/firstboot.conf sets this): gzip on;"));
        assert!(
            out.contains("\t\tgzip off;") && out.contains("\t\tssl_protocols TLSv1.3;"),
            "a server block keeps its own settings"
        );
        assert!(out.contains("\tsendfile on;") && out.contains("worker_connections 768;"));
        assert!(
            adapt_main_conf(&out, Profile::Lite).unwrap() == out,
            "idempotent"
        );
        assert!(adapt_main_conf(UBUNTU_CONF, Profile::Full)
            .unwrap()
            .contains("worker_processes 2;"));
        assert!(adapt_main_conf("events {}\n", Profile::Lite).is_none());
    }

    #[test]
    fn versions_are_parsed() {
        assert_eq!(
            parse_nginx_version("nginx version: nginx/1.24.0 (Ubuntu)"),
            Some((1, 24, 0))
        );
        assert_eq!(
            parse_nginx_version("nginx version: nginx/1.27.3"),
            Some((1, 27, 3))
        );
        assert_eq!(parse_nginx_version("nonsense"), None);
    }

    #[test]
    fn a_site_has_acme_on_80_and_its_certificate_on_443() {
        let site = Site {
            names: vec!["example.com".into(), "www.example.com".into()],
            body: Body::Static {
                root: "/var/www/firstboot".into(),
            },
            hsts: true,
            vpn_only: false,
        };
        let c = render_site(&site, &s(), (1, 24, 0)).unwrap();
        assert!(
            c.contains("listen 443 ssl http2;") && !c.contains("http2 on;"),
            "old nginx: http2 on the listen line"
        );
        assert!(c.contains("server_name example.com www.example.com;"));
        assert!(
            c.contains("ssl_certificate /etc/firstboot/certs/example.com/fullchain.pem;")
                && c.contains("ssl_certificate_key /etc/firstboot/certs/example.com/privkey.pem;")
        );
        assert!(
            c.contains("include snippets/firstboot-acme.conf;")
                && c.contains("return 301 https://$host$request_uri;")
        );
        assert!(c.contains("firstboot-hsts.conf") && c.contains("firstboot-security-headers.conf"));
        let new = render_site(&site, &s(), (1, 27, 0)).unwrap();
        assert!(new.contains("http2 on;") && new.contains("listen 443 ssl;"));
    }

    #[test]
    fn a_vpn_only_site_includes_the_snippet_and_keeps_acme_public() {
        let site = Site {
            names: vec!["panel.example.com".into()],
            body: Body::Proxy {
                upstream: "127.0.0.1:8443".into(),
            },
            hsts: false,
            vpn_only: true,
        };
        let c = render_site(&site, &s(), (1, 24, 0)).unwrap();
        let https = c.split("listen 443").nth(1).unwrap();
        assert!(https.contains("include snippets/firstboot-vpn-only.conf;"));
        assert!(
            c.split("listen 443")
                .next()
                .unwrap()
                .contains("firstboot-acme.conf"),
            "the challenge stays reachable from the internet"
        );
        assert!(
            c.contains("server 127.0.0.1:8443;") && c.contains("keepalive 64;"),
            "a pool of kept-alive connections"
        );
        assert!(
            c.contains("proxy_pass http://fb_up_panel_example_com;")
                && c.contains("$connection_upgrade")
        );
    }

    #[test]
    fn unsafe_input_never_reaches_the_configuration() {
        let mk = |names: Vec<&str>, body| Site {
            names: names.into_iter().map(String::from).collect(),
            body,
            hsts: false,
            vpn_only: false,
        };
        let ok = || Body::Static {
            root: "/var/www/x".into(),
        };
        assert!(render_site(&mk(vec!["a.example; return 200"], ok()), &s(), (1, 24, 0)).is_err());
        assert!(render_site(&mk(vec!["*.example.com"], ok()), &s(), (1, 24, 0)).is_err());
        assert!(render_site(&mk(vec![], ok()), &s(), (1, 24, 0)).is_err());
        assert!(render_site(
            &mk(
                vec!["a.example.com"],
                Body::Static {
                    root: "/x; deny all".into()
                }
            ),
            &s(),
            (1, 24, 0)
        )
        .is_err());
        assert!(render_site(
            &mk(
                vec!["a.example.com"],
                Body::Proxy {
                    upstream: "x; include /etc/passwd".into()
                }
            ),
            &s(),
            (1, 24, 0)
        )
        .is_err());
    }

    #[test]
    fn a_foreign_listener_on_80_is_found() {
        let ss = "LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"apache2\",pid=3,fd=4))\n\
                  LISTEN 0 511 127.0.0.1:18080 0.0.0.0:* users:((\"kiri\",pid=3,fd=4))\n\
                  LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=3,fd=4))\n\
                  LISTEN 0 511 127.0.0.1:80 0.0.0.0:* users:((\"kiri\",pid=9,fd=4))\n";
        let b = busy_ports(ss, Ipv4Addr::new(10, 44, 0, 1));
        assert_eq!(b.len(), 1, "{b:?}");
        assert!(b[0].contains("apache2"));
    }

    #[test]
    fn dropin_limits_memory_by_profile() {
        assert!(
            render_dropin(Profile::Lite).contains("MemoryMax=128M")
                && render_dropin(Profile::Standard).contains("MemoryMax=200M")
        );
        assert!(render_dropin(Profile::Lite).contains("After=wg-quick@wg0.service"));
    }

    #[test]
    fn check_is_false_on_an_empty_machine() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        assert!(Proxy.check(&mut ctx).unwrap().is_none());
    }
}
