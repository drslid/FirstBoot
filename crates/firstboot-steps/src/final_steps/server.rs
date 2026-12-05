//! Step 14: the panel, the MCP server and what connects them to the VPN.
//!
//! * `firstboot-server` (the private panel) and `firstboot-mcp` run as two system users, each in a hardened systemd
//!   unit, each on a Unix socket (`/run/firstboot-panel/panel.sock`, `/run/firstboot-mcp/mcp.sock`). Neither listens on TCP.
//! * nginx reaches the sockets (`www-data` joins both groups). The panel answers on the VPN address only: a vhost in
//!   `/etc/nginx/conf.d/firstboot-panel.conf` that includes the `vpn-only` snippet of step 12. With a verified domain
//!   there is also an HTTPS vhost for `panel.<domain>` on the VPN address; without one, plain HTTP, which WireGuard
//!   already encrypts. The local MCP endpoint is on the same listener (`/mcp`, `/authorize`, ...).
//! * With a verified domain the public MCP endpoint `mcp.<domain>` is configured too (its own vhost, TLS 1.3 only, the
//!   vendors' address list refreshed daily). It starts switched OFF (the registry of `firstboot mcp` says `disabled`)
//!   until the owner runs `firstboot mcp enable`, unless the answer `mcp_remote` is `on`.
//! * Neither runs a privileged command itself. `firstboot-helper.service` (root, `/run/firstboot/helper.sock`, a closed
//!   list of commands per client, one audit line per request) is installed first; the two units start after it and call
//!   `firstboot-helper-run` instead of `firstboot`. The two users join the group `firstboot-helper`, which owns the
//!   socket. The units `Want` the helper rather than `Require` it: with the helper down the panel and the MCP server
//!   still read (the client runs the read-only commands itself) and answer "helper unavailable" to a change.
//! * The panel prints no setup token: the step creates it, writes it root-only and prints it once. The step ends in
//!   `Waiting` (exit code 3) until the panel's users file has an owner.
//!
//! Answers (in `extra`): `owner_wait_seconds`, `mcp_remote` (`on`), `mcp_public` (`off` to skip the public vhost),
//! `mcp_allow_any` (`true`: no vendor address list), `acme_directory`, `acme_ca_file`, `email`.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use firstboot_acme as acme;
use firstboot_core::{Ctx, Risk, Step, StepError, Tag};
use serde_json::{json, Value};

use super::allowlist;
use super::util::{self, extra, extra_true, Profile, BIN_DIR};

pub const PANEL_BIN: &str = "/usr/local/bin/firstboot-server";
pub const MCP_BIN: &str = "/usr/local/bin/firstboot-mcp";
pub const HELPER_BIN: &str = "/usr/local/bin/firstboot-helper";
/// A link to the helper that the panel and the MCP server call as they would call `firstboot`.
pub const HELPER_RUN: &str = "/usr/local/bin/firstboot-helper-run";
pub const HELPER_GROUP: &str = "firstboot-helper";
pub const HELPER_SOCK: &str = "/run/firstboot/helper.sock";
const HELPER_UNIT: &str = "firstboot-helper.service";
const HELPER_UNIT_FILE: &str = "/etc/systemd/system/firstboot-helper.service";
const PANEL_USER: &str = "firstboot-panel";
const MCP_USER: &str = "firstboot-mcp";
const PANEL_UNIT: &str = "firstboot-panel.service";
const MCP_UNIT: &str = "firstboot-mcp.service";
const PANEL_UNIT_FILE: &str = "/etc/systemd/system/firstboot-panel.service";
const MCP_UNIT_FILE: &str = "/etc/systemd/system/firstboot-mcp.service";
const SYNC_SERVICE_FILE: &str = "/etc/systemd/system/firstboot-users-sync.service";
const SYNC_PATH_FILE: &str = "/etc/systemd/system/firstboot-users-sync.path";
const SYNC_PATH_UNIT: &str = "firstboot-users-sync.path";
const ALLOW_SERVICE_FILE: &str = "/etc/systemd/system/firstboot-mcp-allowlist.service";
const ALLOW_TIMER_FILE: &str = "/etc/systemd/system/firstboot-mcp-allowlist.timer";
const ALLOW_TIMER: &str = "firstboot-mcp-allowlist.timer";
pub const PANEL_VHOST: &str = "/etc/nginx/conf.d/firstboot-panel.conf";
pub const MCP_VHOST: &str = "/etc/nginx/conf.d/firstboot-mcp.conf";
pub const PANEL_DATA: &str = "/var/lib/firstboot-panel";
pub const MCP_DATA: &str = "/var/lib/firstboot-mcp";
pub const PANEL_SOCK: &str = "/run/firstboot-panel/panel.sock";
pub const MCP_SOCK: &str = "/run/firstboot-mcp/mcp.sock";
/// The panel's own copy (readable by the panel user) and the root-only copy that the step keeps.
const PANEL_TOKEN: &str = "/var/lib/firstboot-panel/setup-token";
pub const ROOT_TOKEN: &str = "/var/lib/firstboot/panel-setup-token";
pub const PANEL_STATE: &str = "/var/lib/firstboot-panel/state.json";
const PANEL_CONF_DIR: &str = "/etc/firstboot/panel";
pub const MCP_CONF_DIR: &str = "/etc/firstboot/mcp/run";
const USERS_JSON: &str = "/etc/firstboot/panel/users.json";
pub const MCP_REGISTRY: &str = "/etc/firstboot/mcp/clients.json";
const MCP_RUN_REGISTRY: &str = "/etc/firstboot/mcp/run/clients.json";
const TLS_FAILED: &str = "/var/lib/firstboot/server-tls-failed.json";
const CERTS_DIR: &str = "/etc/firstboot/certs";
const WEBROOT: &str = "/var/www/firstboot-acme";
const NGINX_UNIT: &str = "nginx.service";

// ---------------------------------------------------------------------------------------------------------------------
// Settings (pure)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub vpn: Ipv4Addr,
    pub profile: Profile,
    /// The name shown in the authenticator app.
    pub host: String,
    pub ipv6: bool,
    pub nginx: (u32, u32, u32),
    /// `panel.<domain>`, when its certificate exists: the panel is then also served over HTTPS on the VPN address.
    pub panel_tls: Option<String>,
    /// `mcp.<domain>`, when its certificate exists: the public endpoint.
    pub mcp_public: Option<String>,
    pub allow_any: bool,
}

impl Settings {
    /// The origin the MCP server advertises: the public name, or the VPN address when there is no public endpoint.
    pub fn mcp_url(&self) -> String {
        match &self.mcp_public {
            Some(name) => format!("https://{name}"),
            None => format!("http://{}", self.vpn),
        }
    }

    /// Names the MCP server accepts in the `Host` header besides its public one: the local VPN mode.
    pub fn mcp_extra_hosts(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        if self.mcp_public.is_some() {
            hosts.push(self.vpn.to_string());
        }
        if let Some(p) = &self.panel_tls {
            hosts.push(p.clone());
        }
        hosts
    }
}

/// A host name that is safe on a command line and in a unit file.
fn safe_host(h: &str) -> String {
    if safe_name(h) && h.len() <= 63 {
        h.to_string()
    } else {
        "firstboot".into()
    }
}

fn safe_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

// ---------------------------------------------------------------------------------------------------------------------
// systemd units (pure)

fn hardening(families: &str) -> String {
    format!(
        "NoNewPrivileges=yes\n\
ProtectSystem=strict\n\
ProtectHome=yes\n\
PrivateTmp=yes\n\
PrivateDevices=yes\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
ProtectKernelLogs=yes\n\
ProtectControlGroups=yes\n\
ProtectClock=yes\n\
ProtectHostname=yes\n\
ProtectProc=invisible\n\
ProcSubset=pid\n\
RestrictAddressFamilies={families}\n\
RestrictNamespaces=yes\n\
RestrictRealtime=yes\n\
RestrictSUIDSGID=yes\n\
LockPersonality=yes\n\
MemoryDenyWriteExecute=yes\n\
SystemCallArchitectures=native\n\
SystemCallFilter=@system-service\n\
SystemCallFilter=~@privileged @resources\n\
CapabilityBoundingSet=\n\
AmbientCapabilities=\n"
    )
}

/// The root helper. It runs `firstboot` as root, so it cannot be sandboxed as hard as the two services; what it can do
/// without is off. `Type=simple`: it needs no readiness signal, the socket is made within a moment of the start.
pub fn render_helper_unit() -> String {
    format!(
        "# Written by FirstBoot (step 14). The root helper: a Unix socket for the panel and the MCP server, a closed list of commands.\n\
[Unit]\n\
Description=FirstBoot root helper\n\
After=local-fs.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={HELPER_BIN} serve\n\
Restart=on-failure\n\
RestartSec=2\n\
RuntimeDirectory=firstboot\n\
RuntimeDirectoryMode=0750\n\
NoNewPrivileges=yes\n\
ProtectHome=read-only\n\
PrivateTmp=yes\n\
ProtectClock=yes\n\
ProtectKernelLogs=yes\n\
ProtectHostname=yes\n\
RestrictRealtime=yes\n\
RestrictSUIDSGID=yes\n\
LockPersonality=yes\n\
SystemCallArchitectures=native\n\
TasksMax=256\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

pub fn render_panel_unit(s: &Settings) -> String {
    let mem = s.profile.pick("64M", "96M", "128M");
    let mut hosts = format!(" --allowed-host {}", s.vpn);
    if let Some(name) = &s.panel_tls {
        if safe_name(name) {
            hosts.push_str(&format!(" --allowed-host {name}"));
        }
    }
    format!(
        "# Written by FirstBoot (step 14). The private panel: a Unix socket behind nginx on the VPN address, never TCP.\n\
[Unit]\n\
Description=FirstBoot panel (private)\n\
After=network.target {HELPER_UNIT}\n\
Wants={HELPER_UNIT}\n\
\n\
[Service]\n\
Type=simple\n\
User={PANEL_USER}\n\
Group={PANEL_USER}\n\
ExecStart={PANEL_BIN} --socket {PANEL_SOCK} --data-dir {PANEL_DATA} --firstboot-bin {HELPER_RUN} --host {host}{hosts}\n\
Restart=on-failure\n\
RestartSec=3\n\
StateDirectory=firstboot-panel\n\
StateDirectoryMode=0700\n\
RuntimeDirectory=firstboot-panel\n\
RuntimeDirectoryMode=0755\n\
UMask=0077\n\
MemoryMax={mem}\n\
TasksMax=128\n\
LimitNOFILE=1024\n\
{hard}\n\
[Install]\n\
WantedBy=multi-user.target\n",
        host = safe_host(&s.host),
        hard = hardening("AF_UNIX AF_NETLINK"),
    )
}

pub fn render_mcp_unit(s: &Settings) -> String {
    let mem = s.profile.pick("48M", "64M", "96M");
    let mut exec = format!(
        "{MCP_BIN} --public-url {url} --config-dir {MCP_CONF_DIR} --state-dir {MCP_DATA} --users-file {USERS_JSON} serve --socket {MCP_SOCK} --firstboot-bin {HELPER_RUN}",
        url = s.mcp_url()
    );
    for h in s.mcp_extra_hosts() {
        exec.push_str(&format!(" --extra-host {h}"));
    }
    if s.mcp_public.is_some() {
        exec.push_str(" --anomaly-threshold 60");
    }
    format!(
        "# Written by FirstBoot (step 14). The MCP server: a Unix socket behind nginx, its own user, no capabilities.\n\
[Unit]\n\
Description=FirstBoot MCP server\n\
After=network.target {HELPER_UNIT}\n\
Wants={HELPER_UNIT}\n\
\n\
[Service]\n\
Type=simple\n\
User={MCP_USER}\n\
Group={MCP_USER}\n\
ExecStart={exec}\n\
Restart=on-failure\n\
RestartSec=3\n\
StateDirectory=firstboot-mcp\n\
StateDirectoryMode=0700\n\
RuntimeDirectory=firstboot-mcp\n\
RuntimeDirectoryMode=0755\n\
ReadWritePaths={MCP_CONF_DIR}\n\
UMask=0077\n\
MemoryMax={mem}\n\
TasksMax=64\n\
LimitNOFILE=1024\n\
{hard}\n\
[Install]\n\
WantedBy=multi-user.target\n",
        // the metadata fetch of client documents and the address-list refresh need the network
        hard = hardening("AF_UNIX AF_INET AF_INET6"),
    )
}

/// The panel writes `state.json` (users, sessions); `firstboot mcp sync-users` turns its users into the file the MCP
/// server reads. A path unit runs it whenever the panel's file changes.
pub fn render_sync_service() -> String {
    format!(
        "# Written by FirstBoot (step 14). Gives the MCP server the panel's users (the two files have different formats).\n\
[Unit]\n\
Description=FirstBoot: copy the panel users for the MCP server\n\
\n\
[Service]\n\
Type=oneshot\n\
ExecStart={BIN_DIR}/firstboot --plain mcp sync-users\n"
    )
}

pub fn render_sync_path() -> String {
    format!(
        "# Written by FirstBoot (step 14).\n\
[Unit]\n\
Description=FirstBoot: watch the panel users\n\
\n\
[Path]\n\
PathChanged={PANEL_STATE}\n\
Unit=firstboot-users-sync.service\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

pub fn render_allow_service() -> String {
    format!(
        "# Written by FirstBoot (step 14). Refreshes the list of addresses allowed to reach the public MCP endpoint.\n\
# The MCP user only writes a candidate in its own folder; root checks it line by line and writes the file nginx includes.\n\
[Unit]\n\
Description=FirstBoot: refresh the MCP vendor address list\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=oneshot\n\
User={MCP_USER}\n\
Group={MCP_USER}\n\
ExecStart={MCP_BIN} --config-dir {MCP_CONF_DIR} --state-dir {MCP_DATA} allowlist --fetch --nginx --out {candidate}\n\
ExecStartPost=+{BIN_DIR}/firstboot --plain mcp install-allowlist\n\
ExecStartPost=+/bin/systemctl reload {NGINX_UNIT}\n\
ReadWritePaths={MCP_DATA}\n\
MemoryMax=64M\n\
{hard}",
        candidate = allowlist::CANDIDATE,
        hard = hardening("AF_UNIX AF_INET AF_INET6"),
    )
}

pub fn render_allow_timer() -> String {
    "# Written by FirstBoot (step 14). Once a day, at a random time.\n\
[Unit]\n\
Description=FirstBoot: refresh the MCP vendor address list daily\n\
\n\
[Timer]\n\
OnCalendar=daily\n\
RandomizedDelaySec=1h\n\
Persistent=true\n\
\n\
[Install]\n\
WantedBy=timers.target\n"
        .to_string()
}

// ---------------------------------------------------------------------------------------------------------------------
// nginx (pure)

fn listen_flags(version: (u32, u32, u32)) -> (&'static str, &'static str) {
    if version >= (1, 25, 1) {
        ("", "    http2 on;\n")
    } else {
        (" http2", "")
    }
}

fn mcp_proxy(indent: &str) -> String {
    let lines = [
        "proxy_pass http://unix:/run/firstboot-mcp/mcp.sock;",
        "proxy_http_version 1.1;",
        "proxy_set_header Host $host;",
        "proxy_set_header X-Forwarded-Host $host;",
        "proxy_set_header X-Real-IP $remote_addr;",
        "proxy_buffering off;",
        "proxy_read_timeout 70s;",
    ];
    lines.iter().map(|l| format!("{indent}{l}\n")).collect()
}

/// The locations of the MCP server, for the VPN listener of the panel and for the public vhost.
fn mcp_locations(indent: &str, limit: bool) -> String {
    let inner = format!("{indent}    ");
    let limit_line = if limit {
        format!("{inner}limit_req zone=fb_mcp burst=20 nodelay;\n")
    } else {
        String::new()
    };
    let mut c =
        format!("{indent}location ~ ^/(mcp|authorize|token|register|revoke)$ {{\n{limit_line}");
    c.push_str(&mcp_proxy(&inner));
    c.push_str(&format!("{indent}}}\n"));
    c.push_str(&format!(
        "{indent}location ~ ^/\\.well-known/oauth-(protected-resource(/mcp)?|authorization-server)$ {{\n"
    ));
    c.push_str(&mcp_proxy(&inner));
    c.push_str(&format!("{indent}}}\n"));
    c
}

fn panel_location() -> String {
    "    location / {\n\
\x20       proxy_pass http://unix:/run/firstboot-panel/panel.sock;\n\
\x20       proxy_http_version 1.1;\n\
\x20       proxy_set_header Host $host;\n\
\x20       proxy_set_header X-Forwarded-Host $host;\n\
\x20       proxy_set_header X-Real-IP $remote_addr;\n\
\x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
\x20       proxy_buffering off;\n\
\x20       proxy_read_timeout 1h;\n\
\x20   }\n"
        .to_string()
}

/// The panel on the VPN address: plain HTTP always (WireGuard encrypts it) and, with a certificate, HTTPS too.
/// The panel answers only to the VPN address and its own name. Any other `Host` (a DNS-rebinding page, a stray name)
/// lands in a catch-all `default_server` that closes the connection (444), so the panel never sees it; the placeholder
/// of step 12 (`server_name _`) is not reachable on that address either.
pub fn render_panel_vhost(s: &Settings) -> String {
    let mut c = String::from(
        "# Written by FirstBoot (step 14). The panel and the local MCP endpoint: the VPN address only, never the public one.\n",
    );
    let names = match &s.panel_tls {
        Some(name) => format!("{} {name}", s.vpn),
        None => s.vpn.to_string(),
    };
    c.push_str(&format!(
        "# Any other Host name: no answer.\nserver {{\n    listen {vpn}:80 default_server;\n    server_name firstboot-reject.invalid;\n    return 444;\n}}\n\n",
        vpn = s.vpn
    ));
    c.push_str(&format!(
        "server {{\n    listen {vpn}:80;\n    server_name {names};\n    include snippets/firstboot-vpn-only.conf;\n    client_max_body_size 2m;\n",
        vpn = s.vpn
    ));
    c.push_str(&mcp_locations("    ", false));
    c.push_str(&panel_location());
    c.push_str("}\n");
    if let Some(name) = &s.panel_tls {
        let (h2_listen, h2_line) = listen_flags(s.nginx);
        // The first server of the address is the default for any name that matches none, so the name is checked here too.
        c.push_str(&format!(
            "\nserver {{\n    listen {vpn}:443 ssl{h2_listen};\n{h2_line}    server_name {name};\n    if ($host != {name}) {{ return 444; }}\n    ssl_certificate {CERTS_DIR}/{name}/fullchain.pem;\n    ssl_certificate_key {CERTS_DIR}/{name}/privkey.pem;\n    include snippets/firstboot-vpn-only.conf;\n    include snippets/firstboot-hsts.conf;\n    client_max_body_size 2m;\n",
            vpn = s.vpn
        ));
        c.push_str(&mcp_locations("    ", false));
        c.push_str(&panel_location());
        c.push_str("}\n");
    }
    c
}

/// The public MCP vhost: only the MCP and OAuth routes exist, everything else answers 404 with no detail.
pub fn render_mcp_vhost(s: &Settings) -> Option<String> {
    let name = s.mcp_public.as_ref()?;
    let (h2_listen, h2_line) = listen_flags(s.nginx);
    let mut c = format!(
        "# Written by FirstBoot (step 14). The public MCP endpoint of {name}: its own server block, TLS 1.3 only.\n\
limit_req_zone $binary_remote_addr zone=fb_mcp:2m rate=30r/m;\n\n\
server {{\n    listen 443 ssl{h2_listen};\n"
    );
    if s.ipv6 {
        c.push_str(&format!("    listen [::]:443 ssl{h2_listen};\n"));
    }
    c.push_str(&format!(
        "{h2_line}    server_name {name};\n    ssl_certificate {CERTS_DIR}/{name}/fullchain.pem;\n    ssl_certificate_key {CERTS_DIR}/{name}/privkey.pem;\n    ssl_protocols TLSv1.3;\n    # nginx takes the protocol list of the default server of the port during the handshake, so the request is refused too\n    if ($ssl_protocol != TLSv1.3) {{ return 426; }}\n    include snippets/firstboot-hsts.conf;\n    client_max_body_size 64k;\n    client_body_timeout 10s;\n"
    ));
    if !s.allow_any {
        // The list is not for /authorize: the owner approves in the VPN panel, and a person's browser comes from anywhere.
        // nginx includes the list that root wrote after checking it, never a file the MCP user can write.
        c.push_str(&format!(
            "    location = /mcp {{\n        include {};\n",
            allowlist::ROOT_LIST
        ));
        c.push_str(&mcp_proxy("        "));
        c.push_str("        limit_req zone=fb_mcp burst=20 nodelay;\n    }\n");
        let rest = mcp_locations("    ", true);
        // /mcp is handled above: drop it from the regex so nginx does not need to choose
        c.push_str(&rest.replacen(
            "^/(mcp|authorize|token|register|revoke)$",
            "^/(authorize|token|register|revoke)$",
            1,
        ));
    } else {
        c.push_str(&mcp_locations("    ", true));
    }
    c.push_str("    location / { return 404; }\n}\n");
    Some(c)
}

// ---------------------------------------------------------------------------------------------------------------------
// The setup token and the owner (pure)

/// The name of the first owner in the panel's `state.json`, if there is one.
pub fn owner_in(state_json: &str) -> Option<String> {
    let v: Value = serde_json::from_str(state_json).ok()?;
    v.get("users")?
        .as_array()?
        .iter()
        .find(|u| u.get("role").and_then(Value::as_str) == Some("owner"))
        .and_then(|u| u.get("name").and_then(Value::as_str).map(String::from))
}

fn owner(ctx: &Ctx) -> Option<String> {
    ctx.read(PANEL_STATE)
        .ok()
        .flatten()
        .and_then(|t| owner_in(&t))
}

/// Which names are known to have failed to get a certificate (so the step does not ask again on every run).
fn tls_failed(ctx: &Ctx, name: &str) -> bool {
    ctx.read(TLS_FAILED)
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .map(|v| v.get(name).is_some())
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------------------------------------------------
// Finding the binaries

/// The first directory that holds an executable `name`.
pub fn pick_binary(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    dirs.iter()
        .map(|d| d.join(name))
        .find(|p| p.is_file() && util::mode_of(p).map(|m| m & 0o111 != 0).unwrap_or(false))
}

fn search_dirs(ctx: &Ctx) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if ctx.live() {
        if let Some(d) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(PathBuf::from))
        {
            dirs.push(d);
        }
    }
    dirs.push(ctx.path(BIN_DIR));
    dirs
}

fn locate(ctx: &Ctx, name: &str) -> Result<PathBuf, StepError> {
    pick_binary(name, &search_dirs(ctx)).ok_or_else(|| {
        StepError::Refused(format!(
            "`{name}` was not found next to the running `firstboot` or in {BIN_DIR}. Install the release that ships it (install.sh does), or copy it to {BIN_DIR} with mode 0755"
        ))
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// The step

pub struct Server;

fn nginx_version(ctx: &Ctx) -> Option<(u32, u32, u32)> {
    let out = ctx.query("nginx", &["-v"]).ok()?;
    let text = format!("{}{}", out.stdout, out.stderr);
    let v = text.split("nginx/").nth(1)?.split_whitespace().next()?;
    let mut n = v.split('.').map(|p| p.parse::<u32>().ok());
    Some((n.next()??, n.next()??, n.next()??))
}

fn cert_exists(ctx: &Ctx, name: &str) -> bool {
    ctx.path(&format!("{CERTS_DIR}/{name}/fullchain.pem"))
        .is_file()
}

/// Reads what is on the machine and decides the layout. Nothing is changed.
fn settings(ctx: &Ctx) -> Result<Settings> {
    let domain = util::verified_domain(ctx);
    let want_public = domain.is_some() && extra(ctx, "mcp_public") != Some("off");
    let panel = domain.as_ref().map(|d| format!("panel.{d}"));
    let mcp = domain
        .as_ref()
        .filter(|_| want_public)
        .map(|d| format!("mcp.{d}"));
    Ok(Settings {
        vpn: util::vpn_address(ctx)?,
        profile: Profile::of(ctx),
        host: ctx
            .query("hostname", &[])
            .map(|o| o.stdout.trim().to_string())
            .unwrap_or_default(),
        ipv6: util::ipv6_available(ctx),
        nginx: nginx_version(ctx).unwrap_or((1, 24, 0)),
        panel_tls: panel.filter(|n| cert_exists(ctx, n)),
        mcp_public: mcp.filter(|n| cert_exists(ctx, n)),
        allow_any: extra_true(ctx, "mcp_allow_any"),
    })
}

/// Names that still need a certificate: a verified domain, no certificate on disk and no earlier failure.
fn missing_certificates(ctx: &Ctx) -> Vec<String> {
    let Some(d) = util::verified_domain(ctx) else {
        return vec![];
    };
    let mut names = vec![format!("panel.{d}")];
    if extra(ctx, "mcp_public") != Some("off") {
        names.push(format!("mcp.{d}"));
    }
    names
        .into_iter()
        .filter(|n| !cert_exists(ctx, n) && !tls_failed(ctx, n))
        .collect()
}

fn files(s: &Settings) -> Vec<(&'static str, String, u32)> {
    let mut v = vec![
        (HELPER_UNIT_FILE, render_helper_unit(), 0o644),
        (PANEL_UNIT_FILE, render_panel_unit(s), 0o644),
        (MCP_UNIT_FILE, render_mcp_unit(s), 0o644),
        (SYNC_SERVICE_FILE, render_sync_service(), 0o644),
        (SYNC_PATH_FILE, render_sync_path(), 0o644),
        (PANEL_VHOST, render_panel_vhost(s), 0o644),
    ];
    if let Some(vhost) = render_mcp_vhost(s) {
        v.push((MCP_VHOST, vhost, 0o644));
        v.push((ALLOW_SERVICE_FILE, render_allow_service(), 0o644));
        v.push((ALLOW_TIMER_FILE, render_allow_timer(), 0o644));
    }
    v
}

fn acme_config(ctx: &Ctx) -> acme::Config {
    acme::Config {
        directory_url: extra(ctx, "acme_directory")
            .unwrap_or(acme::LETSENCRYPT_PRODUCTION)
            .to_string(),
        contact: extra(ctx, "email").map(String::from),
        webroot: ctx.path(WEBROOT),
        certs_dir: ctx.path(CERTS_DIR),
        account_dir: ctx.path("/var/lib/firstboot/acme"),
        ca_file: extra(ctx, "acme_ca_file").map(PathBuf::from),
    }
}

fn record_tls_failure(ctx: &Ctx, name: &str, why: &str) -> Result<()> {
    let mut v: Value = ctx
        .read(TLS_FAILED)?
        .and_then(|t| serde_json::from_str(&t).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    v[name] = json!(why);
    ctx.write_file(
        TLS_FAILED,
        &format!("{}\n", serde_json::to_string_pretty(&v)?),
        0o600,
    )?;
    Ok(())
}

fn chown(ctx: &mut Ctx, owner: &str, path: &str) -> Result<()> {
    let p = ctx.path(path).to_string_lossy().into_owned();
    ctx.run_ok("chown", &[owner, &p])?;
    Ok(())
}

/// Directories with their owner, group and mode. The chown comes before the chmod (it can clear a setgid bit).
fn prepare_dirs(ctx: &mut Ctx) -> Result<()> {
    let dirs: [(&str, &str, u32); 5] = [
        (PANEL_CONF_DIR, "root:firstboot-mcp", 0o750),
        // the user of the MCP server must be able to walk down to its folder, whatever umask the installer runs with
        ("/etc/firstboot/mcp", "root:root", 0o755),
        (MCP_CONF_DIR, "root:firstboot-mcp", 0o2770),
        (PANEL_DATA, "firstboot-panel:firstboot-panel", 0o700),
        (MCP_DATA, "firstboot-mcp:firstboot-mcp", 0o700),
    ];
    for (dir, owner, mode) in dirs {
        let p = ctx.path(dir);
        std::fs::create_dir_all(&p).with_context(|| format!("creating {dir}"))?;
        chown(ctx, owner, dir)?;
        util::set_mode(&p, mode)?;
    }
    Ok(())
}

/// The group that owns the helper's socket, with the two service users in it. True when a user was added: a running
/// service only sees a new group after it restarts.
fn ensure_helper_group(ctx: &mut Ctx) -> Result<bool> {
    if !ctx
        .query("getent", &["group", HELPER_GROUP])
        .map(|o| o.ok())
        .unwrap_or(false)
    {
        ctx.run_ok("groupadd", &["--system", HELPER_GROUP])?;
    }
    let mut changed = false;
    for user in [PANEL_USER, MCP_USER] {
        if !util::in_group(ctx, user, HELPER_GROUP) {
            ctx.run_ok("usermod", &["-aG", HELPER_GROUP, user])?;
            changed = true;
        }
    }
    Ok(changed)
}

/// A symbolic link `link` -> `target` (a name in the same folder). True when it changed.
fn ensure_link(ctx: &Ctx, link: &str, target: &str) -> Result<bool> {
    let p = ctx.path(link);
    if std::fs::read_link(&p).ok().as_deref() == Some(std::path::Path::new(target)) {
        return Ok(false);
    }
    if !ctx.dry_run {
        if std::fs::symlink_metadata(&p).is_ok() {
            std::fs::remove_file(&p).with_context(|| format!("replacing {link}"))?;
        }
        std::os::unix::fs::symlink(target, &p).with_context(|| format!("linking {link}"))?;
    }
    Ok(true)
}

fn ensure_users(ctx: &mut Ctx) -> Result<bool> {
    util::ensure_system_user(ctx, PANEL_USER, PANEL_DATA)?;
    util::ensure_system_user(ctx, MCP_USER, MCP_DATA)?;
    // nginx reaches the two sockets through their groups; it is the only member besides the service itself
    let mut changed = false;
    for g in [PANEL_USER, MCP_USER] {
        if !util::in_group(ctx, "www-data", g) {
            ctx.run_ok("usermod", &["-aG", g, "www-data"])?;
            changed = true;
        }
    }
    Ok(changed)
}

impl Step for Server {
    fn id(&self) -> &'static str {
        "14"
    }
    fn title(&self) -> &'static str {
        "Panel and MCP"
    }
    fn risk(&self) -> Risk {
        Risk::Careful
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        if nginx_version(ctx).is_none() {
            return Ok(None);
        }
        for (bin, name) in [
            (PANEL_BIN, "firstboot-server"),
            (MCP_BIN, "firstboot-mcp"),
            (HELPER_BIN, "firstboot-helper"),
        ] {
            let Some(src) = pick_binary(name, &search_dirs(ctx)) else {
                return Ok(None);
            };
            let installed = ctx.path(bin);
            let same = installed.is_file()
                && std::fs::read(&installed).ok() == std::fs::read(&src).ok()
                && util::mode_of(&installed) == Some(0o755);
            if !same {
                return Ok(None);
            }
        }
        if !missing_certificates(ctx).is_empty() {
            return Ok(None);
        }
        let s = settings(ctx)?;
        for (path, content, mode) in files(&s) {
            if !util::file_is(ctx, path, &content, mode) {
                return Ok(None);
            }
        }
        let Some(owner) = owner(ctx) else {
            return Ok(None);
        };
        if ctx.path(ROOT_TOKEN).exists() {
            // the token is spent: apply removes the file
            return Ok(None);
        }
        let ready = ctx.path(USERS_JSON).is_file()
            && ctx.read(MCP_REGISTRY)?.is_some()
            && ctx.read(MCP_REGISTRY)? == ctx.read(MCP_RUN_REGISTRY)?;
        let linked = std::fs::read_link(ctx.path(HELPER_RUN)).ok().as_deref()
            == Some(std::path::Path::new("firstboot-helper"));
        if !linked
            || ![PANEL_USER, MCP_USER]
                .iter()
                .all(|u| util::in_group(ctx, u, HELPER_GROUP))
        {
            return Ok(None);
        }
        let mut units = vec![
            HELPER_UNIT,
            PANEL_UNIT,
            MCP_UNIT,
            SYNC_PATH_UNIT,
            NGINX_UNIT,
        ];
        if s.mcp_public.is_some() {
            units.push(ALLOW_TIMER);
        }
        if !ready || units.iter().any(|u| !util::unit_active(ctx, u)) {
            return Ok(None);
        }
        let tls = s
            .panel_tls
            .as_ref()
            .map(|n| format!(", https://{n}"))
            .unwrap_or_default();
        let public = s
            .mcp_public
            .as_ref()
            .map(|n| format!(", public MCP {n}"))
            .unwrap_or_default();
        Ok(Some(format!(
            "panel on http://{}/{tls}{public}; owner `{owner}` signed up",
            s.vpn
        )))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let panel_src = locate(ctx, "firstboot-server")?;
        let mcp_src = locate(ctx, "firstboot-mcp")?;
        let helper_src = locate(ctx, "firstboot-helper")?;
        if nginx_version(ctx).is_none() {
            return Err(StepError::Refused(
                "nginx is not installed: step 12 (reverse proxy) comes first".into(),
            ));
        }
        for (src, name) in [
            (&panel_src, "firstboot-server"),
            (&mcp_src, "firstboot-mcp"),
            (&helper_src, "firstboot-helper"),
        ] {
            if ctx.live() {
                let probe = ctx.query(&src.to_string_lossy(), &["--version"])?;
                if !probe.ok() {
                    return Err(StepError::Refused(format!(
                        "`{name}` does not start on this machine ({}): use the release built for it",
                        probe.stderr.trim()
                    )));
                }
            }
        }

        let bin_changed = {
            let a = util::install_binary(ctx, &panel_src, PANEL_BIN, 0o755)?;
            let b = util::install_binary(ctx, &mcp_src, MCP_BIN, 0o755)?;
            let c = util::install_binary(ctx, &helper_src, HELPER_BIN, 0o755)?;
            let d = ensure_link(ctx, HELPER_RUN, "firstboot-helper")?;
            a || b || c || d
        };
        let groups_changed = ensure_users(ctx)?;
        let helper_group_changed = ensure_helper_group(ctx)?;
        prepare_dirs(ctx)?;

        // Certificates for the two names, when a domain was verified. A failure never blocks: the panel then stays on HTTP.
        for name in missing_certificates(ctx) {
            ctx.ui.line(
                Tag::Run,
                "certificate",
                Some(&format!("asking for the certificate of {name}")),
            );
            let cfg = acme_config(ctx);
            match acme::issue(&cfg, &name) {
                Ok(_) => ctx.ui.line(Tag::Ok, "certificate", Some(&name)),
                Err(e) => {
                    ctx.ui.line(
                        Tag::Warn,
                        "certificate",
                        Some(&format!("{name}: {e:#}; the panel stays on plain HTTP over the VPN, the public MCP endpoint is not set up")),
                    );
                    record_tls_failure(ctx, &name, &format!("{e:#}"))?;
                }
            }
        }

        let s = settings(ctx)?;
        let mut units_changed = false;
        let mut nginx_changed = false;
        // What the proxy files held before this run: a vhost that nginx rejects is put back as it was, so that a failed
        // re-apply never leaves a configuration that would stop nginx from restarting.
        let previous_vhosts: Vec<(&str, Option<String>)> = [PANEL_VHOST, MCP_VHOST]
            .into_iter()
            .map(|p| (p, ctx.read(p).ok().flatten()))
            .collect();
        for (path, content, mode) in files(&s) {
            let changed = ctx.write_file(path, &content, mode)?;
            if path.starts_with("/etc/systemd/") {
                units_changed |= changed;
            } else {
                nginx_changed |= changed;
            }
        }

        // The setup token: made once, kept root-only, printed once.
        let mut printed_token: Option<String> = None;
        if owner(ctx).is_none() && ctx.read(ROOT_TOKEN)?.is_none() {
            let token = util::random_hex(32)?;
            ctx.write_file(ROOT_TOKEN, &format!("{token}\n"), 0o600)?;
            printed_token = Some(token);
        }
        if let Some(token) = ctx
            .read(ROOT_TOKEN)?
            .map(|t| t.trim().to_string())
            .filter(|_| owner(ctx).is_none())
        {
            ctx.write_file_owned(
                PANEL_TOKEN,
                &format!("{token}\n"),
                0o600,
                "firstboot-panel:firstboot-panel",
            )?;
        }

        // The registry of `firstboot mcp`, created once: root only, with a copy that the MCP server can read (the CLI keeps
        // the two in step). A public endpoint starts OFF; the local mode has no public face.
        if ctx.read(MCP_REGISTRY)?.is_none() {
            let off = s.mcp_public.is_some() && !extra_true(ctx, "mcp_remote");
            let reg = json!({"disabled": off, "disabled_by": if off { json!("setup") } else { Value::Null }, "clients": []});
            let mut text = serde_json::to_string_pretty(&reg).map_err(anyhow::Error::from)?;
            text.push('\n');
            ctx.write_file(MCP_REGISTRY, &text, 0o600)?;
        }
        if let Some(text) = ctx.read(MCP_REGISTRY)? {
            ctx.write_file_owned(MCP_RUN_REGISTRY, &text, 0o640, "root:firstboot-mcp")?;
        }
        if s.mcp_public.is_some() && !s.allow_any {
            // The list nginx includes is written by root from what the MCP user produced; it starts as `deny all;`.
            match allowlist::refresh(ctx) {
                Ok(_) => {}
                Err(e) => ctx.ui.line(
                    Tag::Warn,
                    "MCP address list",
                    Some(&format!(
                        "{e:#}; the list stays closed until the next refresh"
                    )),
                ),
            }
        }

        if units_changed {
            util::daemon_reload(ctx)?;
        }
        let restart = |changed: bool| changed || bin_changed || helper_group_changed;
        // The helper first: the panel and the MCP server start after it and Want it.
        util::enable_now(ctx, HELPER_UNIT, restart(units_changed))?;
        if ctx.live() {
            let socket = ctx.path(HELPER_SOCK);
            if !util::wait_until(15, || socket.exists()) {
                let log = ctx.query(
                    "journalctl",
                    &["-u", HELPER_UNIT, "-n", "5", "--no-pager", "-o", "cat"],
                );
                return Err(StepError::Failed(anyhow!(
                    "the helper did not create its socket {HELPER_SOCK}: {}",
                    log.map(|o| o.stdout.trim().replace('\n', " | "))
                        .unwrap_or_default()
                )));
            }
        }
        // The panel reads the setup token only when it starts. Until the first owner exists there is no session to lose,
        // so it is restarted every time: whatever happened before (a kill, a panel that made its own token), it ends up
        // knowing the token that was printed.
        let no_owner_yet = owner(ctx).is_none();
        util::enable_now(ctx, PANEL_UNIT, restart(units_changed) || no_owner_yet)?;
        util::enable_now(ctx, MCP_UNIT, restart(units_changed))?;
        util::enable_now(ctx, SYNC_PATH_UNIT, false)?;
        if s.mcp_public.is_some() {
            util::enable_now(ctx, ALLOW_TIMER, false)?;
            if ctx
                .query(
                    "systemctl",
                    &["is-active", "--quiet", "firstboot-mcp-allowlist.service"],
                )
                .is_err()
            {
                // Fetching is best effort now: the timer does it every day, and the list starts closed.
                let _ = ctx.run(
                    "systemctl",
                    &["start", "--no-block", "firstboot-mcp-allowlist.service"],
                );
            }
        }

        let t = ctx.query("nginx", &["-t"])?;
        if !t.ok() {
            for (path, before) in &previous_vhosts {
                match before {
                    Some(text) => {
                        std::fs::write(ctx.path(path), text).map_err(anyhow::Error::from)?;
                    }
                    None => {
                        let _ = std::fs::remove_file(ctx.path(path));
                    }
                }
            }
            return Err(StepError::Failed(anyhow!(
                "`nginx -t` rejects the panel configuration: {}",
                t.stderr.trim()
            )));
        }
        if groups_changed {
            ctx.run_ok("systemctl", &["restart", NGINX_UNIT])?;
        } else if nginx_changed || !util::unit_active(ctx, NGINX_UNIT) {
            ctx.run_ok("systemctl", &["reload-or-restart", NGINX_UNIT])?;
        }

        if ctx.live() {
            let socket = ctx.path(PANEL_SOCK);
            if !util::wait_until(15, || socket.exists()) {
                let log = ctx.query(
                    "journalctl",
                    &["-u", PANEL_UNIT, "-n", "5", "--no-pager", "-o", "cat"],
                );
                return Err(StepError::Failed(anyhow!(
                    "the panel did not create its socket {PANEL_SOCK}: {}",
                    log.map(|o| o.stdout.trim().replace('\n', " | "))
                        .unwrap_or_default()
                )));
            }
        }

        if let Some(token) = &printed_token {
            let vpn = s.vpn;
            ctx.ui.note("");
            ctx.ui.note("  Setup token for the first sign-in (shown once; it is also in the root-only file below):");
            ctx.ui.note(&format!("      {token}"));
            ctx.ui.note(&format!(
                "  Open http://{vpn}/ from a device on the VPN, enter the token, choose a name and a password,"
            ));
            ctx.ui.note(
                "  pair your authenticator app and keep the recovery codes the panel shows once.",
            );
            ctx.ui.note(&format!("  The token file: {ROOT_TOKEN}"));
            ctx.ui.note("");
        }

        let wait: u64 = extra(ctx, "owner_wait_seconds")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if owner(ctx).is_none() && wait > 0 {
            util::wait_until(wait, || owner(ctx).is_some());
        }
        let Some(name) = owner(ctx) else {
            return Err(StepError::Waiting(format!(
                "waiting for the first sign-in to the panel: open http://{}/ from a device on the VPN and use the setup token in {ROOT_TOKEN}, then run `firstboot setup` again",
                s.vpn
            )));
        };

        // The owner exists: the token is spent, the MCP server gets the users, and the token files go.
        ctx.run_ok(
            &format!("{BIN_DIR}/firstboot"),
            &["--plain", "mcp", "sync-users"],
        )?;
        for t in [ROOT_TOKEN, PANEL_TOKEN] {
            let _ = std::fs::remove_file(ctx.path(t));
        }
        let tls = s
            .panel_tls
            .as_ref()
            .map(|n| format!(", https://{n}"))
            .unwrap_or_default();
        let public = s
            .mcp_public
            .as_ref()
            .map(|n| format!(", public MCP {n}"))
            .unwrap_or_default();
        Ok(format!(
            "panel on http://{}/{tls}{public}; owner `{name}` signed up",
            s.vpn
        ))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        if !ctx.live() {
            return Ok(());
        }
        let s = settings(ctx)?;
        for unit in [HELPER_UNIT, PANEL_UNIT, MCP_UNIT] {
            if !util::unit_active(ctx, unit) {
                return Err(StepError::Failed(anyhow!("{unit} is not running")));
            }
        }
        // The panel's own user must get an answer through the socket (0 or 1: "something needs attention" is an answer).
        let probe = ctx.query("runuser", &["-u", PANEL_USER, "--", HELPER_RUN, "status"])?;
        if !matches!(probe.status, 0 | 1) {
            return Err(StepError::Failed(anyhow!(
                "{PANEL_USER} gets no answer from the helper (exit code {}): {}",
                probe.status,
                probe.stdout.lines().next().unwrap_or("").trim()
            )));
        }
        let vpn_url = format!("http://{}/api/session", s.vpn);
        let out = ctx.query(
            "curl",
            &[
                "-sS",
                "--noproxy",
                "*",
                "--max-time",
                "8",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                &vpn_url,
            ],
        )?;
        if !out.ok() || !matches!(out.stdout.trim(), "200" | "401") {
            return Err(StepError::Failed(anyhow!(
                "the panel does not answer on {vpn_url} ({}{})",
                out.stdout.trim(),
                out.stderr.trim()
            )));
        }
        // The server must hold no TCP listener of its own: only the sockets.
        let ss = ctx.query("ss", &["-H", "-ltnp"])?;
        if let Some(line) = ss
            .stdout
            .lines()
            .find(|l| l.contains("firstboot-server") || l.contains("firstboot-mcp"))
        {
            return Err(StepError::Failed(anyhow!(
                "a FirstBoot service listens on TCP: {}",
                line.trim()
            )));
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        // A failed first run goes back to nothing: the proxy files and the two units are removed and the services stop.
        // After the first owner exists a failed re-apply must not take the panel away: `apply` already put the proxy
        // files back as they were. The users, the data directories and the token stay: a retry can reuse them.
        if owner(ctx).is_none() {
            for f in [PANEL_VHOST, MCP_VHOST] {
                ctx.restore_file(f)?;
            }
            for u in [PANEL_UNIT, MCP_UNIT, HELPER_UNIT] {
                util::stop_disable(ctx, u);
            }
            for f in [PANEL_UNIT_FILE, MCP_UNIT_FILE, HELPER_UNIT_FILE] {
                ctx.restore_file(f)?;
            }
            util::daemon_reload(ctx)?;
        }
        if util::unit_active(ctx, NGINX_UNIT) && ctx.query("nginx", &["-t"])?.ok() {
            let _ = ctx.run("systemctl", &["reload", NGINX_UNIT]);
        }
        Ok(())
    }
}

/// Used by the summary: the address the panel answers on.
pub fn panel_address(ctx: &Ctx) -> Result<String> {
    let s = settings(ctx)?;
    Ok(match &s.panel_tls {
        Some(name) => format!("https://{name}/ (and http://{}/)", s.vpn),
        None => format!("http://{}/", s.vpn),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use firstboot_core::Ui;

    fn settings_for_tests() -> Settings {
        Settings {
            vpn: Ipv4Addr::new(10, 44, 0, 1),
            profile: Profile::Standard,
            host: "srv-1".into(),
            ipv6: true,
            nginx: (1, 24, 0),
            panel_tls: None,
            mcp_public: None,
            allow_any: false,
        }
    }

    #[test]
    fn the_panel_unit_is_hardened_and_listens_on_a_socket_only() {
        let u = render_panel_unit(&settings_for_tests());
        for line in [
            "User=firstboot-panel",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "PrivateTmp=yes",
            "CapabilityBoundingSet=\n",
            "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
            "MemoryMax=96M",
            "--socket /run/firstboot-panel/panel.sock",
        ] {
            assert!(u.contains(line), "{line}\n{u}");
        }
        assert!(!u.contains("--listen"), "never a TCP listener");
        assert!(
            !u.contains("ReadWritePaths"),
            "the panel writes only its own state directory"
        );
        let lite = Settings {
            profile: Profile::Lite,
            ..settings_for_tests()
        };
        assert!(render_panel_unit(&lite).contains("MemoryMax=64M"));
    }

    #[test]
    fn the_panel_unit_lists_the_names_it_is_served_under() {
        let plain = render_panel_unit(&settings_for_tests());
        assert!(plain.contains(" --allowed-host 10.44.0.1\n"), "{plain}");
        assert_eq!(plain.matches("--allowed-host").count(), 1);
        let tls = render_panel_unit(&Settings {
            panel_tls: Some("panel.example.org".into()),
            ..settings_for_tests()
        });
        assert!(
            tls.contains(" --allowed-host 10.44.0.1 --allowed-host panel.example.org\n"),
            "{tls}"
        );
        let odd = render_panel_unit(&Settings {
            panel_tls: Some("a b;rm".into()),
            ..settings_for_tests()
        });
        assert_eq!(odd.matches("--allowed-host").count(), 1, "{odd}");
    }

    #[test]
    fn the_panel_location_passes_the_real_client_address() {
        let loc = panel_location();
        assert!(loc.contains("proxy_set_header X-Real-IP $remote_addr;"));
        assert!(render_panel_vhost(&settings_for_tests())
            .contains("        proxy_set_header X-Real-IP $remote_addr;"));
    }

    #[test]
    fn a_hostile_host_name_never_reaches_the_unit_file() {
        let s = Settings {
            host: "evil\nExecStartPre=/bin/sh".into(),
            ..settings_for_tests()
        };
        let u = render_panel_unit(&s);
        assert!(!u.contains("ExecStartPre") && u.contains("--host firstboot --allowed-host"));
    }

    #[test]
    fn the_panel_and_the_mcp_server_call_the_helper_and_start_after_it() {
        let s = settings_for_tests();
        for u in [render_panel_unit(&s), render_mcp_unit(&s)] {
            assert!(
                u.contains("--firstboot-bin /usr/local/bin/firstboot-helper-run"),
                "{u}"
            );
            assert!(
                u.contains("After=network.target firstboot-helper.service\n"),
                "{u}"
            );
            // Wants, not Requires: with the helper down they still read
            assert!(
                u.contains("Wants=firstboot-helper.service\n") && !u.contains("Requires="),
                "{u}"
            );
        }
        let h = render_helper_unit();
        for line in [
            "ExecStart=/usr/local/bin/firstboot-helper serve\n",
            "RuntimeDirectory=firstboot\n",
            "RuntimeDirectoryMode=0750\n",
            "NoNewPrivileges=yes\n",
            "PrivateTmp=yes\n",
            "ProtectHome=read-only\n",
            "Type=simple\n",
        ] {
            assert!(h.contains(line), "{line}\n{h}");
        }
        assert!(!h.contains("User="), "the helper is root");
    }

    #[test]
    fn the_mcp_unit_follows_the_domain() {
        let local = render_mcp_unit(&settings_for_tests());
        assert!(local.contains("--public-url http://10.44.0.1 "), "{local}");
        assert!(!local.contains("--extra-host") && !local.contains("--anomaly-threshold"));
        assert!(
            local.contains("ReadWritePaths=/etc/firstboot/mcp/run")
                && local.contains("MemoryMax=64M")
        );
        let public = Settings {
            mcp_public: Some("mcp.example.org".into()),
            ..settings_for_tests()
        };
        let u = render_mcp_unit(&public);
        assert!(u.contains("--public-url https://mcp.example.org "), "{u}");
        assert!(u.contains("--extra-host 10.44.0.1") && u.contains("--anomaly-threshold 60"));
    }

    #[test]
    fn the_panel_vhost_is_vpn_only() {
        let v = render_panel_vhost(&settings_for_tests());
        assert!(v.contains("include snippets/firstboot-vpn-only.conf;"));
        assert!(v.contains("proxy_pass http://unix:/run/firstboot-panel/panel.sock;"));
        assert!(
            !v.contains("listen 80") && !v.contains("0.0.0.0") && !v.contains("443"),
            "{v}"
        );
        let tls = Settings {
            panel_tls: Some("panel.example.org".into()),
            ..settings_for_tests()
        };
        let v = render_panel_vhost(&tls);
        assert!(
            v.contains("listen 10.44.0.1:443 ssl http2;")
                && v.contains("server_name panel.example.org;"),
            "{v}"
        );
        assert_eq!(
            v.matches("include snippets/firstboot-vpn-only.conf;")
                .count(),
            2
        );
        let newer = Settings {
            nginx: (1, 26, 0),
            ..tls
        };
        assert!(render_panel_vhost(&newer).contains("http2 on;"));
    }

    #[test]
    fn the_panel_answers_only_to_its_own_names() {
        let plain = render_panel_vhost(&settings_for_tests());
        // one catch-all that closes the connection, one panel block that is not the default
        assert_eq!(plain.matches("default_server").count(), 1, "{plain}");
        let (catch_all, panel) = plain
            .split_once("\nserver {\n    listen 10.44.0.1:80;")
            .unwrap();
        assert!(
            catch_all.contains("listen 10.44.0.1:80 default_server;")
                && catch_all.contains("return 444;")
                && !catch_all.contains("proxy_pass"),
            "{catch_all}"
        );
        assert!(panel.contains("server_name 10.44.0.1;") && panel.contains("proxy_pass"));
        let tls = render_panel_vhost(&Settings {
            panel_tls: Some("panel.example.org".into()),
            ..settings_for_tests()
        });
        assert!(
            tls.contains("server_name 10.44.0.1 panel.example.org;")
                && tls.contains("if ($host != panel.example.org) { return 444; }"),
            "{tls}"
        );
        assert_eq!(tls.matches("default_server").count(), 1, "{tls}");
    }

    #[test]
    fn every_proxied_location_sets_the_forwarded_host() {
        let s = Settings {
            mcp_public: Some("mcp.example.org".into()),
            panel_tls: Some("panel.example.org".into()),
            ..settings_for_tests()
        };
        for text in [render_panel_vhost(&s), render_mcp_vhost(&s).unwrap()] {
            assert_eq!(
                text.matches("proxy_pass").count(),
                text.matches("proxy_set_header X-Forwarded-Host $host;")
                    .count(),
                "{text}"
            );
        }
    }

    #[test]
    fn nginx_includes_a_list_only_root_can_write() {
        let s = Settings {
            mcp_public: Some("mcp.example.org".into()),
            ..settings_for_tests()
        };
        let v = render_mcp_vhost(&s).unwrap();
        assert!(
            v.contains("include /etc/firstboot/mcp/allow.root.conf;"),
            "{v}"
        );
        assert!(
            !v.contains("/mcp/run/"),
            "nothing of the MCP user's folder is included"
        );
        let unit = render_allow_service();
        assert!(
            unit.contains("--out /var/lib/firstboot-mcp/allow.candidate.conf")
                && unit.contains("ReadWritePaths=/var/lib/firstboot-mcp\n")
                && !unit.contains("ReadWritePaths=/etc/firstboot"),
            "{unit}"
        );
        // root checks the candidate before nginx reloads
        let install = unit.find("mcp install-allowlist").unwrap();
        let reload = unit.find("systemctl reload nginx").unwrap();
        assert!(unit.contains("ExecStartPost=+") && install < reload);
    }

    #[test]
    fn the_public_mcp_vhost_exposes_only_the_documented_routes() {
        assert!(
            render_mcp_vhost(&settings_for_tests()).is_none(),
            "no domain, no public endpoint"
        );
        let s = Settings {
            mcp_public: Some("mcp.example.org".into()),
            ..settings_for_tests()
        };
        let v = render_mcp_vhost(&s).unwrap();
        assert!(
            v.contains("ssl_protocols TLSv1.3;")
                && v.contains("if ($ssl_protocol != TLSv1.3) { return 426; }"),
            "{v}"
        );
        assert!(v.contains("server_name mcp.example.org;"), "{v}");
        assert!(
            v.contains("location / { return 404; }") && v.contains("client_max_body_size 64k;")
        );
        assert!(
            v.contains("location = /mcp {\n        include /etc/firstboot/mcp/allow.root.conf;")
        );
        assert!(
            v.contains("^/(authorize|token|register|revoke)$")
                && v.contains("oauth-(protected-resource")
        );
        assert!(
            !v.contains("firstboot-panel.sock") && !v.contains("10.44.0.1"),
            "the panel is never reachable from here"
        );
        let any = render_mcp_vhost(&Settings {
            allow_any: true,
            ..s
        })
        .unwrap();
        assert!(
            !any.contains("allow.conf") && any.contains("^/(mcp|authorize|token|register|revoke)$")
        );
    }

    #[test]
    fn the_owner_is_found_in_the_panels_state() {
        assert_eq!(
            owner_in(r#"{"users":[],"sessions":[],"enrolments":[{"role":"owner"}]}"#),
            None,
            "a token is not an owner"
        );
        let one = r#"{"users":[{"name":"dev","role":"deployer"},{"name":"ana","role":"owner","pw_hash":"x"}]}"#;
        assert_eq!(owner_in(one).as_deref(), Some("ana"));
        assert_eq!(owner_in("not json"), None);
    }

    #[test]
    fn binaries_are_taken_from_the_first_directory_that_has_them() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("tool"), "not executable").unwrap();
        std::fs::write(b.join("tool"), "run").unwrap();
        util::set_mode(&b.join("tool"), 0o755).unwrap();
        assert_eq!(
            pick_binary("tool", &[a.clone(), b.clone()]),
            Some(b.join("tool"))
        );
        assert_eq!(pick_binary("other", &[a, b]), None);
    }

    #[test]
    fn a_missing_binary_is_refused_with_a_clear_message() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        let err = Server.apply(&mut ctx).unwrap_err();
        match err {
            StepError::Refused(m) => assert!(
                m.contains("firstboot-server") && m.contains("/usr/local/bin"),
                "{m}"
            ),
            other => panic!("{other}"),
        }
        assert!(ctx.commands.is_empty(), "nothing ran");
    }

    #[test]
    fn check_is_false_on_an_empty_root() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        assert!(Server.check(&mut ctx).unwrap().is_none());
    }
}
