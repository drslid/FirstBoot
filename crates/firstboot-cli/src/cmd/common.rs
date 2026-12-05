//! Facts and files that several commands share.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::cx::Cx;
use crate::sys::wg::{self, ServerConf};
use crate::sys::{nft, Cmd};
use crate::util::Net;

pub const EXCEPTIONS: &str = "/etc/firstboot/exceptions.json";
pub const WG_CONF: &str = "/etc/wireguard/wg0.conf";
pub const WG_IFACE: &str = "wg0";
pub const APPS_DIR: &str = "/srv/apps";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub address: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub added_by: String,
    #[serde(default)]
    pub added_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Exceptions {
    #[serde(default)]
    pub entries: Vec<Entry>,
}

pub fn load_exceptions(cx: &Cx) -> anyhow::Result<Exceptions> {
    cx.read_json(EXCEPTIONS)
}

/// Where the profile comes from. The installer (step 00) records what it detected in `facts.json`; `firstboot profile set`
/// writes an override that the steps read as well, and that wins.
pub struct ProfileState {
    pub current: String,
    /// What step 00 recorded.
    pub detected: Option<String>,
    pub overridden: Option<String>,
    /// The largest profile this machine's memory allows.
    pub fits: String,
}

pub fn mem_total_kb(cx: &Cx) -> Option<u64> {
    match cx.ctx.read("/proc/meminfo").ok().flatten() {
        Some(t) => t
            .lines()
            .find(|l| l.starts_with("MemTotal:"))?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok(),
        None => firstboot_core::sys::mem_total_kb(),
    }
}

pub fn profile_state(cx: &Cx) -> ProfileState {
    use firstboot_steps::profile_api;
    let fits = mem_total_kb(cx)
        .and_then(|kb| profile_api::largest_for_ram_kb(kb).ok())
        .unwrap_or("lite")
        .to_string();
    let overridden = profile_api::profile_override(&cx.ctx).map(String::from);
    let detected = profile_api::detected(&cx.ctx);
    let current = overridden
        .clone()
        .or_else(|| detected.clone())
        .or_else(|| cx.ctx.answers.profile.clone())
        .unwrap_or_else(|| fits.clone());
    ProfileState {
        current,
        detected,
        overridden,
        fits,
    }
}

pub fn profile(cx: &Cx) -> String {
    profile_state(cx).current
}

pub fn wg_server(cx: &Cx) -> Option<ServerConf> {
    wg::parse_server_conf(&cx.ctx.read(WG_CONF).ok().flatten()?)
}

pub fn vpn_net(cx: &Cx) -> Option<Net> {
    let s = wg_server(cx)?;
    let mask = u32::MAX << (32 - s.prefix as u32);
    Some(Net {
        addr: IpAddr::V4((u32::from(s.address) & mask).into()),
        prefix: s.prefix,
    })
}

/// Addresses of this machine (`ip -o addr`), loopback included.
pub fn host_addresses(cx: &Cx) -> Vec<IpAddr> {
    let Some(out) = cx.query(Cmd::new("ip").args(["-o", "addr", "show"])) else {
        return vec![];
    };
    parse_ip_addr(&out.stdout)
}

pub fn parse_ip_addr(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let i = f.iter().position(|t| *t == "inet" || *t == "inet6")?;
            f.get(i + 1)?.split('/').next()?.parse().ok()
        })
        .collect()
}

pub fn nft_ruleset(cx: &Cx) -> Result<nft::Ruleset, String> {
    let out = cx
        .query(Cmd::new("nft").args(["-j", "list", "ruleset"]))
        .ok_or("nftables is not installed")?;
    if !out.ok() {
        return Err(out.reason());
    }
    nft::parse(&out.stdout)
}

pub fn unit_state(cx: &Cx, unit: &str) -> UnitState {
    let Some(out) = cx.query(Cmd::new("systemctl").args([
        "show",
        "-p",
        "LoadState,ActiveState",
        "--value",
        unit,
    ])) else {
        return UnitState::NoSystemd;
    };
    if !out.ok() {
        return UnitState::NoSystemd;
    }
    let mut it = out.stdout.lines();
    let load = it.next().unwrap_or("");
    let active = it.next().unwrap_or("");
    match (load, active) {
        ("not-found", _) | ("", "") => UnitState::NotInstalled,
        (_, "active") => UnitState::Active,
        (_, a) => UnitState::Inactive(a.to_string()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnitState {
    Active,
    Inactive(String),
    NotInstalled,
    NoSystemd,
}

/// An app that has a stack file under `/srv/apps`.
pub fn app_names(cx: &Cx) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(cx.path(APPS_DIR))
        .map(|d| {
            d.flatten()
                .filter(|e| e.path().join("stack.yml").is_file())
                .filter_map(|e| e.file_name().to_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

pub fn app_dir(name: &str) -> String {
    format!("{APPS_DIR}/{name}")
}

pub fn load_stack(cx: &Cx, name: &str) -> anyhow::Result<Option<serde_json::Value>> {
    match cx.ctx.read(&format!("{}/stack.yml", app_dir(name)))? {
        Some(t) => Ok(Some(crate::stack::parse(&t)?)),
        None => Ok(None),
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct OpenPorts(pub Vec<OpenPort>);

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
pub struct OpenPort {
    pub app: String,
    pub port: u16,
    pub protocol: String,
}

/// Where the confirmed non-web ports are kept for the firewall step.
pub const PORTS_FILE: &str = "/etc/firstboot/ports.json";

pub fn open_ports(cx: &Cx) -> Vec<OpenPort> {
    cx.read_json::<Vec<OpenPort>>(PORTS_FILE)
        .unwrap_or_default()
}

/// Where the locks that serialise read-modify-write cycles are kept.
pub const LOCKS_DIR: &str = "/var/lib/firstboot/locks";

/// Runs `f` while holding the exclusive lock `name`, so that two `firstboot` processes (the admin's terminal, the panel
/// through the helper, a timer) never read, change and write the same file at the same time. Take it once, at the entry
/// of a command: the lock is not reentrant, and a second `locked` with the same name in `f` would wait forever.
/// A dry run changes nothing and takes no lock.
pub fn locked<T>(cx: &mut Cx, name: &str, f: impl FnOnce(&mut Cx) -> T) -> anyhow::Result<T> {
    if cx.ctx.dry_run {
        return Ok(f(cx));
    }
    let path = cx.path(&format!("{LOCKS_DIR}/{name}.lock"));
    firstboot_core::with_lock(&path, || f(cx))
}

/// "The current user's SSH address" from `SSH_CONNECTION` (client address, client port, server address, server port).
/// Only an admin's own terminal has it: the helper (panel, MCP) starts `firstboot` with a clean environment.
pub fn ssh_client() -> Option<(IpAddr, IpAddr)> {
    let v = std::env::var("SSH_CONNECTION").ok()?;
    let f: Vec<&str> = v.split_whitespace().collect();
    Some((f.first()?.parse().ok()?, f.get(2)?.parse().ok()?))
}

/// Is nobody at a terminal (the helper, a script, `--json`)? Then the address the admin connects from is not known,
/// and `ssh_client` cannot protect it.
pub fn unattended(cx: &Cx) -> bool {
    use std::io::IsTerminal;
    cx.json() || !std::io::stdin().is_terminal()
}

/// The widest network an unattended caller may ban or trust: a /24 (IPv4) or a /64 (IPv6). A wider one could hold the
/// admin's own address, and there is no way to check.
pub fn too_wide_unattended(net: &Net) -> bool {
    net.prefix < if net.addr.is_ipv4() { 24 } else { 64 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_is_held_while_the_command_runs() {
        use crate::cx::testing::cx_with;
        use crate::sys::fake::FakeSys;
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        let path = d.path().join("var/lib/firstboot/locks/vpn.lock");
        let busy = locked(&mut cx, "vpn", |_| {
            firstboot_core::lock(&path, false).unwrap().is_none()
        })
        .unwrap();
        assert!(busy, "a second process would wait");
        assert!(
            firstboot_core::lock(&path, false).unwrap().is_some(),
            "and it is free again afterwards"
        );
        cx.ctx.dry_run = true;
        assert!(locked(&mut cx, "other", |_| ()).is_ok());
        assert!(!d.path().join("var/lib/firstboot/locks/other.lock").exists());
    }

    #[test]
    fn unattended_callers_get_narrow_networks_only() {
        let n = |s: &str| Net::parse(s).unwrap();
        assert!(!too_wide_unattended(&n("198.51.100.4")));
        assert!(!too_wide_unattended(&n("198.51.100.0/24")));
        assert!(too_wide_unattended(&n("198.51.0.0/16")));
        assert!(too_wide_unattended(&n("198.51.100.0/23")));
        assert!(!too_wide_unattended(&n("2001:db8::/64")));
        assert!(too_wide_unattended(&n("2001:db8::/48")));
    }

    #[test]
    fn ip_addr_output() {
        let t = "1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 203.0.113.5/24 brd 203.0.113.255 scope global eth0\n2: eth0    inet6 2001:db8::5/64 scope global\n";
        let a = parse_ip_addr(t);
        assert_eq!(a.len(), 3);
        assert_eq!(a[1].to_string(), "203.0.113.5");
    }
}
