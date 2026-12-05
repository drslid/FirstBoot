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

pub fn profile(cx: &Cx) -> String {
    #[derive(Default, Deserialize)]
    struct P {
        #[serde(default)]
        profile: String,
    }
    let p: P = cx
        .read_json("/etc/firstboot/profile.json")
        .unwrap_or_default();
    if !p.profile.is_empty() {
        return p.profile;
    }
    if let Some(p) = &cx.ctx.answers.profile {
        return p.clone();
    }
    "standard".into()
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

/// "The current user's SSH address" from `SSH_CONNECTION` (client address, client port, server address, server port).
pub fn ssh_client() -> Option<(IpAddr, IpAddr)> {
    let v = std::env::var("SSH_CONNECTION").ok()?;
    let f: Vec<&str> = v.split_whitespace().collect();
    Some((f.first()?.parse().ok()?, f.get(2)?.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_addr_output() {
        let t = "1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 203.0.113.5/24 brd 203.0.113.255 scope global eth0\n2: eth0    inet6 2001:db8::5/64 scope global\n";
        let a = parse_ip_addr(t);
        assert_eq!(a.len(), 3);
        assert_eq!(a[1].to_string(), "203.0.113.5");
    }
}
