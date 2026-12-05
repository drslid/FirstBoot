//! Every VPN device, from every place a tool put one.
//!
//! Step 09 writes the first device into `/etc/firstboot/devices/devices.json` (the registry), into `wg0.conf` as
//! `# device: <name>` sections, and its client file into `/etc/firstboot/devices/`. Older versions of `firstboot vpn`
//! kept devices in `/etc/firstboot/vpn/peers.json` and a `firstboot peers` block of `wg0.conf`. Both are read and
//! merged by public key, so a device is listed once, wherever it is recorded. New devices are written in the format of
//! step 09, so that running the step again keeps them.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use anyhow::{Context, Result};
use firstboot_steps::vpn_api::{Device, Registry, DEVICES_DIR, REGISTRY};
use serde::{Deserialize, Serialize};

use super::common::WG_CONF;
use crate::cx::Cx;
use crate::sys::wg::{self, Peers};

pub const LEGACY_PEERS: &str = "/etc/firstboot/vpn/peers.json";
pub const LEGACY_CLIENTS: &str = "/var/lib/firstboot/vpn/clients";
/// Guest expiry of the devices in the registry (step 09's registry has no field for it).
pub const GUESTS: &str = "/etc/firstboot/vpn/guests.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Step 09's registry, or only `wg0.conf`.
    Registry,
    /// The older `peers.json`.
    Legacy,
}

#[derive(Clone, Debug)]
pub struct Dev {
    pub name: String,
    pub address: String,
    pub public_key: String,
    pub created_at: u64,
    pub guest_expires_at: Option<u64>,
    pub full_tunnel: bool,
    pub first_handshake: Option<u64>,
    pub origin: Origin,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Guests {
    #[serde(default)]
    pub guests: BTreeMap<String, u64>,
}

pub struct All {
    pub devices: Vec<Dev>,
    pub registry: Option<Registry>,
    pub legacy: Peers,
    pub guests: Guests,
}

pub fn read_registry(cx: &Cx) -> Result<Option<Registry>> {
    match cx.ctx.read(REGISTRY)? {
        Some(t) if !t.trim().is_empty() => {
            Ok(Some(serde_json::from_str(&t).with_context(|| {
                format!("{REGISTRY} is not valid JSON")
            })?))
        }
        _ => Ok(None),
    }
}

pub fn load(cx: &Cx) -> Result<All> {
    let registry = read_registry(cx)?;
    let legacy: Peers = cx.read_json(LEGACY_PEERS)?;
    let guests: Guests = cx.read_json(GUESTS)?;
    let conf = cx.ctx.read(WG_CONF)?.unwrap_or_default();
    let mut devices: Vec<Dev> = Vec::new();
    let push = |d: Dev, devices: &mut Vec<Dev>| {
        if !devices.iter().any(|x| x.public_key == d.public_key) {
            devices.push(d);
        }
    };
    for d in registry.iter().flat_map(|r| r.devices.iter()) {
        push(
            Dev {
                name: d.name.clone(),
                address: d.address.clone(),
                public_key: d.public_key.clone(),
                created_at: d.created,
                guest_expires_at: guests.guests.get(&d.public_key).copied(),
                full_tunnel: d.full_tunnel,
                first_handshake: d.first_handshake,
                origin: Origin::Registry,
            },
            &mut devices,
        );
    }
    for p in &legacy.peers {
        push(
            Dev {
                name: p.name.clone(),
                address: p.address.clone(),
                public_key: p.public_key.clone(),
                created_at: p.created_at,
                guest_expires_at: p.guest_expires_at,
                full_tunnel: p.full_tunnel,
                first_handshake: None,
                origin: Origin::Legacy,
            },
            &mut devices,
        );
    }
    // a peer that only `wg0.conf` knows (written by hand or by an interrupted run)
    for p in wg::conf_peers(&conf) {
        let name = if p.name.is_empty() {
            format!(
                "peer-{}",
                p.public_key
                    .chars()
                    .take(6)
                    .collect::<String>()
                    .replace(['/', '+'], "x")
                    .to_lowercase()
            )
        } else {
            p.name
        };
        push(
            Dev {
                name,
                address: p.address.map(|a| a.to_string()).unwrap_or_default(),
                public_key: p.public_key.clone(),
                created_at: 0,
                guest_expires_at: guests.guests.get(&p.public_key).copied(),
                full_tunnel: false,
                first_handshake: None,
                origin: Origin::Registry,
            },
            &mut devices,
        );
    }
    Ok(All {
        devices,
        registry,
        legacy,
        guests,
    })
}

impl All {
    pub fn find(&self, name: &str) -> Option<&Dev> {
        self.devices.iter().find(|d| d.name == name)
    }

    pub fn keys(&self) -> Vec<&str> {
        self.devices.iter().map(|d| d.public_key.as_str()).collect()
    }

    /// Addresses taken by any device, wherever it is recorded.
    pub fn used_addresses(&self) -> Vec<Ipv4Addr> {
        self.devices
            .iter()
            .filter_map(|d| d.address.parse().ok())
            .collect()
    }
}

pub fn registry_conf_path(name: &str) -> String {
    format!("{DEVICES_DIR}/{name}.conf")
}

pub fn registry_png_path(name: &str) -> String {
    format!("{DEVICES_DIR}/{name}.png")
}

pub fn legacy_conf_path(name: &str) -> String {
    format!("{LEGACY_CLIENTS}/{name}.conf")
}

/// Step 09 allows 1 to 24 characters: lower-case letters, digits and dashes.
pub fn valid_device_name(name: &str) -> bool {
    crate::util::valid_slug(name) && name.len() <= 24
}

pub fn save_registry(cx: &mut Cx, reg: &Registry) -> Result<()> {
    cx.write_json(REGISTRY, reg, 0o600)?;
    Ok(())
}

pub fn save_guests(cx: &mut Cx, g: &Guests) -> Result<()> {
    cx.write_json(GUESTS, g, 0o644)?;
    Ok(())
}

pub fn new_device(
    name: &str,
    address: Ipv4Addr,
    public_key: &str,
    full_tunnel: bool,
    now: u64,
) -> Device {
    Device {
        name: name.into(),
        address: address.to_string(),
        public_key: public_key.into(),
        full_tunnel,
        created: now,
        first_handshake: None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use firstboot_steps::vpn_api::{render_server, Peer as StepPeer, ServerConf};

    pub const PHONE_KEY: &str = "PHONEKEY0000000000000000000000000000000000=";

    /// What step 09 leaves behind: wg0.conf with one device, the registry, the client file.
    pub fn step09_layout(d: &tempfile::TempDir) {
        let conf = render_server(&ServerConf {
            private_key: "SERVERPRIVATE".into(),
            port: 51820,
            address: "10.44.0.1".parse().unwrap(),
            prefix: 24,
            peers: vec![StepPeer {
                name: "phone".into(),
                public_key: PHONE_KEY.into(),
                preshared_key: "PSKPHONE".into(),
                address: "10.44.0.2".parse().unwrap(),
            }],
        });
        let reg = Registry {
            version: 1,
            subnet: "10.44.0.0/24".into(),
            port: 51820,
            endpoint: "203.0.113.5".into(),
            server_public_key: "SERVERPUB=".into(),
            devices: vec![new_device(
                "phone",
                "10.44.0.2".parse().unwrap(),
                PHONE_KEY,
                false,
                1_700_000_000,
            )],
            kernel_unavailable: false,
        };
        for (p, t) in [
            ("etc/wireguard/wg0.conf", conf),
            (
                "etc/firstboot/devices/devices.json",
                serde_json::to_string_pretty(&reg).unwrap(),
            ),
            (
                "etc/firstboot/devices/phone.conf",
                "[Interface]\nPrivateKey = PHONEPRIVATE\nAddress = 10.44.0.2/32\n".into(),
            ),
            ("etc/firstboot/devices/phone.png", "png".into()),
        ] {
            let f = d.path().join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, t).unwrap();
        }
    }

    #[test]
    fn the_step_09_device_is_found() {
        let (cx, d, _s) = cx_with(FakeSys::new());
        step09_layout(&d);
        let all = load(&cx).unwrap();
        assert_eq!(
            all.devices.len(),
            1,
            "the registry and wg0.conf describe one device"
        );
        let p = &all.devices[0];
        assert_eq!(
            (p.name.as_str(), p.address.as_str(), p.origin),
            ("phone", "10.44.0.2", Origin::Registry)
        );
        assert_eq!(
            all.used_addresses(),
            vec!["10.44.0.2".parse::<Ipv4Addr>().unwrap()]
        );
    }

    #[test]
    fn both_registries_are_merged_by_public_key() {
        let (cx, d, _s) = cx_with(FakeSys::new());
        step09_layout(&d);
        // an older CLI device, and a stale legacy copy of the phone
        let legacy = format!(
            r#"{{"peers":[{{"name":"laptop","public_key":"LAPTOPKEY=","address":"10.44.0.3","created_at":5}},{{"name":"old-phone","public_key":"{PHONE_KEY}","address":"10.44.0.2","created_at":4}}]}}"#
        );
        let f = d.path().join("etc/firstboot/vpn/peers.json");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, legacy).unwrap();
        let all = load(&cx).unwrap();
        let names: Vec<&str> = all.devices.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["phone", "laptop"],
            "one entry per key, the registry wins"
        );
        assert_eq!(all.find("laptop").unwrap().origin, Origin::Legacy);
        assert_eq!(all.used_addresses().len(), 2);
    }

    #[test]
    fn a_peer_only_wg0_conf_knows_is_still_listed() {
        let (cx, d, _s) = cx_with(FakeSys::new());
        let f = d.path().join("etc/wireguard/wg0.conf");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, "[Interface]\nAddress = 10.44.0.1/24\n\n[Peer]\nPublicKey = ABCDEF123=\nAllowedIPs = 10.44.0.9/32\n").unwrap();
        let all = load(&cx).unwrap();
        assert_eq!(all.devices[0].address, "10.44.0.9");
        assert!(all.devices[0].name.starts_with("peer-abcdef"));
    }

    #[test]
    fn names_follow_step_09() {
        assert!(valid_device_name("phone") && valid_device_name("a-b-1"));
        assert!(
            !valid_device_name(&"x".repeat(25))
                && !valid_device_name("Phone")
                && !valid_device_name("-x")
        );
    }
}
