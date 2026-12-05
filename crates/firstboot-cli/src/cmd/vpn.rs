//! `firstboot vpn`: WireGuard devices. Each device has a fixed address; the server side is `wg0.conf` and the live interface,
//! the device side is a client file with a QR code. Devices are read from every place a tool recorded one (see `devices`),
//! and new devices are written in the format of step 09.

use std::net::Ipv4Addr;

use anyhow::Result;
use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use firstboot_steps::vpn_api::{Registry, DEVICES_DIR};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::common::{self, WG_CONF, WG_IFACE};
use super::devices::{self, Dev, Origin};
use crate::cx::Cx;
use crate::sys::wg::{self, ClientConf, Peers};
use crate::sys::Cmd;
use crate::util;

const SERVER_INFO: &str = "/etc/firstboot/vpn/server.json";

#[derive(Args, Debug)]
#[command(
    about = "Add a device with a QR code, guests that expire",
    long_about = "Manages the devices that can join your private network (WireGuard). `vpn add` creates the keys, gives the device a fixed\naddress and shows a QR code to scan with the WireGuard app. All of the device's DNS goes through the server (ad blocking, and you\ncan see which device looks up what: tell the people who use your VPN). Split tunnel is the default: only the server's network goes\nthrough the VPN; --full-tunnel sends everything.",
    after_long_help = "Examples:\n  firstboot vpn add \"Phone\"\n  firstboot vpn add \"Visitor\" --guest 7d\n  firstboot vpn list\n  firstboot vpn qr phone\n  firstboot vpn rename phone anna-phone\n  firstboot vpn revoke visitor"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd2,
}

#[derive(Subcommand, Debug)]
enum Cmd2 {
    /// List the devices: address, last handshake, traffic
    List,
    /// Add a device and show its QR code
    #[command(
        after_long_help = "Examples:\n  firstboot vpn add \"Phone\"\n  firstboot vpn add \"Visitor\" --guest 7d\n  firstboot vpn add \"Laptop\" --full-tunnel\n  firstboot vpn add \"Phone\" --endpoint vpn.example.com:51820"
    )]
    Add {
        /// A name such as "Phone" (letters, digits and dashes are kept)
        name: String,
        /// The device stops working after this long (for example 7d)
        #[arg(long, value_name = "DURATION")]
        guest: Option<String>,
        /// Send all the device's traffic through the VPN
        #[arg(long)]
        full_tunnel: bool,
        /// The server's public address and port if it cannot be found (vpn.example.com:51820)
        #[arg(long, value_name = "HOST:PORT")]
        endpoint: Option<String>,
        /// With --json, include the device's configuration file (it holds a private key: for the panel only)
        #[arg(long)]
        reveal: bool,
    },
    /// Show a device's QR code again
    Qr {
        name: String,
        /// With --json, include the configuration file (for the panel only)
        #[arg(long)]
        reveal: bool,
    },
    /// Rename a device
    Rename { old: String, new: String },
    /// Cut a device off and delete its keys
    Revoke { name: String },
    /// Remove the guests whose time is over
    Prune,
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("vpn", |cx| {
        let writes = !matches!(opts.cmd, Cmd2::List | Cmd2::Qr { .. });
        let body = |cx: &mut Cx| -> Result<i32> {
            Ok(match opts.cmd {
                Cmd2::List => list(cx)?,
                Cmd2::Add {
                    name,
                    guest,
                    full_tunnel,
                    endpoint,
                    reveal,
                } => add(cx, &name, guest.as_deref(), full_tunnel, endpoint, reveal)?,
                Cmd2::Qr { name, reveal } => qr(cx, &name, reveal)?,
                Cmd2::Rename { old, new } => rename(cx, &old, &new)?,
                Cmd2::Revoke { name } => revoke(cx, &name)?,
                Cmd2::Prune => prune(cx)?,
            })
        };
        // the device registry and wg0.conf are read, changed and written back together: one process at a time
        if writes {
            common::locked(cx, "vpn", body)?
        } else {
            body(cx)
        }
    })
}

/// The QR code as text. With colour it is black on white (scannable on any theme); without, the blocks are inverted
/// for the usual dark terminal.
pub fn qr_text(data: &str, colour: bool) -> Option<String> {
    use qrcode::{Color, QrCode};
    let code = QrCode::new(data.as_bytes()).ok()?;
    let w = code.width();
    let colors = code.to_colors();
    let quiet = 3usize;
    let size = w + 2 * quiet;
    let dark = |x: usize, y: usize| -> bool {
        if x < quiet || y < quiet || x >= w + quiet || y >= w + quiet {
            return false;
        }
        colors[(y - quiet) * w + (x - quiet)] == Color::Dark
    };
    let mut out = String::new();
    let mut y = 0;
    while y < size {
        if colour {
            out.push_str("\x1b[30;47m");
        }
        for x in 0..size {
            let (t, b) = (dark(x, y), dark(x, y + 1));
            out.push(match (colour, t, b) {
                (true, true, true) => '█',
                (true, true, false) => '▀',
                (true, false, true) => '▄',
                (true, false, false) => ' ',
                (false, true, true) => ' ',
                (false, true, false) => '▄',
                (false, false, true) => '▀',
                (false, false, false) => '█',
            });
        }
        if colour {
            out.push_str("\x1b[0m");
        }
        out.push('\n');
        y += 2;
    }
    Some(out)
}

struct Server {
    address: Ipv4Addr,
    prefix: u8,
    port: u16,
    public_key: String,
    /// `host:port` devices connect to.
    endpoint: String,
    dns: String,
}

#[derive(Default, Deserialize, Serialize)]
struct ServerInfo {
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    dns: String,
}

fn server(cx: &mut Cx, endpoint: Option<String>, reg: Option<&Registry>) -> Result<Server, i32> {
    let Some(conf) = common::wg_server(cx) else {
        cx.warn(
            "WireGuard is not set up on this server",
            "there is no /etc/wireguard/wg0.conf; run: firstboot setup",
        );
        return Err(exit::FAILED);
    };
    let public_key = cx
        .query(Cmd::new("wg").args(["show", WG_IFACE, "public-key"]))
        .filter(|o| o.ok())
        .map(|o| o.stdout.trim().to_string())
        .filter(|k| !k.is_empty())
        .or_else(|| {
            reg.map(|r| r.server_public_key.clone())
                .filter(|k| !k.is_empty())
        })
        .or_else(|| {
            conf.private_key.as_ref().and_then(|k| {
                cx.query(Cmd::new("wg").arg("pubkey").stdin(format!("{k}\n")))
                    .filter(|o| o.ok())
                    .map(|o| o.stdout.trim().to_string())
            })
        });
    let Some(public_key) = public_key else {
        cx.warn(
            "cannot read the server's public key",
            "is wireguard-tools installed?",
        );
        return Err(exit::FAILED);
    };
    let info: ServerInfo = cx.read_json(SERVER_INFO).unwrap_or_default();
    let port = reg.map(|r| r.port).unwrap_or(conf.port);
    let endpoint = endpoint
        .or_else(|| reg.map(|r| r.endpoint.clone()).filter(|e| !e.is_empty()))
        .or_else(|| Some(info.endpoint.clone()).filter(|e| !e.is_empty()))
        .or_else(|| {
            common::host_addresses(cx)
                .into_iter()
                .find(|a| a.is_ipv4() && !util::is_private(*a))
                .map(|a| a.to_string())
        });
    let Some(endpoint) = endpoint else {
        cx.warn(
            "this server's public address is unknown",
            "pass it: firstboot vpn add <name> --endpoint vpn.example.com:51820",
        );
        return Err(exit::WAITING);
    };
    let endpoint = if endpoint.contains(':') {
        endpoint
    } else {
        format!("{endpoint}:{port}")
    };
    let dns = if info.dns.is_empty() {
        conf.address.to_string()
    } else {
        info.dns
    };
    Ok(Server {
        address: conf.address,
        prefix: conf.prefix,
        port,
        public_key,
        endpoint,
        dns,
    })
}

/// Writes the legacy registry and its `wg0.conf` block together.
fn save_legacy(cx: &mut Cx, peers: &Peers) -> Result<()> {
    cx.write_json(devices::LEGACY_PEERS, peers, 0o644)?;
    if let Some(conf) = cx.ctx.read(WG_CONF)? {
        let block = wg::render_peers_block(&peers.peers, cx.now);
        let updated = wg::replace_block(&conf, &block);
        cx.write(WG_CONF, &updated, 0o600)?;
    }
    Ok(())
}

/// Applies `f` to the text of `wg0.conf` and writes it back when it changed.
fn edit_conf(cx: &mut Cx, f: impl FnOnce(&str) -> (String, bool)) -> Result<bool> {
    let Some(conf) = cx.ctx.read(WG_CONF)? else {
        return Ok(false);
    };
    let (new, changed) = f(&conf);
    if changed {
        cx.write(WG_CONF, &new, 0o600)?;
    }
    Ok(changed)
}

#[cfg(unix)]
fn private_dir(p: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
}
#[cfg(not(unix))]
fn private_dir(_: &std::path::Path) {}

fn show_qr(cx: &mut Cx, config: &str) {
    if cx.json() {
        return;
    }
    match qr_text(config, cx.ctx.ui.colour) {
        Some(q) => println!("{q}"),
        None => cx.warn(
            "the configuration is too big for a QR code",
            "import the file instead",
        ),
    }
}

fn origin_name(o: Origin) -> &'static str {
    match o {
        Origin::Registry => "registry",
        Origin::Legacy => "legacy",
    }
}

fn peer_record(cx: &mut Cx, p: &Dev, config: Option<&str>) {
    let mut rec = json!({"kind":"peer","name":p.name,"address":p.address,"public_key":p.public_key,
        "created_at":(p.created_at > 0).then(|| util::rfc3339(p.created_at)),
        "guest_expires_at":p.guest_expires_at.map(util::rfc3339),"full_tunnel":p.full_tunnel,"source":origin_name(p.origin)});
    if let Some(c) = config {
        rec["config"] = json!(c);
    }
    let ev = format!(
        "{} · {}{}",
        p.address,
        if p.full_tunnel {
            "full tunnel"
        } else {
            "split tunnel"
        },
        p.guest_expires_at
            .map(|e| format!(
                " · guest, ends in {}",
                util::fmt_duration(e.saturating_sub(cx.now))
            ))
            .unwrap_or_default()
    );
    cx.emit(Tag::Ok, &format!("Device {}", p.name), Some(&ev), rec);
}

fn add(
    cx: &mut Cx,
    display: &str,
    guest: Option<&str>,
    full_tunnel: bool,
    endpoint: Option<String>,
    reveal: bool,
) -> Result<i32> {
    let name = util::slugify(display);
    if !devices::valid_device_name(&name) {
        return Ok(cx.fail(
            "give the device a name of 1 to 24 letters, digits and dashes",
            "for example \"Phone\"",
        ));
    }
    let guest_secs = match guest {
        None => None,
        Some(g) => match util::parse_duration(g).filter(|s| *s >= 3600) {
            Some(s) => Some(s),
            None => {
                cx.emit(
                    Tag::Fail,
                    &format!("`{g}` is not a duration of an hour or more"),
                    Some("try 7d"),
                    json!({"usage":true}),
                );
                return Ok(exit::USAGE);
            }
        },
    };
    let all = devices::load(cx)?;
    if all.find(&name).is_some() {
        return Ok(cx.fail(
            &format!("a device named {name} exists"),
            "see: firstboot vpn list",
        ));
    }
    let srv = match server(cx, endpoint, all.registry.as_ref()) {
        Ok(s) => s,
        Err(c) => return Ok(c),
    };
    // the next free address after every device of every registry
    let Some(address) = wg::next_address(srv.address, srv.prefix, &all.used_addresses()) else {
        return Ok(cx.fail(
            "the VPN network is full",
            "no free address is left in the subnet",
        ));
    };

    let secret = |cx: &Cx, args: &[&str], stdin: Option<String>| {
        let mut c = Cmd::new("wg").args(args);
        if let Some(s) = stdin {
            c = c.stdin(s);
        }
        cx.query(c)
            .filter(|o| o.ok())
            .map(|o| o.stdout.trim().to_string())
            .filter(|k| !k.is_empty())
    };
    let Some(private_key) = secret(cx, &["genkey"], None) else {
        return Ok(cx.fail(
            "cannot create keys",
            "is wireguard-tools installed? (apt install wireguard-tools)",
        ));
    };
    let Some(public_key) = secret(cx, &["pubkey"], Some(format!("{private_key}\n"))) else {
        return Ok(cx.fail("cannot derive the public key", ""));
    };
    let Some(psk) = secret(cx, &["genpsk"], None) else {
        return Ok(cx.fail("cannot create the preshared key", ""));
    };
    if all.keys().contains(&public_key.as_str()) {
        return Ok(cx.fail("that key is already a device", "try again"));
    }

    let subnet = {
        let mask = u32::MAX << (32 - srv.prefix as u32);
        format!(
            "{}/{}",
            Ipv4Addr::from(u32::from(srv.address) & mask),
            srv.prefix
        )
    };
    let allowed = if full_tunnel {
        "0.0.0.0/0, ::/0".to_string()
    } else {
        subnet.clone()
    };
    let config = wg::render_client_conf(&ClientConf {
        private_key: &private_key,
        address: &address.to_string(),
        dns: &srv.dns,
        server_public_key: &srv.public_key,
        endpoint: &srv.endpoint,
        allowed_ips: &allowed,
        preshared_key: Some(&psk),
    });

    // the client file, the registry and wg0.conf: all in the format of step 09
    if !cx.ctx.dry_run {
        std::fs::create_dir_all(cx.path(DEVICES_DIR))?;
        private_dir(&cx.path(DEVICES_DIR));
    }
    cx.write(&devices::registry_conf_path(&name), &config, 0o600)?;
    let mut reg = all.registry.clone().unwrap_or_else(|| Registry {
        version: 1,
        subnet,
        port: srv.port,
        endpoint: srv
            .endpoint
            .rsplit_once(':')
            .map(|(h, _)| h.to_string())
            .unwrap_or_default(),
        server_public_key: srv.public_key.clone(),
        devices: Vec::new(),
        kernel_unavailable: false,
    });
    reg.devices.push(devices::new_device(
        &name,
        address,
        &public_key,
        full_tunnel,
        cx.now,
    ));
    devices::save_registry(cx, &reg)?;
    edit_conf(cx, |c| {
        let n = wg::add_peer_block(c, &name, &public_key, &psk, address);
        let changed = n != c;
        (n, changed)
    })?;
    if let Some(secs) = guest_secs {
        let mut g = all.guests;
        g.guests.insert(public_key.clone(), cx.now + secs);
        devices::save_guests(cx, &g)?;
    }

    match cx.mutate(
        Cmd::new("wg")
            .args([
                "set",
                WG_IFACE,
                "peer",
                &public_key,
                "preshared-key",
                "/dev/stdin",
                "allowed-ips",
                &format!("{address}/32"),
            ])
            .stdin(format!("{psk}\n")),
    ) {
        Some(o) if o.ok() => cx.ok(
            "The device is allowed on the server",
            &format!("{WG_IFACE} · {address}"),
        ),
        Some(o) => cx.warn(
            &format!("{WG_IFACE} is not running, so the device is saved but not live"),
            &o.reason(),
        ),
        None => cx.warn(
            "wireguard-tools is not installed",
            "the device is saved but not live",
        ),
    }
    if guest_secs.is_some() {
        ensure_prune_timer(cx)?;
    }
    let dev = Dev {
        name: name.clone(),
        address: address.to_string(),
        public_key,
        created_at: cx.now,
        guest_expires_at: guest_secs.map(|s| cx.now + s),
        full_tunnel,
        first_handshake: None,
        origin: Origin::Registry,
    };
    peer_record(cx, &dev, reveal.then_some(config.as_str()));
    cx.info(&format!(
        "Scan this code with the WireGuard app (or import {}):",
        cx.path(&devices::registry_conf_path(&name)).display()
    ));
    show_qr(cx, &config);
    cx.info(&format!(
        "Its DNS goes through this server. Server endpoint: {}",
        srv.endpoint
    ));
    cx.next("firstboot vpn list");
    Ok(exit::DONE)
}

fn ensure_prune_timer(cx: &mut Cx) -> Result<()> {
    let exe = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|p| !p.contains("target/"))
        .unwrap_or_else(|| "/usr/local/bin/firstboot".into());
    let service = format!("[Unit]\nDescription=Remove expired FirstBoot VPN guests\n\n[Service]\nType=oneshot\nExecStart={exe} vpn prune\n");
    let timer = "[Unit]\nDescription=Remove expired FirstBoot VPN guests every hour\n\n[Timer]\nOnCalendar=hourly\nRandomizedDelaySec=300\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n";
    let a = cx.write(
        "/etc/systemd/system/firstboot-vpn-prune.service",
        &service,
        0o644,
    )?;
    let b = cx.write(
        "/etc/systemd/system/firstboot-vpn-prune.timer",
        timer,
        0o644,
    )?;
    if a || b {
        cx.mutate(Cmd::new("systemctl").arg("daemon-reload"));
    }
    cx.mutate(Cmd::new("systemctl").args(["enable", "--now", "firstboot-vpn-prune.timer"]));
    Ok(())
}

fn list(cx: &mut Cx) -> Result<i32> {
    let all = devices::load(cx)?;
    let live = cx
        .query(Cmd::new("wg").args(["show", WG_IFACE, "dump"]))
        .filter(|o| o.ok())
        .map(|o| wg::parse_dump(&o.stdout));
    if all.devices.is_empty() && live.as_ref().is_none_or(|l| l.is_empty()) {
        cx.info("No device yet. Add one with: firstboot vpn add \"Phone\"");
        if live.is_none() && common::wg_server(cx).is_none() {
            cx.warn(
                "WireGuard is not set up on this server",
                "run: firstboot setup",
            );
            return Ok(exit::FAILED);
        }
        return Ok(exit::DONE);
    }
    let now = cx.now;
    let mut attention = false;
    for p in &all.devices {
        let l = live
            .as_ref()
            .and_then(|l| l.iter().find(|l| l.public_key == p.public_key));
        let (hs, rx, tx, ep) = l
            .map(|l| (l.latest_handshake, l.rx, l.tx, l.endpoint.clone()))
            .unwrap_or_default();
        let online = wg::online(hs, now);
        let expired = p.guest_expires_at.is_some_and(|e| e <= now);
        let mut ev = format!(
            "{} · {} · handshake {} · ↓{} ↑{}",
            p.address,
            if online { "online" } else { "offline" },
            util::ago(now, hs),
            util::fmt_bytes(tx),
            util::fmt_bytes(rx)
        );
        if let Some(e) = p.guest_expires_at {
            ev.push_str(&if e > now {
                format!(" · guest, ends in {}", util::fmt_duration(e - now))
            } else {
                " · guest EXPIRED".into()
            });
        }
        if live.is_none() {
            ev.push_str(" · interface down");
        }
        let tag = if expired {
            attention = true;
            Tag::Warn
        } else if online {
            Tag::Ok
        } else {
            Tag::Skip
        };
        cx.emit(
            tag,
            &p.name,
            Some(&ev),
            json!({"kind":"peer","name":p.name,"address":p.address,"public_key":p.public_key,"online":online,
                   "last_handshake":(hs>0).then(|| util::rfc3339(hs)),"rx_bytes":rx,"tx_bytes":tx,"endpoint":ep,
                   "guest_expires_at":p.guest_expires_at.map(util::rfc3339),"expired":expired,"full_tunnel":p.full_tunnel,
                   "source":origin_name(p.origin),
                   "first_handshake":p.first_handshake.map(util::rfc3339)}),
        );
    }
    let known = all.keys();
    for l in live
        .iter()
        .flatten()
        .filter(|l| !known.contains(&l.public_key.as_str()))
    {
        attention = true;
        cx.emit(
            Tag::Warn,
            "a peer FirstBoot does not know",
            Some(&format!(
                "{}…",
                l.public_key.chars().take(8).collect::<String>()
            )),
            json!({"kind":"peer","name":null,"public_key":l.public_key,"unknown":true}),
        );
    }
    if attention {
        cx.next("firstboot vpn prune");
    }
    Ok(i32::from(attention))
}

/// The client file of a device, wherever a tool put it. Err(message) when it exists but cannot be read.
fn read_client_file(cx: &Cx, name: &str) -> std::result::Result<Option<String>, String> {
    for path in [
        devices::registry_conf_path(name),
        devices::legacy_conf_path(name),
    ] {
        match cx.ctx.read(&path) {
            Ok(Some(t)) => return Ok(Some(t)),
            Ok(None) => {}
            Err(e) => return Err(format!("{path} cannot be read (run as root): {e:#}")),
        }
    }
    Ok(None)
}

fn qr(cx: &mut Cx, name: &str, reveal: bool) -> Result<i32> {
    let name = util::slugify(name);
    let all = devices::load(cx)?;
    let Some(p) = all.find(&name).cloned() else {
        return Ok(cx.fail(
            &format!("no device named {name}"),
            "see: firstboot vpn list",
        ));
    };
    let config = match read_client_file(cx, &name) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return Ok(cx.fail(
                &format!("the file of {name} is missing"),
                "revoke it and add it again",
            ))
        }
        Err(e) => return Ok(cx.fail(&format!("cannot show the code of {name}"), &e)),
    };
    peer_record(cx, &p, reveal.then_some(config.as_str()));
    show_qr(cx, &config);
    Ok(exit::DONE)
}

/// Moves a client file (and its PNG) to the new name, in the folder it is in.
fn move_client_files(cx: &mut Cx, old: &str, new: &str) -> Result<()> {
    for (from, to, mode) in [
        (
            devices::registry_conf_path(old),
            devices::registry_conf_path(new),
            0o600,
        ),
        (
            devices::legacy_conf_path(old),
            devices::legacy_conf_path(new),
            0o600,
        ),
    ] {
        if let Some(text) = cx.ctx.read(&from)? {
            cx.write(&to, &text, mode)?;
            if !cx.ctx.dry_run {
                let _ = std::fs::remove_file(cx.path(&from));
            }
        }
    }
    let png = cx.path(&devices::registry_png_path(old));
    if png.exists() && !cx.ctx.dry_run {
        std::fs::rename(png, cx.path(&devices::registry_png_path(new)))?;
    }
    Ok(())
}

fn rename(cx: &mut Cx, old: &str, new: &str) -> Result<i32> {
    let (old, new) = (util::slugify(old), util::slugify(new));
    if !devices::valid_device_name(&new) {
        return Ok(cx.fail(
            "give the device a name of 1 to 24 letters, digits and dashes",
            "",
        ));
    }
    let all = devices::load(cx)?;
    if all.find(&new).is_some() {
        return Ok(cx.fail(&format!("a device named {new} exists"), ""));
    }
    let Some(dev) = all.find(&old).cloned() else {
        return Ok(cx.fail(&format!("no device named {old}"), "see: firstboot vpn list"));
    };
    if let Some(mut reg) = all.registry.clone() {
        if let Some(d) = reg
            .devices
            .iter_mut()
            .find(|d| d.public_key == dev.public_key)
        {
            d.name = new.clone();
            devices::save_registry(cx, &reg)?;
        }
    }
    let mut legacy = all.legacy.clone();
    if let Some(p) = legacy
        .peers
        .iter_mut()
        .find(|p| p.public_key == dev.public_key)
    {
        p.name = new.clone();
        save_legacy(cx, &legacy)?;
    }
    // the `# device:` comment (a legacy peer inside the marker block keeps the comment the block renders)
    edit_conf(cx, |c| {
        let in_block = legacy.peers.iter().any(|p| p.public_key == dev.public_key);
        if in_block {
            (c.to_string(), false)
        } else {
            wg::rename_peer_block(c, &dev.public_key, &new)
        }
    })?;
    move_client_files(cx, &old, &new)?;
    cx.ok(
        &format!("{old} is now called {new}"),
        "the keys and the address did not change",
    );
    Ok(exit::DONE)
}

/// Removes a device everywhere: both registries, its sections of `wg0.conf`, its files, the live peer.
fn remove_device(cx: &mut Cx, all: &devices::All, dev: &Dev) -> Result<()> {
    if let Some(mut reg) = all.registry.clone() {
        let before = reg.devices.len();
        reg.devices.retain(|d| d.public_key != dev.public_key);
        if reg.devices.len() != before {
            devices::save_registry(cx, &reg)?;
        }
    }
    let mut legacy = all.legacy.clone();
    let before = legacy.peers.len();
    legacy.peers.retain(|p| p.public_key != dev.public_key);
    if legacy.peers.len() != before {
        save_legacy(cx, &legacy)?;
    }
    // the sections written by step 09 (and any stray copy); the marker block is not touched here
    edit_conf(cx, |c| wg::remove_peer_block(c, &dev.public_key))?;
    if all.guests.guests.contains_key(&dev.public_key) {
        let mut g = devices::Guests {
            guests: all.guests.guests.clone(),
        };
        g.guests.remove(&dev.public_key);
        devices::save_guests(cx, &g)?;
    }
    cx.mutate(Cmd::new("wg").args(["set", WG_IFACE, "peer", &dev.public_key, "remove"]));
    if !cx.ctx.dry_run {
        for p in [
            devices::registry_conf_path(&dev.name),
            devices::registry_png_path(&dev.name),
            devices::legacy_conf_path(&dev.name),
        ] {
            let _ = std::fs::remove_file(cx.path(&p));
        }
    }
    Ok(())
}

fn revoke(cx: &mut Cx, name: &str) -> Result<i32> {
    let name = util::slugify(name);
    let all = devices::load(cx)?;
    let Some(dev) = all.find(&name).cloned() else {
        return Ok(cx.fail(
            &format!("no device named {name}"),
            "see: firstboot vpn list",
        ));
    };
    crate::confirm_r!(
        cx,
        &format!("Cut {name} off and delete its keys? It will need a new QR code to come back.")
    );
    remove_device(cx, &all, &dev)?;
    cx.ok(
        &format!("{name} is revoked"),
        "its keys are deleted and it can no longer connect",
    );
    Ok(exit::DONE)
}

fn prune(cx: &mut Cx) -> Result<i32> {
    let now = cx.now;
    let all = devices::load(cx)?;
    let gone: Vec<Dev> = all
        .devices
        .iter()
        .filter(|p| p.guest_expires_at.is_some_and(|e| e <= now))
        .cloned()
        .collect();
    let mut current = all;
    for d in &gone {
        remove_device(cx, &current, d)?;
        // the next removal must see what this one wrote
        if !cx.ctx.dry_run {
            current = devices::load(cx)?;
        }
        cx.ok(&format!("guest {} expired and was removed", d.name), "");
    }
    if gone.is_empty() {
        cx.ok("no guest has expired", "");
    }
    Ok(exit::DONE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::devices::tests::{step09_layout, PHONE_KEY};
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;
    use firstboot_steps::vpn_api::{parse_server, render_server};

    const CONF: &str =
        "[Interface]\nAddress = 10.44.0.1/24\nListenPort = 51820\nPrivateKey = SERVERPRIVATE\n";

    fn sys() -> FakeSys {
        FakeSys::new()
            .on("wg show wg0 public-key", Out::good("SERVERPUB=\n"))
            .on("wg genkey", Out::good("CLIENTPRIVATE=\n"))
            .on("wg pubkey", Out::good("CLIENTPUB=\n"))
            .on("wg genpsk", Out::good("CLIENTPSK=\n"))
            .on(
                "ip -o addr",
                Out::good("2: eth0    inet 203.0.113.5/24 scope global eth0\n"),
            )
    }

    fn setup(d: &tempfile::TempDir) {
        let f = d.path().join("etc/wireguard/wg0.conf");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, CONF).unwrap();
    }

    fn conf(d: &tempfile::TempDir) -> String {
        std::fs::read_to_string(d.path().join("etc/wireguard/wg0.conf")).unwrap()
    }

    fn registry(d: &tempfile::TempDir) -> Registry {
        serde_json::from_str(
            &std::fs::read_to_string(d.path().join("etc/firstboot/devices/devices.json")).unwrap(),
        )
        .unwrap()
    }

    fn add_opts(name: &str, guest: Option<&str>) -> Opts {
        Opts {
            cmd: Cmd2::Add {
                name: name.into(),
                guest: guest.map(String::from),
                full_tunnel: false,
                endpoint: None,
                reveal: false,
            },
        }
    }

    fn dump_with_phone(handshake: u64) -> String {
        format!("SRV\tSRVPUB\t51820\toff\n{PHONE_KEY}\tPSK\t127.0.0.1:5\t10.44.0.2/32\t{handshake}\t1048576\t2097152\t25\n")
    }

    #[test]
    fn qr_has_the_right_shape() {
        let q = qr_text("hello", false).unwrap();
        let lines: Vec<&str> = q.lines().collect();
        assert!(lines.len() > 10);
        let w = lines[0].chars().count();
        assert!(lines.iter().all(|l| l.chars().count() == w));
        assert!(qr_text("hello", true).unwrap().starts_with("\x1b[30;47m"));
        assert!(qr_text(&"x".repeat(9000), false).is_none());
    }

    #[test]
    fn add_writes_the_format_of_step_09() {
        let (mut cx, d, s) = cx_with(sys());
        setup(&d);
        assert_eq!(run(add_opts("Phone", None), &mut cx), 0, "{:?}", tags(&cx));
        let reg = registry(&d);
        assert_eq!(
            (
                reg.devices[0].name.as_str(),
                reg.devices[0].address.as_str()
            ),
            ("phone", "10.44.0.2")
        );
        assert_eq!(
            (
                reg.subnet.as_str(),
                reg.port,
                reg.server_public_key.as_str()
            ),
            ("10.44.0.0/24", 51820, "SERVERPUB=")
        );
        let text = conf(&d);
        assert!(text.contains("SERVERPRIVATE") && text.contains("# device: phone\n[Peer]\nPublicKey = CLIENTPUB=\nPresharedKey = CLIENTPSK=\nAllowedIPs = 10.44.0.2/32"));
        assert!(
            !text.contains("BEGIN firstboot"),
            "no marker block for new devices"
        );
        let client =
            std::fs::read_to_string(d.path().join("etc/firstboot/devices/phone.conf")).unwrap();
        assert!(
            client.contains("PrivateKey = CLIENTPRIVATE=")
                && client.contains("PresharedKey = CLIENTPSK=")
                && client.contains("Endpoint = 203.0.113.5:51820")
                && client.contains("AllowedIPs = 10.44.0.0/24")
                && client.contains("DNS = 10.44.0.1")
        );
        assert!(s
            .calls()
            .iter()
            .any(|c| c
                == "wg set wg0 peer CLIENTPUB= preshared-key /dev/stdin allowed-ips 10.44.0.2/32"));
        assert!(
            !s.calls().join(" ").contains("CLIENTPSK")
                && !s.calls().join(" ").contains("CLIENTPRIVATE"),
            "secrets only on stdin"
        );
        assert_eq!(
            s.stdins
                .borrow()
                .iter()
                .filter(|(_, t)| t.contains("CLIENTPSK="))
                .count(),
            1
        );
        assert!(!cx.records.iter().any(
            |r| r.to_string().contains("CLIENTPRIVATE") || r.to_string().contains("CLIENTPSK")
        ));
    }

    #[test]
    fn a_new_device_takes_the_next_address_after_both_registries() {
        let (mut cx, d, _s) = cx_with(sys());
        step09_layout(&d);
        // an older CLI device holds .3
        let f = d.path().join("etc/firstboot/vpn/peers.json");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, r#"{"peers":[{"name":"tablet","public_key":"TABLETKEY=","address":"10.44.0.3","created_at":5}]}"#).unwrap();
        assert_eq!(run(add_opts("Laptop", None), &mut cx), 0, "{:?}", tags(&cx));
        let reg = registry(&d);
        let laptop = reg.devices.iter().find(|x| x.name == "laptop").unwrap();
        assert_eq!(laptop.address, "10.44.0.4");
        assert_eq!(reg.devices.len(), 2, "the phone is kept");
        // the step 09 endpoint of the registry is used
        let client =
            std::fs::read_to_string(d.path().join("etc/firstboot/devices/laptop.conf")).unwrap();
        assert!(client.contains("Endpoint = 203.0.113.5:51820"));
        assert_eq!(
            run(add_opts("phone", None), &mut cx),
            1,
            "the first device's name is taken"
        );
    }

    #[test]
    fn wg0_conf_of_step_09_plus_a_cli_device_round_trips() {
        let (mut cx, d, _s) = cx_with(sys());
        step09_layout(&d);
        assert_eq!(run(add_opts("Laptop", None), &mut cx), 0);
        let text = conf(&d);
        let parsed = parse_server(&text).expect("step 09 can read what the CLI wrote");
        assert_eq!(parsed.private_key, "SERVERPRIVATE");
        let names: Vec<(&str, String)> = parsed
            .peers
            .iter()
            .map(|p| (p.name.as_str(), p.address.to_string()))
            .collect();
        assert_eq!(
            names,
            vec![
                ("phone", "10.44.0.2".to_string()),
                ("laptop", "10.44.0.3".to_string())
            ]
        );
        // and step 09 writing it again keeps both, byte for byte after its own rendering
        let again = render_server(&parsed);
        assert_eq!(parse_server(&again).unwrap(), parsed);
        assert_eq!(again.matches("PublicKey").count(), 2, "no duplicate keys");
    }

    #[test]
    fn list_shows_the_first_device_with_handshake_and_traffic() {
        let (mut cx, d, _s) = cx_with(sys().on(
            "wg show wg0 dump",
            Out::good(&dump_with_phone(1_799_999_900)),
        ));
        step09_layout(&d);
        assert_eq!(run(Opts { cmd: Cmd2::List }, &mut cx), 0, "{:?}", tags(&cx));
        let r = cx.records.iter().find(|r| r["kind"] == "peer").unwrap();
        assert_eq!(
            (
                r["name"].as_str(),
                r["address"].as_str(),
                r["online"].clone()
            ),
            (Some("phone"), Some("10.44.0.2"), json!(true))
        );
        assert_eq!(
            (
                r["rx_bytes"].clone(),
                r["tx_bytes"].clone(),
                r["source"].as_str()
            ),
            (json!(1_048_576), json!(2_097_152), Some("registry"))
        );
        assert!(r["last_handshake"].is_string());
        assert!(
            !cx.records.iter().any(|r| r["unknown"] == true),
            "the first device is known"
        );
    }

    #[test]
    fn list_merges_both_registries() {
        let (mut cx, d, _s) = cx_with(sys().on("wg show wg0 dump", Out::good(&dump_with_phone(0))));
        step09_layout(&d);
        let f = d.path().join("etc/firstboot/vpn/peers.json");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, r#"{"peers":[{"name":"tablet","public_key":"TABLETKEY=","address":"10.44.0.3","created_at":5}]}"#).unwrap();
        run(Opts { cmd: Cmd2::List }, &mut cx);
        let names: Vec<_> = cx
            .records
            .iter()
            .filter(|r| r["kind"] == "peer")
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, vec!["phone", "tablet"]);
    }

    #[test]
    fn revoke_removes_the_first_device_everywhere_and_nothing_else() {
        let (mut cx, d, s) = cx_with(sys());
        step09_layout(&d);
        // a legacy device with its marker block, and a CLI device written in step 09's format
        let f = d.path().join("etc/firstboot/vpn/peers.json");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, r#"{"peers":[{"name":"tablet","public_key":"TABLETKEY=","address":"10.44.0.3","created_at":5}]}"#).unwrap();
        std::fs::write(d.path().join("etc/wireguard/wg0.conf"), format!("{}\n# BEGIN firstboot peers\n# tablet\n[Peer]\nPublicKey = TABLETKEY=\nAllowedIPs = 10.44.0.3/32\n\n# END firstboot peers\n", conf(&d).trim_end())).unwrap();
        assert_eq!(run(add_opts("Laptop", None), &mut cx), 0);
        cx.yes = true;
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Revoke {
                        name: "phone".into()
                    }
                },
                &mut cx
            ),
            0,
            "{:?}",
            tags(&cx)
        );
        let text = conf(&d);
        assert!(
            !text.contains(PHONE_KEY)
                && !text.contains("# device: phone")
                && !text.contains("PSKPHONE"),
            "{text}"
        );
        assert!(
            text.contains("TABLETKEY=")
                && text.contains("# BEGIN firstboot peers")
                && text.contains("# END firstboot peers"),
            "the marker block is untouched: {text}"
        );
        assert!(text.contains("# device: laptop") && text.contains("PrivateKey = SERVERPRIVATE"));
        let names: Vec<String> = registry(&d).devices.into_iter().map(|x| x.name).collect();
        assert_eq!(names, vec!["laptop"]);
        assert!(
            !d.path().join("etc/firstboot/devices/phone.conf").exists()
                && !d.path().join("etc/firstboot/devices/phone.png").exists()
        );
        assert!(d.path().join("etc/firstboot/devices/laptop.conf").exists());
        assert!(s
            .calls()
            .iter()
            .any(|c| *c == format!("wg set wg0 peer {PHONE_KEY} remove")));
        assert!(!s
            .calls()
            .iter()
            .any(|c| c.contains("TABLETKEY") && c.contains("remove")));
    }

    #[test]
    fn revoke_needs_a_yes() {
        let (mut cx, d, _s) = cx_with(sys());
        step09_layout(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Revoke {
                        name: "phone".into()
                    }
                },
                &mut cx
            ),
            3
        );
        assert!(conf(&d).contains(PHONE_KEY));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Revoke {
                        name: "ghost".into()
                    }
                },
                &mut cx
            ),
            1
        );
    }

    #[test]
    fn a_legacy_device_is_still_revoked_from_its_block() {
        let (mut cx, d, _s) = cx_with(sys());
        setup(&d);
        // legacy: peers.json and the block
        let f = d.path().join("etc/firstboot/vpn/peers.json");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, r#"{"peers":[{"name":"tablet","public_key":"TABLETKEY=","address":"10.44.0.2","created_at":5}]}"#).unwrap();
        std::fs::write(d.path().join("etc/wireguard/wg0.conf"), format!("{CONF}\n# BEGIN firstboot peers\n# tablet\n[Peer]\nPublicKey = TABLETKEY=\nAllowedIPs = 10.44.0.2/32\n\n# END firstboot peers\n")).unwrap();
        cx.yes = true;
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Revoke {
                        name: "tablet".into()
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(!conf(&d).contains("TABLETKEY") && conf(&d).contains("PrivateKey = SERVERPRIVATE"));
        assert!(
            std::fs::read_to_string(d.path().join("etc/firstboot/vpn/peers.json"))
                .unwrap()
                .contains("[]")
        );
    }

    #[test]
    fn rename_updates_the_registry_the_comment_and_the_files() {
        let (mut cx, d, _s) = cx_with(sys());
        step09_layout(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Rename {
                        old: "phone".into(),
                        new: "Anna Phone".into()
                    }
                },
                &mut cx
            ),
            0,
            "{:?}",
            tags(&cx)
        );
        assert_eq!(registry(&d).devices[0].name, "anna-phone");
        let text = conf(&d);
        assert!(
            text.contains("# device: anna-phone\n[Peer]\nPublicKey = PHONEKEY")
                && !text.contains("# device: phone")
        );
        assert_eq!(text.matches("PublicKey").count(), 1);
        assert!(
            d.path()
                .join("etc/firstboot/devices/anna-phone.conf")
                .exists()
                && d.path()
                    .join("etc/firstboot/devices/anna-phone.png")
                    .exists()
        );
        assert!(!d.path().join("etc/firstboot/devices/phone.conf").exists());
        assert_eq!(parse_server(&text).unwrap().peers[0].name, "anna-phone");
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Rename {
                        old: "anna-phone".into(),
                        new: "x".repeat(30)
                    }
                },
                &mut cx
            ),
            1,
            "step 09 allows 24 characters"
        );
    }

    #[test]
    fn qr_shows_the_client_file_of_the_first_device() {
        let (mut cx, d, _s) = cx_with(sys());
        step09_layout(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Qr {
                        name: "phone".into(),
                        reveal: false
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(
            !cx.records
                .iter()
                .any(|r| r.to_string().contains("PHONEPRIVATE")),
            "no secret without --reveal"
        );
        cx.records.clear();
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Qr {
                        name: "phone".into(),
                        reveal: true
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(cx.records.iter().any(|r| r["config"]
            .as_str()
            .is_some_and(|c| c.contains("PHONEPRIVATE"))));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Qr {
                        name: "ghost".into(),
                        reveal: false
                    }
                },
                &mut cx
            ),
            1
        );
        std::fs::remove_file(d.path().join("etc/firstboot/devices/phone.conf")).unwrap();
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Qr {
                        name: "phone".into(),
                        reveal: false
                    }
                },
                &mut cx
            ),
            1
        );
    }

    #[test]
    fn a_guest_of_the_registry_expires_and_is_pruned() {
        let (mut cx, d, s) = cx_with(sys());
        step09_layout(&d);
        assert_eq!(run(add_opts("Visitor", Some("7d")), &mut cx), 0);
        assert!(d
            .path()
            .join("etc/systemd/system/firstboot-vpn-prune.timer")
            .exists());
        assert!(s.called("systemctl enable --now firstboot-vpn-prune.timer"));
        assert!(
            std::fs::read_to_string(d.path().join("etc/firstboot/vpn/guests.json"))
                .unwrap()
                .contains("CLIENTPUB=")
        );
        cx.now += 8 * 86_400;
        assert_eq!(run(Opts { cmd: Cmd2::Prune }, &mut cx), 0);
        let names: Vec<String> = registry(&d).devices.into_iter().map(|x| x.name).collect();
        assert_eq!(names, vec!["phone"], "the guest went, the phone stayed");
        assert!(!conf(&d).contains("CLIENTPUB=") && conf(&d).contains(PHONE_KEY));
        assert!(!d.path().join("etc/firstboot/devices/visitor.conf").exists());
        assert!(s.called("wg set wg0 peer CLIENTPUB= remove"));
        assert!(
            std::fs::read_to_string(d.path().join("etc/firstboot/vpn/guests.json"))
                .unwrap()
                .contains("{}")
        );
    }

    #[test]
    fn a_device_is_never_written_twice() {
        let (mut cx, d, _s) = cx_with(sys());
        setup(&d);
        assert_eq!(run(add_opts("Phone", None), &mut cx), 0);
        // the fake returns the same key again: refused instead of a duplicate section
        assert_eq!(run(add_opts("Laptop", None), &mut cx), 1);
        assert_eq!(conf(&d).matches("PublicKey").count(), 1);
    }

    #[test]
    fn full_tunnel_and_reveal_for_the_panel() {
        let (mut cx, d, _s) = cx_with(sys());
        setup(&d);
        let o = Opts {
            cmd: Cmd2::Add {
                name: "Phone".into(),
                guest: None,
                full_tunnel: true,
                endpoint: Some("vpn.example.com".into()),
                reveal: true,
            },
        };
        assert_eq!(run(o, &mut cx), 0);
        let r = cx.records.iter().find(|r| r["kind"] == "peer").unwrap();
        let c = r["config"].as_str().unwrap();
        assert!(
            c.contains("Endpoint = vpn.example.com:51820")
                && c.contains("AllowedIPs = 0.0.0.0/0, ::/0")
        );
        assert!(registry(&d).devices[0].full_tunnel);
    }

    #[test]
    fn no_wireguard_is_said_plainly() {
        let (mut cx, _d, _s) = cx_with(sys());
        assert_eq!(run(add_opts("Phone", None), &mut cx), 1);
        assert!(has(&cx, "warn", "WireGuard is not set up"));
    }

    #[test]
    fn dry_run_changes_nothing() {
        let (mut cx, d, _s) = cx_with(sys());
        step09_layout(&d);
        let before = conf(&d);
        cx.ctx.dry_run = true;
        cx.yes = true;
        assert_eq!(run(add_opts("Laptop", None), &mut cx), 0);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Revoke {
                        name: "phone".into()
                    }
                },
                &mut cx
            ),
            0
        );
        assert_eq!(conf(&d), before);
        assert!(d.path().join("etc/firstboot/devices/phone.conf").exists());
    }
}
