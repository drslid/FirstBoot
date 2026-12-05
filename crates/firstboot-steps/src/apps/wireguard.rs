//! Step 09: WireGuard. The kernel's own VPN, `wg-quick@wg0`, a private subnet, a fixed address per device, and a QR
//! code for the first device. The step ends in `Waiting` (exit code 3) until that device has made a handshake.

use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use anyhow::{anyhow, ensure, Context, Result};
use firstboot_core::{Ctx, Risk, Step, StepError};
use serde::{Deserialize, Serialize};

use super::util::{self, extra, Subnet};

const UNIT: &str = "wg-quick@wg0";
const WG_CONF: &str = "/etc/wireguard/wg0.conf";
pub const DEVICES_DIR: &str = "/etc/firstboot/devices";
pub const REGISTRY: &str = "/etc/firstboot/devices/devices.json";
pub const DEFAULT_PORT: u16 = 51820;

/// A device as the panel and Blocky see it. No secret is stored here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub name: String,
    pub address: String,
    pub public_key: String,
    #[serde(default)]
    pub full_tunnel: bool,
    pub created: u64,
    /// Unix time of the first handshake FirstBoot saw from this device.
    #[serde(default)]
    pub first_handshake: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registry {
    pub version: u32,
    pub subnet: String,
    pub port: u16,
    /// What the devices connect to: an address now, a name (`vpn.<domain>`) once a domain exists.
    pub endpoint: String,
    pub server_public_key: String,
    pub devices: Vec<Device>,
    /// Set in sandbox mode when the host kernel cannot create a WireGuard interface.
    #[serde(default)]
    pub kernel_unavailable: bool,
}

pub fn load_registry(ctx: &Ctx) -> Result<Option<Registry>> {
    util::read_json(ctx, REGISTRY)
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering and parsing (pure)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub name: String,
    pub public_key: String,
    pub preshared_key: String,
    pub address: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerConf {
    pub private_key: String,
    pub port: u16,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub peers: Vec<Peer>,
}

pub fn render_server(c: &ServerConf) -> String {
    let mut peers = c.peers.clone();
    peers.sort_by_key(|p| p.address);
    let mut out = format!(
        "# Written by FirstBoot (step 09). Edit through `firstboot vpn`, not by hand.\n\
         [Interface]\nAddress = {}/{}\nListenPort = {}\nPrivateKey = {}\n",
        c.address, c.prefix, c.port, c.private_key
    );
    for p in peers {
        out.push_str(&format!(
            "\n# device: {}\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nAllowedIPs = {}/32\n",
            p.name, p.public_key, p.preshared_key, p.address
        ));
    }
    out
}

pub fn parse_server(text: &str) -> Result<ServerConf> {
    let mut private_key = None;
    let (mut port, mut address, mut prefix) = (None, None, None);
    let mut peers: Vec<Peer> = Vec::new();
    // The name comes from the comment line just above `[Peer]`.
    let mut next_name = String::new();
    let mut cur = PeerParts::default();
    let mut in_peer = false;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(n) = line.strip_prefix("# device:") {
            next_name = n.trim().to_string();
        } else if line == "[Peer]" {
            cur.finish(&mut peers);
            cur = PeerParts {
                name: std::mem::take(&mut next_name),
                ..PeerParts::default()
            };
            in_peer = true;
        } else if line == "[Interface]" {
            in_peer = false;
        } else if let Some((k, v)) = line.split_once('=') {
            let (k, v) = (k.trim(), v.trim());
            match (in_peer, k) {
                (false, "PrivateKey") => private_key = Some(v.to_string()),
                (false, "ListenPort") => port = v.parse::<u16>().ok(),
                (false, "Address") => {
                    let (a, p) = v
                        .split_once('/')
                        .ok_or_else(|| anyhow!("Address needs a prefix"))?;
                    address = a.parse::<Ipv4Addr>().ok();
                    prefix = p.parse::<u8>().ok();
                }
                (true, "PublicKey") => cur.public_key = Some(v.to_string()),
                (true, "PresharedKey") => cur.preshared_key = Some(v.to_string()),
                (true, "AllowedIPs") => {
                    cur.address = v.split('/').next().and_then(|a| a.parse().ok())
                }
                _ => {}
            }
        }
    }
    cur.finish(&mut peers);
    Ok(ServerConf {
        private_key: private_key.ok_or_else(|| anyhow!("wg0.conf has no PrivateKey"))?,
        port: port.ok_or_else(|| anyhow!("wg0.conf has no ListenPort"))?,
        address: address.ok_or_else(|| anyhow!("wg0.conf has no Address"))?,
        prefix: prefix.ok_or_else(|| anyhow!("wg0.conf has no prefix"))?,
        peers,
    })
}

#[derive(Default)]
struct PeerParts {
    name: String,
    public_key: Option<String>,
    preshared_key: Option<String>,
    address: Option<Ipv4Addr>,
}

impl PeerParts {
    fn finish(self, peers: &mut Vec<Peer>) {
        if let (Some(public_key), Some(preshared_key), Some(address)) =
            (self.public_key, self.preshared_key, self.address)
        {
            peers.push(Peer {
                name: self.name,
                public_key,
                preshared_key,
                address,
            });
        }
    }
}

pub struct ClientConf<'a> {
    pub private_key: &'a str,
    pub address: Ipv4Addr,
    pub dns: Ipv4Addr,
    pub server_public_key: &'a str,
    pub preshared_key: &'a str,
    pub endpoint: &'a str,
    pub port: u16,
    pub subnet: Subnet,
    pub full_tunnel: bool,
}

/// A device's configuration. Split tunnel by default: only the VPN subnet goes through the tunnel, and the DNS
/// server is the Blocky address inside it, so every lookup of the device passes through Blocky.
pub fn render_client(c: &ClientConf) -> String {
    let allowed = if c.full_tunnel {
        "0.0.0.0/0, ::/0".to_string()
    } else {
        c.subnet.cidr()
    };
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}/32\nDNS = {}\n\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = {}:{}\nAllowedIPs = {}\nPersistentKeepalive = 25\n",
        c.private_key, c.address, c.dns, c.server_public_key, c.preshared_key, c.endpoint, c.port, allowed
    )
}

/// `wg show wg0 latest-handshakes`: one `<public key>\t<unix time>` per peer, 0 when there was none.
pub fn parse_handshakes(text: &str) -> Vec<(String, u64)> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?.to_string(), it.next()?.parse().ok()?))
        })
        .collect()
}

pub fn valid_device_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 24
            && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !name.starts_with('-'),
        "a device name has 1 to 24 characters: lower-case letters, digits and dashes (for example `phone`)"
    );
    Ok(())
}

fn valid_key(k: &str) -> bool {
    k.len() == 44
        && k.ends_with('=')
        && k[..43]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
}

// ---------------------------------------------------------------------------------------------------------------------
// QR codes

/// The QR code as text for a terminal: black modules on white, whatever the terminal's theme.
pub fn qr_terminal(data: &str) -> Result<String> {
    use qrcode::render::unicode::Dense1x2;
    use qrcode::{EcLevel, QrCode};
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::L)
        .context("the configuration is too long for a QR code")?;
    let art = code
        .render::<Dense1x2>()
        .quiet_zone(true)
        .module_dimensions(1, 1)
        .build();
    Ok(art
        .lines()
        .map(|l| format!("  \x1b[30;47m{l}\x1b[0m"))
        .collect::<Vec<_>>()
        .join("\n"))
}

pub fn qr_png(data: &str) -> Result<Vec<u8>> {
    use qrcode::{Color, EcLevel, QrCode};
    const SCALE: usize = 8;
    const QUIET: usize = 4;
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::L)
        .context("the configuration is too long for a QR code")?;
    let n = code.width();
    let size = (n + 2 * QUIET) * SCALE;
    let colors = code.to_colors();
    let mut pixels = vec![255u8; size * size];
    for y in 0..n {
        for x in 0..n {
            if colors[y * n + x] == Color::Dark {
                for dy in 0..SCALE {
                    let row = ((y + QUIET) * SCALE + dy) * size + (x + QUIET) * SCALE;
                    pixels[row..row + SCALE].fill(0);
                }
            }
        }
    }
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, size as u32, size as u32);
        enc.set_color(png::ColorType::Grayscale);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header()?;
        w.write_image_data(&pixels)?;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------------
// Keys: `wg` does the cryptography; secrets travel through pipes, never through arguments

fn wg_pipe(args: &[&str], input: Option<&str>) -> Result<String> {
    let mut child = Command::new("wg")
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("running `wg` (is wireguard-tools installed?)")?;
    if let Some(text) = input {
        child
            .stdin
            .take()
            .context("no stdin")?
            .write_all(text.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    ensure!(
        out.status.success(),
        "`wg {}` failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn gen_private() -> Result<String> {
    wg_pipe(&["genkey"], None)
}
fn gen_psk() -> Result<String> {
    wg_pipe(&["genpsk"], None)
}
fn public_of(private: &str) -> Result<String> {
    wg_pipe(&["pubkey"], Some(private))
}

// ---------------------------------------------------------------------------------------------------------------------
// The step

pub struct WireGuard;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn first_device_name(ctx: &Ctx) -> Result<String> {
    let name = extra(ctx, "device_name").unwrap_or("phone").to_string();
    valid_device_name(&name)?;
    Ok(name)
}

fn handshakes(ctx: &Ctx) -> Vec<(String, u64)> {
    ctx.query("wg", &["show", "wg0", "latest-handshakes"])
        .ok()
        .filter(|o| o.ok())
        .map(|o| parse_handshakes(&o.stdout))
        .unwrap_or_default()
}

fn handshake_of(ctx: &Ctx, public_key: &str) -> Option<u64> {
    handshakes(ctx)
        .into_iter()
        .find(|(k, t)| k == public_key && *t > 0)
        .map(|(_, t)| t)
}

fn ago(t: u64) -> String {
    let s = now().saturating_sub(t);
    match s {
        0..=59 => format!("{s}s ago"),
        60..=3599 => format!("{}m ago", s / 60),
        _ => format!("{}h ago", s / 3600),
    }
}

impl Step for WireGuard {
    fn id(&self) -> &'static str {
        "09"
    }
    fn title(&self) -> &'static str {
        "WireGuard"
    }
    fn risk(&self) -> Risk {
        Risk::Careful
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let Some(reg) = load_registry(ctx)? else {
            return Ok(None);
        };
        let Some(first) = reg.devices.first() else {
            return Ok(None);
        };
        if ctx.read(WG_CONF)?.is_none() {
            return Ok(None);
        }
        if reg.kernel_unavailable && ctx.sandbox && first.first_handshake.is_none() {
            return Ok(Some(format!(
                "config for {} rendered; interface not started (sandbox: the host kernel cannot run WireGuard)",
                first.name
            )));
        }
        if !util::unit_active(ctx, UNIT) {
            return Ok(None);
        }
        Ok(first.first_handshake.map(|t| {
            format!(
                "wg0 {} up, {} first connected {}",
                reg.subnet,
                first.name,
                ago(t)
            )
        }))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let subnet = Subnet::of(ctx)?;
        let port: u16 = match extra(ctx, "vpn_port") {
            Some(p) => p
                .parse()
                .map_err(|_| anyhow!("`vpn_port` is not a port number"))?,
            None => DEFAULT_PORT,
        };
        util::apt_install(ctx, &["wireguard-tools"])?;
        if !ctx.sandbox {
            // Built into every kernel since 5.6; this only matters for older kernels with the module.
            let _ = ctx.run("modprobe", &["wireguard"]);
        }

        let previous = load_registry(ctx)?;
        let existing = ctx
            .read(WG_CONF)?
            .map(|t| parse_server(&t))
            .transpose()
            .context("the existing wg0.conf cannot be read; fix it or move it away")?;
        let mut conf = match existing {
            Some(c) => c,
            None => ServerConf {
                private_key: gen_private()?,
                port,
                address: subnet.server(),
                prefix: subnet.prefix,
                peers: Vec::new(),
            },
        };
        let server_public = public_of(&conf.private_key)?;
        if !valid_key(&server_public) {
            return Err(anyhow!("`wg pubkey` returned something that is not a key").into());
        }
        let mut reg = match previous {
            Some(r) => r,
            None => {
                let (ip, warn) = match extra(ctx, "vpn_endpoint") {
                    Some(e) => (e.to_string(), None),
                    None => util::public_ipv4(ctx).map(|(a, w)| (a.to_string(), w))?,
                };
                if let Some(w) = warn {
                    ctx.ui
                        .line(firstboot_core::Tag::Warn, "public address", Some(&w));
                }
                Registry {
                    version: 1,
                    subnet: subnet.cidr(),
                    port: conf.port,
                    endpoint: ip,
                    server_public_key: server_public.clone(),
                    devices: Vec::new(),
                    kernel_unavailable: false,
                }
            }
        };
        reg.server_public_key = server_public;

        // The first device: its keys are made now and shown once.
        let mut shown: Option<(String, String)> = None;
        if reg.devices.is_empty() {
            let name = first_device_name(ctx)?;
            let reg_subnet = Subnet::parse(&reg.subnet)?;
            let used: Vec<Ipv4Addr> = conf.peers.iter().map(|p| p.address).collect();
            let address = reg_subnet
                .next_free(&used)
                .ok_or_else(|| anyhow!("the VPN subnet {} is full", reg.subnet))?;
            let (private, psk) = (gen_private()?, gen_psk()?);
            let public = public_of(&private)?;
            let client = render_client(&ClientConf {
                private_key: &private,
                address,
                dns: reg_subnet.server(),
                server_public_key: &reg.server_public_key,
                preshared_key: &psk,
                endpoint: &reg.endpoint,
                port: reg.port,
                subnet: reg_subnet,
                full_tunnel: false,
            });
            util::create_dir_mode(&ctx.path(DEVICES_DIR), 0o700)?;
            ctx.write_file(&format!("{DEVICES_DIR}/{name}.conf"), &client, 0o600)?;
            util::install_bytes(
                ctx,
                &qr_png(&client)?,
                &format!("{DEVICES_DIR}/{name}.png"),
                0o600,
            )?;
            conf.peers.push(Peer {
                name: name.clone(),
                public_key: public.clone(),
                preshared_key: psk,
                address,
            });
            reg.devices.push(Device {
                name: name.clone(),
                address: address.to_string(),
                public_key: public,
                full_tunnel: false,
                created: now(),
                first_handshake: None,
            });
            shown = Some((name, client));
        }

        util::create_dir_mode(&ctx.path("/etc/wireguard"), 0o700)?;
        let wg_conf_changed = ctx.write_file(WG_CONF, &render_server(&conf), 0o600)?;
        util::write_json(ctx, REGISTRY, &reg, 0o600)?;
        // The firewall drops everything it was not told about: the devices need the tunnel's UDP port.
        crate::base::firewall::open_ports(ctx, "wireguard", &[], &[conf.port])?;

        // Start (or reload without dropping the tunnels of devices that are connected).
        let was_active = util::unit_active(ctx, UNIT);
        let started = if was_active {
            if wg_conf_changed {
                ctx.run_ok("bash", &["-c", "wg syncconf wg0 <(wg-quick strip wg0)"])
                    .map(|_| ())
            } else {
                Ok(())
            }
        } else {
            util::daemon_reload(ctx).and_then(|_| util::enable_now(ctx, UNIT, false))
        };
        if let Err(e) = started {
            let probe = ctx
                .run("ip", &["link", "add", "fbprobe0", "type", "wireguard"])
                .map(|o| o.ok())
                .unwrap_or(false);
            if probe {
                let _ = ctx.run("ip", &["link", "del", "fbprobe0"]);
                return Err(StepError::Failed(e.context(
                    "wg-quick@wg0 did not start although the kernel supports WireGuard",
                )));
            }
            if ctx.sandbox {
                reg.kernel_unavailable = true;
                util::write_json(ctx, REGISTRY, &reg, 0o600)?;
                if let Some((name, _)) = &shown {
                    ctx.ui.line(
                        firstboot_core::Tag::Warn,
                        "WireGuard interface not started",
                        Some("sandbox: the host kernel cannot create a WireGuard interface here; the configuration is rendered and nothing else is claimed"),
                    );
                    return Ok(format!(
                        "config for {name} rendered; interface not started (sandbox: no WireGuard in the host kernel)"
                    ));
                }
                return Ok("config rendered; interface not started (sandbox: no WireGuard in the host kernel)".into());
            }
            return Err(StepError::Failed(
                e.context("this kernel cannot create a WireGuard interface (is the `wireguard` module available?)"),
            ));
        }
        if reg.kernel_unavailable {
            reg.kernel_unavailable = false;
            util::write_json(ctx, REGISTRY, &reg, 0o600)?;
        }

        let first = reg.devices[0].clone();
        let wait: u64 = extra(ctx, "vpn_wait_seconds")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut seen = first
            .first_handshake
            .or_else(|| handshake_of(ctx, &first.public_key));
        if let Some((name, client)) = shown {
            show_qr(ctx, &name, &client, &reg);
        } else if seen.is_none() {
            ctx.ui.note(&format!(
                "The QR code of {} is in {DEVICES_DIR}/{}.png (root only). It is shown once.",
                first.name, first.name
            ));
        }
        if seen.is_none() && wait > 0 {
            util::wait_until(wait, || {
                seen = handshake_of(ctx, &first.public_key);
                seen.is_some()
            });
        }
        match seen {
            Some(t) => {
                if reg.devices[0].first_handshake.is_none() {
                    reg.devices[0].first_handshake = Some(t);
                    util::write_json(ctx, REGISTRY, &reg, 0o600)?;
                }
                Ok(format!("wg0 {} up, {} first connected {}", reg.subnet, first.name, ago(t)))
            }
            None => Err(StepError::Waiting(format!(
                "waiting for the first handshake from `{}`: open the WireGuard app, scan the QR code and switch the tunnel on, then run `firstboot setup` again (UDP port {} must be open)",
                first.name, reg.port
            ))),
        }
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let Some(reg) = load_registry(ctx)? else {
            return Err(StepError::Failed(anyhow!(
                "the device registry was not written"
            )));
        };
        if reg.kernel_unavailable {
            return Ok(());
        }
        let key = ctx.query("wg", &["show", "wg0", "public-key"])?;
        if !key.ok() || key.stdout.trim() != reg.server_public_key {
            return Err(StepError::Failed(anyhow!(
                "wg0 is not running with the server key of the registry"
            )));
        }
        let addr = ctx.query("ip", &["-4", "-o", "addr", "show", "dev", "wg0"])?;
        let server = Subnet::parse(&reg.subnet)?.server().to_string();
        if !addr.stdout.contains(&server) {
            return Err(StepError::Failed(anyhow!(
                "wg0 does not hold the address {server}"
            )));
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let name = first_device_name(ctx)?;
        ctx.restore_file(&format!("{DEVICES_DIR}/{name}.conf"))?;
        ctx.restore_file(&format!("{DEVICES_DIR}/{name}.png"))?;
        ctx.restore_file(REGISTRY)?;
        ctx.restore_file(WG_CONF)?;
        if ctx.read(WG_CONF)?.is_none() {
            util::stop_disable(ctx, UNIT);
        }
        Ok(())
    }
}

fn show_qr(ctx: &mut Ctx, name: &str, client: &str, reg: &Registry) {
    ctx.ui.note(&format!(
        "\nDevice `{name}` ({}). In the WireGuard app choose \"Add a tunnel\" then \"Scan from QR code\":\n",
        reg.devices[0].address
    ));
    match qr_terminal(client) {
        Ok(art) => ctx.ui.note(&art),
        Err(e) => ctx.ui.note(&format!("(no QR code: {e:#})")),
    }
    ctx.ui.note(&format!(
        "\nThe same configuration is saved in {DEVICES_DIR}/{name}.conf and {name}.png (readable by root only).\nIt is shown once: it holds the device's private key.\n"
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    const K1: &str = "mNSMXTWfpD8mDVgTjwG1eXaPPK8ZgLdAr8sg8V8tRG8=";
    const K2: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const K3: &str = "NuqQ1xG5vQz3ZK2sBzxkX2PzW7rJqfXr9f3tRz8mY1g=";

    fn server() -> ServerConf {
        ServerConf {
            private_key: K1.into(),
            port: 51820,
            address: Ipv4Addr::new(10, 44, 0, 1),
            prefix: 24,
            peers: vec![
                Peer {
                    name: "laptop".into(),
                    public_key: K3.into(),
                    preshared_key: K2.into(),
                    address: Ipv4Addr::new(10, 44, 0, 3),
                },
                Peer {
                    name: "phone".into(),
                    public_key: K2.into(),
                    preshared_key: K3.into(),
                    address: Ipv4Addr::new(10, 44, 0, 2),
                },
            ],
        }
    }

    #[test]
    fn server_config_round_trips_and_is_ordered() {
        let text = render_server(&server());
        assert!(text.contains("Address = 10.44.0.1/24") && text.contains("ListenPort = 51820"));
        assert!(
            text.find("# device: phone").unwrap() < text.find("# device: laptop").unwrap(),
            "peers sorted by address"
        );
        assert!(
            !text.contains("PostUp") && !text.contains("MASQUERADE"),
            "no NAT: the VPN only reaches the server"
        );
        let parsed = parse_server(&text).unwrap();
        assert_eq!(parsed.private_key, K1);
        assert_eq!(parsed.peers.len(), 2);
        assert_eq!(
            render_server(&parsed),
            text,
            "rendering again changes nothing"
        );
    }

    #[test]
    fn a_config_without_a_key_is_refused() {
        assert!(parse_server("[Interface]\nAddress = 10.0.0.1/24\nListenPort = 1\n").is_err());
    }

    #[test]
    fn client_is_split_tunnel_with_blocky_as_dns() {
        let mk = |full| {
            render_client(&ClientConf {
                private_key: K1,
                address: Ipv4Addr::new(10, 44, 0, 2),
                dns: Ipv4Addr::new(10, 44, 0, 1),
                server_public_key: K2,
                preshared_key: K3,
                endpoint: "203.0.113.10",
                port: 51820,
                subnet: Subnet::DEFAULT,
                full_tunnel: full,
            })
        };
        let split = mk(false);
        assert!(
            split.contains("AllowedIPs = 10.44.0.0/24\n") && split.contains("DNS = 10.44.0.1\n")
        );
        assert!(
            split.contains("Endpoint = 203.0.113.10:51820")
                && split.contains("PersistentKeepalive = 25")
        );
        assert!(mk(true).contains("AllowedIPs = 0.0.0.0/0, ::/0"));
    }

    #[test]
    fn handshakes_are_parsed() {
        let h = parse_handshakes(&format!("{K2}\t1733400000\n{K3}\t0\nbroken\n"));
        assert_eq!(h, vec![(K2.to_string(), 1733400000), (K3.to_string(), 0)]);
    }

    #[test]
    fn qr_codes_are_made_for_a_real_config() {
        let client = render_client(&ClientConf {
            private_key: K1,
            address: Ipv4Addr::new(10, 44, 0, 2),
            dns: Ipv4Addr::new(10, 44, 0, 1),
            server_public_key: K2,
            preshared_key: K3,
            endpoint: "203.0.113.10",
            port: 51820,
            subnet: Subnet::DEFAULT,
            full_tunnel: false,
        });
        let art = qr_terminal(&client).unwrap();
        let widest = art
            .lines()
            .map(|l| l.chars().filter(|c| !c.is_control() && *c != '[').count())
            .max()
            .unwrap();
        assert!(art.lines().count() > 20 && widest < 100, "{widest}");
        let png = qr_png(&client).unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let decoder = png::Decoder::new(std::io::Cursor::new(&png));
        let mut reader = decoder.read_info().unwrap();
        let mut buf = vec![0; reader.output_buffer_size()];
        let info = reader.next_frame(&mut buf).unwrap();
        assert_eq!(info.width, info.height);
        assert!(buf.contains(&0) && buf.contains(&255));
    }

    #[test]
    fn names_and_keys_are_checked() {
        assert!(valid_device_name("phone").is_ok() && valid_device_name("laptop-2").is_ok());
        for bad in ["", "Phone", "a b", "-a", "../x", &"a".repeat(25)] {
            assert!(valid_device_name(bad).is_err(), "{bad}");
        }
        assert!(valid_key(K1) && !valid_key("short"));
    }

    #[test]
    fn check_is_false_on_an_empty_machine() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        assert!(WireGuard.check(&mut ctx).unwrap().is_none());
    }

    #[test]
    fn registry_holds_no_secret() {
        let reg = Registry {
            version: 1,
            subnet: "10.44.0.0/24".into(),
            port: 51820,
            endpoint: "203.0.113.10".into(),
            server_public_key: K2.into(),
            devices: vec![Device {
                name: "phone".into(),
                address: "10.44.0.2".into(),
                public_key: K3.into(),
                full_tunnel: false,
                created: 1,
                first_handshake: None,
            }],
            kernel_unavailable: false,
        };
        let json = serde_json::to_string(&reg).unwrap();
        assert!(
            !json.contains(K1)
                && !json.to_lowercase().contains("private")
                && !json.to_lowercase().contains("preshared")
        );
    }
}
