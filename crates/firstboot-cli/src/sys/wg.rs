//! WireGuard: the device registry, the server and client configuration files, and `wg show <iface> dump`.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

pub const BEGIN: &str = "# BEGIN firstboot peers";
pub const END: &str = "# END firstboot peers";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Peer {
    pub name: String,
    pub public_key: String,
    pub address: String,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_expires_at: Option<u64>,
    #[serde(default)]
    pub full_tunnel: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Peers {
    #[serde(default)]
    pub peers: Vec<Peer>,
}

/// The server's own `[Interface]`. No Debug: it can hold the private key.
pub struct ServerConf {
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub port: u16,
    pub private_key: Option<String>,
}

pub fn parse_server_conf(text: &str) -> Option<ServerConf> {
    let mut in_interface = false;
    let (mut address, mut port, mut key) = (None, 51820u16, None);
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_interface = line.eq_ignore_ascii_case("[interface]");
            continue;
        }
        if !in_interface {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "address" => {
                for a in v.split(',') {
                    if let Some((ip, p)) = a.trim().split_once('/') {
                        if let (Ok(ip), Ok(p)) = (ip.parse::<Ipv4Addr>(), p.parse::<u8>()) {
                            address.get_or_insert((ip, p));
                        }
                    }
                }
            }
            "listenport" => port = v.parse().unwrap_or(51820),
            "privatekey" => key = Some(v.to_string()),
            _ => {}
        }
    }
    let (address, prefix) = address?;
    Some(ServerConf {
        address,
        prefix,
        port,
        private_key: key,
    })
}

/// The first free host address of the subnet, after the server's own.
pub fn next_address(server: Ipv4Addr, prefix: u8, used: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    if !(16..=30).contains(&prefix) {
        return None;
    }
    let mask = u32::MAX << (32 - prefix as u32);
    let base = u32::from(server) & mask;
    let last = base | !mask;
    (base + 1..last)
        .map(Ipv4Addr::from)
        .find(|ip| *ip != server && !used.contains(ip))
}

pub fn render_peers_block(peers: &[Peer], now: u64) -> String {
    let mut out = format!("{BEGIN}\n");
    for p in peers
        .iter()
        .filter(|p| p.guest_expires_at.is_none_or(|e| e > now))
    {
        out.push_str(&format!(
            "# {}\n[Peer]\nPublicKey = {}\nAllowedIPs = {}/32\n\n",
            p.name, p.public_key, p.address
        ));
    }
    out.push_str(END);
    out.push('\n');
    out
}

/// Puts `block` where the old block was, or at the end.
pub fn replace_block(conf: &str, block: &str) -> String {
    match (conf.find(BEGIN), conf.find(END)) {
        (Some(b), Some(e)) if e > b => {
            let after = &conf[e + END.len()..];
            format!("{}{}{}", &conf[..b], block.trim_end_matches('\n'), after)
        }
        _ => {
            let mut s = conf.trim_end().to_string();
            s.push_str("\n\n");
            s.push_str(block);
            s
        }
    }
}

pub struct ClientConf<'a> {
    pub private_key: &'a str,
    pub address: &'a str,
    pub dns: &'a str,
    pub server_public_key: &'a str,
    pub endpoint: &'a str,
    pub allowed_ips: &'a str,
    pub preshared_key: Option<&'a str>,
}

/// The file a phone or a laptop imports. It holds the device's private key: keep it 0600, never print it in `--json`.
pub fn render_client_conf(c: &ClientConf) -> String {
    let psk = c
        .preshared_key
        .map(|k| format!("PresharedKey = {k}\n"))
        .unwrap_or_default();
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}/32\nDNS = {}\n\n[Peer]\nPublicKey = {}\n{psk}Endpoint = {}\nAllowedIPs = {}\nPersistentKeepalive = 25\n",
        c.private_key, c.address, c.dns, c.server_public_key, c.endpoint, c.allowed_ips
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Live {
    pub public_key: String,
    pub endpoint: String,
    pub latest_handshake: u64,
    pub rx: u64,
    pub tx: u64,
}

/// `wg show wg0 dump`: first line the interface, then one tab-separated line per peer.
pub fn parse_dump(text: &str) -> Vec<Live> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() < 7 {
                return None;
            }
            Some(Live {
                public_key: f[0].into(),
                endpoint: if f[2] == "(none)" {
                    String::new()
                } else {
                    f[2].into()
                },
                latest_handshake: f[4].parse().unwrap_or(0),
                rx: f[5].parse().unwrap_or(0),
                tx: f[6].parse().unwrap_or(0),
            })
        })
        .collect()
}

/// A device is online when its last handshake is under 3 minutes old (plan, 6.5).
pub fn online(last_handshake: u64, now: u64) -> bool {
    last_handshake > 0 && now.saturating_sub(last_handshake) < 180
}

/// A `[Peer]` of `wg0.conf`, whichever tool wrote it: step 09 (`# device: name` above the section) or the older
/// marker block (`# name`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfPeer {
    pub name: String,
    pub public_key: String,
    pub address: Option<Ipv4Addr>,
}

struct Block {
    /// First line, the comment above `[Peer]` when there is one.
    start: usize,
    /// Index of the `[Peer]` line.
    header: usize,
    /// One past the last line.
    end: usize,
    name: String,
    key: String,
    address: Option<Ipv4Addr>,
}

fn is_marker(line: &str) -> bool {
    let l = line.trim();
    l.starts_with("# BEGIN firstboot") || l.starts_with("# END firstboot")
}

fn blocks(lines: &[&str]) -> Vec<Block> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() != "[Peer]" {
            i += 1;
            continue;
        }
        let header = i;
        let (mut start, mut name) = (i, String::new());
        if i > 0 && lines[i - 1].trim_start().starts_with('#') && !is_marker(lines[i - 1]) {
            start = i - 1;
            let c = lines[i - 1].trim_start().trim_start_matches('#').trim();
            name = c.strip_prefix("device:").unwrap_or(c).trim().to_string();
        }
        let mut end = i + 1;
        let (mut key, mut address) = (String::new(), None);
        while end < lines.len() {
            let l = lines[end].trim();
            if l.is_empty() || l.starts_with('[') || l.starts_with('#') {
                break;
            }
            if let Some((k, v)) = l.split_once('=') {
                match k.trim() {
                    "PublicKey" => key = v.trim().to_string(),
                    "AllowedIPs" => {
                        address = v
                            .split(',')
                            .next()
                            .and_then(|a| a.trim().split('/').next())
                            .and_then(|a| a.parse().ok())
                    }
                    _ => {}
                }
            }
            end += 1;
        }
        out.push(Block {
            start,
            header,
            end,
            name,
            key,
            address,
        });
        i = end;
    }
    out
}

pub fn conf_peers(conf: &str) -> Vec<ConfPeer> {
    let lines: Vec<&str> = conf.lines().collect();
    blocks(&lines)
        .into_iter()
        .filter(|b| !b.key.is_empty())
        .map(|b| ConfPeer {
            name: b.name,
            public_key: b.key,
            address: b.address,
        })
        .collect()
}

fn join(lines: &[&str], trailing_newline: bool) -> String {
    let mut s = lines.join("\n");
    if trailing_newline {
        s.push('\n');
    }
    s
}

/// Takes every `[Peer]` with this public key out (and the comment above it). Nothing else is touched, the
/// `firstboot peers` markers included. Returns the new text and whether something was removed.
pub fn remove_peer_block(conf: &str, key: &str) -> (String, bool) {
    let lines: Vec<&str> = conf.lines().collect();
    let mut drop = vec![false; lines.len()];
    let mut found = false;
    for b in blocks(&lines).iter().filter(|b| b.key == key) {
        found = true;
        for d in &mut drop[b.start..b.end] {
            *d = true;
        }
        // the blank line that separated it from the next section
        if b.end < lines.len() && lines[b.end].trim().is_empty() {
            drop[b.end] = true;
        }
    }
    if !found {
        return (conf.to_string(), false);
    }
    let kept: Vec<&str> = lines
        .iter()
        .zip(&drop)
        .filter(|(_, d)| !**d)
        .map(|(l, _)| *l)
        .collect();
    (join(&kept, true), true)
}

/// Gives the `[Peer]` with this key the comment `# device: <name>` (replacing the old comment, or adding one).
pub fn rename_peer_block(conf: &str, key: &str, name: &str) -> (String, bool) {
    let lines: Vec<&str> = conf.lines().collect();
    let comment = format!("# device: {name}");
    let mut out: Vec<String> = Vec::new();
    let mut found = false;
    let bs = blocks(&lines);
    let mut i = 0;
    while i < lines.len() {
        if let Some(b) = bs.iter().find(|b| b.start == i && b.key == key) {
            found = true;
            out.push(comment.clone());
            // keep the section as it is, minus an old comment
            out.extend(lines[b.header..b.end].iter().map(|l| l.to_string()));
            i = b.end;
            continue;
        }
        out.push(lines[i].to_string());
        i += 1;
    }
    if !found {
        return (conf.to_string(), false);
    }
    let mut s = out.join("\n");
    s.push('\n');
    (s, true)
}

/// Adds a `[Peer]` in the format of step 09 (`# device: name`, a preshared key, `/32`), unless the key is already there.
pub fn add_peer_block(conf: &str, name: &str, key: &str, psk: &str, address: Ipv4Addr) -> String {
    if conf_peers(conf).iter().any(|p| p.public_key == key) {
        return conf.to_string();
    }
    let mut s = conf.trim_end().to_string();
    s.push_str(&format!("\n\n# device: {name}\n[Peer]\nPublicKey = {key}\nPresharedKey = {psk}\nAllowedIPs = {address}/32\n"));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "[Interface]\nAddress = 10.44.0.1/24, fd44::1/64\nListenPort = 51821\nPrivateKey = SECRET\n\n# BEGIN firstboot peers\n# old\n[Peer]\nPublicKey = AAA\nAllowedIPs = 10.44.0.2/32\n\n# END firstboot peers\n";

    #[test]
    fn server_conf() {
        let s = parse_server_conf(CONF).unwrap();
        assert_eq!(
            (s.address, s.prefix, s.port),
            (Ipv4Addr::new(10, 44, 0, 1), 24, 51821)
        );
        assert_eq!(s.private_key.as_deref(), Some("SECRET"));
        assert!(parse_server_conf("[Peer]\nAddress = 10.0.0.1/24").is_none());
    }

    #[test]
    fn addresses_are_fixed_and_unique() {
        let s = Ipv4Addr::new(10, 44, 0, 1);
        assert_eq!(next_address(s, 24, &[]), Some(Ipv4Addr::new(10, 44, 0, 2)));
        assert_eq!(
            next_address(
                s,
                24,
                &[Ipv4Addr::new(10, 44, 0, 2), Ipv4Addr::new(10, 44, 0, 3)]
            ),
            Some(Ipv4Addr::new(10, 44, 0, 4))
        );
        assert_eq!(next_address(s, 31, &[]), None);
    }

    #[test]
    fn the_peer_block_is_replaced_not_duplicated() {
        let peers = vec![
            Peer {
                name: "phone".into(),
                public_key: "PK1".into(),
                address: "10.44.0.2".into(),
                ..Peer::default()
            },
            Peer {
                name: "guest".into(),
                public_key: "PK2".into(),
                address: "10.44.0.3".into(),
                guest_expires_at: Some(100),
                ..Peer::default()
            },
        ];
        let block = render_peers_block(&peers, 200);
        assert!(
            block.contains("PK1") && !block.contains("PK2"),
            "an expired guest is left out"
        );
        let once = replace_block(CONF, &block);
        assert!(
            once.contains("PrivateKey = SECRET") && once.contains("PK1") && !once.contains("AAA")
        );
        assert_eq!(once.matches(BEGIN).count(), 1);
        assert_eq!(replace_block(&once, &block), once);
        assert!(replace_block("[Interface]\nAddress = 10.0.0.1/24\n", &block).ends_with(&block));
    }

    #[test]
    fn dump_and_presence() {
        let d = "SRVPRIV\tSRVPUB\t51820\toff\nPK1\t(none)\t203.0.113.7:51000\t10.44.0.2/32\t1800000000\t1000\t2000\t25\nPK2\t(none)\t(none)\t10.44.0.3/32\t0\t0\t0\toff\n";
        let l = parse_dump(d);
        assert_eq!(l.len(), 2);
        assert_eq!(
            (l[0].rx, l[0].tx, l[0].endpoint.as_str()),
            (1000, 2000, "203.0.113.7:51000")
        );
        assert_eq!(l[1].endpoint, "");
        assert!(online(1_800_000_000, 1_800_000_100));
        assert!(!online(1_800_000_000, 1_800_000_300));
        assert!(!online(0, 5));
    }

    const MIXED: &str = "# Written by FirstBoot (step 09).\n[Interface]\nAddress = 10.44.0.1/24\nListenPort = 51820\nPrivateKey = SECRET\n\n# device: phone\n[Peer]\nPublicKey = KEYPHONE\nPresharedKey = P1\nAllowedIPs = 10.44.0.2/32\n\n# BEGIN firstboot peers\n# tablet\n[Peer]\nPublicKey = KEYTABLET\nAllowedIPs = 10.44.0.3/32\n\n# END firstboot peers\n";

    #[test]
    fn peers_are_read_in_both_formats() {
        let p = conf_peers(MIXED);
        let got: Vec<(&str, &str, String)> = p
            .iter()
            .map(|p| {
                (
                    p.name.as_str(),
                    p.public_key.as_str(),
                    p.address.unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("phone", "KEYPHONE", "10.44.0.2".to_string()),
                ("tablet", "KEYTABLET", "10.44.0.3".to_string())
            ]
        );
    }

    #[test]
    fn removing_a_peer_leaves_the_rest_alone() {
        let (out, changed) = remove_peer_block(MIXED, "KEYPHONE");
        assert!(changed);
        assert!(
            !out.contains("KEYPHONE") && !out.contains("# device: phone") && !out.contains("P1")
        );
        assert!(
            out.contains("PrivateKey = SECRET")
                && out.contains("# BEGIN firstboot peers")
                && out.contains("KEYTABLET")
                && out.contains("# END firstboot peers")
        );
        assert_eq!(remove_peer_block(MIXED, "NOPE"), (MIXED.to_string(), false));
        // removing the block inside the markers leaves the markers
        let (out2, _) = remove_peer_block(MIXED, "KEYTABLET");
        assert!(
            out2.contains("# BEGIN firstboot peers")
                && out2.contains("# END firstboot peers")
                && out2.contains("KEYPHONE")
        );
        // a stray duplicate goes too
        let dup = format!(
            "{MIXED}\n# device: copy\n[Peer]\nPublicKey = KEYPHONE\nAllowedIPs = 10.44.0.9/32\n"
        );
        assert!(!remove_peer_block(&dup, "KEYPHONE").0.contains("KEYPHONE"));
    }

    #[test]
    fn renaming_changes_only_the_comment() {
        let (out, changed) = rename_peer_block(MIXED, "KEYPHONE", "anna");
        assert!(
            changed
                && out.contains("# device: anna\n[Peer]\nPublicKey = KEYPHONE")
                && !out.contains("# device: phone")
        );
        assert_eq!(out.matches("PublicKey").count(), 2);
        // a peer without any comment gets one
        let bare = "[Interface]\nAddress = 10.0.0.1/24\n\n[Peer]\nPublicKey = K\nAllowedIPs = 10.0.0.2/32\n";
        assert!(rename_peer_block(bare, "K", "x")
            .0
            .contains("# device: x\n[Peer]"));
    }

    #[test]
    fn adding_never_duplicates_a_key() {
        let a: Ipv4Addr = "10.44.0.4".parse().unwrap();
        let once = add_peer_block(MIXED, "laptop", "KEYLAPTOP", "P2", a);
        assert!(once.ends_with("# device: laptop\n[Peer]\nPublicKey = KEYLAPTOP\nPresharedKey = P2\nAllowedIPs = 10.44.0.4/32\n"));
        assert_eq!(add_peer_block(&once, "laptop", "KEYLAPTOP", "P2", a), once);
        assert_eq!(add_peer_block(MIXED, "again", "KEYPHONE", "P3", a), MIXED);
    }
}
