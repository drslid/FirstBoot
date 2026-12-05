//! A small DNS client (UDP, with TCP for truncated answers) and the checks of the domain wizard.
//!
//! The wizard must resolve names through public resolvers and, when something is missing, ask the zone's own name
//! servers, so that it can say which record is wrong. `dig` is not on every server, so the client is built in.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};

pub const T_A: u16 = 1;
pub const T_NS: u16 = 2;
pub const T_CNAME: u16 = 5;
pub const T_AAAA: u16 = 28;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(String),
    Cname(String),
    Other(u16),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Response {
    pub rcode: u8,
    pub truncated: bool,
    pub answers: Vec<(String, RData)>,
}

impl Response {
    pub fn a_records(&self) -> Vec<Ipv4Addr> {
        self.answers
            .iter()
            .filter_map(|(_, r)| if let RData::A(a) = r { Some(*a) } else { None })
            .collect()
    }
}

pub fn build_query(id: u16, name: &str, qtype: u16, recursion: bool) -> Result<Vec<u8>> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&(if recursion { 0x0100u16 } else { 0 }).to_be_bytes());
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "`{name}` is not a valid DNS name"
        );
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    Ok(q)
}

fn read_name(msg: &[u8], mut pos: usize) -> Result<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos).context("a DNS name runs past the message")? as usize;
        if len & 0xC0 == 0xC0 {
            let low = *msg
                .get(pos + 1)
                .context("a DNS pointer runs past the message")? as usize;
            end.get_or_insert(pos + 2);
            pos = ((len & 0x3F) << 8) | low;
            jumps += 1;
            ensure!(jumps < 16, "a DNS name points to itself");
        } else if len == 0 {
            return Ok((name, end.unwrap_or(pos + 1)));
        } else {
            let label = msg
                .get(pos + 1..pos + 1 + len)
                .context("a DNS label runs past the message")?;
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
            ensure!(name.len() <= 255, "a DNS name is too long");
            pos += 1 + len;
        }
    }
}

pub fn parse_response(msg: &[u8], id: u16) -> Result<Response> {
    ensure!(msg.len() >= 12, "the DNS answer is too short");
    ensure!(
        u16::from_be_bytes([msg[0], msg[1]]) == id,
        "the DNS answer is for another question"
    );
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    ensure!(flags & 0x8000 != 0, "this is a DNS question, not an answer");
    let (qd, an) = (
        u16::from_be_bytes([msg[4], msg[5]]),
        u16::from_be_bytes([msg[6], msg[7]]),
    );
    let mut pos = 12;
    for _ in 0..qd {
        pos = read_name(msg, pos)?.1 + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        let (name, p) = read_name(msg, pos)?;
        let h = msg
            .get(p..p + 10)
            .context("a DNS record runs past the message")?;
        let (rtype, rdlen) = (
            u16::from_be_bytes([h[0], h[1]]),
            u16::from_be_bytes([h[8], h[9]]) as usize,
        );
        let rd = p + 10;
        let data = msg
            .get(rd..rd + rdlen)
            .context("DNS record data runs past the message")?;
        let rdata = match (rtype, rdlen) {
            (T_A, 4) => RData::A(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
            (T_AAAA, 16) => RData::Aaaa(Ipv6Addr::from(
                <[u8; 16]>::try_from(data).unwrap_or([0; 16]),
            )),
            (T_NS, _) => RData::Ns(read_name(msg, rd)?.0),
            (T_CNAME, _) => RData::Cname(read_name(msg, rd)?.0),
            (t, _) => RData::Other(t),
        };
        answers.push((name, rdata));
        pos = rd + rdlen;
    }
    Ok(Response {
        rcode: (flags & 0xF) as u8,
        truncated: flags & 0x0200 != 0,
        answers,
    })
}

fn random_id() -> u16 {
    let mut h = RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.finish() as u16
}

/// Asks one server. `recursion` is true for a resolver and false for a zone's own name server.
pub fn query(
    server: IpAddr,
    port: u16,
    name: &str,
    qtype: u16,
    recursion: bool,
    timeout: Duration,
) -> Result<Response> {
    let id = random_id();
    let q = build_query(id, name, qtype, recursion)?;
    let addr = SocketAddr::new(server, port);
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let sock = UdpSocket::bind(bind)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.connect(addr)?;
    sock.send(&q)?;
    let mut buf = [0u8; 4096];
    let n = sock
        .recv(&mut buf)
        .with_context(|| format!("no answer from {server}"))?;
    let resp = parse_response(&buf[..n], id)?;
    if !resp.truncated {
        return Ok(resp);
    }
    let mut tcp = TcpStream::connect_timeout(&addr, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.write_all(&(q.len() as u16).to_be_bytes())?;
    tcp.write_all(&q)?;
    let mut len = [0u8; 2];
    tcp.read_exact(&mut len)?;
    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
    tcp.read_exact(&mut body)?;
    parse_response(&body, id)
}

// ---------------------------------------------------------------------------------------------------------------------
// What the wizard asks

/// What a resolver said about one name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    pub rcode: u8,
    pub records: Vec<RData>,
}

pub trait Resolver {
    /// One answer per public resolver (label, result).
    fn public(&self, name: &str, qtype: u16) -> Vec<(String, Result<Lookup>)>;
    /// A question to a zone's own name server, without recursion.
    fn authoritative(&self, server: IpAddr, name: &str, qtype: u16) -> Result<Lookup>;
}

/// Cloudflare, Quad9 and Google, over UDP port 53.
pub struct PublicResolvers {
    pub servers: Vec<IpAddr>,
    pub port: u16,
}

impl Default for PublicResolvers {
    fn default() -> Self {
        PublicResolvers {
            servers: vec![
                IpAddr::from([1, 1, 1, 1]),
                IpAddr::from([9, 9, 9, 9]),
                IpAddr::from([8, 8, 8, 8]),
            ],
            port: 53,
        }
    }
}

fn lookup_of(r: Response) -> Lookup {
    Lookup {
        rcode: r.rcode,
        records: r.answers.into_iter().map(|(_, d)| d).collect(),
    }
}

impl Resolver for PublicResolvers {
    fn public(&self, name: &str, qtype: u16) -> Vec<(String, Result<Lookup>)> {
        self.servers
            .iter()
            .map(|s| {
                (
                    s.to_string(),
                    query(*s, self.port, name, qtype, true, Duration::from_secs(4)).map(lookup_of),
                )
            })
            .collect()
    }

    fn authoritative(&self, server: IpAddr, name: &str, qtype: u16) -> Result<Lookup> {
        query(server, 53, name, qtype, false, Duration::from_secs(4)).map(lookup_of)
    }
}

/// How the public resolvers see one name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    /// The majority of the resolvers that answered return only the expected addresses.
    Right,
    Missing,
    Wrong(Vec<Ipv4Addr>),
    NoAnswer,
}

fn judge(answers: &[(String, Result<Lookup>)], expected: &[Ipv4Addr]) -> Seen {
    let mut right = 0;
    let mut wrong: Vec<Ipv4Addr> = Vec::new();
    let mut answered = 0;
    for (_, a) in answers {
        let Ok(l) = a else { continue };
        answered += 1;
        let ips: Vec<Ipv4Addr> = l
            .records
            .iter()
            .filter_map(|r| if let RData::A(a) = r { Some(*a) } else { None })
            .collect();
        if ips.is_empty() {
            // nothing to count: a resolver with no address neither agrees nor names a wrong one
        } else if ips.iter().all(|i| expected.contains(i)) {
            right += 1;
        } else {
            for i in ips {
                if !wrong.contains(&i) {
                    wrong.push(i);
                }
            }
        }
    }
    if answered == 0 {
        Seen::NoAnswer
    } else if right * 2 > answered {
        Seen::Right
    } else if !wrong.is_empty() {
        Seen::Wrong(wrong)
    } else {
        Seen::Missing
    }
}

/// The result of checking the two records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsCheck {
    pub ok: bool,
    /// One plain-words sentence per record that is not right yet.
    pub problems: Vec<String>,
    pub name_servers: Vec<String>,
    pub provider: Option<&'static str>,
}

/// Where the zone is hosted, from its name servers' names ("your DNS is at OVH").
pub fn provider_from_ns(ns: &[String]) -> Option<&'static str> {
    const TABLE: &[(&str, &str)] = &[
        ("ovh.net", "OVH"),
        ("ovh.com", "OVH"),
        ("cloudflare.com", "Cloudflare"),
        ("gandi.net", "Gandi"),
        ("porkbun.com", "Porkbun"),
        ("registrar-servers.com", "Namecheap"),
        ("domaincontrol.com", "GoDaddy"),
        ("awsdns", "Amazon Route 53"),
        ("googledomains.com", "Google Domains"),
        ("ns.cloud.google.com", "Google Cloud DNS"),
        ("googledomains", "Google"),
        ("ui-dns", "IONOS"),
        ("hetzner.com", "Hetzner"),
        ("your-server.de", "Hetzner"),
        ("desec.io", "deSEC"),
        ("desec.org", "deSEC"),
        ("digitalocean.com", "DigitalOcean"),
        ("linode.com", "Linode (Akamai)"),
        ("dnsimple.com", "DNSimple"),
        ("azure-dns", "Azure DNS"),
        ("scaleway.com", "Scaleway"),
        ("infomaniak.ch", "Infomaniak"),
        ("online.net", "Scaleway (Online)"),
        ("name.com", "Name.com"),
        ("nsone.net", "NS1"),
        ("sslip.io", "sslip.io"),
    ];
    ns.iter().find_map(|n| {
        TABLE
            .iter()
            .find(|(suffix, _)| n.contains(suffix))
            .map(|(_, p)| *p)
    })
}

/// The labels to try for the zone's name servers: the name itself, then each parent (never a single label).
fn parents(name: &str) -> Vec<String> {
    let labels: Vec<&str> = name.split('.').collect();
    (0..labels.len().saturating_sub(1))
        .map(|i| labels[i..].join("."))
        .collect()
}

pub fn find_name_servers(r: &dyn Resolver, name: &str) -> Vec<String> {
    for candidate in parents(name) {
        let mut found: Vec<String> = Vec::new();
        for (_, a) in r.public(&candidate, T_NS) {
            if let Ok(l) = a {
                for rec in l.records {
                    if let RData::Ns(n) = rec {
                        if !found.contains(&n) {
                            found.push(n);
                        }
                    }
                }
            }
            if !found.is_empty() {
                break;
            }
        }
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

/// What the zone's own servers say about `name` (the first one that answers).
fn authoritative_view(
    r: &dyn Resolver,
    ns: &[String],
    name: &str,
    expected: &[Ipv4Addr],
) -> Option<Seen> {
    for host in ns.iter().take(4) {
        let ips: Vec<Ipv4Addr> = r
            .public(host, T_A)
            .into_iter()
            .filter_map(|(_, a)| a.ok())
            .flat_map(|l| l.records)
            .filter_map(|rec| if let RData::A(a) = rec { Some(a) } else { None })
            .collect();
        if let Some(ip) = ips.first() {
            if let Ok(l) = r.authoritative(IpAddr::V4(*ip), name, T_A) {
                return Some(judge(&[(host.clone(), Ok(l))], expected));
            }
        }
    }
    None
}

/// Checks that `name` and a name under its wildcard (`probe.<name>`) resolve to the server, the way a public resolver
/// sees them, and says in plain words what is wrong when they do not.
pub fn check_records(
    r: &dyn Resolver,
    name: &str,
    probe_label: &str,
    expected: &[Ipv4Addr],
) -> DnsCheck {
    let want = expected
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let targets = [
        (name.to_string(), format!("A {name}"), String::new()),
        (
            format!("{probe_label}.{name}"),
            format!("A *.{name}"),
            format!(" (checked with {probe_label}.{name})"),
        ),
    ];
    let mut check = DnsCheck {
        ok: true,
        ..DnsCheck::default()
    };
    let mut diagnosed = false;
    for (query_name, record, what) in targets {
        let seen = judge(&r.public(&query_name, T_A), expected);
        if seen == Seen::Right {
            continue;
        }
        check.ok = false;
        if !diagnosed {
            check.name_servers = find_name_servers(r, name);
            check.provider = provider_from_ns(&check.name_servers);
            diagnosed = true;
        }
        let at = check
            .provider
            .map(|p| format!(" at {p}"))
            .unwrap_or_default();
        let auth = authoritative_view(r, &check.name_servers, &query_name, expected);
        let sentence = match (&seen, auth) {
            (Seen::NoAnswer, _) => "no public resolver answered: check this server's own network and try again".to_string(),
            (Seen::Wrong(found), _) => {
                let found = found.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
                format!("`{record}` points to {found}, but this server is {want}: change it{at}")
            }
            (Seen::Missing, Some(Seen::Right)) => format!(
                "`{record}` is already set{at}, but public resolvers still have the old answer (a cache): wait a few minutes, up to the record's TTL"
            ),
            (Seen::Missing, Some(Seen::Wrong(found))) => {
                let found = found.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
                format!("`{record}`{at} points to {found}, but this server is {want}: change it")
            }
            (Seen::Missing, _) => format!("the record `{record}`{what} does not exist yet{at}: add it with the value {want}"),
            (Seen::Right, _) => unreachable!(),
        };
        check.problems.push(sentence);
    }
    check
}

/// A name that cannot exist unless the wildcard record does.
pub fn probe_label() -> String {
    format!("fb-{:08x}", {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(std::process::id() as u64);
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        h.finish() as u32
    })
}

pub fn ensure_name(name: &str) -> Result<()> {
    if name.split('.').count() < 2 {
        bail!("`{name}` needs at least two labels, such as example.com");
    }
    firstboot_acme::valid_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// A canned world: public answers by name, authoritative answers by name.
    #[derive(Default)]
    struct Fake {
        public: HashMap<(String, u16), Vec<RData>>,
        auth: HashMap<(String, u16), Vec<RData>>,
        asked: RefCell<Vec<String>>,
    }

    impl Resolver for Fake {
        fn public(&self, name: &str, qtype: u16) -> Vec<(String, Result<Lookup>)> {
            self.asked.borrow_mut().push(name.to_string());
            ["1.1.1.1", "9.9.9.9", "8.8.8.8"]
                .iter()
                .map(|s| {
                    let recs = self
                        .public
                        .get(&(name.to_string(), qtype))
                        .cloned()
                        .unwrap_or_default();
                    (
                        s.to_string(),
                        Ok(Lookup {
                            rcode: 0,
                            records: recs,
                        }),
                    )
                })
                .collect()
        }
        fn authoritative(&self, _server: IpAddr, name: &str, qtype: u16) -> Result<Lookup> {
            Ok(Lookup {
                rcode: 0,
                records: self
                    .auth
                    .get(&(name.to_string(), qtype))
                    .cloned()
                    .unwrap_or_default(),
            })
        }
    }

    const IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);

    fn world() -> Fake {
        let mut f = Fake::default();
        f.public.insert(
            ("example.com".into(), T_NS),
            vec![
                RData::Ns("dns200.anycast.me".into()),
                RData::Ns("ns200.anycast.ovh.net".into()),
            ],
        );
        f.public.insert(
            ("ns200.anycast.ovh.net".into(), T_A),
            vec![RData::A(Ipv4Addr::new(192, 0, 2, 53))],
        );
        f.public.insert(
            ("dns200.anycast.me".into(), T_A),
            vec![RData::A(Ipv4Addr::new(192, 0, 2, 54))],
        );
        f
    }

    #[test]
    fn both_records_right_is_ok() {
        let mut f = world();
        f.public
            .insert(("example.com".into(), T_A), vec![RData::A(IP)]);
        f.public
            .insert(("fb-1.example.com".into(), T_A), vec![RData::A(IP)]);
        let c = check_records(&f, "example.com", "fb-1", &[IP]);
        assert!(c.ok && c.problems.is_empty(), "{c:?}");
    }

    #[test]
    fn a_missing_wildcard_is_named_and_the_provider_is_found() {
        let mut f = world();
        f.public
            .insert(("example.com".into(), T_A), vec![RData::A(IP)]);
        let c = check_records(&f, "example.com", "fb-1", &[IP]);
        assert!(!c.ok);
        assert_eq!(c.provider, Some("OVH"));
        assert_eq!(c.problems.len(), 1);
        assert!(
            c.problems[0].contains("`A *.example.com`")
                && c.problems[0].contains("203.0.113.10")
                && c.problems[0].contains("at OVH"),
            "{:?}",
            c.problems
        );
    }

    #[test]
    fn a_wrong_address_says_what_it_points_to() {
        let mut f = world();
        f.public.insert(
            ("example.com".into(), T_A),
            vec![RData::A(Ipv4Addr::new(198, 51, 100, 7))],
        );
        f.public
            .insert(("fb-1.example.com".into(), T_A), vec![RData::A(IP)]);
        let c = check_records(&f, "example.com", "fb-1", &[IP]);
        assert!(
            !c.ok && c.problems[0].contains("points to 198.51.100.7"),
            "{:?}",
            c.problems
        );
    }

    #[test]
    fn an_old_address_next_to_the_right_one_is_wrong() {
        let mut f = world();
        let other = RData::A(Ipv4Addr::new(198, 51, 100, 7));
        f.public
            .insert(("example.com".into(), T_A), vec![RData::A(IP), other]);
        f.public
            .insert(("fb-1.example.com".into(), T_A), vec![RData::A(IP)]);
        assert!(
            !check_records(&f, "example.com", "fb-1", &[IP]).ok,
            "the CA could validate against the wrong host"
        );
    }

    #[test]
    fn a_record_the_provider_has_but_caches_lack_means_wait() {
        let mut f = world();
        f.public
            .insert(("example.com".into(), T_A), vec![RData::A(IP)]);
        f.auth
            .insert(("fb-1.example.com".into(), T_A), vec![RData::A(IP)]);
        let c = check_records(&f, "example.com", "fb-1", &[IP]);
        assert!(
            c.problems[0].contains("wait a few minutes"),
            "{:?}",
            c.problems
        );
    }

    #[test]
    fn providers_are_recognised() {
        assert_eq!(
            provider_from_ns(&["ns-123.awsdns-45.org".into()]),
            Some("Amazon Route 53")
        );
        assert_eq!(
            provider_from_ns(&["bob.ns.cloudflare.com".into()]),
            Some("Cloudflare")
        );
        assert_eq!(provider_from_ns(&["ns.unknown.example".into()]), None);
    }

    #[test]
    fn the_zone_is_searched_from_the_name_upwards() {
        assert_eq!(
            parents("apps.example.co.uk"),
            vec!["apps.example.co.uk", "example.co.uk", "co.uk"]
        );
        assert_eq!(parents("example.com"), vec!["example.com"]);
    }

    #[test]
    fn wire_format_round_trip() {
        let q = build_query(0x1234, "Example.com", T_A, true).unwrap();
        assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&q[12..25], b"\x07Example\x03com\x00");
        // an answer with a compressed name: example.com A 192.0.2.1, plus a CNAME and an NS with pointers
        let mut m = q.clone();
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 3;
        m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        m.extend_from_slice(&[
            0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, b'w', b'w', b'w', 0xC0, 12,
        ]);
        m.extend_from_slice(&[
            0xC0, 12, 0, 2, 0, 1, 0, 0, 0, 60, 0, 5, 2, b'n', b's', 0xC0, 20,
        ]);
        let r = parse_response(&m, 0x1234).unwrap();
        assert_eq!(r.a_records(), vec![Ipv4Addr::new(192, 0, 2, 1)]);
        assert!(r
            .answers
            .contains(&("example.com".into(), RData::Cname("www.example.com".into()))));
        assert!(r
            .answers
            .contains(&("example.com".into(), RData::Ns("ns.com".into()))));
        assert!(
            parse_response(&m, 1).is_err(),
            "another question's answer is refused"
        );
        assert!(
            parse_response(&m[..30], 0x1234).is_err(),
            "a cut message is an error, never a panic"
        );
    }

    #[test]
    fn hostile_messages_do_not_panic() {
        let mut m = vec![0u8; 12];
        m[0] = 0;
        m[1] = 7;
        m[2] = 0x80;
        m[5] = 1; // one question
        m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]); // a name that points to itself
        assert!(parse_response(&m, 7).is_err());
    }

    #[test]
    fn names_are_validated() {
        assert!(ensure_name("example.com").is_ok());
        assert!(ensure_name("localhost").is_err());
        assert!(ensure_name("*.example.com").is_err());
    }
}
