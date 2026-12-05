//! Parser of `ss -H -ltnup`: what is listening on this machine.

use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    pub proto: String,
    /// The bound address (`0.0.0.0`, `::`, `127.0.0.1`, ...). `*` is read as `0.0.0.0`.
    pub addr: String,
    pub port: u16,
    pub process: Option<String>,
    pub pid: Option<u32>,
}

/// Where a listener can be reached from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Loopback only.
    Local,
    /// A private (VPN) address.
    Private,
    /// A wildcard or a public address: any network the machine is on.
    Any,
}

impl Listener {
    pub fn reach(&self, vpn_prefix: Option<&crate::util::Net>) -> Reach {
        let Ok(ip) = self.addr.parse::<IpAddr>() else {
            return Reach::Any;
        };
        if ip.is_loopback() {
            Reach::Local
        } else if ip.is_unspecified() {
            Reach::Any
        } else if vpn_prefix.is_some_and(|n| n.contains(ip)) || crate::util::is_private(ip) {
            Reach::Private
        } else {
            Reach::Any
        }
    }
}

pub fn parse_ss(text: &str) -> Vec<Listener> {
    let mut out: Vec<Listener> = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let proto = match f[0] {
            "tcp" | "udp" => f[0],
            _ => continue,
        };
        let Some((addr, port)) = split_local(f[4]) else {
            continue;
        };
        let users = line.split("users:").nth(1).unwrap_or("");
        let (process, pid) = first_process(users);
        let l = Listener {
            proto: proto.into(),
            addr,
            port,
            process,
            pid,
        };
        if !out.contains(&l) {
            out.push(l);
        }
    }
    out
}

fn split_local(s: &str) -> Option<(String, u16)> {
    let (a, p) = s.rsplit_once(':')?;
    let port = p.parse().ok()?;
    let a = a.trim_start_matches('[').trim_end_matches(']');
    let a = a.split('%').next().unwrap_or(a);
    Some((if a == "*" { "0.0.0.0".into() } else { a.into() }, port))
}

/// `(("sshd",pid=82,fd=3),("systemd",pid=1,fd=67))` gives the first name, and `systemd` is skipped when another process shares the socket.
fn first_process(users: &str) -> (Option<String>, Option<u32>) {
    let mut found: Vec<(String, Option<u32>)> = Vec::new();
    for part in users.split("((").chain(users.split("),(")).skip(1) {
        let name = part.trim_start_matches('"').split('"').next().unwrap_or("");
        if name.is_empty() || name.contains('=') {
            continue;
        }
        let pid = part
            .split("pid=")
            .nth(1)
            .and_then(|p| p.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|p| p.parse().ok());
        if !found.iter().any(|(n, _)| n == name) {
            found.push((name.to_string(), pid));
        }
    }
    let pick = found.iter().find(|(n, _)| n != "systemd").or(found.first());
    match pick {
        Some((n, p)) => (Some(n.clone()), *p),
        None => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SS: &str = "\
tcp LISTEN 0      4096   127.0.0.1:43131 0.0.0.0:* users:((\"containerd\",pid=1623,fd=15))
tcp LISTEN 0      4096     0.0.0.0:22    0.0.0.0:* users:((\"sshd\",pid=82,fd=3),(\"systemd\",pid=1,fd=67))
tcp LISTEN 0      4096        [::]:22       [::]:* users:((\"sshd\",pid=82,fd=4),(\"systemd\",pid=1,fd=68))
udp UNCONN 0      0   127.0.0.53%lo:53    0.0.0.0:* users:((\"systemd-resolve\",pid=700,fd=13))
udp UNCONN 0      0            *:51820          *:*
tcp LISTEN 0      511        [::1]:631         [::]:*
";

    #[test]
    fn listeners_are_parsed() {
        let l = parse_ss(SS);
        assert_eq!(l.len(), 6);
        assert_eq!(l[0].process.as_deref(), Some("containerd"));
        assert_eq!(
            (
                l[1].addr.as_str(),
                l[1].port,
                l[1].process.as_deref(),
                l[1].pid
            ),
            ("0.0.0.0", 22, Some("sshd"), Some(82))
        );
        assert_eq!(l[2].addr, "::");
        assert_eq!(l[3].addr, "127.0.0.53");
        assert_eq!(l[4].addr, "0.0.0.0");
        assert_eq!(l[4].process, None);
        assert_eq!(l[0].reach(None), Reach::Local);
        assert_eq!(l[1].reach(None), Reach::Any);
        assert_eq!(l[5].reach(None), Reach::Local);
    }

    #[test]
    fn a_vpn_address_is_private() {
        let l = Listener {
            proto: "tcp".into(),
            addr: "10.44.0.1".into(),
            port: 4000,
            process: None,
            pid: None,
        };
        assert_eq!(l.reach(None), Reach::Private);
    }
}
