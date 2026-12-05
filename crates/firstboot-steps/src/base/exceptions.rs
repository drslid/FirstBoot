//! Step 07: the first exception set, before any defence is enabled (plan 4.3.3): the addresses of the host itself,
//! the VPN subnet, loopback, the provider's metadata address and the address the user connects from.
//!
//! One model in `/etc/firstboot/exceptions.json`, rendered for nftables (`/etc/firstboot/nft.d/10-exceptions.nft`)
//! and for CrowdSec's allowlist (step 08 reads [`crowdsec_entries`]).
//!
//! Only entries with `access: true` (the VPN subnet) are accepted early by the firewall, and only from the VPN
//! interface: the user's own address is a ban exemption, never an access rule, and an address of the host itself
//! arriving from outside would be spoofed.

use std::net::IpAddr;

use anyhow::Context as _;
use firstboot_core::{Ctx, Risk, Step, StepError};
use serde::{Deserialize, Serialize};

use super::facts::Facts;
use super::util::{answer, ensure_dir, is_usable_addr, now, parse_ip_addr, refused, CONF_DIR};

pub struct Exceptions;

pub const FILE: &str = "/etc/firstboot/exceptions.json";
pub const NFT_FILE: &str = "/etc/firstboot/nft.d/10-exceptions.nft";
const DEFAULT_VPN: &str = "10.44.0.0/24";
const MAX_ENTRIES: usize = 64;
const DAY: u64 = 86_400;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub cidr: String,
    /// `loopback`, `host`, `metadata`, `vpn`, `user` or `manual`.
    pub kind: String,
    pub name: String,
    pub reason: String,
    pub added_by: String,
    pub added_at: u64,
    pub expires_at: Option<u64>,
    /// Stays until the VPN is set up (step 09 clears it).
    #[serde(default)]
    pub until_vpn: bool,
    pub enabled: bool,
    /// Accepted early by the firewall (only the VPN subnet).
    pub access: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Set {
    pub version: u32,
    pub entries: Vec<Entry>,
}

impl Entry {
    pub fn active(&self, now: u64) -> bool {
        self.enabled && self.expires_at.map(|e| e > now).unwrap_or(true)
    }
    fn automatic(&self) -> bool {
        matches!(self.kind.as_str(), "loopback" | "host" | "metadata" | "vpn")
    }
}

impl Set {
    pub fn load(ctx: &Ctx) -> anyhow::Result<Set> {
        match ctx.read(FILE)? {
            Some(t) => serde_json::from_str(&t).context("reading exceptions.json"),
            None => Ok(Set::default()),
        }
    }
}

impl Step for Exceptions {
    fn id(&self) -> &'static str {
        "07"
    }
    fn title(&self) -> &'static str {
        "Exceptions"
    }
    fn risk(&self) -> Risk {
        Risk::Careful
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        if ctx.dry_run && Facts::load(ctx)?.profile.is_empty() {
            return Ok(None); // step 00 would run first
        }
        let want = compute_from_system(ctx)?;
        let stored = Set::load(ctx)?;
        let want_nft = nft_snippet(&want, now());
        if stored == want && ctx.read(NFT_FILE)?.as_deref() == Some(want_nft.as_str()) {
            return Ok(Some(summary(&want)));
        }
        Ok(None)
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let set = compute_from_system(ctx)?;
        ensure_dir(ctx, CONF_DIR, 0o755)?;
        ensure_dir(ctx, super::firewall::DROPIN_DIR, 0o755)?;
        ctx.write_file(
            FILE,
            &(serde_json::to_string_pretty(&set).map_err(anyhow::Error::from)? + "\n"),
            0o600,
        )?;
        let snippet = nft_snippet(&set, now());
        if ctx.write_file(NFT_FILE, &snippet, 0o644)? {
            super::firewall::reload(ctx)?;
        }
        Ok(summary(&set))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let set = Set::load(ctx)?;
        let uncovered = uncovered(&host_addrs(ctx), &set, now());
        if !uncovered.is_empty() {
            let list: Vec<String> = uncovered.iter().map(IpAddr::to_string).collect();
            return refused(format!("these addresses of this server are not covered by the exceptions: {}. A ban could cut the server off from itself, so no defence is installed", list.join(", ")));
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        ctx.restore_file(FILE)?;
        ctx.restore_file(NFT_FILE)?;
        super::firewall::reload(ctx)?;
        Ok(())
    }
}

fn summary(s: &Set) -> String {
    let count = |k: &str| s.entries.iter().filter(|e| e.kind == k).count();
    format!(
        "{} entries: {} host address(es), VPN subnet, {} for you, {} of your own",
        s.entries.len(),
        count("host"),
        count("user"),
        count("manual")
    )
}

fn host_addrs(ctx: &Ctx) -> Vec<IpAddr> {
    let out = ctx
        .query("ip", &["-o", "addr", "show"])
        .map(|o| o.stdout)
        .unwrap_or_default();
    parse_ip_addr(&out)
        .into_iter()
        .map(|a| a.addr)
        .filter(is_usable_addr)
        .collect()
}

fn compute_from_system(ctx: &Ctx) -> Result<Set, StepError> {
    let facts = Facts::load(ctx)?;
    if facts.profile.is_empty() {
        return refused("step 00 has not run: the server's addresses are not known yet");
    }
    let mut hosts = host_addrs(ctx);
    for a in &facts.public_addrs {
        if let Ok(ip) = a.parse::<IpAddr>() {
            if !hosts.contains(&ip) {
                hosts.push(ip);
            }
        }
    }
    let vpn = answer(ctx, "vpn_subnet").unwrap_or(DEFAULT_VPN);
    let expiry = answer(ctx, "user_addr_expiry").unwrap_or("30d");
    let existing = Set::load(ctx)?;
    compute(
        &Inputs {
            hosts,
            user: facts.user_addr.clone(),
            vpn: vpn.to_string(),
            trusted: ctx.answers.trusted_addrs.clone(),
            user_expiry: expiry.to_string(),
        },
        existing,
        now(),
    )
    .map_err(StepError::Refused)
}

pub struct Inputs {
    pub hosts: Vec<IpAddr>,
    pub user: Option<String>,
    pub vpn: String,
    pub trusted: Vec<String>,
    pub user_expiry: String,
}

/// The exception set: what the machine says it is, merged into what is already stored (stored times are kept,
/// so that running again changes nothing).
pub fn compute(i: &Inputs, existing: Set, now: u64) -> Result<Set, String> {
    let mk = |cidr: String, kind: &str, name: &str, reason: &str, access: bool| Entry {
        cidr,
        kind: kind.into(),
        name: name.into(),
        reason: reason.into(),
        added_by: "firstboot".into(),
        added_at: now,
        expires_at: None,
        until_vpn: false,
        enabled: true,
        access,
    };
    let mut wanted: Vec<Entry> = vec![
        mk(
            "127.0.0.0/8".into(),
            "loopback",
            "loopback",
            "the machine talking to itself",
            false,
        ),
        mk(
            "::1/128".into(),
            "loopback",
            "loopback",
            "the machine talking to itself",
            false,
        ),
        mk(
            "169.254.169.254/32".into(),
            "metadata",
            "provider metadata",
            "cloud providers answer here; never ban it",
            false,
        ),
    ];
    for h in &i.hosts {
        let full = if h.is_ipv4() { 32 } else { 128 };
        wanted.push(mk(
            format!("{h}/{full}"),
            "host",
            "this server",
            "an address of this server: a ban on it would cut the server off from itself",
            false,
        ));
    }
    let vpn = canonical(&i.vpn).map_err(|e| format!("the VPN subnet {:?}: {e}", i.vpn))?;
    wanted.push(mk(
        vpn,
        "vpn",
        "VPN subnet",
        "devices on the private network are never banned",
        true,
    ));

    if let Some(u) = &i.user {
        let cidr = canonical(u).map_err(|e| format!("your address {u:?}: {e}"))?;
        let mut e = mk(
            cidr,
            "user",
            "your address",
            "the address you installed from: a ban exemption, not an access rule",
            false,
        );
        match i.user_expiry.as_str() {
            "none" => {}
            "until_vpn" => e.until_vpn = true,
            "30d" => e.expires_at = Some(now + 30 * DAY),
            other => {
                return Err(format!(
                    "user_addr_expiry {other:?}: none, 30d or until_vpn"
                ))
            }
        }
        wanted.push(e);
    }

    let mut trusted = Vec::new();
    for t in &i.trusted {
        let cidr = canonical(t).map_err(|e| format!("trusted address {t:?}: {e}"))?;
        if too_wide(&cidr) {
            return Err(format!("trusted address {t:?} is wider than a /16 (IPv4) or a /48 (IPv6): the whole list is refused"));
        }
        trusted.push(mk(
            cidr,
            "manual",
            "trusted address",
            "given in the installer's answers",
            false,
        ));
    }

    let mut out: Vec<Entry> = Vec::new();
    for mut e in wanted.into_iter().chain(trusted) {
        if let Some(old) = existing
            .entries
            .iter()
            .find(|o| o.cidr == e.cidr && o.kind == e.kind)
        {
            // keep what the owner may have changed: times, the switch, the reason
            e.added_at = old.added_at;
            e.expires_at = if e.kind == "user" {
                old.expires_at
            } else {
                e.expires_at
            };
            e.enabled = old.enabled;
            e.name = old.name.clone();
            e.reason = old.reason.clone();
            e.added_by = old.added_by.clone();
            e.until_vpn = old.until_vpn;
        }
        if !out.iter().any(|o| o.cidr == e.cidr && o.kind == e.kind) {
            out.push(e);
        }
    }
    // entries added later by the owner, and earlier addresses of the user, stay
    for old in existing.entries {
        let keep =
            !old.automatic() && !out.iter().any(|o| o.cidr == old.cidr && o.kind == old.kind);
        if keep {
            out.push(old);
        }
    }
    let manual = out.iter().filter(|e| !e.automatic()).count();
    if manual > MAX_ENTRIES {
        return Err(format!(
            "{manual} entries of your own: at most {MAX_ENTRIES}"
        ));
    }
    let rank = |k: &str| {
        ["loopback", "host", "metadata", "vpn", "user", "manual"]
            .iter()
            .position(|x| *x == k)
            .unwrap_or(9)
    };
    out.sort_by(|a, b| {
        rank(&a.kind)
            .cmp(&rank(&b.kind))
            .then_with(|| a.cidr.cmp(&b.cidr))
    });
    Ok(Set {
        version: 1,
        entries: out,
    })
}

/// `1.2.3.4`, `1.2.3.4/24` or an IPv6 form, as `network/prefix` with the host bits cleared.
pub fn canonical(s: &str) -> Result<String, String> {
    let s = s.trim();
    let (a, p) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let ip: IpAddr = a.parse().map_err(|_| "not an IP address".to_string())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix: u8 = match p {
        Some(p) => p
            .parse()
            .map_err(|_| "the prefix is not a number".to_string())?,
        None => max,
    };
    if prefix > max {
        return Err("the prefix is too long".into());
    }
    Ok(format!("{}/{prefix}", mask(ip, prefix)))
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v) => {
            let m = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            IpAddr::V4((u32::from(v) & m).into())
        }
        IpAddr::V6(v) => {
            let m = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            IpAddr::V6((u128::from(v) & m).into())
        }
    }
}

pub fn too_wide(cidr: &str) -> bool {
    match cidr.split_once('/') {
        Some((a, p)) => {
            let prefix: u8 = p.parse().unwrap_or(0);
            if a.contains(':') {
                prefix < 48
            } else {
                prefix < 16
            }
        }
        None => false,
    }
}

pub fn covers(cidr: &str, ip: &IpAddr) -> bool {
    let Some((a, p)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(prefix)) = (a.parse::<IpAddr>(), p.parse::<u8>()) else {
        return false;
    };
    net.is_ipv4() == ip.is_ipv4() && mask(*ip, prefix) == net
}

/// Usable addresses of the host that no active entry covers.
pub fn uncovered(hosts: &[IpAddr], set: &Set, now: u64) -> Vec<IpAddr> {
    hosts
        .iter()
        .copied()
        .filter(|h| {
            !set.entries
                .iter()
                .any(|e| e.active(now) && covers(&e.cidr, h))
        })
        .collect()
}

/// Entries for the firewall's early accept (the VPN subnet), as `add element` lines.
pub fn nft_snippet(set: &Set, now: u64) -> String {
    let mut s = String::from("# Managed by FirstBoot (step 07): exceptions the firewall accepts early, from the VPN interface only.\n");
    for (name, v6) in [("exempt4", false), ("exempt6", true)] {
        let list: Vec<&str> = set
            .entries
            .iter()
            .filter(|e| e.active(now) && e.access && e.cidr.contains(':') == v6)
            .map(|e| e.cidr.as_str())
            .collect();
        if !list.is_empty() {
            s.push_str(&format!(
                "add element inet firstboot {name} {{ {} }}\n",
                list.join(", ")
            ));
        }
    }
    s
}

/// What CrowdSec's allowlist gets: (address or network, description, expiry as a Unix time).
pub fn crowdsec_entries(set: &Set, now: u64) -> Vec<(String, String, Option<u64>)> {
    set.entries
        .iter()
        .filter(|e| e.active(now))
        .map(|e| {
            (
                e.cidr.clone(),
                format!("firstboot {}: {}", e.kind, e.name),
                e.expires_at,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs() -> Inputs {
        Inputs {
            hosts: vec![
                "203.0.113.5".parse().unwrap(),
                "2001:db8::5".parse().unwrap(),
            ],
            user: Some("198.51.100.7".into()),
            vpn: DEFAULT_VPN.into(),
            trusted: vec![],
            user_expiry: "30d".into(),
        }
    }

    #[test]
    fn the_first_set_has_loopback_host_vpn_metadata_and_the_user() {
        let s = compute(&inputs(), Set::default(), 1_000).unwrap();
        let kinds: Vec<&str> = s.entries.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec!["loopback", "loopback", "host", "host", "metadata", "vpn", "user"]
        );
        let user = s.entries.last().unwrap();
        assert_eq!(user.cidr, "198.51.100.7/32");
        assert_eq!(user.expires_at, Some(1_000 + 30 * DAY));
        assert!(!user.access, "the user's address is never an access rule");
        assert!(s.entries.iter().find(|e| e.kind == "vpn").unwrap().access);
    }

    #[test]
    fn running_again_changes_nothing_and_keeps_the_owners_edits() {
        let first = compute(&inputs(), Set::default(), 1_000).unwrap();
        let again = compute(&inputs(), first.clone(), 9_999_999).unwrap();
        assert_eq!(first, again);
        let mut edited = first.clone();
        edited
            .entries
            .iter_mut()
            .find(|e| e.kind == "user")
            .unwrap()
            .enabled = false;
        edited.entries.push(Entry {
            cidr: "192.0.2.0/24".into(),
            kind: "manual".into(),
            name: "office".into(),
            reason: "x".into(),
            added_by: "admin".into(),
            added_at: 5,
            expires_at: None,
            until_vpn: false,
            enabled: true,
            access: false,
        });
        let kept = compute(&inputs(), edited.clone(), 2_000_000).unwrap();
        assert!(
            !kept
                .entries
                .iter()
                .find(|e| e.kind == "user")
                .unwrap()
                .enabled
        );
        assert!(kept.entries.iter().any(|e| e.name == "office"));
    }

    #[test]
    fn a_new_user_address_is_added_and_the_old_one_stays() {
        let first = compute(&inputs(), Set::default(), 1_000).unwrap();
        let mut i = inputs();
        i.user = Some("198.51.100.99".into());
        let next = compute(&i, first, 2_000).unwrap();
        assert_eq!(next.entries.iter().filter(|e| e.kind == "user").count(), 2);
    }

    #[test]
    fn wide_or_invalid_trusted_networks_refuse_the_whole_list() {
        let mut i = inputs();
        i.trusted = vec!["192.0.2.0/24".into(), "10.0.0.0/8".into()];
        assert!(compute(&i, Set::default(), 1)
            .unwrap_err()
            .contains("wider than"));
        i.trusted = vec!["not-an-ip".into()];
        assert!(compute(&i, Set::default(), 1).is_err());
        i.trusted = vec!["2001:db8::/32".into()];
        assert!(compute(&i, Set::default(), 1).is_err());
        i.trusted = vec!["192.0.2.0/16".into(), "2001:db8::/48".into()];
        assert_eq!(
            compute(&i, Set::default(), 1)
                .unwrap()
                .entries
                .iter()
                .filter(|e| e.kind == "manual")
                .count(),
            2
        );
    }

    #[test]
    fn more_than_64_entries_of_the_owner_are_refused() {
        let mut i = inputs();
        i.trusted = (0..65).map(|n| format!("192.0.2.{n}")).collect();
        assert!(compute(&i, Set::default(), 1).is_err());
    }

    #[test]
    fn expiry_choices() {
        let mut i = inputs();
        i.user_expiry = "none".into();
        assert_eq!(
            compute(&i, Set::default(), 1)
                .unwrap()
                .entries
                .last()
                .unwrap()
                .expires_at,
            None
        );
        i.user_expiry = "until_vpn".into();
        assert!(
            compute(&i, Set::default(), 1)
                .unwrap()
                .entries
                .last()
                .unwrap()
                .until_vpn
        );
        i.user_expiry = "forever".into();
        assert!(compute(&i, Set::default(), 1).is_err());
    }

    #[test]
    fn coverage_is_checked_for_every_address_of_the_host() {
        let s = compute(&inputs(), Set::default(), 1_000).unwrap();
        let hosts: Vec<IpAddr> = vec![
            "203.0.113.5".parse().unwrap(),
            "2001:db8::5".parse().unwrap(),
            "203.0.113.99".parse().unwrap(),
        ];
        assert_eq!(
            uncovered(&hosts, &s, 1_000),
            vec!["203.0.113.99".parse::<IpAddr>().unwrap()]
        );
        let mut off = s.clone();
        off.entries
            .iter_mut()
            .filter(|e| e.kind == "host")
            .for_each(|e| e.enabled = false);
        assert_eq!(
            uncovered(&hosts[..2], &off, 1_000).len(),
            2,
            "a disabled host entry does not cover"
        );
    }

    #[test]
    fn cidr_helpers() {
        assert_eq!(canonical("203.0.113.77/24").unwrap(), "203.0.113.0/24");
        assert_eq!(canonical("2001:db8::1").unwrap(), "2001:db8::1/128");
        assert!(canonical("1.2.3.4/33").is_err());
        assert!(covers("10.44.0.0/24", &"10.44.0.9".parse().unwrap()));
        assert!(!covers("10.44.0.0/24", &"10.45.0.9".parse().unwrap()));
        assert!(!covers("10.44.0.0/24", &"::1".parse().unwrap()));
    }

    #[test]
    fn renderings_for_nftables_and_crowdsec() {
        let s = compute(&inputs(), Set::default(), 1_000).unwrap();
        let nft = nft_snippet(&s, 1_000);
        assert!(nft.contains("add element inet firstboot exempt4 { 10.44.0.0/24 }"));
        assert!(
            !nft.contains("198.51.100.7"),
            "the user's address is not an access rule"
        );
        assert!(!nft.contains("exempt6"));
        let cs = crowdsec_entries(&s, 1_000);
        assert!(cs.iter().any(|(c, _, _)| c == "198.51.100.7/32"));
        assert!(cs.iter().any(|(c, _, _)| c == "203.0.113.5/32"));
        let later = crowdsec_entries(&s, 1_000 + 31 * DAY);
        assert!(
            !later.iter().any(|(c, _, _)| c == "198.51.100.7/32"),
            "an expired entry is not rendered"
        );
    }
}
