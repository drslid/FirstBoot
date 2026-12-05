//! Step 00: preflight. Reads the machine, refuses what FirstBoot cannot make safe, chooses the profile and
//! records the facts the later steps need. Changes nothing but `/var/lib/firstboot/facts.json`.

use std::collections::HashMap;
use std::net::IpAddr;

use firstboot_core::{sys, Ctx, Risk, Step, StepError, Tag};

use super::facts::{Facts, Profile};
use super::util::{is_usable_addr, parse_ip_addr, refused};

const MIN_RAM_KB: u64 = 900_000; // a "1 GB" VPS reports about 950 MB
const LITE_BELOW_KB: u64 = 1_800_000;
const STANDARD_BELOW_KB: u64 = 3_500_000;
const MIN_DISK_KB: u64 = 10 * 1024 * 1024;
const WARN_DISK_KB: u64 = 20 * 1024 * 1024;

pub struct Preflight;

struct Report {
    lines: Vec<(Tag, String, String)>,
    facts: Facts,
}

impl Report {
    fn add(&mut self, tag: Tag, msg: &str, evidence: impl Into<String>) {
        self.lines.push((tag, msg.to_string(), evidence.into()));
    }
}

impl Step for Preflight {
    fn id(&self) -> &'static str {
        "00"
    }
    fn title(&self) -> &'static str {
        "Preflight"
    }
    fn risk(&self) -> Risk {
        Risk::Safe
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let report = gather(ctx)?;
        let saved = Facts::load(ctx)?;
        if saved.same_preflight(&report.facts) {
            return Ok(Some(summary(&report.facts)));
        }
        Ok(None)
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let report = gather(ctx)?;
        for (tag, msg, evidence) in &report.lines {
            ctx.ui.line(
                *tag,
                msg,
                if evidence.is_empty() {
                    None
                } else {
                    Some(evidence)
                },
            );
        }
        let mut facts = Facts::load(ctx)?;
        facts.os = report.facts.os.clone();
        facts.virt = report.facts.virt.clone();
        facts.sandbox = report.facts.sandbox;
        facts.ram_mb = report.facts.ram_mb;
        facts.profile = report.facts.profile.clone();
        facts.provider = report.facts.provider.clone();
        facts.user_addr = report.facts.user_addr.clone();
        facts.public_addrs = report.facts.public_addrs.clone();
        facts.save(ctx)?;
        Ok(summary(&report.facts))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let saved = Facts::load(ctx)?;
        if saved.profile.is_empty() {
            return Err(StepError::Failed(anyhow::anyhow!(
                "the facts file was not written"
            )));
        }
        Ok(())
    }
}

fn summary(f: &Facts) -> String {
    let mut s = format!("{}, {} MB, {} profile", f.os, f.ram_mb, f.profile);
    if let Some(a) = &f.user_addr {
        s.push_str(&format!(", you are {a}"));
    }
    s
}

fn gather(ctx: &Ctx) -> Result<Report, StepError> {
    let mut r = Report {
        lines: Vec::new(),
        facts: Facts::default(),
    };
    let live = ctx.live();

    if live && !sys::systemd_is_init() {
        let os = sys::os_release(&ctx.root);
        let name = os
            .get("PRETTY_NAME")
            .cloned()
            .unwrap_or_else(|| "this system".into());
        return refused(format!(
            "FirstBoot needs systemd: {name} is not supported yet (no systemd as PID 1)"
        ));
    }
    r.add(Tag::Ok, "systemd is PID 1", "");

    let os = sys::os_release(&ctx.root);
    let pretty = check_os(&os).map_err(StepError::Refused)?;
    r.facts.os = pretty.clone();
    r.add(Tag::Ok, &pretty, "");

    let arch = ctx
        .query("uname", &["-m"])
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default();
    check_arch(&arch).map_err(StepError::Refused)?;
    r.add(Tag::Ok, "architecture", arch);

    if live && !sys::is_root() {
        return refused("FirstBoot needs root: run it with sudo");
    }
    r.add(Tag::Ok, "root", "");

    let virt = query_line(ctx, "systemd-detect-virt", &[]);
    let container = query_line(ctx, "systemd-detect-virt", &["--container"]);
    match judge_virt(&virt, &container, ctx.sandbox).map_err(StepError::Refused)? {
        Virt::Vm(v) => r.add(Tag::Ok, "virtualisation", v),
        Virt::Sandbox(v) => r.add(
            Tag::Skip,
            &format!("virtualisation {v}"),
            "sandbox mode: host-wide settings stay untouched",
        ),
    }
    r.facts.virt = virt;
    r.facts.sandbox = ctx.sandbox;

    let ram_kb = sys::mem_total_kb().unwrap_or(0);
    let (suggested, ram_msg) = judge_ram(ram_kb).map_err(StepError::Refused)?;
    let profile =
        choose_profile(suggested, ctx.answers.profile.as_deref()).map_err(StepError::Refused)?;
    r.facts.ram_mb = ram_kb / 1024;
    r.facts.profile = profile.as_str().to_string();
    let ram_tag = if profile == Profile::Lite {
        Tag::Warn
    } else {
        Tag::Ok
    };
    r.add(
        ram_tag,
        &format!("memory: {} profile", profile.as_str()),
        ram_msg,
    );

    let free_kb = sys::disk_free_kb(ctx.root.to_str().unwrap_or("/")).unwrap_or(0);
    let (disk_tag, disk_msg) = judge_disk(free_kb).map_err(StepError::Refused)?;
    r.add(disk_tag, "free disk", disk_msg);

    let route4 = query_out(ctx, "ip", &["-4", "route", "get", "1.1.1.1"]);
    let src4 = route_src(&route4);
    if src4.is_none() {
        return refused("no IPv4 route to the internet (GitHub has no IPv6): FirstBoot needs IPv4");
    }
    r.add(
        Tag::Ok,
        "IPv4 route to the internet",
        src4.map(|a| a.to_string()).unwrap_or_default(),
    );
    let egress = ctx.query(
        "curl",
        &[
            "-4",
            "-fsS",
            "--max-time",
            "10",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "https://github.com",
        ],
    );
    match egress {
        Ok(o) if o.ok() => r.add(Tag::Ok, "IPv4 egress to github.com", "https works"),
        Ok(o) => {
            return refused(format!(
                "no IPv4 access to github.com (GitHub has no IPv6): {}",
                o.stderr.trim()
            ))
        }
        Err(_) => return refused("curl is missing: install curl and run again"),
    }
    let mut public: Vec<String> = src4.into_iter().map(|a| a.to_string()).collect();
    let route6 = query_out(ctx, "ip", &["-6", "route", "get", "2606:4700:4700::1111"]);
    match route_src(&route6) {
        Some(a) => {
            public.push(a.to_string());
            r.add(Tag::Ok, "IPv6 route", a.to_string());
        }
        None => r.add(Tag::Skip, "IPv6", "none (IPv4 only is fine)"),
    }
    r.facts.public_addrs = public;

    let addrs = parse_ip_addr(&query_out(ctx, "ip", &["-o", "addr", "show"]));
    let own: Vec<String> = addrs
        .iter()
        .filter(|a| is_usable_addr(&a.addr))
        .map(|a| a.addr.to_string())
        .collect();
    r.add(Tag::Ok, "addresses of this server", own.join(", "));

    // in a container the DMI data is the host's, not this machine's
    r.facts.provider = if ctx.sandbox {
        String::new()
    } else {
        detect_provider(ctx)
    };
    if !r.facts.provider.is_empty() {
        r.add(Tag::Ok, "provider", r.facts.provider.clone());
    }

    let synced = query_line(
        ctx,
        "timedatectl",
        &["show", "-p", "NTPSynchronized", "--value"],
    );
    if ctx.sandbox {
        r.add(Tag::Skip, "clock", "sandbox mode: the host keeps the time");
    } else if synced == "yes" {
        r.add(Tag::Ok, "clock", "synchronised");
    } else {
        r.add(
            Tag::Warn,
            "clock not synchronised yet",
            "step 02 sets up time sync",
        );
    }

    for what in existing_software(ctx) {
        r.add(
            Tag::Warn,
            &format!("{what} is running"),
            "FirstBoot keeps its own nftables table; check that the two do not fight",
        );
    }
    let busy = busy_ports(&query_out(ctx, "ss", &["-H", "-ltn"]));
    if !busy.is_empty() {
        let list = busy
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        r.add(
            Tag::Warn,
            "ports 80 or 443 are already in use",
            format!("{list}: the proxy step needs them"),
        );
    }

    let prev = Facts::load(ctx)?;
    let user = user_address(ctx);
    r.facts.user_addr = user.or(prev.user_addr);
    match &r.facts.user_addr {
        Some(a) => r.add(
            Tag::Ok,
            "you are connecting from",
            format!("{a}: step 07 exempts it from bans"),
        ),
        None => r.add(
            Tag::Skip,
            "your address",
            "not on an SSH session: add yours with `firstboot trust add`",
        ),
    }
    Ok(r)
}

fn query_out(ctx: &Ctx, prog: &str, args: &[&str]) -> String {
    ctx.query(prog, args).map(|o| o.stdout).unwrap_or_default()
}

fn query_line(ctx: &Ctx, prog: &str, args: &[&str]) -> String {
    query_out(ctx, prog, args).trim().to_string()
}

pub fn check_os(os: &HashMap<String, String>) -> Result<String, String> {
    let id = os.get("ID").map(String::as_str).unwrap_or("");
    let version = os.get("VERSION_ID").map(String::as_str).unwrap_or("");
    let major: u32 = version
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);
    let pretty = os
        .get("PRETTY_NAME")
        .cloned()
        .unwrap_or_else(|| format!("{id} {version}"));
    match id {
        "ubuntu" if major >= 22 => Ok(pretty),
        "ubuntu" => Err(format!("Ubuntu {version} is too old: 22.04 or later")),
        "debian" if major >= 12 => Ok(pretty),
        "debian" => Err(format!("Debian {version} is too old: 12 or later")),
        _ => Err(format!(
            "{} is not supported: Ubuntu 22.04+ or Debian 12+",
            if pretty.trim().is_empty() {
                "this system"
            } else {
                &pretty
            }
        )),
    }
}

pub fn check_arch(arch: &str) -> Result<(), String> {
    match arch {
        "x86_64" | "aarch64" => Ok(()),
        other => Err(format!(
            "architecture {other} is not supported: x86_64 or aarch64"
        )),
    }
}

#[derive(Debug, PartialEq)]
pub enum Virt {
    Vm(String),
    Sandbox(String),
}

/// Full VMs pass. OpenVZ and LXC are refused always. Docker and Podman pass only in sandbox mode, and sandbox mode
/// only inside a container (safety rule 10: a container shares the host kernel).
pub fn judge_virt(virt: &str, container: &str, sandbox: bool) -> Result<Virt, String> {
    let (virt, container) = (virt.trim(), container.trim());
    let in_container = !container.is_empty() && container != "none";
    if matches!(virt, "openvz" | "lxc" | "lxc-libvirt") {
        return Err(format!(
            "container-based VPS ({virt}): WireGuard and Kiri will not work here, use a KVM VPS"
        ));
    }
    if sandbox {
        if !in_container {
            return Err("sandbox mode is only for containers, and this machine is not one: unset FIRSTBOOT_SANDBOX".into());
        }
        if matches!(container, "docker" | "podman") {
            return Ok(Virt::Sandbox(container.to_string()));
        }
        return Err(format!(
            "sandbox mode supports Docker and Podman, not {container}"
        ));
    }
    if in_container {
        return Err(format!("running in a container ({virt}): set FIRSTBOOT_SANDBOX=1 to test, and never do it on a real server"));
    }
    match virt {
        "" | "none" => Err("no virtualisation detected: this looks like bare metal or an unknown platform, FirstBoot is made for VPS".into()),
        v => Ok(Virt::Vm(v.to_string())),
    }
}

pub fn judge_ram(kb: u64) -> Result<(Profile, String), String> {
    let mb = kb / 1024;
    if kb < MIN_RAM_KB {
        return Err(format!("not enough memory: {mb} MB, 1 GB is the minimum"));
    }
    let profile = if kb < LITE_BELOW_KB {
        Profile::Lite
    } else if kb < STANDARD_BELOW_KB {
        Profile::Standard
    } else {
        Profile::Full
    };
    let note = if profile == Profile::Lite {
        format!("{mb} MB, 2 GB is more comfortable")
    } else {
        format!("{mb} MB")
    };
    Ok((profile, note))
}

/// The user may ask for a smaller profile than the RAM allows, never a larger one.
pub fn choose_profile(suggested: Profile, wanted: Option<&str>) -> Result<Profile, String> {
    match wanted.map(str::trim).filter(|w| !w.is_empty()) {
        None => Ok(suggested),
        Some(w) => match Profile::parse(w) {
            None => Err(format!("unknown profile {w:?}: lite, standard or full")),
            Some(p) if p > suggested => Err(format!(
                "profile {w} needs more memory than this machine has ({} fits)",
                suggested.as_str()
            )),
            Some(p) => Ok(p),
        },
    }
}

pub fn judge_disk(free_kb: u64) -> Result<(Tag, String), String> {
    let gb = free_kb / 1_048_576;
    if free_kb < MIN_DISK_KB {
        return Err(format!("not enough free disk: {gb} GB, 10 GB is needed"));
    }
    if free_kb < WARN_DISK_KB {
        return Ok((Tag::Warn, format!("{gb} GB, 20 GB is recommended")));
    }
    Ok((Tag::Ok, format!("{gb} GB")))
}

/// The `src` address of an `ip route get` answer.
pub fn route_src(out: &str) -> Option<IpAddr> {
    let words: Vec<&str> = out.split_whitespace().collect();
    let i = words.iter().position(|w| *w == "src")?;
    words.get(i + 1)?.parse().ok()
}

/// The client address of `SSH_CONNECTION` ("client_ip client_port server_ip server_port").
pub fn parse_ssh_connection(s: &str) -> Option<IpAddr> {
    let a: IpAddr = s.split_whitespace().next()?.parse().ok()?;
    is_usable_addr(&a).then_some(a)
}

/// The address in the parentheses of `who -m` ("admin pts/0 2026-12-05 15:00 (203.0.113.7)").
pub fn parse_who(s: &str) -> Option<IpAddr> {
    let open = s.rfind('(')?;
    let close = s.rfind(')')?;
    let a: IpAddr = s.get(open + 1..close)?.parse().ok()?;
    is_usable_addr(&a).then_some(a)
}

fn user_address(ctx: &Ctx) -> Option<String> {
    if let Ok(v) = std::env::var("SSH_CONNECTION") {
        if let Some(a) = parse_ssh_connection(&v) {
            return Some(a.to_string());
        }
    }
    parse_who(&query_out(ctx, "who", &["-m"])).map(|a| a.to_string())
}

pub fn busy_ports(ss: &str) -> Vec<u16> {
    let mut v: Vec<u16> = ss
        .lines()
        .filter_map(|l| l.split_whitespace().nth(3))
        .filter_map(|local| local.rsplit(':').next()?.parse::<u16>().ok())
        .filter(|p| *p == 80 || *p == 443)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

pub fn provider_from_dmi(vendor: &str, product: &str, asset_tag: &str) -> String {
    let all = format!("{vendor} {product} {asset_tag}").to_lowercase();
    let table = [
        ("hetzner", "Hetzner"),
        ("digitalocean", "DigitalOcean"),
        ("amazon", "AWS"),
        ("google", "Google Cloud"),
        ("microsoft", "Azure"),
        ("vultr", "Vultr"),
        ("scaleway", "Scaleway"),
        ("oraclecloud", "Oracle Cloud"),
        ("ovh", "OVH"),
        ("linode", "Linode"),
        ("akamai", "Akamai"),
        ("qemu", "QEMU/KVM"),
    ];
    table
        .iter()
        .find(|(k, _)| all.contains(k))
        .map(|(_, v)| (*v).to_string())
        .unwrap_or_default()
}

fn detect_provider(ctx: &Ctx) -> String {
    let read = |n: &str| {
        ctx.read(&format!("/sys/class/dmi/id/{n}"))
            .ok()
            .flatten()
            .unwrap_or_default()
    };
    provider_from_dmi(
        read("sys_vendor").trim(),
        read("product_name").trim(),
        read("chassis_asset_tag").trim(),
    )
}

fn existing_software(ctx: &Ctx) -> Vec<&'static str> {
    [
        ("ufw", "ufw"),
        ("firewalld", "firewalld"),
        ("Docker", "docker"),
        ("Podman", "podman.socket"),
    ]
    .into_iter()
    .filter(|(_, unit)| super::util::unit_active(ctx, unit))
    .map(|(name, _)| name)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(id: &str, v: &str) -> HashMap<String, String> {
        sys::parse_os_release(&format!(
            "ID={id}\nVERSION_ID=\"{v}\"\nPRETTY_NAME=\"{id} {v}\"\n"
        ))
    }

    #[test]
    fn os_gate() {
        assert!(check_os(&os("ubuntu", "24.04")).is_ok());
        assert!(check_os(&os("ubuntu", "22.04")).is_ok());
        assert!(check_os(&os("ubuntu", "20.04")).is_err());
        assert!(check_os(&os("debian", "12")).is_ok());
        assert!(check_os(&os("debian", "11")).is_err());
        assert!(check_os(&os("alpine", "3.20.1")).is_err());
    }

    #[test]
    fn architecture_gate() {
        assert!(check_arch("x86_64").is_ok());
        assert!(check_arch("aarch64").is_ok());
        assert!(check_arch("armv7l").is_err());
    }

    #[test]
    fn virtualisation_rules() {
        assert_eq!(
            judge_virt("kvm", "none", false).unwrap(),
            Virt::Vm("kvm".into())
        );
        assert!(judge_virt("openvz", "openvz", false).is_err());
        assert!(judge_virt("lxc", "lxc", true).is_err());
        assert!(judge_virt("docker", "docker", false).is_err());
        assert_eq!(
            judge_virt("docker", "docker", true).unwrap(),
            Virt::Sandbox("docker".into())
        );
        assert!(judge_virt("kvm", "none", true).is_err());
        assert!(judge_virt("none", "none", false).is_err());
    }

    #[test]
    fn ram_chooses_the_profile() {
        assert!(judge_ram(500_000).is_err());
        assert_eq!(judge_ram(950_000).unwrap().0, Profile::Lite);
        assert_eq!(judge_ram(1_950_000).unwrap().0, Profile::Standard);
        assert_eq!(judge_ram(3_900_000).unwrap().0, Profile::Full);
    }

    #[test]
    fn profile_can_go_down_but_not_up() {
        assert_eq!(
            choose_profile(Profile::Full, Some("lite")).unwrap(),
            Profile::Lite
        );
        assert_eq!(
            choose_profile(Profile::Standard, None).unwrap(),
            Profile::Standard
        );
        assert!(choose_profile(Profile::Lite, Some("full")).is_err());
        assert!(choose_profile(Profile::Lite, Some("huge")).is_err());
    }

    #[test]
    fn disk_gate() {
        assert!(judge_disk(5 * 1_048_576).is_err());
        assert_eq!(judge_disk(15 * 1_048_576).unwrap().0, Tag::Warn);
        assert_eq!(judge_disk(40 * 1_048_576).unwrap().0, Tag::Ok);
    }

    #[test]
    fn the_users_address_comes_from_ssh_connection_or_who() {
        assert_eq!(
            parse_ssh_connection("203.0.113.7 51234 198.51.100.2 22"),
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(
            parse_ssh_connection("2001:db8::7 51234 2001:db8::2 22"),
            Some("2001:db8::7".parse().unwrap())
        );
        assert_eq!(parse_ssh_connection("127.0.0.1 1 127.0.0.1 22"), None);
        assert_eq!(parse_ssh_connection("garbage"), None);
        assert_eq!(
            parse_who("admin pts/0 2026-12-05 15:00 (203.0.113.7)"),
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(parse_who("admin pts/0 2026-12-05 15:00 (:0)"), None);
    }

    #[test]
    fn route_source_and_busy_ports_and_provider() {
        let r = "1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.5 uid 0\n    cache";
        assert_eq!(route_src(r), Some("10.0.0.5".parse().unwrap()));
        assert_eq!(route_src("RTNETLINK answers: Network is unreachable"), None);
        let ss = "LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\nLISTEN 0 4096 [::]:443 [::]:*\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n";
        assert_eq!(busy_ports(ss), vec![80, 443]);
        assert_eq!(provider_from_dmi("Hetzner", "vServer", ""), "Hetzner");
        assert_eq!(provider_from_dmi("", "", ""), "");
    }
}
