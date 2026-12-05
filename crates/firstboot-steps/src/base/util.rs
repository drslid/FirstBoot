//! Small helpers shared by steps 00 to 08.

use std::io::Write;
use std::path::Path;

use anyhow::Result;
use firstboot_core::{Ctx, StepError};

pub const STATE_DIR: &str = "/var/lib/firstboot";
pub const CONF_DIR: &str = "/etc/firstboot";
pub const LOG_DIR: &str = "/var/log/firstboot";
pub const LOG_FILE: &str = "/var/log/firstboot/firstboot.log";

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn refused<T>(msg: impl Into<String>) -> Result<T, StepError> {
    Err(StepError::Refused(msg.into()))
}

#[cfg(unix)]
pub fn set_mode(p: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}
#[cfg(not(unix))]
pub fn set_mode(_: &Path, _: u32) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn mode_of(p: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777)
}
#[cfg(not(unix))]
pub fn mode_of(_: &Path) -> Option<u32> {
    None
}

/// Creates a directory (and parents) and sets its mode. Steps never call it in dry-run (the runner does not apply then).
pub fn ensure_dir(ctx: &Ctx, abs: &str, mode: u32) -> Result<()> {
    let p = ctx.path(abs);
    std::fs::create_dir_all(&p)?;
    if mode_of(&p) != Some(mode) {
        set_mode(&p, mode)?;
    }
    Ok(())
}

/// Appends one line to FirstBoot's log (`0600`). Never fails the step: a missing log is not a reason to stop.
/// Callers must not pass secrets.
pub fn log_line(ctx: &Ctx, msg: &str) {
    let path = ctx.path(LOG_FILE);
    if !path.exists() {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(path) {
        let _ = writeln!(f, "{} {}", now(), msg.replace('\n', " "));
    }
}

/// FNV-1a, 64 bits, as 16 hex digits. Used to tell whether a confirmed configuration is still the one on disk.
pub fn fingerprint(text: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in text.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

pub fn answer<'a>(ctx: &'a Ctx, key: &str) -> Option<&'a str> {
    ctx.answers
        .extra
        .get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

pub fn answer_true(ctx: &Ctx, key: &str) -> bool {
    matches!(answer(ctx, key), Some("true" | "yes" | "1" | "on"))
}

pub fn pkg_installed(ctx: &Ctx, name: &str) -> bool {
    ctx.query("dpkg-query", &["-W", "-f=${Status}", name])
        .map(|o| o.ok() && o.stdout.contains("install ok installed"))
        .unwrap_or(false)
}

pub fn missing_packages<'a>(ctx: &Ctx, wanted: &[&'a str]) -> Vec<&'a str> {
    wanted
        .iter()
        .copied()
        .filter(|p| !pkg_installed(ctx, p))
        .collect()
}

/// Installs packages without questions, waiting for a busy apt lock (a fresh VPS is often running updates).
pub fn apt_install(ctx: &mut Ctx, pkgs: &[&str]) -> Result<()> {
    if pkgs.is_empty() {
        return Ok(());
    }
    let mut args = vec![
        "DEBIAN_FRONTEND=noninteractive",
        "apt-get",
        "install",
        "-y",
        "--no-install-recommends",
        "-o",
        "DPkg::Lock::Timeout=300",
        "-o",
        "Dpkg::Options::=--force-confold",
    ];
    args.extend_from_slice(pkgs);
    // A kill in the middle of a previous install leaves dpkg half configured: finish it first.
    ctx.run(
        "env",
        &[
            "DEBIAN_FRONTEND=noninteractive",
            "dpkg",
            "--configure",
            "-a",
        ],
    )?;
    let out = ctx.run("env", &args)?;
    if !out.ok() {
        let tail = |t: &str, n: usize| {
            t.lines()
                .rev()
                .take(n)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ")
        };
        anyhow::bail!(
            "apt-get install {} failed ({}): {} {}",
            pkgs.join(" "),
            out.status,
            tail(&out.stdout, 6),
            tail(&out.stderr, 3)
        );
    }
    Ok(())
}

pub fn apt_update(ctx: &mut Ctx) -> Result<()> {
    ctx.run_ok(
        "env",
        &[
            "DEBIAN_FRONTEND=noninteractive",
            "apt-get",
            "update",
            "-o",
            "DPkg::Lock::Timeout=300",
        ],
    )?;
    Ok(())
}

pub fn unit_active(ctx: &Ctx, unit: &str) -> bool {
    ctx.query("systemctl", &["is-active", "--quiet", unit])
        .map(|o| o.ok())
        .unwrap_or(false)
}

pub fn unit_enabled(ctx: &Ctx, unit: &str) -> bool {
    ctx.query("systemctl", &["is-enabled", "--quiet", unit])
        .map(|o| o.ok())
        .unwrap_or(false)
}

/// True when systemd knows the unit file (installed or masked or not).
pub fn unit_exists(ctx: &Ctx, unit: &str) -> bool {
    ctx.query("systemctl", &["list-unit-files", "--no-legend", unit])
        .map(|o| o.ok() && !o.stdout.trim().is_empty())
        .unwrap_or(false)
}

/// The name of the OpenSSH service on this machine (`ssh` on Debian and Ubuntu, `sshd` elsewhere).
pub fn ssh_unit(ctx: &Ctx) -> &'static str {
    if unit_exists(ctx, "ssh.service") {
        "ssh"
    } else {
        "sshd"
    }
}

/// One address of `ip -o addr show`.
pub struct HostAddr {
    pub addr: std::net::IpAddr,
}

/// Parses `ip -o addr show`.
pub fn parse_ip_addr(text: &str) -> Vec<HostAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(i) = words.iter().position(|w| *w == "inet" || *w == "inet6") else {
            continue;
        };
        let Some(cidr) = words.get(i + 1) else {
            continue;
        };
        let Some((a, _)) = cidr.split_once('/') else {
            continue;
        };
        if let Ok(addr) = a.parse::<std::net::IpAddr>() {
            out.push(HostAddr { addr });
        }
    }
    out
}

/// True for addresses that identify the host on a network: not loopback, link-local, multicast or unspecified.
pub fn is_usable_addr(a: &std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match a {
        IpAddr::V4(v) => {
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast())
        }
        IpAddr::V6(v) => {
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (v.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_addr_lines_are_parsed() {
        let t = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n2: eth0    inet 203.0.113.5/24 brd 203.0.113.255 scope global eth0\\ valid_lft forever\n2: eth0    inet6 2001:db8::5/64 scope global \\ valid\n2: eth0    inet6 fe80::1/64 scope link \\ valid\n";
        let v = parse_ip_addr(t);
        assert_eq!(v.len(), 4);
        assert_eq!(v[1].addr.to_string(), "203.0.113.5");
        assert!(!is_usable_addr(&v[0].addr));
        assert!(is_usable_addr(&v[1].addr));
        assert!(!is_usable_addr(&v[3].addr));
    }

    #[test]
    fn fingerprint_is_stable_and_sensitive() {
        assert_eq!(fingerprint("a"), fingerprint("a"));
        assert_ne!(fingerprint("a"), fingerprint("b"));
        assert_eq!(fingerprint("").len(), 16);
    }
}
