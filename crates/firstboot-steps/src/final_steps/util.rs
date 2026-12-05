//! Small helpers shared by steps 14 to 20: answers, profile, files and modes, systemd, packages, the VPN address, the
//! facts and the domain state that earlier steps left on disk.

use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use firstboot_core::{sys, Ctx};
use serde_json::Value;

pub const STATE_DIR: &str = "/var/lib/firstboot";
pub const VAULT_DIR: &str = "/var/lib/firstboot/vault";
pub const BIN_DIR: &str = "/usr/local/bin";
pub const LIB_DIR: &str = "/usr/local/lib/firstboot";

/// The answer `key` from `ctx.answers.extra`, if present and not empty.
pub fn extra<'a>(ctx: &'a Ctx, key: &str) -> Option<&'a str> {
    ctx.answers
        .extra
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

pub fn extra_true(ctx: &Ctx, key: &str) -> bool {
    matches!(
        extra(ctx, key).map(str::to_ascii_lowercase).as_deref(),
        Some("true" | "yes" | "on" | "1")
    )
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------------------------------
// Profile

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Lite,
    Standard,
    Full,
}

impl Profile {
    pub fn parse(s: &str) -> Option<Profile> {
        match s.trim().to_ascii_lowercase().as_str() {
            "lite" => Some(Profile::Lite),
            "standard" => Some(Profile::Standard),
            "full" => Some(Profile::Full),
            _ => None,
        }
    }

    /// The owner's override (`firstboot profile set`), else the answer, else what step 00 recorded in `facts.json`, else a
    /// guess from the RAM (about 1, 2 and 4 GB).
    pub fn of(ctx: &Ctx) -> Profile {
        if let Some(p) = crate::base::facts::profile_override(ctx) {
            return Profile::parse(p.as_str()).unwrap_or(Profile::Lite);
        }
        if let Some(p) = ctx.answers.profile.as_deref().and_then(Profile::parse) {
            return p;
        }
        if let Some(p) = facts(ctx)
            .get("profile")
            .and_then(Value::as_str)
            .and_then(Profile::parse)
        {
            return p;
        }
        match sys::mem_total_kb() {
            Some(kb) if kb < 1_500_000 => Profile::Lite,
            Some(kb) if kb < 3_000_000 => Profile::Standard,
            Some(_) => Profile::Full,
            None => Profile::Standard,
        }
    }

    /// Picks the value for this profile.
    pub fn pick<T>(self, lite: T, standard: T, full: T) -> T {
        match self {
            Profile::Lite => lite,
            Profile::Standard => standard,
            Profile::Full => full,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// What earlier steps left on disk

/// `/var/lib/firstboot/facts.json` as loose JSON (null when absent).
pub fn facts(ctx: &Ctx) -> Value {
    ctx.read(&format!("{STATE_DIR}/facts.json"))
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null)
}

pub fn admin_user(ctx: &Ctx) -> Option<String> {
    ctx.answers
        .admin_user
        .clone()
        .filter(|u| !u.trim().is_empty())
        .or_else(|| {
            facts(ctx)
                .get("admin_user")
                .and_then(Value::as_str)
                .map(String::from)
        })
}

/// The address of the server inside the VPN: the first host of the subnet in `devices.json` (step 09).
pub fn vpn_address(ctx: &Ctx) -> Result<Ipv4Addr> {
    let from_registry = ctx
        .read("/etc/firstboot/devices/devices.json")?
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.get("subnet").and_then(Value::as_str).map(String::from));
    let subnet = from_registry.or_else(|| extra(ctx, "vpn_subnet").map(String::from));
    match subnet {
        Some(s) => server_of(&s),
        None => Ok(Ipv4Addr::new(10, 44, 0, 1)),
    }
}

fn server_of(cidr: &str) -> Result<Ipv4Addr> {
    let (addr, _) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow!("`{cidr}` is not a subnet like 10.44.0.0/24"))?;
    let addr: Ipv4Addr = addr
        .parse()
        .map_err(|_| anyhow!("`{addr}` is not an IPv4 address"))?;
    Ok(Ipv4Addr::from(u32::from(addr) + 1))
}

/// The domain of step 13 when it is verified: a real certificate was issued for it.
pub fn verified_domain(ctx: &Ctx) -> Option<String> {
    let v: Value = serde_json::from_str(
        &ctx.read(&format!("{STATE_DIR}/domain.json"))
            .ok()
            .flatten()?,
    )
    .ok()?;
    let mode = v.get("mode").and_then(Value::as_str)?;
    let issued = v.get("issued_at").map(|i| !i.is_null()).unwrap_or(false);
    let name = v
        .get("name")
        .and_then(Value::as_str)
        .filter(|n| !n.is_empty())?;
    (mode != "skipped" && issued).then(|| name.to_string())
}

// ---------------------------------------------------------------------------------------------------------------------
// Files

pub fn create_dir_mode(dir: &Path, mode: u32) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    set_mode(dir, mode)
}

#[cfg(unix)]
pub fn set_mode(p: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {mode:o} {}", p.display()))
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

/// True when the file holds exactly `content`, with `mode`.
pub fn file_is(ctx: &Ctx, abs: &str, content: &str, mode: u32) -> bool {
    ctx.read(abs).ok().flatten().as_deref() == Some(content)
        && mode_of(&ctx.path(abs)) == Some(mode)
}

/// Installs a binary at `dst_abs` (atomically, saved like `Ctx::write_file` saves a text file). True when it changed.
pub fn install_binary(ctx: &Ctx, src: &Path, dst_abs: &str, mode: u32) -> Result<bool> {
    let bytes = std::fs::read(src).with_context(|| format!("reading {}", src.display()))?;
    let dst = ctx.path(dst_abs);
    if dst.is_file() && std::fs::read(&dst)? == bytes && mode_of(&dst) == Some(mode) {
        return Ok(false);
    }
    if ctx.dry_run {
        return Ok(true);
    }
    let name = dst_abs.trim_start_matches('/').replace('/', "__");
    let backups = ctx.path("/var/lib/firstboot/backups");
    let (orig, absent) = (
        backups.join(format!("{name}.orig")),
        backups.join(format!("{name}.absent")),
    );
    if !orig.exists() && !absent.exists() {
        create_dir_mode(&backups, 0o700)?;
        if dst.exists() {
            std::fs::copy(&dst, &orig)?;
        } else {
            std::fs::write(&absent, b"")?;
        }
    }
    if let Some(dir) = dst.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = dst.with_extension("firstboot-tmp");
    std::fs::write(&tmp, &bytes)?;
    set_mode(&tmp, mode)?;
    std::fs::rename(&tmp, &dst)?;
    Ok(true)
}

/// `n` random bytes as lower-case hex, from the kernel.
pub fn random_hex(n: usize) -> Result<String> {
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .context("reading /dev/urandom")?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// A random secret of `len` letters and digits.
pub fn random_secret(len: usize) -> Result<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 1];
    let mut f = std::fs::File::open("/dev/urandom").context("reading /dev/urandom")?;
    while out.len() < len {
        f.read_exact(&mut buf)?;
        // 248 is the largest multiple of 62 below 256: no modulo bias
        if buf[0] < 248 {
            out.push(ALPHABET[usize::from(buf[0]) % ALPHABET.len()] as char);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------------
// The machine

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

pub fn daemon_reload(ctx: &mut Ctx) -> Result<()> {
    ctx.run_ok("systemctl", &["daemon-reload"])?;
    Ok(())
}

/// Enables and starts a unit (idempotent), or restarts it when `restart` is true.
pub fn enable_now(ctx: &mut Ctx, unit: &str, restart: bool) -> Result<()> {
    ctx.run_ok("systemctl", &["enable", unit])?;
    ctx.run_ok(
        "systemctl",
        &[if restart { "restart" } else { "start" }, unit],
    )?;
    Ok(())
}

pub fn stop_disable(ctx: &mut Ctx, unit: &str) {
    let _ = ctx.run("systemctl", &["disable", "--now", unit]);
}

pub fn pkg_installed(ctx: &Ctx, name: &str) -> bool {
    ctx.query("dpkg-query", &["-W", "-f=${Status}", name])
        .map(|o| o.ok() && o.stdout.contains("install ok installed"))
        .unwrap_or(false)
}

/// Installs the missing packages from the distribution (`apt-get update` first, only when something is missing).
pub fn apt_install(ctx: &mut Ctx, packages: &[&str]) -> Result<()> {
    let missing: Vec<&str> = packages
        .iter()
        .copied()
        .filter(|p| !pkg_installed(ctx, p))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    ctx.run_ok(
        "env",
        &["DEBIAN_FRONTEND=noninteractive", "apt-get", "update", "-qq"],
    )?;
    let mut args = vec![
        "DEBIAN_FRONTEND=noninteractive",
        "apt-get",
        "install",
        "-y",
        "-qq",
        "--no-install-recommends",
    ];
    args.extend(missing.iter().copied());
    ctx.run_ok("env", &args)?;
    Ok(())
}

/// A system user with its own group, no shell, no home.
pub fn ensure_system_user(ctx: &mut Ctx, name: &str, home: &str) -> Result<()> {
    if ctx
        .query("getent", &["passwd", name])
        .map(|o| o.ok())
        .unwrap_or(false)
    {
        return Ok(());
    }
    ctx.run_ok(
        "useradd",
        &[
            "--system",
            "--user-group",
            "--home-dir",
            home,
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            name,
        ],
    )?;
    Ok(())
}

/// True when `user` is in `group`.
pub fn in_group(ctx: &Ctx, user: &str, group: &str) -> bool {
    ctx.query("id", &["-nG", user])
        .map(|o| o.ok() && o.stdout.split_whitespace().any(|g| g == group))
        .unwrap_or(false)
}

/// Waits until `f` is true, up to `secs`. Returns whether it became true.
pub fn wait_until(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        if f() {
            return true;
        }
        if std::time::Instant::now() >= end {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

pub fn ipv6_available(ctx: &Ctx) -> bool {
    ctx.path("/proc/net/if_inet6").exists()
}

#[cfg(test)]
mod tests {
    use super::*;
    use firstboot_core::Ui;

    fn ctx(dir: &Path) -> Ctx {
        Ctx::new(dir, Ui::plain())
    }

    #[test]
    fn vpn_address_follows_the_registry_then_the_answer_then_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = ctx(dir.path());
        assert_eq!(vpn_address(&c).unwrap(), Ipv4Addr::new(10, 44, 0, 1));
        c.answers
            .extra
            .insert("vpn_subnet".into(), "192.168.77.0/24".into());
        assert_eq!(vpn_address(&c).unwrap(), Ipv4Addr::new(192, 168, 77, 1));
        std::fs::create_dir_all(c.path("/etc/firstboot/devices")).unwrap();
        std::fs::write(
            c.path("/etc/firstboot/devices/devices.json"),
            r#"{"subnet":"10.9.0.0/24"}"#,
        )
        .unwrap();
        assert_eq!(vpn_address(&c).unwrap(), Ipv4Addr::new(10, 9, 0, 1));
    }

    #[test]
    fn a_domain_counts_only_once_its_certificate_was_issued() {
        let dir = tempfile::tempdir().unwrap();
        let c = ctx(dir.path());
        assert_eq!(verified_domain(&c), None);
        std::fs::create_dir_all(c.path(STATE_DIR)).unwrap();
        let write = |t: &str| std::fs::write(c.path("/var/lib/firstboot/domain.json"), t).unwrap();
        write(r#"{"mode":"skipped","name":"","issued_at":null}"#);
        assert_eq!(verified_domain(&c), None);
        write(r#"{"mode":"own","name":"example.org","issued_at":null}"#);
        assert_eq!(
            verified_domain(&c),
            None,
            "the records may be right but there is no certificate yet"
        );
        write(r#"{"mode":"own","name":"example.org","issued_at":1700000000}"#);
        assert_eq!(verified_domain(&c).as_deref(), Some("example.org"));
    }

    #[test]
    fn secrets_have_the_asked_length_and_alphabet() {
        let s = random_secret(32).unwrap();
        assert_eq!(s.len(), 32);
        assert!(s.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(s, random_secret(32).unwrap());
        assert_eq!(random_hex(16).unwrap().len(), 32);
    }

    #[test]
    fn binaries_are_installed_once_and_restored() {
        let dir = tempfile::tempdir().unwrap();
        let c = ctx(dir.path());
        let src = dir.path().join("tool");
        std::fs::write(&src, b"binary").unwrap();
        assert!(install_binary(&c, &src, "/usr/local/bin/tool", 0o755).unwrap());
        assert!(!install_binary(&c, &src, "/usr/local/bin/tool", 0o755).unwrap());
        assert_eq!(mode_of(&c.path("/usr/local/bin/tool")), Some(0o755));
        assert!(c.restore_file("/usr/local/bin/tool").unwrap());
        assert!(!c.path("/usr/local/bin/tool").exists());
    }

    #[test]
    fn the_profile_override_is_honoured_by_the_late_steps_too() {
        let d = tempfile::tempdir().unwrap();
        let c = Ctx::new(d.path(), firstboot_core::Ui::plain());
        c.write_file(
            "/var/lib/firstboot/facts.json",
            "{\"profile\":\"standard\"}",
            0o600,
        )
        .unwrap();
        assert_eq!(Profile::of(&c).pick("l", "s", "f"), "s");
        c.write_file(
            "/etc/firstboot/profile.json",
            "{\"profile\":\"lite\"}",
            0o644,
        )
        .unwrap();
        assert_eq!(Profile::of(&c).pick("l", "s", "f"), "l");
    }
}
