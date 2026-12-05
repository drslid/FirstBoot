//! Small helpers shared by steps 09 to 13: verified downloads, binaries with backups, systemd, apt, the VPN subnet.

use std::io::Read;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use firstboot_core::{sys, Ctx};
use sha2::{Digest, Sha256};

use super::components::{Arch, Pinned};

pub const DOWNLOAD_DIR: &str = "/var/cache/firstboot/downloads";

/// The answer `key` from `ctx.answers.extra`, if present and not empty.
pub fn extra<'a>(ctx: &'a Ctx, key: &str) -> Option<&'a str> {
    ctx.answers
        .extra
        .get(key)
        .map(String::as_str)
        .filter(|v| !v.trim().is_empty())
}

// ---------------------------------------------------------------------------------------------------------------------
// Profiles

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Lite,
    Standard,
    Full,
}

impl Profile {
    fn from_facts(p: crate::base::facts::Profile) -> Profile {
        match p {
            crate::base::facts::Profile::Lite => Profile::Lite,
            crate::base::facts::Profile::Standard => Profile::Standard,
            crate::base::facts::Profile::Full => Profile::Full,
        }
    }

    pub fn parse(s: &str) -> Option<Profile> {
        match s.trim().to_ascii_lowercase().as_str() {
            "lite" => Some(Profile::Lite),
            "standard" => Some(Profile::Standard),
            "full" => Some(Profile::Full),
            _ => None,
        }
    }

    /// The owner's override (`firstboot profile set`), else the profile of the answers, else what step 00 recorded in
    /// `facts.json`, else chosen from the RAM like step 00 does (about 1, 2 and 4 GB).
    pub fn of(ctx: &Ctx) -> Profile {
        if let Some(p) = crate::base::facts::profile_override(ctx) {
            return Profile::from_facts(p);
        }
        if let Some(p) = ctx.answers.profile.as_deref().and_then(Profile::parse) {
            return p;
        }
        if let Some(p) = crate::base::facts::Facts::load(ctx)
            .ok()
            .and_then(|f| Profile::parse(&f.profile))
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
}

// ---------------------------------------------------------------------------------------------------------------------
// The VPN subnet

/// The private subnet of the VPN: the server is the first address, devices take the next ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subnet {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl Subnet {
    pub const DEFAULT: Subnet = Subnet {
        network: Ipv4Addr::new(10, 44, 0, 0),
        prefix: 24,
    };

    pub fn parse(text: &str) -> Result<Subnet> {
        let (addr, prefix) = text
            .trim()
            .split_once('/')
            .ok_or_else(|| anyhow!("a subnet looks like 10.44.0.0/24"))?;
        let addr: Ipv4Addr = addr
            .parse()
            .map_err(|_| anyhow!("`{addr}` is not an IPv4 address"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| anyhow!("`{prefix}` is not a prefix length"))?;
        if !(16..=29).contains(&prefix) {
            bail!("the VPN subnet must be between /16 and /29");
        }
        let mask = u32::MAX << (32 - prefix);
        if u32::from(addr) & mask != u32::from(addr) {
            bail!(
                "{addr}/{prefix} has bits set outside the network part; did you mean {}/{prefix}?",
                Ipv4Addr::from(u32::from(addr) & mask)
            );
        }
        let o = addr.octets();
        let private =
            o[0] == 10 || (o[0] == 172 && (16..32).contains(&o[1])) || (o[0] == 192 && o[1] == 168);
        if !private {
            bail!("{addr} is not a private address (use 10.x, 172.16-31.x or 192.168.x)");
        }
        Ok(Subnet {
            network: addr,
            prefix,
        })
    }

    pub fn of(ctx: &Ctx) -> Result<Subnet> {
        match extra(ctx, "vpn_subnet") {
            Some(s) => Subnet::parse(s),
            None => Ok(Subnet::DEFAULT),
        }
    }

    pub fn server(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) + 1)
    }

    /// The address of device number `n` (the first device is 1, and gets network + 2).
    pub fn device(&self, n: u32) -> Option<Ipv4Addr> {
        let host = n.checked_add(1)?;
        let size = 1u32 << (32 - self.prefix);
        (host < size - 1).then(|| Ipv4Addr::from(u32::from(self.network) + host))
    }

    /// The first device address that is not in `used`.
    pub fn next_free(&self, used: &[Ipv4Addr]) -> Option<Ipv4Addr> {
        (1..)
            .map_while(|n| self.device(n))
            .find(|a| !used.contains(a))
    }

    pub fn cidr(&self) -> String {
        format!("{}/{}", self.network, self.prefix)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Checksums and downloads

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

#[cfg(test)]
pub fn sha256_bytes(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Compares in lower case and refuses anything that is not 64 hex digits (a typo in the table must not pass silently).
pub fn same_sha256(actual: &str, expected: &str) -> bool {
    expected.len() == 64
        && expected.chars().all(|c| c.is_ascii_hexdigit())
        && actual.eq_ignore_ascii_case(expected)
}

/// Downloads `pinned` into the cache and checks its sha256. A file in the cache that already matches is reused.
/// A file that does not match is deleted and the step fails: nothing unverified is ever used.
pub fn download_verified(ctx: &mut Ctx, pinned: &Pinned) -> Result<PathBuf> {
    let dest_abs = format!("{DOWNLOAD_DIR}/{}", pinned.file_name);
    let dest = ctx.path(&dest_abs);
    if dest.is_file()
        && sha256_file(&dest)
            .map(|h| same_sha256(&h, pinned.sha256))
            .unwrap_or(false)
    {
        return Ok(dest);
    }
    if ctx.dry_run {
        return Ok(dest);
    }
    let dir = ctx.path(DOWNLOAD_DIR);
    create_dir_mode(&dir, 0o700)?;
    let part = format!("{dest_abs}.part");
    let part_path = ctx.path(&part);
    let _ = std::fs::remove_file(&part_path);
    let part_arg = part_path.to_string_lossy().into_owned();
    ctx.run_ok(
        "curl",
        &[
            "-fsSL",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--retry",
            "3",
            "--connect-timeout",
            "20",
            "--max-time",
            "900",
            "-o",
            &part_arg,
            &pinned.url,
        ],
    )
    .with_context(|| format!("downloading {}", pinned.url))?;
    accept_download(&part_path, &dest, pinned)?;
    Ok(dest)
}

/// Moves a finished download into place if its sha256 matches the pin; otherwise deletes it and fails.
fn accept_download(part: &Path, dest: &Path, pinned: &Pinned) -> Result<()> {
    let actual = sha256_file(part)?;
    if !same_sha256(&actual, pinned.sha256) {
        let _ = std::fs::remove_file(part);
        bail!(
            "the download of {} does not match the pinned checksum (expected {}, got {actual}); nothing was installed",
            pinned.url,
            pinned.sha256
        );
    }
    std::fs::rename(part, dest)?;
    Ok(())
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

/// Installs a file that is not text (a binary, a PNG) at `dst_abs`, atomically, with `mode`. Returns true when it changed.
///
/// The original is saved the same way `Ctx::write_file` saves one, so `ctx.restore_file(dst_abs)` puts it back (or
/// removes the file when there was none); a test below keeps the two in step.
pub fn install_bytes(ctx: &Ctx, bytes: &[u8], dst_abs: &str, mode: u32) -> Result<bool> {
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
    std::fs::write(&tmp, bytes)?;
    set_mode(&tmp, mode)?;
    std::fs::rename(&tmp, &dst)?;
    Ok(true)
}

pub fn install_binary(ctx: &Ctx, src: &Path, dst_abs: &str, mode: u32) -> Result<bool> {
    let bytes = std::fs::read(src).with_context(|| format!("reading {}", src.display()))?;
    install_bytes(ctx, &bytes, dst_abs, mode)
}

pub fn read_json<T: serde::de::DeserializeOwned>(ctx: &Ctx, abs: &str) -> Result<Option<T>> {
    match ctx.read(abs)? {
        Some(text) => Ok(Some(
            serde_json::from_str(&text).with_context(|| format!("parsing {abs}"))?,
        )),
        None => Ok(None),
    }
}

pub fn write_json<T: serde::Serialize>(ctx: &Ctx, abs: &str, value: &T, mode: u32) -> Result<bool> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    ctx.write_file(abs, &text, mode)
}

// ---------------------------------------------------------------------------------------------------------------------
// The machine

pub fn arch(ctx: &Ctx) -> Result<Arch> {
    let out = ctx.query("uname", &["-m"])?;
    Arch::parse(&out.stdout).ok_or_else(|| {
        anyhow!(
            "unsupported machine `{}`: FirstBoot supports x86_64 and aarch64",
            out.stdout.trim()
        )
    })
}

pub fn unit_active(ctx: &Ctx, unit: &str) -> bool {
    ctx.query("systemctl", &["is-active", "--quiet", unit])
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

/// Waits until `f` is true, up to `secs`. Returns whether it became true.
pub fn wait_until(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if f() {
            return true;
        }
        if std::time::Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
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

// ---------------------------------------------------------------------------------------------------------------------
// Network

pub fn http_get(url: &str, secs: u64) -> Result<String> {
    firstboot_acme::init_tls();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(secs)))
        .build()
        .into();
    let mut resp = agent
        .get(url)
        .call()
        .with_context(|| format!("GET {url}"))?;
    Ok(resp.body_mut().read_to_string()?)
}

/// The public IPv4 address: the answer `public_ip` if given, otherwise two independent services must agree.
/// If only one answers, it is used and the caller is told in the second value.
pub fn public_ipv4(ctx: &Ctx) -> Result<(Ipv4Addr, Option<String>)> {
    if let Some(v) = extra(ctx, "public_ip") {
        return Ok((
            v.trim()
                .parse()
                .map_err(|_| anyhow!("`public_ip` is not an IPv4 address"))?,
            None,
        ));
    }
    let services = [
        "https://api.ipify.org",
        "https://ipv4.icanhazip.com",
        "https://ifconfig.me/ip",
    ];
    let mut found: Vec<Ipv4Addr> = Vec::new();
    for s in services {
        if let Some(a) = http_get(s, 8).ok().and_then(|t| t.trim().parse().ok()) {
            found.push(a);
            if found.len() == 2 {
                break;
            }
        }
    }
    match found.as_slice() {
        [a, b] if a == b => Ok((*a, None)),
        [a, b] => Ok((*a, Some(format!("two services disagree about the public address ({a} and {b}); using {a}")))),
        [a] => Ok((*a, Some(format!("only one service answered; the public address is taken as {a}")))),
        _ => bail!("cannot find the public IPv4 address (no outside service answered); set the answer `public_ip`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use firstboot_core::Ui;

    fn ctx(dir: &Path) -> Ctx {
        Ctx::new(dir, Ui::plain())
    }

    #[test]
    fn subnet_addresses() {
        let s = Subnet::DEFAULT;
        assert_eq!(s.server(), Ipv4Addr::new(10, 44, 0, 1));
        assert_eq!(s.device(1), Some(Ipv4Addr::new(10, 44, 0, 2)));
        assert_eq!(s.device(253), Some(Ipv4Addr::new(10, 44, 0, 254)));
        assert_eq!(
            s.device(254),
            None,
            "the broadcast address is never given out"
        );
        let used = [Ipv4Addr::new(10, 44, 0, 2), Ipv4Addr::new(10, 44, 0, 4)];
        assert_eq!(s.next_free(&used), Some(Ipv4Addr::new(10, 44, 0, 3)));
    }

    #[test]
    fn subnet_parsing_refuses_bad_input() {
        assert_eq!(
            Subnet::parse("192.168.77.0/24").unwrap().cidr(),
            "192.168.77.0/24"
        );
        for bad in [
            "10.44.0.1/24",
            "8.8.8.0/24",
            "10.44.0.0/8",
            "10.44.0.0/31",
            "10.44.0.0",
            "x/24",
            "10.44.0.0/x",
        ] {
            assert!(Subnet::parse(bad).is_err(), "{bad}");
        }
        let small = Subnet::parse("10.0.0.0/29").unwrap();
        assert_eq!(small.device(5), Some(Ipv4Addr::new(10, 0, 0, 6)));
        assert_eq!(small.device(6), None);
    }

    #[test]
    fn checksums_compare_strictly() {
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let good = sha256_bytes(b"abc");
        assert!(same_sha256(&good, &good.to_uppercase()));
        assert!(!same_sha256(&good, "ba78"), "a short pin never matches");
        assert!(!same_sha256(&good, &"0".repeat(64)));
    }

    #[test]
    fn a_wrong_download_is_refused_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let pinned = Pinned {
            url: "https://example.invalid/x".into(),
            sha256: "00".repeat(32).leak(),
            file_name: "x".into(),
        };
        let (part, dest) = (dir.path().join("x.part"), dir.path().join("x"));
        std::fs::write(&part, b"not what was pinned").unwrap();
        let err = accept_download(&part, &dest, &pinned)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match the pinned checksum"), "{err}");
        assert!(!part.exists() && !dest.exists());
        let good = Pinned {
            sha256: sha256_bytes(b"ok").leak(),
            ..pinned
        };
        std::fs::write(&part, b"ok").unwrap();
        accept_download(&part, &dest, &good).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"ok");
    }

    #[test]
    fn a_cached_download_that_matches_is_reused() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = ctx(dir.path());
        let sum: &'static str = sha256_bytes(b"payload").leak();
        let pinned = Pinned {
            url: "https://example.invalid/y".into(),
            sha256: sum,
            file_name: "y".into(),
        };
        let p = c.path(&format!("{DOWNLOAD_DIR}/y"));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"payload").unwrap();
        assert_eq!(download_verified(&mut c, &pinned).unwrap(), p);
        assert!(c.commands.is_empty(), "no command ran");
    }

    #[test]
    fn binaries_are_backed_up_and_restored_like_text_files() {
        let dir = tempfile::tempdir().unwrap();
        let c = ctx(dir.path());
        let src = dir.path().join("src.bin");
        std::fs::write(&src, b"new").unwrap();
        // no original: restore removes the file
        assert!(install_binary(&c, &src, "/usr/local/bin/tool", 0o755).unwrap());
        assert!(
            !install_binary(&c, &src, "/usr/local/bin/tool", 0o755).unwrap(),
            "second time: nothing changes"
        );
        assert_eq!(mode_of(&c.path("/usr/local/bin/tool")), Some(0o755));
        assert!(c.restore_file("/usr/local/bin/tool").unwrap());
        assert!(!c.path("/usr/local/bin/tool").exists());
        // an original: restore puts it back
        std::fs::write(c.path("/usr/local/bin/tool"), b"old").unwrap();
        install_binary(&c, &src, "/usr/local/bin/tool", 0o755).unwrap();
        assert_eq!(
            std::fs::read(c.path("/usr/local/bin/tool")).unwrap(),
            b"new"
        );
        assert!(c.restore_file("/usr/local/bin/tool").unwrap());
        assert_eq!(
            std::fs::read(c.path("/usr/local/bin/tool")).unwrap(),
            b"old"
        );
    }

    #[test]
    fn profile_comes_from_the_answers() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = ctx(dir.path());
        c.answers.profile = Some("Lite".into());
        assert_eq!(Profile::of(&c), Profile::Lite);
        c.answers.profile = Some("full".into());
        assert_eq!(Profile::of(&c), Profile::Full);
    }

    #[test]
    fn the_profile_override_beats_the_answers_and_the_facts() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = ctx(dir.path());
        c.answers.profile = Some("full".into());
        c.write_file(
            "/var/lib/firstboot/facts.json",
            "{\"profile\":\"standard\"}",
            0o600,
        )
        .unwrap();
        c.answers.profile = None;
        assert_eq!(Profile::of(&c), Profile::Standard, "the facts of step 00");
        c.write_file(
            "/etc/firstboot/profile.json",
            "{\"profile\":\"lite\"}",
            0o644,
        )
        .unwrap();
        assert_eq!(Profile::of(&c), Profile::Lite, "the override");
    }
}
