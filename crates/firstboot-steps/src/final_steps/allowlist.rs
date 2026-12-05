//! The address list of the public MCP endpoint, on the root side.
//!
//! `firstboot-mcp allowlist` runs as the unprivileged `firstboot-mcp` user, which is internet-facing, so what it writes
//! is never given to nginx as it is (nginx's master process parses its configuration as root: any directive in an
//! included file the MCP user can write would run with root's reach). Root reads that candidate, accepts only
//! `allow <address>;` lines followed by one `deny all;`, writes the list again from the parsed addresses to a file only
//! root can write, and nginx includes that one. With no candidate, or a bad one, the list is `deny all;`.

use std::collections::BTreeSet;
use std::net::IpAddr;

use anyhow::{anyhow, Result};
use firstboot_core::Ctx;

/// What the MCP user writes (its own folder; the unit's `--out`).
pub const CANDIDATE: &str = "/var/lib/firstboot-mcp/allow.candidate.conf";
/// Where earlier versions had the MCP user write it, in a folder nginx read from. Taken once, after the same checks.
pub const LEGACY_CANDIDATE: &str = "/etc/firstboot/mcp/run/allow.conf";
/// What nginx includes: in a folder only root can write, written by root.
pub const ROOT_LIST: &str = "/etc/firstboot/mcp/allow.root.conf";

const MAX_BYTES: u64 = 256 * 1024;
const MAX_ENTRIES: usize = 10_000;
const HEADER: &str = "# Written by FirstBoot (root) from the list of firstboot-mcp, checked line by line. Do not edit.\n";
const DENY_ALL: &str = "# Written by FirstBoot (step 14) until a list of addresses was checked: nobody is allowed.\ndeny all;\n";

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The root-owned list was rewritten.
    Installed,
    /// The candidate was valid and the root-owned list already said the same.
    Unchanged,
    /// There is no candidate yet: the root-owned list is whatever it was (`deny all;` at first).
    NoCandidate,
}

/// Checks a candidate list and returns the list to install: sorted, deduplicated, host bits cleared, rebuilt from the
/// parsed addresses (nothing of the input text is kept). Only blank lines, `#` comments, `allow <address>[/<length>];`
/// and, once, a last `deny all;` are accepted. Prefixes are held to the same bounds `firstboot-mcp` applies to a feed
/// (IPv4 /12 to /32, IPv6 /32 to /128): the unprivileged side cannot open the endpoint to the world.
pub fn validate(text: &str) -> Result<String, String> {
    let mut allowed = BTreeSet::new();
    let mut denied = false;
    for (i, line) in text.split('\n').enumerate() {
        let n = i + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if denied {
            return Err(format!("line {n}: something follows `deny all;`"));
        }
        if line == "deny all;" {
            denied = true;
            continue;
        }
        let addr = line
            .strip_prefix("allow ")
            .and_then(|r| r.strip_suffix(';'))
            .ok_or_else(|| {
                format!("line {n}: only `allow <address>;` and `deny all;` are accepted")
            })?;
        let entry = normalise(addr).map_err(|e| format!("line {n}: {e}"))?;
        allowed.insert(entry);
        if allowed.len() > MAX_ENTRIES {
            return Err("too many addresses".into());
        }
    }
    if !denied {
        return Err("the list does not end with `deny all;`".into());
    }
    let mut out = String::from(HEADER);
    for (_, text) in allowed {
        out.push_str(&format!("allow {text};\n"));
    }
    out.push_str("deny all;\n");
    Ok(out)
}

/// An address or `address/length` as a sort key and its canonical text.
fn normalise(s: &str) -> Result<(IpKey, String), String> {
    let (host, len) = match s.split_once('/') {
        Some((h, l)) => {
            if l.is_empty() || l.len() > 3 || !l.bytes().all(|b| b.is_ascii_digit()) {
                return Err("not a prefix length".into());
            }
            (h, Some(l.parse::<u8>().map_err(|_| "not a prefix length")?))
        }
        None => (s, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
    {
        return Err("not an address".into());
    }
    let ip: IpAddr = host.parse().map_err(|_| "not an address")?;
    match ip {
        IpAddr::V4(v4) => {
            let len = len.unwrap_or(32);
            if !(12..=32).contains(&len) {
                return Err("IPv4 prefix length out of range (12 to 32)".into());
            }
            let masked = u32::from(v4) & (u32::MAX << (32 - u32::from(len)));
            let a = std::net::Ipv4Addr::from(masked);
            let text = if len == 32 {
                a.to_string()
            } else {
                format!("{a}/{len}")
            };
            Ok(((4, u128::from(masked), len), text))
        }
        IpAddr::V6(v6) => {
            let len = len.unwrap_or(128);
            if !(32..=128).contains(&len) {
                return Err("IPv6 prefix length out of range (32 to 128)".into());
            }
            let masked = u128::from(v6) & (u128::MAX << (128 - u32::from(len)));
            let a = std::net::Ipv6Addr::from(masked);
            let text = if len == 128 {
                a.to_string()
            } else {
                format!("{a}/{len}")
            };
            Ok(((6, masked, len), text))
        }
    }
}

type IpKey = (u8, u128, u8);

/// Writes `deny all;` as the root-owned list when there is none.
fn ensure_default(ctx: &Ctx) -> Result<()> {
    if ctx.read(ROOT_LIST)?.is_none() {
        ctx.write_file(ROOT_LIST, DENY_ALL, 0o644)?;
    }
    Ok(())
}

/// Reads the candidate (a regular file, no link, small), checks it, and installs it as the root-owned list. A missing
/// candidate leaves the list as it is; an invalid one is an error and leaves it too. Either way the list exists
/// afterwards (`deny all;` if nothing better), so `nginx -t` passes. Returns what happened.
pub fn install(ctx: &Ctx, candidate: &str) -> Result<Outcome> {
    let text = match ctx.read_untrusted(candidate, MAX_BYTES) {
        Ok(Some(t)) => t,
        Ok(None) => {
            ensure_default(ctx)?;
            return Ok(Outcome::NoCandidate);
        }
        Err(e) => {
            ensure_default(ctx)?;
            return Err(e);
        }
    };
    let list = match validate(&text) {
        Ok(l) => l,
        Err(why) => {
            ensure_default(ctx)?;
            return Err(anyhow!("{candidate} refused, {why}"));
        }
    };
    Ok(if ctx.write_file(ROOT_LIST, &list, 0o644)? {
        Outcome::Installed
    } else {
        Outcome::Unchanged
    })
}

/// What `firstboot mcp install-allowlist` runs as root after `firstboot-mcp allowlist` and what step 14 runs: installs
/// the MCP user's candidate. A list left by an earlier version in the old place is taken once when there is no
/// candidate, then removed.
pub fn refresh(ctx: &Ctx) -> Result<Outcome> {
    let mut outcome = install(ctx, CANDIDATE)?;
    if outcome == Outcome::NoCandidate {
        let legacy = ctx.path(LEGACY_CANDIDATE);
        if std::fs::symlink_metadata(&legacy).is_ok() {
            let r = install(ctx, LEGACY_CANDIDATE);
            if !ctx.dry_run {
                let _ = std::fs::remove_file(&legacy);
            }
            outcome = r?;
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use firstboot_core::Ui;

    fn ok(text: &str) -> String {
        validate(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
    }

    #[test]
    fn what_firstboot_mcp_writes_is_accepted_and_rebuilt() {
        let out = ok("# FirstBoot: addresses allowed. Generated at 2026-12-05T00:00:00Z. Do not edit.\nallow 160.79.104.0/21;\nallow 153.61.208.0/20;\nallow 2001:db8:1::/48;\nallow 160.79.104.0/21;\ndeny all;\n");
        assert_eq!(
            out,
            format!("{HEADER}allow 153.61.208.0/20;\nallow 160.79.104.0/21;\nallow 2001:db8:1::/48;\ndeny all;\n")
        );
        assert_eq!(ok("deny all;\n"), format!("{HEADER}deny all;\n"));
        assert!(ok("allow 1.2.3.4;\ndeny all;").contains("allow 1.2.3.4;\n"));
    }

    #[test]
    fn host_bits_are_cleared() {
        assert!(ok("allow 160.79.105.7/21;\ndeny all;\n").contains("allow 160.79.104.0/21;"));
    }

    #[test]
    fn nginx_directives_and_other_syntax_are_refused() {
        for bad in [
            "include /etc/shadow;\ndeny all;\n",
            "allow all;\ndeny all;\n",
            "allow 1.2.3.4; client_body_temp_path /etc/x;\ndeny all;\n",
            "allow 1.2.3.4;\nalias /etc/;\ndeny all;\n",
            "allow 1.2.3.4;}\nlocation / {\ndeny all;\n",
            "allow 1.2.3.4;\naccess_log /etc/ld.so.preload;\ndeny all;\n",
            "allow  1.2.3.4;\ndeny all;\n",
            "allow\t1.2.3.4;\ndeny all;\n",
            "allow 1.2.3.4;\r\ndeny all;\r\n",
            "allow unix:;\ndeny all;\n",
            "allow 1.2.3.4/+24;\ndeny all;\n",
            "allow 1.2.3.4/24/1;\ndeny all;\n",
            "allow example.com;\ndeny all;\n",
            "allow fe80::1%eth0;\ndeny all;\n",
            "allow 1.2.3.4\n;deny all;\n",
            "allow 1.2.3.4;\ndeny all; \n",
            " allow 1.2.3.4;\ndeny all;\n",
        ] {
            assert!(validate(bad).is_err(), "must refuse {bad:?}");
        }
    }

    #[test]
    fn the_list_must_end_with_a_single_deny_all() {
        assert!(validate("").is_err());
        assert!(validate("allow 1.2.3.4;\n").is_err());
        assert!(validate("deny all;\nallow 1.2.3.4;\n").is_err());
        assert!(validate("deny all;\ndeny all;\n").is_err());
        assert!(validate("deny all;\ninclude /etc/x;\n").is_err());
    }

    #[test]
    fn prefixes_that_open_the_endpoint_to_the_world_are_refused() {
        for bad in [
            "allow 0.0.0.0/0;",
            "allow 10.0.0.0/8;",
            "allow 1.2.3.4/11;",
            "allow 1.2.3.4/33;",
            "allow ::/0;",
            "allow 2001:db8::/31;",
            "allow 2001:db8::/129;",
        ] {
            assert!(validate(&format!("{bad}\ndeny all;\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn too_many_addresses_are_refused() {
        let mut t = String::new();
        for i in 0..=MAX_ENTRIES as u32 {
            t.push_str(&format!(
                "allow 10.{}.{}.{};\n",
                i >> 16,
                (i >> 8) & 255,
                i & 255
            ));
        }
        t.push_str("deny all;\n");
        assert!(validate(&t).is_err());
    }

    fn put(ctx: &Ctx, path: &str, text: &str) {
        let p = ctx.path(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    #[test]
    fn install_puts_the_checked_list_in_the_root_file() {
        let d = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(d.path(), Ui::plain());
        assert_eq!(install(&ctx, CANDIDATE).unwrap(), Outcome::NoCandidate);
        assert_eq!(
            ctx.read(ROOT_LIST).unwrap().unwrap(),
            DENY_ALL,
            "closed by default"
        );
        put(&ctx, CANDIDATE, "# x\nallow 160.79.104.0/21;\ndeny all;\n");
        assert_eq!(install(&ctx, CANDIDATE).unwrap(), Outcome::Installed);
        assert_eq!(install(&ctx, CANDIDATE).unwrap(), Outcome::Unchanged);
        let root = ctx.read(ROOT_LIST).unwrap().unwrap();
        assert!(root.contains("allow 160.79.104.0/21;\ndeny all;\n"));
        assert!(!root.contains("# x"));
    }

    #[test]
    fn a_hostile_candidate_never_reaches_the_root_file() {
        let d = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(d.path(), Ui::plain());
        put(&ctx, CANDIDATE, "allow 160.79.104.0/21;\ndeny all;\n");
        install(&ctx, CANDIDATE).unwrap();
        let good = ctx.read(ROOT_LIST).unwrap().unwrap();
        put(
            &ctx,
            CANDIDATE,
            "client_body_temp_path /etc/cron.d;\ndeny all;\n",
        );
        let e = install(&ctx, CANDIDATE).unwrap_err().to_string();
        assert!(!e.contains("cron"), "the refused text is not echoed: {e}");
        assert_eq!(
            ctx.read(ROOT_LIST).unwrap().unwrap(),
            good,
            "the last good list stays"
        );
        // no list at all and a bad candidate: closed
        let d2 = tempfile::tempdir().unwrap();
        let ctx2 = Ctx::new(d2.path(), Ui::plain());
        put(&ctx2, CANDIDATE, "include /etc/passwd;\n");
        assert!(install(&ctx2, CANDIDATE).is_err());
        assert_eq!(ctx2.read(ROOT_LIST).unwrap().unwrap(), DENY_ALL);
    }

    #[test]
    fn a_list_left_in_the_old_place_is_checked_and_taken_once() {
        let d = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(d.path(), Ui::plain());
        put(
            &ctx,
            LEGACY_CANDIDATE,
            "allow 160.79.104.0/21;\ndeny all;\n",
        );
        assert_eq!(refresh(&ctx).unwrap(), Outcome::Installed);
        assert!(!ctx.path(LEGACY_CANDIDATE).exists());
        assert!(ctx
            .read(ROOT_LIST)
            .unwrap()
            .unwrap()
            .contains("160.79.104.0/21"));
        assert_eq!(refresh(&ctx).unwrap(), Outcome::NoCandidate);
        put(&ctx, LEGACY_CANDIDATE, "include /etc/passwd;\n");
        assert!(refresh(&ctx).is_err());
        assert!(
            !ctx.path(LEGACY_CANDIDATE).exists(),
            "removed even when refused"
        );
    }

    #[test]
    fn a_link_or_a_huge_file_as_candidate_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(d.path(), Ui::plain());
        put(&ctx, "/real", "allow 160.79.104.0/21;\ndeny all;\n");
        std::fs::create_dir_all(ctx.path(CANDIDATE).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(ctx.path("/real"), ctx.path(CANDIDATE)).unwrap();
        assert!(install(&ctx, CANDIDATE).is_err());
        assert_eq!(ctx.read(ROOT_LIST).unwrap().unwrap(), DENY_ALL);
        std::fs::remove_file(ctx.path(CANDIDATE)).unwrap();
        put(&ctx, CANDIDATE, &"# x\n".repeat(100_000));
        assert!(install(&ctx, CANDIDATE).is_err());
    }
}
