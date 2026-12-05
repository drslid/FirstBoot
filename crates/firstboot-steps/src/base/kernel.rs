//! Step 06: kernel hardening, written to `/etc/sysctl.d/99-firstboot-hardening.conf`: reverse-path filtering, SYN
//! cookies, no ICMP redirects or source routing, restricted kernel pointers and logs, and automatic reboot when
//! the machine wedges (`kernel.panic`, panic on oops, soft-lockup and hung-task panics).
//!
//! These are host-wide settings: in sandbox mode (a container shares the host kernel) they are reported and
//! never written.

use firstboot_core::{Ctx, Risk, Step, StepError, Tag};

use super::util::log_line;

pub struct KernelHardening;

pub const CONF: &str = "/etc/sysctl.d/99-firstboot-hardening.conf";

/// (key, value, optional). Optional keys may be missing on a kernel (IPv6 off, no Yama, no soft-lockup detector).
const KEYS: &[(&str, &str, bool)] = &[
    ("net.ipv4.conf.all.rp_filter", "1", false),
    ("net.ipv4.conf.default.rp_filter", "1", false),
    ("net.ipv4.tcp_syncookies", "1", false),
    ("net.ipv4.conf.all.accept_redirects", "0", false),
    ("net.ipv4.conf.default.accept_redirects", "0", false),
    ("net.ipv4.conf.all.secure_redirects", "0", false),
    ("net.ipv4.conf.default.secure_redirects", "0", false),
    ("net.ipv6.conf.all.accept_redirects", "0", true),
    ("net.ipv6.conf.default.accept_redirects", "0", true),
    ("net.ipv4.conf.all.send_redirects", "0", false),
    ("net.ipv4.conf.default.send_redirects", "0", false),
    ("net.ipv4.conf.all.accept_source_route", "0", false),
    ("net.ipv4.conf.default.accept_source_route", "0", false),
    ("net.ipv6.conf.all.accept_source_route", "0", true),
    ("net.ipv6.conf.default.accept_source_route", "0", true),
    ("net.ipv4.conf.all.log_martians", "1", false),
    ("net.ipv4.conf.default.log_martians", "1", false),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "1", false),
    ("net.ipv4.icmp_ignore_bogus_error_responses", "1", false),
    ("kernel.kptr_restrict", "2", false),
    ("kernel.dmesg_restrict", "1", false),
    ("fs.protected_hardlinks", "1", false),
    ("fs.protected_symlinks", "1", false),
    ("fs.protected_fifos", "2", true),
    ("fs.protected_regular", "2", true),
    ("kernel.yama.ptrace_scope", "1", true),
    ("net.core.bpf_jit_harden", "2", true),
    ("kernel.panic", "10", false),
    ("kernel.panic_on_oops", "1", false),
    ("kernel.softlockup_panic", "1", true),
    ("kernel.hung_task_panic", "1", true),
    ("kernel.hung_task_timeout_secs", "300", true),
];

impl Step for KernelHardening {
    fn id(&self) -> &'static str {
        "06"
    }
    fn title(&self) -> &'static str {
        "Kernel hardening"
    }
    fn risk(&self) -> Risk {
        Risk::Careful
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        if ctx.sandbox {
            return Ok(None);
        }
        if ctx.read(CONF)?.as_deref() != Some(render().as_str()) {
            return Ok(None);
        }
        if ctx.live() && !live_problems(ctx).is_empty() {
            return Ok(None);
        }
        Ok(Some(summary()))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        if ctx.sandbox {
            ctx.ui.line(
                Tag::Skip,
                "kernel settings",
                Some("sandbox mode: the kernel is shared with the host, nothing was written"),
            );
            return Ok("skipped in sandbox mode (shared kernel), nothing written".into());
        }
        ctx.write_file(CONF, &render(), 0o644)?;
        ctx.run_ok("sysctl", &["-p", CONF])?;
        log_line(ctx, "kernel hardening applied");
        Ok(summary())
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        if ctx.sandbox || !ctx.live() {
            return Ok(());
        }
        let problems = live_problems(ctx);
        if problems.is_empty() {
            Ok(())
        } else {
            Err(StepError::Failed(anyhow::anyhow!(
                "the kernel does not hold these values: {}",
                problems.join(", ")
            )))
        }
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        // the running values go back at the next boot or with `sysctl --system`
        ctx.restore_file(CONF)?;
        Ok(())
    }
}

fn summary() -> String {
    format!(
        "{} kernel settings, a wedged machine reboots by itself (panic after 10 s)",
        KEYS.len()
    )
}

pub fn render() -> String {
    let mut s = String::from("# Managed by FirstBoot (step 06). A leading dash means: ignore the key when this kernel does not have it.\n");
    for (k, v, optional) in KEYS {
        s.push_str(&format!("{}{k} = {v}\n", if *optional { "-" } else { "" }));
    }
    s
}

/// Keys of a sysctl file as (key, value, optional).
pub fn parse_conf(text: &str) -> Vec<(String, String, bool)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (optional, l) = l.strip_prefix('-').map(|r| (true, r)).unwrap_or((false, l));
            let (k, v) = l.split_once('=')?;
            Some((k.trim().to_string(), v.trim().to_string(), optional))
        })
        .collect()
}

fn live_problems(ctx: &Ctx) -> Vec<String> {
    let mut bad = Vec::new();
    for (k, v, optional) in parse_conf(&render()) {
        let path = format!("/proc/sys/{}", k.replace('.', "/"));
        match std::fs::read_to_string(ctx.path(&path)) {
            Ok(now) if now.trim() == v => {}
            Ok(now) => bad.push(format!("{k} is {}", now.trim())),
            Err(_) if optional => {}
            Err(_) => bad.push(format!("{k} is missing")),
        }
    }
    bad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_holds_the_keys_of_the_plan() {
        let c = render();
        for want in [
            "net.ipv4.conf.all.rp_filter = 1",
            "net.ipv4.tcp_syncookies = 1",
            "kernel.kptr_restrict = 2",
            "net.ipv4.conf.all.accept_redirects = 0",
            "kernel.panic = 10",
            "kernel.panic_on_oops = 1",
            "-kernel.softlockup_panic = 1",
            "-kernel.hung_task_panic = 1",
        ] {
            assert!(c.contains(want), "{want}");
        }
        let parsed = parse_conf(&c);
        assert_eq!(parsed.len(), KEYS.len());
        assert!(parsed
            .iter()
            .any(|(k, _, o)| k == "net.ipv6.conf.all.accept_redirects" && *o));
        assert!(parsed.iter().any(|(k, _, o)| k == "kernel.panic" && !*o));
    }

    #[test]
    fn sandbox_mode_writes_nothing_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        ctx.sandbox = true;
        let step = KernelHardening;
        assert!(step.check(&mut ctx).unwrap().is_none());
        let ev = step.apply(&mut ctx).unwrap();
        assert!(ev.contains("sandbox"));
        assert!(ctx.read(CONF).unwrap().is_none());
        assert!(ctx.commands.is_empty());
    }

    #[test]
    fn real_mode_writes_once_and_loads() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        let step = KernelHardening;
        assert!(step.check(&mut ctx).unwrap().is_none());
        step.apply(&mut ctx).unwrap();
        assert_eq!(ctx.commands, vec![format!("sysctl -p {CONF}")]);
        assert!(step.check(&mut ctx).unwrap().is_some());
        step.apply(&mut ctx).unwrap();
        assert_eq!(std::fs::read_to_string(ctx.path(CONF)).unwrap(), render());
        step.rollback(&mut ctx).unwrap();
        assert!(ctx.read(CONF).unwrap().is_none());
    }
}
