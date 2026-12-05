//! Step 04: SSH hardening. Key-only, no root login, only the admin user, post-quantum key exchange when the
//! installed OpenSSH offers it. Written to `/etc/ssh/sshd_config.d/00-firstboot.conf`, checked with `sshd -t` and the
//! effective values of `sshd -T`, then reloaded under the dead-man's switch: the change stays only when a second,
//! new login of the admin user works.

use std::collections::BTreeMap;

use firstboot_core::{Ctx, Risk, Step, StepError};

use super::deadman::{confirm_or_revert, Deadman, DEFAULT_WINDOW_SECS};
use super::facts::Facts;
use super::util::{answer, ensure_dir, fingerprint, log_line, now, refused, ssh_unit, unit_active};

pub struct SshHardening;

pub const CONF: &str = "/etc/ssh/sshd_config.d/00-firstboot.conf";
const MAIN: &str = "/etc/ssh/sshd_config";
const INCLUDE_LINE: &str = "Include /etc/ssh/sshd_config.d/*.conf";
const MARKER: &str = "/var/lib/firstboot/confirmed/ssh";
const SSHD: &str = "/usr/sbin/sshd";

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub users: Vec<String>,
    pub kex_prefix: Vec<String>,
}

impl Step for SshHardening {
    fn id(&self) -> &'static str {
        "04"
    }
    fn title(&self) -> &'static str {
        "SSH hardening"
    }
    fn risk(&self) -> Risk {
        Risk::Dangerous
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let Some(user) = admin(ctx)? else {
            return Ok(None);
        };
        let settings = settings(ctx, &user);
        let content = render(&settings);
        if ctx.read(CONF)?.as_deref() != Some(content.as_str()) {
            return Ok(None);
        }
        if !main_includes_dropins(&ctx.read(MAIN)?.unwrap_or_default()) {
            return Ok(None);
        }
        if ctx.read(MARKER)?.as_deref().map(str::trim) != Some(fingerprint(&content).as_str())
            || deadman().pending(ctx)
        {
            return Ok(None);
        }
        if ctx.live() && !effective_problems(ctx, &settings, &user).is_empty() {
            return Ok(None);
        }
        Ok(Some(summary(&settings)))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let Some(user) = admin(ctx)? else {
            return refused(
                "step 03 has not set an admin user: there is nobody to keep the SSH access for",
            );
        };
        let keys = ctx
            .read(&format!("{}/.ssh/authorized_keys", home_of(ctx, &user)))?
            .unwrap_or_default();
        if super::admin::parse_keys(&keys).0.is_empty() {
            return refused(format!(
                "{user} has no SSH key: closing password login now would lock everybody out"
            ));
        }
        if ctx.live() && !std::path::Path::new(SSHD).exists() {
            return refused("openssh-server is not installed");
        }
        let settings = settings(ctx, &user);
        let content = render(&settings);
        let service = ssh_unit(ctx);

        ctx.run("install", &["-d", "-m", "755", "/run/sshd"])?;
        ctx.run_ok("ssh-keygen", &["-A"])?;

        let dm = deadman();
        dm.snapshot(ctx)?;
        ctx.write_file(CONF, &content, 0o644)?;
        let main = ctx.read(MAIN)?.unwrap_or_default();
        if !main_includes_dropins(&main) {
            ctx.write_file(MAIN, &format!("{INCLUDE_LINE}\n{main}"), 0o644)?;
        }

        if ctx.live() {
            let t = ctx.query(SSHD, &["-t"])?;
            if !t.ok() {
                undo(ctx, &dm)?;
                return Err(StepError::Failed(anyhow::anyhow!(
                    "sshd refuses the new settings (sshd -t): {}",
                    t.stderr.trim()
                )));
            }
            let problems = effective_problems(ctx, &settings, &user);
            if !problems.is_empty() {
                undo(ctx, &dm)?;
                return Err(StepError::Failed(anyhow::anyhow!(
                    "the effective SSH settings are not what FirstBoot wrote: {}",
                    problems.join("; ")
                )));
            }
        }

        let since = now();
        dm.arm(ctx, DEFAULT_WINDOW_SECS)?;
        if let Err(e) = ctx.run_ok("systemctl", &["reload", service]) {
            dm.revert(ctx)?;
            return Err(StepError::Failed(e));
        }
        confirm_or_revert(ctx, &dm, &user, "the new SSH settings", since)?;
        ensure_dir(ctx, "/var/lib/firstboot/confirmed", 0o700)?;
        ctx.write_file(MARKER, &format!("{}\n", fingerprint(&content)), 0o600)?;
        log_line(ctx, "ssh hardened and confirmed by a second login");
        Ok(summary(&settings))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        if !ctx.live() {
            return Ok(());
        }
        let Some(user) = admin(ctx)? else {
            return refused("no admin user");
        };
        let settings = settings(ctx, &user);
        let problems = effective_problems(ctx, &settings, &user);
        if !problems.is_empty() {
            return Err(StepError::Failed(anyhow::anyhow!(
                "effective SSH settings differ: {}",
                problems.join("; ")
            )));
        }
        let unit = ssh_unit(ctx);
        if !unit_active(ctx, &format!("{unit}.service"))
            && !unit_active(ctx, &format!("{unit}.socket"))
        {
            return Err(StepError::Failed(anyhow::anyhow!(
                "the SSH service is not running"
            )));
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        ctx.restore_file(CONF)?;
        ctx.restore_file(MAIN)?;
        let _ = std::fs::remove_file(ctx.path(MARKER));
        if ctx.live() {
            let t = ctx.query(SSHD, &["-t"])?;
            if t.ok() {
                let unit = ssh_unit(ctx);
                ctx.run("systemctl", &["reload", unit])?;
            }
        }
        deadman().revert(ctx)?;
        Ok(())
    }
}

pub fn deadman() -> Deadman {
    let unit = "ssh";
    Deadman {
        name: "ssh",
        files: vec![CONF.to_string(), MAIN.to_string()],
        after: vec![format!(
            "install -d -m 755 /run/sshd; {SSHD} -t && (systemctl reload {unit} || systemctl reload sshd)"
        )],
    }
}

fn undo(ctx: &mut Ctx, dm: &Deadman) -> Result<(), StepError> {
    ctx.restore_file(CONF)?;
    ctx.restore_file(MAIN)?;
    dm.disarm(ctx)?;
    Ok(())
}

fn admin(ctx: &Ctx) -> Result<Option<String>, StepError> {
    Ok(Facts::load(ctx)?.admin_user)
}

fn home_of(ctx: &Ctx, user: &str) -> String {
    super::admin::parse_passwd(&ctx.read("/etc/passwd").ok().flatten().unwrap_or_default())
        .into_iter()
        .find(|a| a.name == user)
        .map(|a| a.home)
        .unwrap_or_else(|| format!("/home/{user}"))
}

fn settings(ctx: &Ctx, user: &str) -> Settings {
    let mut users = vec![user.to_string()];
    if let Some(extra) = answer(ctx, "ssh_allow_users") {
        for u in extra.split(',').map(str::trim) {
            if super::admin::valid_username(u) && !users.iter().any(|x| x == u) {
                users.push(u.to_string());
            }
        }
    }
    let offered = ctx
        .query("ssh", &["-Q", "kex"])
        .map(|o| o.stdout)
        .unwrap_or_default();
    Settings {
        users,
        kex_prefix: post_quantum_kex(&offered),
    }
}

fn summary(s: &Settings) -> String {
    let kex = if s.kex_prefix.is_empty() {
        "classical key exchange (no post-quantum one offered)".to_string()
    } else {
        format!("post-quantum key exchange ({})", s.kex_prefix[0])
    };
    format!(
        "key-only, no root login, AllowUsers {}, {kex}, confirmed by a second login",
        s.users.join(" ")
    )
}

/// The hybrid post-quantum key exchanges the installed OpenSSH lists in `ssh -Q kex`, best first.
pub fn post_quantum_kex(offered: &str) -> Vec<String> {
    let have: Vec<&str> = offered.lines().map(str::trim).collect();
    [
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
    ]
    .iter()
    .filter(|k| have.contains(*k))
    .map(|k| (*k).to_string())
    .collect()
}

pub fn render(s: &Settings) -> String {
    let mut c = String::from(
        "# Managed by FirstBoot (step 04). The name sorts first, and sshd keeps the first value it reads,\n\
         # so these settings win over the cloud image's own files.\n",
    );
    c.push_str("PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nAuthenticationMethods publickey\nPermitEmptyPasswords no\n");
    c.push_str("MaxAuthTries 3\nLoginGraceTime 30\nClientAliveInterval 30\nClientAliveCountMax 4\nX11Forwarding no\n");
    c.push_str(&format!("AllowUsers {}\n", s.users.join(" ")));
    if !s.kex_prefix.is_empty() {
        c.push_str(&format!("KexAlgorithms ^{}\n", s.kex_prefix.join(",")));
    }
    c.push_str("MACs -hmac-sha1,hmac-sha1-etm@openssh.com\n");
    c
}

pub fn main_includes_dropins(main: &str) -> bool {
    main.lines()
        .map(str::trim)
        .any(|l| l.starts_with("Include") && l.contains("sshd_config.d"))
}

/// `sshd -T` output as lower-case keys with their values.
pub fn parse_sshd_t(out: &str) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in out.lines() {
        if let Some((k, v)) = line.split_once(' ') {
            m.entry(k.to_lowercase())
                .or_default()
                .push(v.trim().to_string());
        }
    }
    m
}

/// What differs between the effective settings and what FirstBoot meant to write.
pub fn compare_effective(m: &BTreeMap<String, Vec<String>>, s: &Settings) -> Vec<String> {
    let one = |k: &str| {
        m.get(k)
            .and_then(|v| v.first())
            .map(String::as_str)
            .unwrap_or("")
    };
    let mut p = Vec::new();
    for (k, want) in [
        ("permitrootlogin", "no"),
        ("passwordauthentication", "no"),
        ("kbdinteractiveauthentication", "no"),
        ("pubkeyauthentication", "yes"),
        ("permitemptypasswords", "no"),
        ("maxauthtries", "3"),
        ("logingracetime", "30"),
        ("x11forwarding", "no"),
        ("authenticationmethods", "publickey"),
    ] {
        // OpenSSH before 8.7 called the keyboard-interactive switch ChallengeResponseAuthentication
        let got = if k == "kbdinteractiveauthentication" && !m.contains_key(k) {
            one("challengeresponseauthentication")
        } else {
            one(k)
        };
        if got != want {
            p.push(format!("{k} is {got:?}, expected {want:?}"));
        }
    }
    let users: Vec<&str> = m
        .get("allowusers")
        .map(|v| v.iter().flat_map(|l| l.split_whitespace()).collect())
        .unwrap_or_default();
    let mut want_users: Vec<&str> = s.users.iter().map(String::as_str).collect();
    let mut got_users = users.clone();
    want_users.sort_unstable();
    got_users.sort_unstable();
    if want_users != got_users {
        p.push(format!("allowusers is {users:?}, expected {want_users:?}"));
    }
    if !s.kex_prefix.is_empty() {
        let kex = one("kexalgorithms");
        let first = kex.split(',').next().unwrap_or("");
        if !s.kex_prefix.iter().any(|k| k == first) {
            p.push(format!(
                "the first key exchange is {first:?}, expected one of {:?}",
                s.kex_prefix
            ));
        }
    }
    if one("macs").split(',').any(|x| x.starts_with("hmac-sha1")) {
        p.push("a SHA-1 MAC is still allowed".into());
    }
    p
}

fn effective_problems(ctx: &Ctx, s: &Settings, user: &str) -> Vec<String> {
    let spec = format!("user={user},host=localhost,addr=127.0.0.1");
    match ctx.query(SSHD, &["-T", "-C", &spec]) {
        Ok(o) if o.ok() => compare_effective(&parse_sshd_t(&o.stdout), s),
        Ok(o) => vec![format!("sshd -T failed: {}", o.stderr.trim())],
        Err(e) => vec![format!("sshd -T could not run: {e:#}")],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s() -> Settings {
        Settings {
            users: vec!["alice".into()],
            kex_prefix: vec![
                "mlkem768x25519-sha256".into(),
                "sntrup761x25519-sha512@openssh.com".into(),
            ],
        }
    }

    const EFFECTIVE: &str = "port 22\npermitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\n\
        permitemptypasswords no\nmaxauthtries 3\nlogingracetime 30\nx11forwarding no\nauthenticationmethods publickey\nallowusers alice\n\
        kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\nmacs umac-128-etm@openssh.com,hmac-sha2-256\n";

    #[test]
    fn rendered_file_has_the_hardening_and_only_offered_post_quantum_kex() {
        let c = render(&s());
        for want in [
            "PermitRootLogin no",
            "PasswordAuthentication no",
            "KbdInteractiveAuthentication no",
            "AllowUsers alice",
            "MaxAuthTries 3",
            "LoginGraceTime 30",
            "ClientAliveInterval 30",
        ] {
            assert!(c.contains(want), "{want}");
        }
        assert!(
            c.contains("KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com")
        );
        assert!(c.contains("MACs -hmac-sha1"));
        let no_pq = render(&Settings {
            users: vec!["alice".into()],
            kex_prefix: vec![],
        });
        assert!(!no_pq.contains("KexAlgorithms"));
    }

    #[test]
    fn post_quantum_kex_follows_what_ssh_lists() {
        let old = "curve25519-sha256\ndiffie-hellman-group14-sha256\n";
        assert!(post_quantum_kex(old).is_empty());
        let ubuntu_24 = "curve25519-sha256\nsntrup761x25519-sha512@openssh.com\n";
        assert_eq!(
            post_quantum_kex(ubuntu_24),
            vec!["sntrup761x25519-sha512@openssh.com"]
        );
        let new =
            "mlkem768x25519-sha256\nsntrup761x25519-sha512\nsntrup761x25519-sha512@openssh.com\n";
        assert_eq!(post_quantum_kex(new)[0], "mlkem768x25519-sha256");
    }

    #[test]
    fn effective_values_are_compared_not_the_file() {
        let m = parse_sshd_t(EFFECTIVE);
        assert!(compare_effective(&m, &s()).is_empty());
        // a cloud image file that wins would show up here
        let bad = EFFECTIVE
            .replace("passwordauthentication no", "passwordauthentication yes")
            .replace("allowusers alice", "allowusers alice bob");
        let p = compare_effective(&parse_sshd_t(&bad), &s());
        assert_eq!(p.len(), 2, "{p:?}");
        let sha1 = EFFECTIVE.replace("hmac-sha2-256", "hmac-sha1");
        assert!(compare_effective(&parse_sshd_t(&sha1), &s())
            .iter()
            .any(|x| x.contains("SHA-1")));
        let old_name = EFFECTIVE.replace(
            "kbdinteractiveauthentication no",
            "challengeresponseauthentication no",
        );
        assert!(compare_effective(&parse_sshd_t(&old_name), &s()).is_empty());
    }

    #[test]
    fn the_include_line_is_detected() {
        assert!(main_includes_dropins(
            "# x\nInclude /etc/ssh/sshd_config.d/*.conf\n"
        ));
        assert!(!main_includes_dropins(
            "#Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n"
        ));
    }

    #[test]
    fn apply_on_a_test_root_writes_the_file_arms_the_switch_and_confirms_by_answer() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        ctx.answers
            .extra
            .insert("ssh_confirm".into(), "unattended".into());
        std::fs::create_dir_all(ctx.path("/etc/ssh")).unwrap();
        std::fs::write(ctx.path("/etc/ssh/sshd_config"), "Port 22\n").unwrap();
        std::fs::create_dir_all(ctx.path("/home/alice/.ssh")).unwrap();
        std::fs::write(
            ctx.path("/etc/passwd"),
            "alice:x:1000:1000::/home/alice:/bin/bash\n",
        )
        .unwrap();
        std::fs::write(
            ctx.path("/home/alice/.ssh/authorized_keys"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIErQr2uyTbSDqLF9vXVQ6D+TSAn4dbxF4Cm4/FMns1mn x\n",
        )
        .unwrap();
        Facts {
            profile: "lite".into(),
            admin_user: Some("alice".into()),
            ..Facts::default()
        }
        .save(&ctx)
        .unwrap();

        let step = SshHardening;
        assert!(step.check(&mut ctx).unwrap().is_none());
        step.apply(&mut ctx).unwrap();
        let conf = ctx.read(CONF).unwrap().unwrap();
        assert!(conf.contains("AllowUsers alice"));
        assert!(
            ctx.read(MAIN).unwrap().unwrap().starts_with(INCLUDE_LINE),
            "the include line is added first when it is missing"
        );
        assert!(ctx
            .commands
            .iter()
            .any(|c| c.starts_with("systemd-run --unit=firstboot-deadman-ssh --on-active=300s")));
        assert!(ctx
            .commands
            .iter()
            .any(|c| c.starts_with("systemctl reload ssh")));
        assert!(step.check(&mut ctx).unwrap().is_some());
        let before = (ctx.read(CONF).unwrap(), ctx.read(MAIN).unwrap());
        step.apply(&mut ctx).unwrap();
        assert_eq!((ctx.read(CONF).unwrap(), ctx.read(MAIN).unwrap()), before);
    }

    #[test]
    fn no_key_means_no_hardening() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        Facts {
            profile: "lite".into(),
            admin_user: Some("alice".into()),
            ..Facts::default()
        }
        .save(&ctx)
        .unwrap();
        assert!(matches!(
            SshHardening.apply(&mut ctx),
            Err(StepError::Refused(_))
        ));
        assert!(ctx.read(CONF).unwrap().is_none());
    }
}
