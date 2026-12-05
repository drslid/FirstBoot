//! Step 03: admin user. Keeps the provider's user when it has sudo and a key, otherwise creates one; installs the
//! public keys (pasted, or from `github.com/<user>.keys`); refuses to go on without a key that can be used.

use std::collections::BTreeSet;

use firstboot_core::{Ctx, Risk, Step, StepError};

use super::facts::Facts;
use super::util::{log_line, mode_of, refused};

pub struct AdminUser;

const KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-rsa",
];
const PROVIDER_USERS: &[&str] = &[
    "ubuntu",
    "debian",
    "admin",
    "ec2-user",
    "cloud-user",
    "azureuser",
    "opc",
];
const MAX_KEYS: usize = 100;

#[derive(Clone, Debug, PartialEq)]
pub struct Key {
    pub kind: String,
    pub blob: String,
    pub comment: String,
}

impl Key {
    pub fn line(&self) -> String {
        if self.comment.is_empty() {
            format!("{} {}", self.kind, self.blob)
        } else {
            format!("{} {} {}", self.kind, self.blob, self.comment)
        }
    }
    fn id(&self) -> (String, String) {
        (self.kind.clone(), self.blob.clone())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

#[derive(Debug)]
struct Resolved {
    user: String,
    create: bool,
    wanted: Vec<Key>,
    home: String,
    owner: String,
    note: String,
}

impl Step for AdminUser {
    fn id(&self) -> &'static str {
        "03"
    }
    fn title(&self) -> &'static str {
        "Admin user"
    }
    fn risk(&self) -> Risk {
        Risk::Careful
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let r = resolve(ctx)?;
        if r.create {
            return Ok(None);
        }
        let facts = Facts::load(ctx)?;
        if facts.admin_user.as_deref() != Some(r.user.as_str()) {
            return Ok(None);
        }
        let path = format!("{}/.ssh/authorized_keys", r.home);
        let existing = ctx.read(&path)?.unwrap_or_default();
        let have: BTreeSet<_> = parse_keys(&existing).0.iter().map(Key::id).collect();
        let all_there = r.wanted.iter().all(|k| have.contains(&k.id()));
        let sudo_ok = has_sudo(ctx, &r.user);
        let nopass_ok = !needs_sudoers_file(ctx, &r.user, r.create)
            || ctx.read(&sudoers_path(&r.user))?.is_some();
        if all_there
            && !have.is_empty()
            && sudo_ok
            && nopass_ok
            && mode_of(&ctx.path(&path)) == Some(0o600)
        {
            return Ok(Some(format!(
                "{} ({}), {} key(s)",
                r.user,
                r.note,
                have.len()
            )));
        }
        Ok(None)
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let r = resolve(ctx)?;
        if r.create {
            let group = if group_exists(ctx, "sudo") {
                "sudo"
            } else {
                "wheel"
            };
            ctx.run_ok(
                "useradd",
                &[
                    "--create-home",
                    "--shell",
                    "/bin/bash",
                    "--groups",
                    group,
                    &r.user,
                ],
            )?;
            log_line(ctx, &format!("admin user {} created", r.user));
        } else if !has_sudo(ctx, &r.user) {
            ctx.run_ok("usermod", &["-aG", "sudo", &r.user])?;
        }
        if needs_sudoers_file(ctx, &r.user, r.create) {
            let path = sudoers_path(&r.user);
            ctx.write_file(&path, &format!("# Managed by FirstBoot: {u} logs in with a key and has no password.\n{u} ALL=(ALL) NOPASSWD:ALL\n", u = r.user), 0o440)?;
            if ctx.live() {
                let out = ctx.query("visudo", &["-cf", &ctx.path(&path).to_string_lossy()])?;
                if !out.ok() {
                    ctx.restore_file(&path)?;
                    return Err(StepError::Failed(anyhow::anyhow!(
                        "the sudoers file for {} did not pass visudo: {}",
                        r.user,
                        out.stderr.trim()
                    )));
                }
            }
        }
        // The account exists now (or already did): read the owner again.
        let owner = account(ctx, &r.user)
            .map(|a| format!("{}:{}", a.uid, a.gid))
            .unwrap_or(r.owner.clone());
        let ssh_dir = format!("{}/.ssh", r.home);
        let path = format!("{ssh_dir}/authorized_keys");
        ctx.run_ok(
            "install",
            &[
                "-d",
                "-m",
                "700",
                "-o",
                owner.split(':').next().unwrap_or(&r.user),
                "-g",
                owner.split(':').nth(1).unwrap_or(&r.user),
                &ssh_dir,
            ],
        )?;
        let existing = ctx.read(&path)?.unwrap_or_default();
        let merged = merge_authorized_keys(&existing, &r.wanted);
        ctx.write_file(&path, &merged, 0o600)?;
        ctx.run_ok("chown", &[&owner, &path])?;
        let mut facts = Facts::load(ctx)?;
        facts.admin_user = Some(r.user.clone());
        facts.save(ctx)?;
        let n = parse_keys(&merged).0.len();
        Ok(format!(
            "{} ({}), {n} key(s)",
            r.user,
            if r.create { "created" } else { &r.note }
        ))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let facts = Facts::load(ctx)?;
        let Some(user) = facts.admin_user else {
            return Err(StepError::Failed(anyhow::anyhow!("no admin user recorded")));
        };
        let home = account(ctx, &user)
            .map(|a| a.home)
            .unwrap_or_else(|| format!("/home/{user}"));
        let path = format!("{home}/.ssh/authorized_keys");
        let text = ctx.read(&path)?.unwrap_or_default();
        if parse_keys(&text).0.is_empty() {
            return refused(format!("{user} has no usable SSH key: FirstBoot will not go on, a locked-out server cannot be repaired from here"));
        }
        if mode_of(&ctx.path(&path)) != Some(0o600) {
            return Err(StepError::Failed(anyhow::anyhow!("{path} is not mode 600")));
        }
        if ctx.live() {
            let out = ctx.query("ssh-keygen", &["-lf", &path])?;
            if !out.ok() {
                return refused(format!(
                    "ssh-keygen cannot read the keys of {user}: {}",
                    out.stderr.trim()
                ));
            }
            if !has_sudo(ctx, &user) {
                return Err(StepError::Failed(anyhow::anyhow!("{user} has no sudo")));
            }
            let ours = sudoers_path(&user);
            if ctx.read(&ours)?.is_some() {
                let sudoers = ctx.query("visudo", &["-cf", &ours])?;
                if !sudoers.ok() {
                    return Err(StepError::Failed(anyhow::anyhow!(
                        "{ours} does not pass visudo: {}",
                        sudoers.stderr.trim()
                    )));
                }
            }
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let facts = Facts::load(ctx)?;
        if let Some(u) = facts.admin_user {
            let home = account(ctx, &u)
                .map(|a| a.home)
                .unwrap_or_else(|| format!("/home/{u}"));
            ctx.restore_file(&format!("{home}/.ssh/authorized_keys"))?;
            ctx.restore_file(&sudoers_path(&u))?;
        }
        Ok(())
    }
}

fn sudoers_path(user: &str) -> String {
    format!("/etc/sudoers.d/90-firstboot-{user}")
}

fn account(ctx: &Ctx, name: &str) -> Option<Account> {
    parse_passwd(&ctx.read("/etc/passwd").ok().flatten()?)
        .into_iter()
        .find(|a| a.name == name)
}

fn group_exists(ctx: &Ctx, name: &str) -> bool {
    ctx.read("/etc/group")
        .ok()
        .flatten()
        .map(|t| t.lines().any(|l| l.split(':').next() == Some(name)))
        .unwrap_or(false)
}

fn sudoers_d_text(ctx: &Ctx) -> String {
    let mut all = String::new();
    if let Ok(rd) = std::fs::read_dir(ctx.path("/etc/sudoers.d")) {
        for e in rd.flatten() {
            if let Ok(t) = std::fs::read_to_string(e.path()) {
                all.push_str(&t);
                all.push('\n');
            }
        }
    }
    all
}

fn has_sudo(ctx: &Ctx, user: &str) -> bool {
    let group = ctx.read("/etc/group").ok().flatten().unwrap_or_default();
    user_has_sudo(user, &group, &sudoers_d_text(ctx))
}

/// A user created by FirstBoot has no password, so `sudo` needs a NOPASSWD file. A user that was already there keeps
/// the way it had (a provider's image ships its own).
fn needs_sudoers_file(ctx: &Ctx, user: &str, create: bool) -> bool {
    create || ctx.read(&sudoers_path(user)).ok().flatten().is_some()
}

fn resolve(ctx: &Ctx) -> Result<Resolved, StepError> {
    let mut wanted = Vec::new();
    let mut rejected = Vec::new();
    let (direct, bad) = parse_keys(&ctx.answers.ssh_keys.join("\n"));
    wanted.extend(direct);
    rejected.extend(bad);
    if let Some(gh) = ctx
        .answers
        .github_user
        .as_deref()
        .map(str::trim)
        .filter(|g| !g.is_empty())
    {
        if !valid_github_user(gh) {
            return refused(format!("{gh:?} is not a GitHub user name"));
        }
        let url = format!("https://github.com/{gh}.keys");
        let out = ctx.query(
            "curl",
            &[
                "-fsSL",
                "--max-time",
                "15",
                "--max-filesize",
                "100000",
                &url,
            ],
        )?;
        if !out.ok() {
            return refused(format!(
                "could not read {url}: {} (check the name, or give the key directly)",
                out.stderr.trim()
            ));
        }
        let (keys, bad) = parse_keys(&out.stdout);
        if keys.is_empty() {
            return refused(format!("{url} holds no public key: add one to your GitHub account, or give the key directly"));
        }
        wanted.extend(keys);
        rejected.extend(bad);
    }
    if let Some(first) = rejected.first() {
        return refused(format!(
            "{first} (only plain public keys are accepted: no options such as command= or from=)"
        ));
    }
    let mut seen = BTreeSet::new();
    wanted.retain(|k| seen.insert(k.id()));
    if wanted.len() > MAX_KEYS {
        return refused(format!(
            "{} keys is too many: at most {MAX_KEYS}",
            wanted.len()
        ));
    }

    let passwd = parse_passwd(&ctx.read("/etc/passwd")?.unwrap_or_default());
    let group = ctx.read("/etc/group")?.unwrap_or_default();
    let sudoers = sudoers_d_text(ctx);
    let has_key = |a: &Account| {
        ctx.read(&format!("{}/.ssh/authorized_keys", a.home))
            .ok()
            .flatten()
            .map(|t| !parse_keys(&t).0.is_empty())
            .unwrap_or(false)
    };

    let (user, create, note) = match answer_user(ctx)? {
        Some(u) => {
            let exists = passwd.iter().any(|a| a.name == u);
            (u, !exists, "chosen by you".to_string())
        }
        None => {
            let sudo_user = std::env::var("SUDO_USER").ok();
            match provider_user(&passwd, &group, &sudoers, sudo_user.as_deref(), &has_key) {
                Some(u) => (u, false, "the provider's user".to_string()),
                None => (
                    "admin".to_string(),
                    !passwd.iter().any(|a| a.name == "admin"),
                    "new".to_string(),
                ),
            }
        }
    };
    let acct = passwd.iter().find(|a| a.name == user);
    if acct
        .map(|a| a.uid < 1000 || a.shell.ends_with("nologin") || a.shell.ends_with("/false"))
        .unwrap_or(false)
    {
        return refused(format!(
            "{user} is a system account: choose another admin user name"
        ));
    }
    let home = acct
        .map(|a| a.home.clone())
        .unwrap_or_else(|| format!("/home/{user}"));
    let owner = acct
        .map(|a| format!("{}:{}", a.uid, a.gid))
        .unwrap_or_else(|| format!("{user}:{user}"));
    let existing_keys = acct.map(has_key).unwrap_or(false);
    if wanted.is_empty() && !existing_keys {
        return refused(format!(
            "no SSH key for {user}: give one in the answers (`ssh_keys`) or a GitHub user (`github_user`). FirstBoot will not close password login without a key that works"
        ));
    }
    Ok(Resolved {
        user,
        create,
        wanted,
        home,
        owner,
        note,
    })
}

fn answer_user(ctx: &Ctx) -> Result<Option<String>, StepError> {
    match ctx.answers.admin_user.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        None => Ok(None),
        Some(u) if valid_username(u) => Ok(Some(u.to_string())),
        Some(u) => refused(format!("{u:?} is not a valid user name: lower-case letters, digits, - and _, starting with a letter")),
    }
}

pub fn valid_username(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(f) if f.is_ascii_lowercase() || f == '_')
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && !matches!(s, "root" | "daemon" | "bin" | "sys" | "nobody")
}

pub fn valid_github_user(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 39
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub fn parse_passwd(text: &str) -> Vec<Account> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some(Account {
                name: f[0].into(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                home: f[5].into(),
                shell: f[6].into(),
            })
        })
        .collect()
}

/// Members of a group in `/etc/group` text.
pub fn group_members(group: &str, name: &str) -> Vec<String> {
    group
        .lines()
        .filter(|l| l.split(':').next() == Some(name))
        .flat_map(|l| {
            l.split(':')
                .nth(3)
                .unwrap_or("")
                .split(',')
                .filter(|m| !m.is_empty())
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Sudo through a group (`sudo`, `admin`, `wheel`) or a line of its own in `/etc/sudoers.d`.
pub fn user_has_sudo(user: &str, group: &str, sudoers_d: &str) -> bool {
    ["sudo", "admin", "wheel"]
        .iter()
        .any(|g| group_members(group, g).iter().any(|m| m == user))
        || sudoers_d.lines().any(|l| {
            let l = l.trim_start();
            !l.starts_with('#') && l.split_whitespace().next() == Some(user) && l.contains("ALL")
        })
}

/// The provider's default user: has sudo and a key. The user who ran `sudo firstboot` comes first.
pub fn provider_user(
    passwd: &[Account],
    group: &str,
    sudoers_d: &str,
    sudo_user: Option<&str>,
    has_key: &dyn Fn(&Account) -> bool,
) -> Option<String> {
    let mut order: Vec<&str> = Vec::new();
    if let Some(s) = sudo_user {
        order.push(s);
    }
    order.extend(PROVIDER_USERS.iter());
    order.into_iter().find_map(|name| {
        let a = passwd.iter().find(|a| a.name == name)?;
        (a.uid >= 1000 && name != "root" && user_has_sudo(name, group, sudoers_d) && has_key(a))
            .then(|| name.to_string())
    })
}

pub fn parse_keys(text: &str) -> (Vec<Key>, Vec<String>) {
    let mut keys = Vec::new();
    let mut bad = Vec::new();
    for (n, line) in text.lines().enumerate() {
        match parse_key_line(line) {
            Ok(Some(k)) => keys.push(k),
            Ok(None) => {}
            Err(e) => bad.push(format!("line {}: {e}", n + 1)),
        }
    }
    (keys, bad)
}

pub fn parse_key_line(line: &str) -> Result<Option<Key>, String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let mut it = line.split_whitespace();
    let kind = it.next().unwrap_or("");
    if !KEY_TYPES.contains(&kind) {
        return Err("not a public key of a supported type".into());
    }
    let blob = it.next().ok_or("the key has no data")?;
    let raw = decode_base64(blob).ok_or("the key data is not valid base64")?;
    if raw.len() < 8 {
        return Err("the key data is too short".into());
    }
    let n = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if raw.get(4..4 + n) != Some(kind.as_bytes()) {
        return Err("the key data does not match its type".into());
    }
    let comment: String = it
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    Ok(Some(Key {
        kind: kind.into(),
        blob: blob.into(),
        comment,
    }))
}

fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Appends the keys that are not there yet and leaves every other line (comments, options, other keys) alone.
pub fn merge_authorized_keys(existing: &str, wanted: &[Key]) -> String {
    let have: BTreeSet<_> = parse_keys(existing).0.iter().map(Key::id).collect();
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    for k in wanted {
        if !have.contains(&k.id()) {
            out.push_str(&k.line());
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // A real Ed25519 public key (generated for these tests, the private half was discarded).
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIErQr2uyTbSDqLF9vXVQ6D+TSAn4dbxF4Cm4/FMns1mn test@firstboot";

    fn ctx_with(passwd: &str, group: &str) -> (tempfile::TempDir, Ctx) {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        std::fs::create_dir_all(ctx.path("/etc/sudoers.d")).unwrap();
        std::fs::write(ctx.path("/etc/passwd"), passwd).unwrap();
        std::fs::write(ctx.path("/etc/group"), group).unwrap();
        (dir, ctx)
    }

    #[test]
    fn keys_are_validated() {
        assert!(parse_key_line(KEY).unwrap().is_some());
        assert!(parse_key_line("# comment").unwrap().is_none());
        assert!(parse_key_line("command=\"x\" ssh-ed25519 AAAA").is_err());
        assert!(parse_key_line("ssh-ed25519 !!!!").is_err());
        assert!(
            parse_key_line(
                "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIErQr2uyTbSDqLF9vXVQ6D+TSAn4dbxF4Cm4/FMns1mn"
            )
            .is_err(),
            "type does not match the data"
        );
        let (ok, bad) = parse_keys(&format!("{KEY}\njunk\n"));
        assert_eq!(ok.len(), 1);
        assert_eq!(bad.len(), 1);
        assert!(bad[0].starts_with("line 2"));
    }

    #[test]
    fn merge_keeps_what_is_there_and_adds_once() {
        let k = parse_key_line(KEY).unwrap().unwrap();
        let existing = "# mine\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC mine\n";
        let once = merge_authorized_keys(existing, std::slice::from_ref(&k));
        assert!(once.starts_with(existing));
        assert!(once.contains(KEY));
        assert_eq!(merge_authorized_keys(&once, &[k]), once);
    }

    #[test]
    fn user_names() {
        assert!(valid_username("alice"));
        assert!(valid_username("dev_1"));
        assert!(!valid_username("Alice"));
        assert!(!valid_username("root"));
        assert!(!valid_username("1abc"));
        assert!(!valid_username("a;b"));
        assert!(valid_github_user("octo-cat"));
        assert!(!valid_github_user("-x"));
        assert!(!valid_github_user("a/b"));
    }

    #[test]
    fn the_providers_user_is_kept_only_with_sudo_and_a_key() {
        let passwd = parse_passwd("root:x:0:0::/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\nadmin:x:1001:1001::/home/admin:/bin/bash\n");
        let group = "sudo:x:27:ubuntu\n";
        let all_keys = |_: &Account| true;
        let none = |_: &Account| false;
        assert_eq!(
            provider_user(&passwd, group, "", None, &all_keys),
            Some("ubuntu".into())
        );
        assert_eq!(provider_user(&passwd, group, "", None, &none), None);
        assert_eq!(
            provider_user(&passwd, "sudo:x:27:\n", "", None, &all_keys),
            None
        );
        assert_eq!(
            provider_user(
                &passwd,
                "sudo:x:27:\n",
                "admin ALL=(ALL) NOPASSWD:ALL\n",
                None,
                &all_keys
            ),
            Some("admin".into())
        );
        assert_eq!(
            provider_user(
                &passwd,
                "sudo:x:27:ubuntu,admin\n",
                "",
                Some("admin"),
                &all_keys
            ),
            Some("admin".into())
        );
    }

    #[test]
    fn no_key_at_all_refuses() {
        let (_d, ctx) = ctx_with("root:x:0:0::/root:/bin/bash\n", "sudo:x:27:\n");
        let err = resolve(&ctx).unwrap_err();
        assert!(matches!(err, StepError::Refused(m) if m.contains("no SSH key")));
    }

    #[test]
    fn a_new_admin_gets_the_pasted_keys_and_a_second_run_changes_nothing() {
        let (_d, mut ctx) = ctx_with("root:x:0:0::/root:/bin/bash\n", "sudo:x:27:\n");
        ctx.answers.ssh_keys = vec![KEY.into()];
        ctx.answers.admin_user = Some("alice".into());
        let step = AdminUser;
        assert!(step.check(&mut ctx).unwrap().is_none());
        let msg = step.apply(&mut ctx).unwrap();
        assert!(msg.contains("alice"));
        assert!(ctx
            .commands
            .iter()
            .any(|c| c.starts_with("useradd --create-home")));
        // useradd is only recorded on a test root, so seed the account like it would
        std::fs::write(
            ctx.path("/etc/passwd"),
            "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
        )
        .unwrap();
        std::fs::write(ctx.path("/etc/group"), "sudo:x:27:alice\n").unwrap();
        step.verify(&mut ctx).unwrap();
        assert!(ctx
            .commands
            .iter()
            .any(|c| c.starts_with("install -d -m 700")));
        let sudoers = ctx
            .read("/etc/sudoers.d/90-firstboot-alice")
            .unwrap()
            .unwrap();
        assert!(sudoers.contains("alice ALL=(ALL) NOPASSWD:ALL"));
        assert_eq!(
            mode_of(&ctx.path("/etc/sudoers.d/90-firstboot-alice")),
            Some(0o440)
        );
        assert_eq!(
            mode_of(&ctx.path("/home/alice/.ssh/authorized_keys")),
            Some(0o600)
        );
        assert!(step.check(&mut ctx).unwrap().is_some());
        let before = ctx.read("/home/alice/.ssh/authorized_keys").unwrap();
        step.apply(&mut ctx).unwrap();
        assert_eq!(
            ctx.read("/home/alice/.ssh/authorized_keys").unwrap(),
            before
        );
        assert_eq!(
            Facts::load(&ctx).unwrap().admin_user.as_deref(),
            Some("alice")
        );
    }

    #[test]
    fn a_provider_user_with_a_key_is_kept_untouched() {
        let (_d, mut ctx) = ctx_with(
            "root:x:0:0::/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n",
            "sudo:x:27:ubuntu\n",
        );
        std::fs::create_dir_all(ctx.path("/home/ubuntu/.ssh")).unwrap();
        std::fs::write(
            ctx.path("/home/ubuntu/.ssh/authorized_keys"),
            format!("{KEY}\n"),
        )
        .unwrap();
        let r = resolve(&ctx).unwrap();
        assert_eq!((r.user.as_str(), r.create), ("ubuntu", false));
        AdminUser.apply(&mut ctx).unwrap();
        assert!(
            ctx.read("/etc/sudoers.d/90-firstboot-ubuntu")
                .unwrap()
                .is_none(),
            "no sudoers file for a user that already has sudo"
        );
        assert_eq!(
            ctx.read("/home/ubuntu/.ssh/authorized_keys")
                .unwrap()
                .unwrap(),
            format!("{KEY}\n")
        );
    }

    #[test]
    fn rejected_key_lines_refuse_the_whole_step() {
        let (_d, mut ctx) = ctx_with("root:x:0:0::/root:/bin/bash\n", "sudo:x:27:\n");
        ctx.answers.ssh_keys = vec![format!("from=\"1.2.3.4\" {KEY}")];
        assert!(matches!(resolve(&ctx), Err(StepError::Refused(_))));
    }
}
