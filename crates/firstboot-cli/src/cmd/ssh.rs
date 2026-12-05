//! `firstboot ssh`: keys, and SSH through the VPN only, with the anti-lockout checks of plan section 11.

use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use serde_json::json;

use super::fw::{self, SSH_VPN};
use super::{check, common};
use crate::cx::Cx;
use crate::sys::{ss, wg, Cmd};
use crate::util;

const DEADMAN_MINUTES: u32 = 5;

#[derive(Args, Debug)]
#[command(
    about = "SSH keys, and SSH through the VPN only",
    long_about = "Lists, adds and removes the SSH keys that can log in, and can close public SSH so that it only answers through the VPN.\nA key is never removed if that would leave nobody able to log in. `vpn-only` refuses unless the VPN works, a real device\nshook hands in the last 3 minutes and SSH answers on the VPN address; it then arms a 5-minute dead-man's timer, and you\nconfirm from a NEW session that came through the VPN.",
    after_long_help = "Examples:\n  firstboot ssh keys\n  firstboot ssh add-key \"ssh-ed25519 AAAA... laptop\" --user ubuntu\n  firstboot ssh add-key --github octocat\n  firstboot ssh remove-key SHA256:abc...\n  firstboot ssh vpn-only                 close public SSH (5 minutes to confirm)\n  firstboot ssh vpn-only --confirm       run this in a new session through the VPN\n  firstboot ssh vpn-only --off           open public SSH again"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd2,
}

#[derive(Subcommand, Debug)]
enum Cmd2 {
    /// List the keys that can log in
    Keys,
    /// Add a public key to an account
    AddKey {
        /// The public key line (ssh-ed25519 AAAA... label)
        key: Option<String>,
        /// Fetch the keys of a GitHub user instead
        #[arg(long, value_name = "USER")]
        github: Option<String>,
        /// The account (default: the admin user)
        #[arg(long)]
        user: Option<String>,
        /// A label to add when the key has none
        #[arg(long)]
        label: Option<String>,
    },
    /// Remove a key by its fingerprint or its label
    RemoveKey {
        key: String,
        #[arg(long)]
        user: Option<String>,
    },
    /// Close public SSH: it answers through the VPN only
    #[command(
        after_long_help = "Examples:\n  firstboot ssh vpn-only             close public SSH; 5 minutes to confirm\n  firstboot ssh vpn-only --confirm   from a NEW session through the VPN\n  firstboot ssh vpn-only --off"
    )]
    VpnOnly {
        /// Run this from a new SSH session that came through the VPN to make the change permanent
        #[arg(long)]
        confirm: bool,
        /// Open public SSH again
        #[arg(long)]
        off: bool,
    },
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("ssh", |cx| {
        Ok(match opts.cmd {
            Cmd2::Keys => keys(cx)?,
            Cmd2::AddKey {
                key,
                github,
                user,
                label,
            } => add_key(cx, key, github, user, label)?,
            Cmd2::RemoveKey { key, user } => remove_key(cx, &key, user.as_deref())?,
            Cmd2::VpnOnly { confirm, off } => vpn_only(cx, confirm, off)?,
        })
    })
}

#[derive(Clone, Debug)]
pub struct Key {
    pub user: String,
    pub line: String,
    pub kind: String,
    pub comment: String,
}

/// The users that may have keys: root and every home directory.
fn accounts(cx: &Cx) -> Vec<(String, String)> {
    let mut v = vec![("root".to_string(), "/root".to_string())];
    if let Ok(d) = std::fs::read_dir(cx.path("/home")) {
        let mut names: Vec<String> = d
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().to_str().map(String::from))
            .collect();
        names.sort();
        v.extend(names.into_iter().map(|n| (n.clone(), format!("/home/{n}"))));
    }
    v
}

fn auth_path(home: &str) -> String {
    format!("{home}/.ssh/authorized_keys")
}

pub fn parse_keys(user: &str, text: &str) -> Vec<Key> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let i = f.iter().position(|t| {
                t.starts_with("ssh-") || t.starts_with("ecdsa-") || t.starts_with("sk-")
            })?;
            Some(Key {
                user: user.into(),
                line: l.into(),
                kind: f[i].into(),
                comment: f.get(i + 2..).map(|c| c.join(" ")).unwrap_or_default(),
            })
        })
        .collect()
}

fn fingerprint(cx: &Cx, line: &str) -> Option<String> {
    let o = cx.query(
        Cmd::new("ssh-keygen")
            .args(["-l", "-f", "-"])
            .stdin(format!("{line}\n")),
    )?;
    o.ok()
        .then(|| o.stdout.split_whitespace().nth(1).map(String::from))
        .flatten()
}

fn all_keys(cx: &Cx) -> Vec<Key> {
    accounts(cx)
        .iter()
        .flat_map(|(u, h)| {
            parse_keys(
                u,
                &cx.ctx
                    .read(&auth_path(h))
                    .ok()
                    .flatten()
                    .unwrap_or_default(),
            )
        })
        .collect()
}

fn keys(cx: &mut Cx) -> anyhow::Result<i32> {
    let list = all_keys(cx);
    if list.is_empty() {
        cx.warn(
            "no SSH key is installed for any account",
            "add yours: firstboot ssh add-key \"<public key>\"",
        );
        return Ok(exit::FAILED);
    }
    let mut attention = false;
    for k in &list {
        let fp = fingerprint(cx, &k.line).unwrap_or_else(|| "?".into());
        let label = if k.comment.is_empty() {
            attention = true;
            "no label".to_string()
        } else {
            k.comment.clone()
        };
        cx.emit(
            if k.comment.is_empty() { Tag::Warn } else { Tag::Ok },
            &format!("{}: {}", k.user, label),
            Some(&format!("{} · {fp}", k.kind)),
            json!({"kind":"ssh_key","user":k.user,"type":k.kind,"fingerprint":fp,"label":k.comment}),
        );
    }
    Ok(i32::from(attention))
}

fn admin_user(cx: &Cx) -> String {
    cx.ctx
        .answers
        .admin_user
        .clone()
        .or_else(|| std::env::var("SUDO_USER").ok())
        .filter(|u| !u.is_empty() && u != "root")
        .or_else(|| accounts(cx).into_iter().map(|a| a.0).find(|u| u != "root"))
        .unwrap_or_else(|| "root".into())
}

fn key_looks_valid(line: &str) -> bool {
    let f: Vec<&str> = line.split_whitespace().collect();
    f.len() >= 2
        && (f[0].starts_with("ssh-") || f[0].starts_with("ecdsa-sha2-") || f[0].starts_with("sk-"))
        && f[1].len() > 20
        && f[1]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))
}

fn add_key(
    cx: &mut Cx,
    key: Option<String>,
    github: Option<String>,
    user: Option<String>,
    label: Option<String>,
) -> anyhow::Result<i32> {
    let mut lines: Vec<String> = Vec::new();
    if let Some(gh) = github {
        if !gh.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') || gh.is_empty() {
            cx.emit(
                Tag::Fail,
                "that is not a GitHub user name",
                None,
                json!({"usage":true}),
            );
            return Ok(exit::USAGE);
        }
        let o = cx.query(Cmd::new("curl").args([
            "-fsS",
            "--max-time",
            "15",
            &format!("https://github.com/{gh}.keys"),
        ]));
        match o {
            Some(o) if o.ok() => lines.extend(
                o.stdout
                    .lines()
                    .map(|l| format!("{l} github:{gh}"))
                    .filter(|l| key_looks_valid(l)),
            ),
            Some(o) => return Ok(cx.fail(&format!("cannot fetch the keys of {gh}"), &o.reason())),
            None => return Ok(cx.fail("curl is not installed", "")),
        }
        if lines.is_empty() {
            return Ok(cx.fail(&format!("{gh} has no public SSH key on GitHub"), ""));
        }
    }
    if let Some(k) = key {
        let mut line = k.trim().to_string();
        if line.contains('\n')
            || line.contains("command=")
            || line.contains("from=")
            || line.contains("environment=")
        {
            return Ok(cx.refuse(
                "that key line carries options",
                "paste a plain public key: type, key, label",
            ));
        }
        if !key_looks_valid(&line) {
            cx.emit(Tag::Fail, "that does not look like a public SSH key", Some("it starts with ssh-ed25519, ssh-rsa or ecdsa-sha2-... (the .pub file, never the private key)"), json!({"usage":true}));
            return Ok(exit::USAGE);
        }
        if line.split_whitespace().count() < 3 {
            line.push(' ');
            line.push_str(label.as_deref().unwrap_or("added-with-firstboot"));
        }
        lines.push(line);
    }
    if lines.is_empty() {
        cx.emit(
            Tag::Fail,
            "which key?",
            Some("firstboot ssh add-key \"ssh-ed25519 AAAA... label\"   or   --github <user>"),
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    }
    let user = user.unwrap_or_else(|| admin_user(cx));
    let home = if user == "root" {
        "/root".to_string()
    } else {
        format!("/home/{user}")
    };
    if !util::valid_slug(&user.to_lowercase().replace('_', "-")) && user != "root" {
        return Ok(cx.fail(&format!("`{user}` is not a valid account name"), ""));
    }
    let path = auth_path(&home);
    let mut text = cx.ctx.read(&path)?.unwrap_or_default();
    let mut added = 0;
    for l in lines {
        let blob = l.split_whitespace().nth(1).unwrap_or("").to_string();
        if text.lines().any(|e| {
            e.split_whitespace().nth(1) == Some(blob.as_str())
                || e.split_whitespace().nth(2) == Some(blob.as_str())
        }) {
            cx.ok("That key is already there", &user);
            continue;
        }
        // the key is validated by ssh-keygen when it is installed
        if cx.sys.which("ssh-keygen") && fingerprint(cx, &l).is_none() {
            return Ok(cx.fail(
                "ssh-keygen does not accept that key",
                "check that it is complete",
            ));
        }
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&l);
        text.push('\n');
        added += 1;
    }
    if added > 0 {
        cx.write(&path, &text, 0o600)?;
        if !cx.ctx.dry_run && cx.ctx.live() {
            cx.mutate(Cmd::new("chown").args([
                "-R",
                &format!("{user}:{user}"),
                &format!("{home}/.ssh"),
            ]));
            cx.mutate(Cmd::new("chmod").args(["700", &format!("{home}/.ssh")]));
        }
        #[cfg(unix)]
        if !cx.ctx.dry_run && !cx.ctx.live() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                cx.path(&format!("{home}/.ssh")),
                std::fs::Permissions::from_mode(0o700),
            );
        }
        cx.ok(
            &format!("{added} key added for {user}"),
            "open a new session to test it before closing this one",
        );
    }
    cx.next("firstboot ssh keys");
    Ok(exit::DONE)
}

fn remove_key(cx: &mut Cx, which: &str, user: Option<&str>) -> anyhow::Result<i32> {
    let all = all_keys(cx);
    let mut hits: Vec<(Key, String)> = Vec::new();
    for k in &all {
        if user.is_some_and(|u| u != k.user) {
            continue;
        }
        let fp = fingerprint(cx, &k.line).unwrap_or_default();
        if (!fp.is_empty() && fp.starts_with(which)) || k.comment == which {
            hits.push((k.clone(), fp));
        }
    }
    match hits.len() {
        0 => return Ok(cx.fail("no key matches", "see: firstboot ssh keys")),
        1 => {}
        n => {
            return Ok(cx.fail(
                &format!("{n} keys match"),
                "use the full fingerprint (and --user)",
            ))
        }
    }
    let (key, fp) = hits.remove(0);
    let settings = check::ssh_settings(cx);
    let passwords = settings.get("passwordauthentication").map(String::as_str) != Some("no");
    if all.len() <= 1 && !passwords {
        return Ok(cx.refuse(
            "that is the last key and passwords are off",
            "removing it would lock everybody out; add another key first",
        ));
    }
    crate::confirm_r!(
        cx,
        &format!(
            "Remove the key {} of {}? Whoever holds it can no longer log in.",
            if key.comment.is_empty() {
                &fp
            } else {
                &key.comment
            },
            key.user
        )
    );
    let home = accounts(cx)
        .into_iter()
        .find(|a| a.0 == key.user)
        .map(|a| a.1)
        .unwrap_or_default();
    let path = auth_path(&home);
    let text = cx.ctx.read(&path)?.unwrap_or_default();
    let kept: Vec<&str> = text.lines().filter(|l| l.trim() != key.line).collect();
    cx.write(&path, &format!("{}\n", kept.join("\n")), 0o600)?;
    cx.ok(&format!("key removed from {}", key.user), &fp);
    Ok(exit::DONE)
}

/// The ports sshd answers on: its listeners (`ss`), what `sshd -T` says it is configured for, else 22. A port that is
/// left out of the VPN-only rule stays public.
fn sshd_ports(cx: &Cx, listening: &[ss::Listener]) -> Vec<u16> {
    let mut ports: std::collections::BTreeSet<u16> = listening
        .iter()
        .filter(|l| l.process.as_deref().is_some_and(|p| p.contains("sshd")))
        .map(|l| l.port)
        .collect();
    if let Some(o) = cx.query(Cmd::new("sshd").arg("-T")).filter(|o| o.ok()) {
        ports.extend(
            o.stdout
                .lines()
                .filter_map(|l| l.strip_prefix("port "))
                .filter_map(|p| p.trim().parse::<u16>().ok()),
        );
    }
    if ports.is_empty() {
        ports.insert(22);
    }
    ports.into_iter().collect()
}

/// `22`, or `{ 22, 2222 }` for an nft rule.
fn dport_set(ports: &[u16]) -> String {
    match ports {
        [one] => one.to_string(),
        many => format!(
            "{{ {} }}",
            many.iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn vpn_only(cx: &mut Cx, confirm: bool, off: bool) -> anyhow::Result<i32> {
    if off {
        fw::remove(cx, &SSH_VPN)?;
        cx.ok("Public SSH is open again", "the VPN-only rule was removed");
        return Ok(exit::DONE);
    }
    let Some(server) = common::wg_server(cx) else {
        cx.warn(
            "WireGuard is not set up",
            "there is no VPN to come back through",
        );
        return Ok(exit::REFUSED);
    };
    if confirm {
        return confirm_vpn_only(cx, &server.address.to_string());
    }
    if fw::exists(cx, &SSH_VPN) {
        cx.ok(
            "SSH already answers through the VPN only",
            "firstboot ssh vpn-only --off opens it again",
        );
        return Ok(exit::DONE);
    }
    // the anti-lockout checks, all of them
    let mut failed: Vec<String> = Vec::new();
    let up = cx
        .query(Cmd::new("wg").args(["show", common::WG_IFACE]))
        .is_some_and(|o| o.ok());
    if !up {
        failed.push("the VPN interface wg0 is not up".into());
    }
    let live = cx
        .query(Cmd::new("wg").args(["show", common::WG_IFACE, "dump"]))
        .filter(|o| o.ok())
        .map(|o| wg::parse_dump(&o.stdout))
        .unwrap_or_default();
    // every device, whichever registry holds it (step 09's, or the older one of `firstboot vpn`)
    let known: Vec<String> = super::devices::load(cx)
        .map(|a| a.devices.into_iter().map(|d| d.public_key).collect())
        .unwrap_or_default();
    let recent = live
        .iter()
        .any(|l| wg::online(l.latest_handshake, cx.now) && known.contains(&l.public_key));
    if !recent {
        failed.push("no registered device shook hands in the last 3 minutes (connect your phone or laptop to the VPN now)".into());
    }
    let listening = cx
        .query(Cmd::new("ss").args(["-H", "-ltnup"]))
        .map(|o| ss::parse_ss(&o.stdout))
        .unwrap_or_default();
    let ports = sshd_ports(cx, &listening);
    let on_vpn = listening.iter().any(|l| {
        ports.contains(&l.port)
            && (l.addr == server.address.to_string() || l.addr == "0.0.0.0" || l.addr == "::")
    });
    if !on_vpn {
        failed.push(format!(
            "SSH does not answer on the VPN address {}",
            server.address
        ));
    }
    if !failed.is_empty() {
        for f in &failed {
            cx.emit(Tag::Fail, f, None, json!({"kind":"antilockout"}));
        }
        return Ok(cx.refuse(
            "SSH stays public: closing it now could lock you out",
            "fix the lines above, then run this again",
        ));
    }
    crate::confirm_r!(cx, "Make SSH answer through the VPN only? You then have 5 minutes to confirm from a new session through the VPN.");
    let dport = dport_set(&ports);
    let body = format!(
        "  chain input {{\n    type filter hook input priority -90; policy accept;\n    ct state established,related accept\n    iifname \"lo\" accept\n    iifname \"{wg}\" tcp dport {dport} accept\n    tcp dport {dport} drop\n  }}\n",
        wg = common::WG_IFACE
    );
    match fw::apply(
        cx,
        &SSH_VPN,
        &body,
        &["ssh", "vpn-only", "--off", "--yes"],
        DEADMAN_MINUTES,
    )? {
        Ok(()) => {}
        Err(e) => return Ok(cx.fail("the rule was not applied", &e)),
    }
    cx.ok(
        "Public SSH is closed",
        "this session and the VPN keep working",
    );
    cx.emit(
        Tag::Warn,
        &format!("It reopens by itself in {DEADMAN_MINUTES} minutes"),
        Some(&format!("open a NEW session: ssh <you>@{}   then run: firstboot ssh vpn-only --confirm", server.address)),
        json!({"kind":"deadman","minutes":DEADMAN_MINUTES,"vpn_address":server.address.to_string()}),
    );
    Ok(exit::DONE)
}

fn confirm_vpn_only(cx: &mut Cx, vpn_addr: &str) -> anyhow::Result<i32> {
    if !fw::exists(cx, &SSH_VPN) && !cx.ctx.dry_run {
        return Ok(cx.fail(
            "SSH is not in VPN-only mode",
            "start it with: firstboot ssh vpn-only",
        ));
    }
    match common::ssh_client() {
        Some((_, server)) if server.to_string() == vpn_addr => {}
        Some((_, server)) => return Ok(cx.refuse("this session did not come through the VPN", &format!("it reached the server on {server}, not on {vpn_addr}; connect through the VPN and run this again"))),
        None => return Ok(cx.refuse("this is not an SSH session", &format!("run it from a new SSH session to {vpn_addr}"))),
    }
    fw::make_permanent(cx, &SSH_VPN)?;
    cx.ok(
        "SSH answers through the VPN only, for good",
        "it survives a reboot; firstboot ssh vpn-only --off opens it again",
    );
    Ok(exit::DONE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    fn home(d: &tempfile::TempDir) {
        std::fs::create_dir_all(d.path().join("home/ubuntu")).unwrap();
    }

    #[test]
    fn keys_are_parsed_with_their_labels() {
        let k = parse_keys(
            "ubuntu",
            &format!("# c\n{KEY} laptop\n\n{KEY}\ncommand=\"x\" {KEY} fwd\n"),
        );
        assert_eq!(k.len(), 3);
        assert_eq!(k[0].comment, "laptop");
        assert_eq!(k[1].comment, "");
        assert_eq!(k[2].comment, "fwd");
        assert!(
            key_looks_valid(KEY)
                && !key_looks_valid("ssh-ed25519 short")
                && !key_looks_valid("hello world")
        );
    }

    #[test]
    fn add_key_writes_a_private_file_and_is_idempotent() {
        let (mut cx, d, _s) = cx_with(FakeSys::new().on(
            "ssh-keygen -l",
            Out::good("256 SHA256:abc comment (ED25519)\n"),
        ));
        home(&d);
        let o = |k: &str| Opts {
            cmd: Cmd2::AddKey {
                key: Some(k.into()),
                github: None,
                user: Some("ubuntu".into()),
                label: None,
            },
        };
        assert_eq!(run(o(KEY), &mut cx), 0, "{:?}", tags(&cx));
        let t = std::fs::read_to_string(d.path().join("home/ubuntu/.ssh/authorized_keys")).unwrap();
        assert!(t.contains("added-with-firstboot"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(d.path().join("home/ubuntu/.ssh/authorized_keys"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(d.path().join("home/ubuntu/.ssh"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        assert_eq!(run(o(KEY), &mut cx), 0);
        assert_eq!(
            std::fs::read_to_string(d.path().join("home/ubuntu/.ssh/authorized_keys"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert_eq!(run(o("not a key"), &mut cx), 2);
        assert_eq!(
            run(o(&format!("command=\"rm -rf /\" {KEY} x")), &mut cx),
            4,
            "options are refused"
        );
    }

    #[test]
    fn the_last_key_is_never_removed_when_passwords_are_off() {
        let (mut cx, d, _s) = cx_with(
            FakeSys::new()
                .on(
                    "ssh-keygen -l",
                    Out::good("256 SHA256:abc laptop (ED25519)\n"),
                )
                .on("sshd -T", Out::good("passwordauthentication no\n")),
        );
        home(&d);
        std::fs::create_dir_all(d.path().join("home/ubuntu/.ssh")).unwrap();
        std::fs::write(
            d.path().join("home/ubuntu/.ssh/authorized_keys"),
            format!("{KEY} laptop\n"),
        )
        .unwrap();
        cx.yes = true;
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::RemoveKey {
                        key: "laptop".into(),
                        user: None
                    }
                },
                &mut cx
            ),
            4
        );
        assert!(
            std::fs::read_to_string(d.path().join("home/ubuntu/.ssh/authorized_keys"))
                .unwrap()
                .contains("laptop")
        );
        // with a second key it goes
        std::fs::write(
            d.path().join("home/ubuntu/.ssh/authorized_keys"),
            format!("{KEY} laptop\n{} phone\n", KEY.replace("OMqq", "OMqx")),
        )
        .unwrap();
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::RemoveKey {
                        key: "laptop".into(),
                        user: None
                    }
                },
                &mut cx
            ),
            0,
            "{:?}",
            tags(&cx)
        );
        let t = std::fs::read_to_string(d.path().join("home/ubuntu/.ssh/authorized_keys")).unwrap();
        assert!(!t.contains("laptop") && t.contains("phone"));
    }

    fn vpn_setup(d: &tempfile::TempDir) {
        let f = d.path().join("etc/wireguard/wg0.conf");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, "[Interface]\nAddress = 10.44.0.1/24\n").unwrap();
        let p = d.path().join("etc/firstboot/vpn/peers.json");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, r#"{"peers":[{"name":"phone","public_key":"PK1","address":"10.44.0.2","created_at":1}]}"#).unwrap();
    }

    const SSH_LISTEN: &str =
        "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n";

    #[test]
    fn vpn_only_is_refused_without_a_recent_handshake() {
        let dump =
            "SRV\tSP\t51820\toff\nPK1\t(none)\t1.2.3.4:5\t10.44.0.2/32\t1799990000\t1\t1\t25\n";
        let (mut cx, d, s) = cx_with(
            FakeSys::new()
                .on("wg show wg0 dump", Out::good(dump))
                .on("wg show wg0", Out::good(""))
                .on("ss -H", Out::good(SSH_LISTEN))
                .on("nft list table", Out::with(1, "", "No such file")),
        );
        vpn_setup(&d);
        cx.yes = true;
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::VpnOnly {
                        confirm: false,
                        off: false
                    }
                },
                &mut cx
            ),
            4
        );
        assert!(has(&cx, "fail", "no registered device shook hands"));
        assert!(!s.called("nft -f"), "nothing was changed");
    }

    #[test]
    fn vpn_only_with_all_checks_arms_the_timer() {
        let dump =
            "SRV\tSP\t51820\toff\nPK1\t(none)\t1.2.3.4:5\t10.44.0.2/32\t1799999950\t1\t1\t25\n";
        let (mut cx, d, s) = cx_with(
            FakeSys::new()
                .on("wg show wg0 dump", Out::good(dump))
                .on("wg show wg0", Out::good(""))
                .on("ss -H", Out::good(SSH_LISTEN))
                .on("nft list table", Out::with(1, "", "No such file")),
        );
        vpn_setup(&d);
        cx.yes = true;
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::VpnOnly {
                        confirm: false,
                        off: false
                    }
                },
                &mut cx
            ),
            0,
            "{:?}",
            tags(&cx)
        );
        let f =
            std::fs::read_to_string(d.path().join("etc/firstboot/nft/ssh-vpn-only.nft")).unwrap();
        assert!(
            f.contains("iifname \"wg0\" tcp dport 22 accept")
                && f.contains("tcp dport 22 drop")
                && f.contains("ct state established,related accept")
        );
        assert!(s
            .calls()
            .iter()
            .any(|c| c.contains("--on-active=5min") && c.ends_with("ssh vpn-only --off --yes")));
        assert!(has(&cx, "warn", "reopens by itself"));
    }

    #[test]
    fn every_sshd_port_goes_behind_the_vpn_rule() {
        let dump =
            "SRV\tSP\t51820\toff\nPK1\t(none)\t1.2.3.4:5\t10.44.0.2/32\t1799999950\t1\t1\t25\n";
        let (mut cx, d, _s) = cx_with(
            FakeSys::new()
                .on("wg show wg0 dump", Out::good(dump))
                .on("wg show wg0", Out::good(""))
                .on(
                    "ss -H",
                    Out::good(
                        "tcp LISTEN 0 4096 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n",
                    ),
                )
                .on(
                    "sshd -T",
                    Out::good("port 2222\nport 22\nlistenaddress 0.0.0.0\n"),
                )
                .on("nft list table", Out::with(1, "", "No such file")),
        );
        vpn_setup(&d);
        cx.yes = true;
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::VpnOnly {
                        confirm: false,
                        off: false
                    }
                },
                &mut cx
            ),
            0,
            "{:?}",
            tags(&cx)
        );
        let f =
            std::fs::read_to_string(d.path().join("etc/firstboot/nft/ssh-vpn-only.nft")).unwrap();
        assert!(
            f.contains("iifname \"wg0\" tcp dport { 22, 2222 } accept")
                && f.contains("tcp dport { 22, 2222 } drop"),
            "{f}"
        );
        assert_eq!(dport_set(&[22]), "22");
    }

    #[test]
    fn confirm_needs_a_session_that_came_through_the_vpn() {
        let (mut cx, d, _s) =
            cx_with(FakeSys::new().on("nft list table inet firstboot_sshvpn", Out::good("table")));
        vpn_setup(&d);
        // no SSH_CONNECTION in the test environment, or one that did not use the VPN address
        std::env::remove_var("SSH_CONNECTION");
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::VpnOnly {
                        confirm: true,
                        off: false
                    }
                },
                &mut cx
            ),
            4
        );
    }

    #[test]
    fn off_removes_the_table() {
        let (mut cx, _d, s) =
            cx_with(FakeSys::new().on("nft list table inet firstboot_sshvpn", Out::good("table")));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::VpnOnly {
                        confirm: false,
                        off: true
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(s.called("nft delete table inet firstboot_sshvpn"));
    }

    #[test]
    fn vpn_only_sees_the_device_step_09_made() {
        let dump = "SRV\tSP\t51820\toff\nPHONEKEY0000000000000000000000000000000000=\t(none)\t1.2.3.4:5\t10.44.0.2/32\t1799999950\t1\t1\t25\n";
        let (mut cx, d, s) = cx_with(
            FakeSys::new()
                .on("wg show wg0 dump", Out::good(dump))
                .on("wg show wg0", Out::good(""))
                .on("ss -H", Out::good(SSH_LISTEN))
                .on("nft list table", Out::with(1, "", "No such file")),
        );
        crate::cmd::devices::tests::step09_layout(&d);
        cx.yes = true;
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::VpnOnly {
                        confirm: false,
                        off: false
                    }
                },
                &mut cx
            ),
            0,
            "{:?}",
            tags(&cx)
        );
        assert!(s.called("nft -f"));
    }
}
