//! The `firstboot-mcp` binary: management commands, the Unix socket and the loopback-only rule.

use std::io::Write;
use std::process::{Command, Stdio};

use firstboot_mcp::approvals::{ApprovalStore, Status};
use firstboot_mcp::config::Role;
use firstboot_mcp::store::{ClientStore, GrantRecord};
use firstboot_mcp::users::{base32_encode, hash_password_cheap, totp_code};
use firstboot_mcp::util;
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_firstboot-mcp");
const SECRET: &[u8] = b"12345678901234567890";

struct Sandbox {
    dir: tempfile::TempDir,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let users = json!({"version":1,"users":[
            {"username":"owner","role":"owner","password_hash":hash_password_cheap("pw"),"totp_secret":base32_encode(SECRET)},
            {"username":"viewer","role":"viewer","password_hash":hash_password_cheap("pw"),"totp_secret":base32_encode(SECRET)},
        ]});
        std::fs::write(dir.path().join("users.json"), users.to_string()).unwrap();
        Sandbox { dir }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(BIN);
        c.env_clear()
            .args(["--public-url", "https://mcp.example.com"])
            .arg("--config-dir")
            .arg(self.dir.path().join("etc"))
            .arg("--state-dir")
            .arg(self.dir.path().join("var"))
            .arg("--users-file")
            .arg(self.dir.path().join("users.json"));
        c
    }

    fn run(&self, args: &[&str]) -> (bool, String, String) {
        let o = self.cmd().args(args).output().unwrap();
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into(),
            String::from_utf8_lossy(&o.stderr).into(),
        )
    }

    fn grant(&self, id: &str) {
        let store = ClientStore::open(self.dir.path().join("etc/oauth.json")).unwrap();
        store
            .create_grant(
                GrantRecord {
                    grant_id: id.into(),
                    client_id: "c1".into(),
                    client_name: "ChatGPT".into(),
                    user: "owner".into(),
                    role: Role::Owner,
                    scopes: vec![firstboot_mcp::config::Scope::Read],
                    apps: vec![],
                    created_at: util::now(),
                    last_used_at: None,
                    revoked_at: None,
                    refresh_current: None,
                    refresh_previous: vec![],
                    refresh_expires_at: 0,
                    cred_version: None,
                },
                1000,
            )
            .unwrap();
    }
}

#[test]
fn status_disable_enable_and_revoke() {
    let sb = Sandbox::new();
    sb.grant("g_one");
    sb.grant("g_two");
    let (ok, out, _) = sb.run(&["status"]);
    assert!(ok);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (v["enabled"].clone(), v["active_grants"].clone()),
        (json!(true), json!(2))
    );

    let (ok, out, _) = sb.run(&["clients"]);
    assert!(
        ok && out.lines().count() == 2 && out.contains("g_one") && !out.contains("refresh"),
        "{out}"
    );

    // The panic button.
    let (ok, out, _) = sb.run(&["disable"]);
    assert!(ok, "{out}");
    assert!(sb.dir.path().join("var/disabled").exists());
    assert_eq!(
        serde_json::from_str::<Value>(&sb.run(&["status"]).1).unwrap()["enabled"],
        false
    );
    let (ok, _, _) = sb.run(&["enable"]);
    assert!(ok && !sb.dir.path().join("var/disabled").exists());

    let (ok, out, _) = sb.run(&["revoke", "g_one"]);
    assert!(ok && out.contains("\"revoked\":1"), "{out}");
    assert_eq!(
        serde_json::from_str::<Value>(&sb.run(&["status"]).1).unwrap()["active_grants"],
        1
    );
    assert!(!sb.run(&["revoke"]).0, "a revoke needs a target");
    let (ok, out, _) = sb.run(&["disable", "--revoke-all"]);
    assert!(ok && out.contains("\"revoked_grants\":1"), "{out}");
    assert_eq!(
        serde_json::from_str::<Value>(&sb.run(&["status"]).1).unwrap()["active_grants"],
        0
    );

    // Everything is in the audit log.
    let audit = std::fs::read_to_string(sb.dir.path().join("var/audit.jsonl")).unwrap();
    assert!(
        audit.contains("endpoint_disabled")
            && audit.contains("endpoint_enabled")
            && audit.contains("grants_revoked")
    );
}

#[test]
fn the_owner_approves_with_the_second_factor() {
    let sb = Sandbox::new();
    let store = ApprovalStore::new(sb.dir.path().join("var/approvals"), 900);
    let a = store
        .create(
            "vpn_add",
            &json!({"name":"Phone"}),
            "Add Phone",
            ("c", "ChatGPT"),
            "g1",
            "owner",
        )
        .unwrap();

    let (ok, out, _) = sb.run(&["approvals", "list"]);
    assert!(
        ok && out.contains(&a.id) && out.contains("pending"),
        "{out}"
    );

    let code = totp_code(SECRET, util::now() / 30);
    // A wrong code and a non-owner are refused; nothing changes.
    assert!(
        !sb.run(&[
            "approvals",
            "approve",
            &a.id,
            "--user",
            "owner",
            "--code",
            "000000"
        ])
        .0
    );
    assert!(
        !sb.run(&[
            "approvals",
            "approve",
            &a.id,
            "--user",
            "viewer",
            "--code",
            &code
        ])
        .0,
        "only the owner decides"
    );
    assert_eq!(store.get(&a.id).unwrap().status, Status::Pending);

    let (ok, out, err) = sb.run(&[
        "approvals",
        "approve",
        &a.id,
        "--user",
        "owner",
        "--code",
        &code,
    ]);
    assert!(ok, "{out} {err}");
    let rec = store.get(&a.id).unwrap();
    assert_eq!(
        (rec.status, rec.decided_by.as_deref()),
        (Status::Approved, Some("owner"))
    );
    assert!(
        std::fs::read_to_string(sb.dir.path().join("var/audit.jsonl"))
            .unwrap()
            .contains("approval_decided")
    );

    // Deny works the same way.
    let b = store
        .create(
            "ban_add",
            &json!({"address":"8.8.8.8"}),
            "Ban",
            ("c", "n"),
            "g1",
            "owner",
        )
        .unwrap();
    let next = totp_code(SECRET, util::now() / 30 + 1);
    let (ok, out, err) = sb.run(&[
        "approvals",
        "deny",
        &b.id,
        "--user",
        "owner",
        "--code",
        &next,
    ]);
    assert!(ok, "{out} {err}");
    assert_eq!(store.get(&b.id).unwrap().status, Status::Denied);
}

#[test]
fn a_used_code_is_refused_by_the_next_command_and_the_code_can_come_from_stdin() {
    let sb = Sandbox::new();
    let store = ApprovalStore::new(sb.dir.path().join("var/approvals"), 900);
    let make = || {
        store
            .create(
                "vpn_add",
                &json!({"name":"Phone"}),
                "Add",
                ("c", "n"),
                "g1",
                "owner",
            )
            .unwrap()
    };
    let (a, b) = (make(), make());
    let code = totp_code(SECRET, util::now() / 30);
    let approve = |id: &str, code: &str| {
        sb.run(&[
            "approvals",
            "approve",
            id,
            "--user",
            "owner",
            "--code",
            code,
        ])
    };
    assert!(approve(&a.id, &code).0);
    // Another process, the same code: the state directory remembers it.
    assert!(!approve(&b.id, &code).0, "replay between commands");
    assert_eq!(store.get(&b.id).unwrap().status, Status::Pending);

    // A newer code typed on the standard input, not on the command line.
    let next = totp_code(SECRET, util::now() / 30 + 1);
    let mut child = sb
        .cmd()
        .args(["approvals", "approve", &b.id, "--user", "owner"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{next}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(store.get(&b.id).unwrap().status, Status::Approved);
}

#[test]
fn wrong_codes_lock_the_user_across_commands_and_raise_an_alert() {
    let sb = Sandbox::new();
    let store = ApprovalStore::new(sb.dir.path().join("var/approvals"), 900);
    let a = store
        .create(
            "vpn_add",
            &json!({"name":"Phone"}),
            "Add",
            ("c", "n"),
            "g1",
            "owner",
        )
        .unwrap();
    let run = |code: &str| {
        sb.run(&[
            "approvals",
            "approve",
            &a.id,
            "--user",
            "owner",
            "--code",
            code,
        ])
    };
    for _ in 0..5 {
        let (ok, _, err) = run("000000");
        assert!(!ok && err.contains("not valid"), "{err}");
    }
    // Now even the right code is refused, and the owner is told why.
    let (ok, _, err) = run(&totp_code(SECRET, util::now() / 30));
    assert!(!ok && err.contains("too many wrong codes"), "{err}");
    assert_eq!(store.get(&a.id).unwrap().status, Status::Pending);
    let audit = std::fs::read_to_string(sb.dir.path().join("var/audit.jsonl")).unwrap();
    assert!(audit.contains("\"event\":\"alert\"") && audit.contains("signin_locked"));
}

#[test]
fn the_allowlist_command_writes_the_nft_file_from_a_saved_feed() {
    let sb = Sandbox::new();
    let sample = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/chatgpt-connectors.sample.json"
    );
    let out = sb.dir.path().join("allow.nft");
    let (ok, stdout, err) = sb.run(&[
        "allowlist",
        "--from",
        sample,
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(ok, "{stdout} {err}");
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(
        text.contains("add element inet firstboot mcp_allow {")
            && text.contains("160.79.104.0/21")
            && text.contains("104.192.219.204/30")
    );
    let broken = sb.dir.path().join("broken.json");
    std::fs::write(
        &broken,
        r#"{"creationTime":"x","prefixes":[{"ipv4Prefix":"0.0.0.0/0"}]}"#,
    )
    .unwrap();
    assert!(
        !sb.run(&[
            "allowlist",
            "--from",
            broken.to_str().unwrap(),
            "--out",
            out.to_str().unwrap()
        ])
        .0
    );
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        text,
        "a broken feed leaves the old file alone"
    );
}

#[test]
fn serve_refuses_a_public_address_and_listens_on_a_unix_socket() {
    let sb = Sandbox::new();
    for addr in ["0.0.0.0:8787", "192.168.1.5:8787", "[::]:8787"] {
        let o = sb.cmd().args(["serve", "--listen", addr]).output().unwrap();
        assert!(!o.status.success(), "{addr}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("loopback")
                || String::from_utf8_lossy(&o.stderr).contains("127.0.0.1"),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }

    let sock = sb.dir.path().join("mcp.sock");
    let mut child = sb
        .cmd()
        .args(["serve", "--socket"])
        .arg(&sock)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(sock.exists(), "the socket was not created");
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
            0o660
        );
    }
    let mut s = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    s.write_all(b"GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: mcp.example.com\r\nConnection: close\r\n\r\n").unwrap();
    let mut body = String::new();
    std::io::Read::read_to_string(&mut s, &mut body).unwrap();
    assert!(body.starts_with("HTTP/1.1 200"), "{body}");
    assert!(
        body.contains("\"resource\":\"https://mcp.example.com/mcp\""),
        "{body}"
    );
    // A wrong Host answers 404 with nothing.
    let mut s = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    s.write_all(b"GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n").unwrap();
    let mut body = String::new();
    std::io::Read::read_to_string(&mut s, &mut body).unwrap();
    assert!(body.starts_with("HTTP/1.1 404"), "{body}");
    // The signing key was created private.
    {
        use std::os::unix::fs::PermissionsExt;
        let key = sb.dir.path().join("var/signing.key");
        assert_eq!(
            std::fs::metadata(key).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    child.kill().unwrap();
    child.wait().unwrap();
}
