//! The real `firstboot` binary, as the panel and the MCP server call it: through `run_json_with`, on a throw-away root.
//! Nothing here needs root or touches the machine: every path is under the temporary directory.

use std::process::Command;

use firstboot_cli::run_json_with;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_firstboot")
}

fn root() -> tempfile::TempDir {
    // run_json_with starts the binary named by FIRSTBOOT_BIN
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| std::env::set_var("FIRSTBOOT_BIN", bin()));
    tempfile::tempdir().unwrap()
}

fn call(
    root: &tempfile::TempDir,
    args: &[&str],
    stdin: Option<&str>,
) -> (i32, Vec<serde_json::Value>) {
    run_json_with(
        args,
        &[("FIRSTBOOT_ROOT", root.path().to_str().unwrap())],
        stdin,
    )
}

#[test]
fn help_is_the_designed_grouped_text() {
    let out = Command::new(bin()).arg("--help").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    for needle in [
        "Everyday",
        "Security",
        "Server",
        "lockdown   Close everything public but the VPN, now",
        "Exit codes: 0 done",
        "firstboot help deploy",
    ] {
        assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
    }
}

#[test]
fn every_group_has_long_help_with_examples() {
    for group in [
        "app", "domain", "vpn", "block", "trust", "ban", "ssh", "backup", "update", "alert", "mcp",
        "profile", "ports", "check", "lockdown", "doctor", "undo", "logs",
    ] {
        let out = Command::new(bin())
            .args([group, "--help"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{group}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("Examples:"),
            "{group} has no examples"
        );
    }
}

#[test]
fn a_typo_is_a_usage_error_with_a_suggestion() {
    let out = Command::new(bin()).arg("vpm").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("did you mean `firstboot vpn`?"));
    let out = Command::new(bin())
        .args(["app", "deplyo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("did you mean `firstboot app deploy`?"));
}

#[test]
fn json_output_is_one_object_per_line_with_a_tag() {
    let r = root();
    let (code, lines) = call(&r, &["help"], None);
    assert_eq!(code, 0);
    assert!(lines.len() >= 6);
    assert!(
        lines
            .iter()
            .all(|l| l.is_object() && l["tag"].is_string() && l["message"].is_string()),
        "{lines:?}"
    );
    let (code, lines) = call(&r, &["help", "vpn"], None);
    assert_eq!(code, 0);
    assert!(lines[0]["text"]
        .as_str()
        .unwrap()
        .contains("firstboot vpn add"));
}

#[test]
fn a_secret_is_shown_only_when_asked_and_only_its_hash_is_stored() {
    let r = root();
    let (code, lines) = call(
        &r,
        &["mcp", "grant", "claude", "--scope", "read", "--for", "7d"],
        None,
    );
    assert_eq!(code, 0);
    assert!(
        !lines.iter().any(|l| l.to_string().contains("fbmcp_")),
        "no token without --reveal"
    );

    let r2 = root();
    let (code, lines) = call(
        &r2,
        &[
            "mcp", "grant", "claude", "--scope", "read", "--for", "7d", "--reveal",
        ],
        None,
    );
    assert_eq!(code, 0);
    let token = lines.iter().find(|l| l["kind"] == "token").unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let file = std::fs::read_to_string(r2.path().join("etc/firstboot/mcp/clients.json")).unwrap();
    assert!(!file.contains(&token));
    assert!(file.contains("token_sha256"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(r2.path().join("etc/firstboot/mcp/clients.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn exit_codes_are_the_documented_ones() {
    let r = root();
    // 3: waiting for the user (a confirmation, and no --yes)
    let (code, lines) = call(&r, &["mcp", "grant", "bob", "--scope", "operate"], None);
    assert_eq!(code, 3);
    assert!(lines.iter().any(|l| l["kind"] == "confirm"));
    // 0 with --yes
    assert_eq!(
        call(
            &r,
            &["mcp", "grant", "bob", "--scope", "operate", "--yes"],
            None
        )
        .0,
        0
    );
    // 4: refused by a safety rule
    assert_eq!(call(&r, &["trust", "add", "10.0.0.0/8"], None).0, 4);
    // 2: usage
    assert_eq!(
        call(&r, &["mcp", "grant", "eve", "--scope", "root"], None).0,
        2
    );
    // 1: something needs attention (a fresh root has no installation)
    assert_eq!(call(&r, &["status"], None).0, 1);
}

#[test]
fn a_secret_read_from_standard_input_never_reaches_the_output() {
    let r = root();
    let dir = r.path().join("srv/apps/shop");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("stack.yml"),
        "services:\n  web:\n    image: x/y:1\n",
    )
    .unwrap();
    let (code, lines) = call(
        &r,
        &["app", "env", "shop", "set", "API_KEY", "--stdin"],
        Some("s3cr3t-value-123\n"),
    );
    assert_eq!(code, 0, "{lines:?}");
    assert!(!lines.iter().any(|l| l.to_string().contains("s3cr3t")));
    assert_eq!(
        std::fs::read_to_string(dir.join(".env")).unwrap(),
        "API_KEY=s3cr3t-value-123\n"
    );
    let (_, lines) = call(&r, &["app", "env", "shop"], None);
    assert!(lines.iter().any(|l| l["key"] == "API_KEY"));
    assert!(!lines.iter().any(|l| l.to_string().contains("s3cr3t")));
}

#[test]
fn completions_and_man_pages_come_from_the_same_definitions() {
    for shell in ["bash", "zsh", "fish"] {
        let out = Command::new(bin())
            .args(["completions", shell])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&out.stdout).contains("firstboot"));
    }
    let out = Command::new(bin()).arg("man").output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).starts_with(".ie \\n(.g"));
}

#[test]
fn dry_run_changes_nothing() {
    let r = root();
    let (code, _) = call(
        &r,
        &["profile", "set", "lite", "--yes", "--dry-run", "--force"],
        None,
    );
    assert_eq!(code, 0);
    assert!(!r.path().join("etc/firstboot/profile.json").exists());
}
