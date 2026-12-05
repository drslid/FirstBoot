//! The production backend against a stand-in `firstboot` that speaks the JSON-lines contract of
//! crates/firstboot-cli/README-api.md: records with a `tag`, a `kind` and exit codes 0, 1, 3, 4.

use firstboot_server::backend::{Action, Backend, BackendError, CliBackend, Query};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const SCRIPT: &str = r#"#!/bin/sh
shift 2
echo "$@" >> "$0.calls"
case "$1" in
  ports)
    printf '%s\n' '{"tag":"ok","kind":"port","message":"SSH","port":22,"protocol":"tcp","why":"to sign in","protected_by":["keys"]}'
    printf '%s\n' '{"tag":"fail","kind":"port","message":"mystery","port":8080,"protocol":"tcp","unexpected":true}'
    exit 1 ;;
  vpn)
    case "$2" in
      list) printf '%s\n' '{"tag":"data","kind":"peer","name":"Phone","address":"10.8.0.2","full_tunnel":false}' ;;
      revoke) printf '%s\n' '{"tag":"ok","message":"revoked"}' ;;
      add) printf '%s\n' '{"tag":"ok","kind":"peer","name":"Tablet","address":"10.8.0.9"}'; printf '%s\n' '{"tag":"data","config":"[Interface]\nAddress = 10.8.0.9/32"}' ;;
    esac ;;
  ban) printf '%s\n' '{"tag":"fail","message":"1.2.3.4 is your own address"}'; exit 4 ;;
  block) printf '%s\n' '{"tag":"fail","message":"`firstboot block status` is not implemented yet"}'; exit 1 ;;
  undo) printf '%s\n' '{"tag":"ok","message":"undone"}' ;;
esac
"#;

fn fake(name: &str) -> (CliBackend, PathBuf) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let bin = dir.join(format!("fake-firstboot-{name}"));
    std::fs::write(&bin, SCRIPT).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    (CliBackend::new(bin.clone()), bin)
}

fn calls(bin: &std::path::Path) -> String {
    std::fs::read_to_string(format!("{}.calls", bin.display())).unwrap_or_default()
}

#[test]
fn records_become_the_screens_shapes() {
    let (b, bin) = fake("records");
    // exit 1 means "something needs attention": it is data, not an error
    let ports = b.query(&Query::Exposure).unwrap();
    let entries = ports["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["port"], 22);
    assert_eq!(entries[1]["unexpected"], true);
    assert_eq!(entries[1]["state"], "fail");

    let devices = b.query(&Query::Devices).unwrap();
    assert_eq!(devices["devices"][0]["address"], "10.8.0.2");
    assert_eq!(devices["devices"][0]["tunnel"], "split");
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_file(format!("{}.calls", bin.display()));
}

#[test]
fn actions_pass_yes_and_only_a_new_device_asks_for_its_secret() {
    let (b, bin) = fake("actions");
    let out = b.act(&Action::DeviceRevoke { id: "phone".into() }).unwrap();
    assert_eq!(out.undo, Some("device_revoked"));
    b.undo().unwrap();
    let added = b
        .act(&Action::DeviceAdd(
            serde_json::from_value(serde_json::json!({"name": "Tablet"})).unwrap(),
        ))
        .unwrap();
    assert!(added.data["config"]
        .as_str()
        .unwrap()
        .contains("[Interface]"));

    let log = calls(&bin);
    assert!(log.contains("vpn revoke phone --yes"), "{log}");
    assert!(log.contains("undo --yes"), "{log}");
    assert!(log.contains("vpn add Tablet --reveal"), "{log}");
    assert!(!log.contains("vpn revoke phone --reveal"), "{log}");
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_file(format!("{}.calls", bin.display()));
}

#[test]
fn exit_codes_map_to_plain_errors() {
    let (b, bin) = fake("exit-codes");
    let refused = b.act(&Action::BanAdd {
        address: "1.2.3.4".into(),
        minutes: 60,
        reason: None,
    });
    assert!(matches!(refused, Err(BackendError::Refused(m)) if m.contains("your own address")));
    // a command that does not exist yet makes the screen unavailable instead of inventing data
    assert!(matches!(
        b.query(&Query::Blocking),
        Err(BackendError::Unavailable(_))
    ));
    // a bad argument never reaches the process
    assert!(matches!(
        b.act(&Action::BanAdd {
            address: "not-an-ip".into(),
            minutes: 60,
            reason: None
        }),
        Err(BackendError::Invalid(_))
    ));
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_file(format!("{}.calls", bin.display()));

    let missing = CliBackend::new("/nonexistent/firstboot".into());
    assert!(matches!(
        missing.query(&Query::Apps),
        Err(BackendError::Unavailable(_))
    ));
}
