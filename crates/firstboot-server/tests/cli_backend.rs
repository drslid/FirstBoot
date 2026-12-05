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
  block)
    case "$2" in
      allow|deny) printf '%s\n' '{"tag":"ok","message":"done"}' ;;
      *) printf '%s\n' '{"tag":"fail","message":"`firstboot block status` is not implemented yet"}'; exit 1 ;;
    esac ;;
  trust) printf '%s\n' '{"tag":"ok","message":"done"}' ;;
  undo) printf '%s\n' '{"tag":"ok","message":"undone"}' ;;
esac
"#;

const NAMES: [&str; 5] = ["records", "actions", "exit-codes", "reads", "undo"];

fn fake(name: &str) -> (CliBackend, PathBuf) {
    // All stand-ins are written before any test starts a process: a file that is still open for
    // writing in one thread makes an `exec` in another fail with "Text file busy".
    static WRITTEN: std::sync::Once = std::sync::Once::new();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    WRITTEN.call_once(|| {
        for n in NAMES {
            let bin = dir.join(format!("fake-firstboot-{n}"));
            std::fs::write(&bin, SCRIPT).unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    });
    let bin = dir.join(format!("fake-firstboot-{name}"));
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
    b.act(&Action::DeviceRevoke { id: "phone".into() }).unwrap();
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
    assert!(log.contains("vpn add Tablet --reveal"), "{log}");
    assert!(!log.contains("vpn revoke phone --reveal"), "{log}");
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_file(format!("{}.calls", bin.display()));
}

#[test]
fn undo_is_the_opposite_action_and_never_firstboot_undo() {
    let (b, bin) = fake("undo");
    let add = Action::TrustAdd {
        address: "203.0.113.0/24".into(),
        reason: None,
        days: None,
    };
    b.act(&add).unwrap();
    let (label, inverse) = add
        .undo_offer()
        .expect("adding a trusted address can be undone");
    assert_eq!(label, "trust_added");
    b.act(&inverse).unwrap();
    let rule = Action::RuleAdd {
        kind: "deny".into(),
        domain: "ads.example.net".into(),
        minutes: None,
    };
    b.act(&rule.undo_offer().unwrap().1).unwrap();

    let log = calls(&bin);
    assert!(log.contains("trust remove 203.0.113.0/24 --yes"), "{log}");
    assert!(
        log.contains("block deny ads.example.net --remove --yes"),
        "{log}"
    );
    assert!(!log.lines().any(|l| l.starts_with("undo")), "{log}");
    // what cannot be put back offers nothing: the screen asks before it happens
    for a in [
        Action::DeviceRevoke { id: "phone".into() },
        Action::ListRemove { id: "ads".into() },
        Action::RuleRemove { id: "r1".into() },
        Action::BanRemove {
            address: "203.0.113.9".into(),
        },
        Action::TrustRemove {
            address: "203.0.113.9".into(),
        },
        Action::CheckFix { id: "x".into() },
        Action::McpRevoke { id: "c".into() },
    ] {
        assert!(a.undo_offer().is_none(), "{a:?}");
    }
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

#[test]
fn reads_are_checked_like_actions_and_errors_stay_generic() {
    let (b, bin) = fake("reads");
    for q in [
        Query::App {
            name: "--help".into(),
        },
        Query::AppLogs {
            name: "../x".into(),
            lines: 10,
        },
        Query::DeviceActivity {
            id: "--json".into(),
        },
        Query::Stats {
            range: "24h".into(),
            device: Some("a b".into()),
        },
        Query::QueryLog(firstboot_server::backend::QueryFilter {
            device: Some("-x".into()),
            limit: 10,
            ..Default::default()
        }),
    ] {
        assert!(
            matches!(b.query(&q), Err(BackendError::Invalid(_))),
            "{q:?}"
        );
    }
    assert!(
        calls(&bin).is_empty(),
        "a bad read must not start a process"
    );

    // what the command said and the arguments it got stay in the log, not in the answer
    match b.query(&Query::Blocking) {
        Err(BackendError::Unavailable(m)) => {
            assert!(!m.contains("block") && !m.contains("implemented"), "{m}")
        }
        other => panic!("expected unavailable, got {other:?}"),
    }
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_file(format!("{}.calls", bin.display()));
    match CliBackend::new("/nonexistent/firstboot".into()).query(&Query::Apps) {
        Err(BackendError::Unavailable(m)) => assert!(!m.contains("nonexistent"), "{m}"),
        other => panic!("expected unavailable, got {other:?}"),
    }
}
