//! The daemon on a temporary socket, as the current user, with a fake `firstboot` script and the real client.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use firstboot_helper::identity::IdentityMap;
use firstboot_helper::server::{Config, Helper, IdentitySource};
use firstboot_helper::Identity;

struct Fixture {
    dir: tempfile::TempDir,
    socket: PathBuf,
    log: PathBuf,
    bin: PathBuf,
}

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

fn script(dir: &Path, body: &str) -> PathBuf {
    let p = dir.join("firstboot");
    let tmp = dir.join("firstboot.new");
    std::fs::write(
        &tmp,
        format!(
            "#!/bin/sh\necho \"$@\" >> '{}/calls'\n{body}\n",
            dir.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(&tmp, &p).unwrap();
    p
}

fn start(who: Option<Identity>, body: &str, tweak: impl FnOnce(&mut Config)) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let bin = script(dir.path(), body);
    let (socket, log) = (
        dir.path().join("run/helper.sock"),
        dir.path().join("log/helper.log"),
    );
    let pairs: Vec<(u32, Identity)> = who.map(|w| (me(), w)).into_iter().collect();
    let mut cfg = Config {
        socket: socket.clone(),
        log: log.clone(),
        firstboot_bin: bin.clone(),
        cwd: dir.path().join("cwd"),
        identities: IdentitySource::Fixed(IdentityMap::from_pairs(&pairs)),
        group: None,
        ..Config::production()
    };
    tweak(&mut cfg);
    let helper: Arc<Helper> = Helper::new(cfg);
    let listener = helper.bind().unwrap();
    std::thread::spawn(move || helper.serve(listener));
    Fixture {
        dir,
        socket,
        log,
        bin,
    }
}

impl Fixture {
    fn client(&self, stdin: Option<&str>, argv: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_firstboot-helper"));
        cmd.arg("run");
        if stdin.is_some() {
            cmd.arg("--stdin");
        }
        cmd.arg("--socket")
            .arg(&self.socket)
            .arg("--firstboot-bin")
            .arg(&self.bin)
            .arg("--")
            .args(argv);
        cmd.stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(text.as_bytes()).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("calls")).unwrap_or_default()
    }

    fn log_lines(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(&self.log)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

#[test]
fn the_json_lines_and_the_exit_code_are_relayed() {
    let f = start(
        Some(Identity::Panel),
        r#"echo '{"tag":"ok","message":"one"}'; echo '{"tag":"warn","message":"two"}'; echo err >&2; exit 1"#,
        |_| {},
    );
    let o = f.client(None, &["--json", "--plain", "status"]);
    assert_eq!(code(&o), 1);
    assert_eq!(
        out(&o),
        "{\"tag\":\"ok\",\"message\":\"one\"}\n{\"tag\":\"warn\",\"message\":\"two\"}\n"
    );
    assert_eq!(String::from_utf8_lossy(&o.stderr).trim(), "err");
    assert_eq!(
        f.calls().trim(),
        "--json --plain status",
        "firstboot gets --json --plain once, in front"
    );

    let log = f.log_lines();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0]["identity"], "panel");
    assert_eq!(log[0]["uid"], me());
    assert_eq!(log[0]["exit"], 1);
    assert_eq!(log[0]["outcome"], "failed");
    assert!(log[0]["duration_ms"].is_u64());
    assert_eq!(
        std::fs::metadata(&f.log).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn the_socket_and_its_folder_are_private_to_the_group() {
    let f = start(Some(Identity::Panel), "exit 0", |_| {});
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&f.socket), 0o660);
    assert_eq!(mode(f.socket.parent().unwrap()), 0o750);
}

#[test]
fn what_is_not_on_the_list_is_refused_with_code_4_and_never_runs() {
    let f = start(Some(Identity::Panel), "exit 0", |_| {});
    for argv in [
        &["setup"][..],
        &["uninstall"],
        &["self-update"],
        &["status", "--root", "/tmp/x"],
        &["app", "list", "--answers", "/etc/shadow"],
        &["trust", "add", "192.0.2.7", "--reason=$(id)"],
        &["app", "restart", "../../etc"],
        &["app", "restart", "a\nb"],
    ] {
        let o = f.client(None, argv);
        assert_eq!(code(&o), 4, "{argv:?}");
        let line: serde_json::Value =
            serde_json::from_str(out(&o).lines().next().unwrap()).unwrap();
        assert_eq!(line["tag"], "fail");
        assert_eq!(line["kind"], "refused");
        assert!(line["message"]
            .as_str()
            .unwrap()
            .starts_with("refused by the helper"));
    }
    assert_eq!(f.calls(), "", "nothing was run");
    let log = f.log_lines();
    assert_eq!(log.len(), 8);
    assert!(log
        .iter()
        .all(|l| l["outcome"] == "refused" && l["exit"].is_null() && l["reason"].is_string()));
}

#[test]
fn a_caller_that_is_not_an_identity_is_refused() {
    let f = start(None, "exit 0", |_| {});
    let o = f.client(None, &["status"]);
    assert_eq!(code(&o), 4);
    assert!(out(&o).contains("not allowed to use the helper"));
    assert_eq!(f.calls(), "");
    let log = f.log_lines();
    assert_eq!(log[0]["identity"], format!("uid:{}", me()));
    assert_eq!(log[0]["outcome"], "refused");
    assert_eq!(
        log[0]["argv"][0], "status",
        "what a stranger asked for is kept for the record"
    );
}

#[test]
fn the_mcp_identity_gets_the_smaller_list() {
    let f = start(
        Some(Identity::Mcp),
        r#"echo '{"tag":"ok","message":"done"}'"#,
        |_| {},
    );
    assert_eq!(code(&f.client(None, &["status"])), 0);
    assert_eq!(
        code(&f.client(None, &["ban", "add", "192.0.2.7", "--for", "1h", "--yes"])),
        0
    );
    for argv in [
        &["trust", "add", "192.0.2.7", "--yes"][..],
        &["ban", "add", "192.0.2.0/24", "--for", "1h", "--yes"],
        &["ban", "add", "192.0.2.7", "--yes"],
        &["vpn", "add", "Phone", "--reveal", "--yes"][..],
        &["vpn", "qr", "Phone"],
        &["block", "lists", "add", "oisd", "--yes"],
        &["profile", "set", "lite", "--yes"],
        &["check", "--fix", "time-sync", "--yes"],
        &["undo", "--yes"],
        &["app", "deploy", "--compose", "-", "--yes"],
    ] {
        assert_eq!(code(&f.client(None, argv)), 4, "{argv:?}");
    }
    assert_eq!(
        f.calls().lines().count(),
        2,
        "only the two allowed commands ran"
    );
    let panel = start(Some(Identity::Panel), "exit 0", |_| {});
    assert_eq!(
        code(&panel.client(None, &["profile", "set", "lite", "--yes"])),
        0
    );
}

#[test]
fn standard_input_goes_only_where_a_command_takes_it() {
    let f = start(Some(Identity::Panel), "cat", |_| {});
    let o = f.client(
        Some("services:\n  web: {image: x}\n"),
        &["app", "deploy", "--compose", "-", "--name", "blog", "--yes"],
    );
    assert_eq!(code(&o), 0);
    assert_eq!(out(&o), "services:\n  web: {image: x}\n");
    let o = f.client(Some("data"), &["trust", "add", "192.0.2.7", "--yes"]);
    assert_eq!(code(&o), 4);
    assert!(out(&o).contains("takes no input"));
    let m = start(Some(Identity::Mcp), "cat", |_| {});
    assert_eq!(
        code(&m.client(Some("x"), &["app", "deploy", "shop", "--yes"])),
        4
    );
    // a binary or NUL input never reaches a command
    assert_eq!(
        code(&f.client(
            Some("a\u{0}b"),
            &["app", "deploy", "--compose", "-", "--yes"]
        )),
        4
    );
}

#[test]
fn secrets_in_a_refused_request_do_not_reach_the_log() {
    let f = start(Some(Identity::Panel), "exit 0", |_| {});
    let o = f.client(
        None,
        &[
            "backup",
            "targets",
            "add",
            "--s3-secret",
            "s3cr3t-value",
            "--password=hunter2",
        ],
    );
    assert_eq!(code(&o), 4);
    let text = std::fs::read_to_string(&f.log).unwrap();
    assert!(
        !text.contains("s3cr3t-value") && !text.contains("hunter2"),
        "{text}"
    );
    assert!(text.contains("<redacted>"));
}

#[test]
fn at_most_four_commands_run_at_once() {
    let f = start(
        Some(Identity::Panel),
        "sleep 1.5; echo '{\"tag\":\"ok\"}'",
        |_| {},
    );
    let started = Instant::now();
    let handles: Vec<_> = (0..6)
        .map(|_| {
            let (socket, bin) = (f.socket.clone(), f.bin.clone());
            std::thread::spawn(move || {
                Command::new(env!("CARGO_BIN_EXE_firstboot-helper"))
                    .args(["run", "--socket"])
                    .arg(socket)
                    .arg("--firstboot-bin")
                    .arg(bin)
                    .args(["--", "status"])
                    .stdin(Stdio::null())
                    .output()
                    .unwrap()
            })
        })
        .collect();
    let codes: Vec<i32> = handles
        .into_iter()
        .map(|h| code(&h.join().unwrap()))
        .collect();
    assert_eq!(codes.iter().filter(|c| **c == 0).count(), 4, "{codes:?}");
    assert_eq!(codes.iter().filter(|c| **c == 75).count(), 2, "{codes:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the busy ones answer at once, they do not queue"
    );
    let busy: Vec<_> = f
        .log_lines()
        .into_iter()
        .filter(|l| l["outcome"] == "busy")
        .collect();
    assert_eq!(busy.len(), 2);
}

#[test]
fn one_change_per_group_runs_at_a_time_but_other_groups_and_reads_go_on() {
    let f = start(
        Some(Identity::Panel),
        "sleep 1.2; echo '{\"tag\":\"ok\"}'",
        |_| {},
    );
    let spawn = |argv: Vec<&'static str>| {
        let (socket, bin) = (f.socket.clone(), f.bin.clone());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            let o = Command::new(env!("CARGO_BIN_EXE_firstboot-helper"))
                .args(["run", "--socket"])
                .arg(socket)
                .arg("--firstboot-bin")
                .arg(bin)
                .arg("--")
                .args(argv)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            code(&o)
        })
    };
    let first = spawn(vec!["trust", "add", "192.0.2.7", "--yes"]);
    std::thread::sleep(Duration::from_millis(300));
    let same_group = spawn(vec!["trust", "remove", "192.0.2.8", "--yes"]);
    let other_group = spawn(vec!["ban", "add", "198.51.100.4", "--yes"]);
    let read = spawn(vec!["trust", "list"]);
    assert_eq!(first.join().unwrap(), 0);
    assert_eq!(same_group.join().unwrap(), 75);
    assert_eq!(other_group.join().unwrap(), 0);
    assert_eq!(read.join().unwrap(), 0);
}

#[test]
fn a_command_that_takes_too_long_is_stopped() {
    let f = start(
        Some(Identity::Panel),
        "echo '{\"tag\":\"run\",\"message\":\"going\"}'; sleep 30",
        |c| {
            c.timeout = Duration::from_secs(1);
        },
    );
    let t = Instant::now();
    let o = f.client(None, &["status"]);
    assert_eq!(code(&o), 124);
    assert!(t.elapsed() < Duration::from_secs(5));
    let text = out(&o);
    assert!(
        text.contains("going") && text.contains("took too long"),
        "{text}"
    );
    assert_eq!(f.log_lines()[0]["outcome"], "timeout");
}

#[test]
fn a_long_command_gets_the_long_limit() {
    let f = start(
        Some(Identity::Panel),
        "sleep 2; echo '{\"tag\":\"ok\"}'",
        |c| {
            c.timeout = Duration::from_secs(1);
            c.long_timeout = Duration::from_secs(10);
        },
    );
    assert_eq!(code(&f.client(None, &["backup", "now", "--yes"])), 0);
    assert_eq!(code(&f.client(None, &["status"])), 124);
}

#[test]
fn output_is_cut_at_a_whole_line() {
    let f = start(Some(Identity::Panel), "i=0; while [ $i -lt 200 ]; do echo '{\"tag\":\"data\",\"message\":\"0123456789\"}'; i=$((i+1)); done", |c| {
        c.max_stdout = 1000;
    });
    let o = f.client(None, &["status"]);
    let text = out(&o);
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() > 10 && lines.len() < 40, "{}", lines.len());
    for l in &lines {
        serde_json::from_str::<serde_json::Value>(l).unwrap();
    }
    assert!(lines.last().unwrap().contains("cut at 1 MiB"));
}

#[test]
fn without_the_helper_reads_still_work_and_changes_say_so() {
    let f = start(
        Some(Identity::Panel),
        r#"echo '{"tag":"ok","message":"read here"}'"#,
        |_| {},
    );
    let dead = f.dir.path().join("nothing.sock");
    let run = |argv: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_firstboot-helper"))
            .args(["run", "--socket"])
            .arg(&dead)
            .arg("--firstboot-bin")
            .arg(&f.bin)
            .arg("--")
            .args(argv)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let read = run(&["--json", "--plain", "status"]);
    assert_eq!(code(&read), 0);
    assert!(out(&read).contains("read here"));
    assert_eq!(f.calls().trim(), "--json --plain status");

    for change in [
        &["trust", "add", "192.0.2.7", "--yes"][..],
        &["app", "deploy", "x", "--yes"],
        &["setup"],
    ] {
        let o = run(change);
        assert_eq!(code(&o), 127, "{change:?}");
        let line: serde_json::Value =
            serde_json::from_str(out(&o).lines().next().unwrap()).unwrap();
        assert_eq!(line["kind"], "helper_unavailable");
        assert!(line["message"]
            .as_str()
            .unwrap()
            .starts_with("helper unavailable"));
    }
    assert_eq!(f.calls().lines().count(), 1, "no change was tried here");
}

#[test]
fn a_garbled_request_is_refused_and_the_daemon_goes_on() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let f = start(Some(Identity::Panel), r#"echo '{"tag":"ok"}'"#, |_| {});
    for junk in [&b"not json\n"[..], b"{\"argv\":\"status\"}\n", b"\n"] {
        let mut s = UnixStream::connect(&f.socket).unwrap();
        let _ = s.write_all(junk);
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut text = String::new();
        let _ = s.read_to_string(&mut text);
        assert!(text.contains("refused"), "{text}");
    }
    // too large: the daemon stops reading, so the answer may be lost with the connection; it must only stay up
    let mut s = UnixStream::connect(&f.socket).unwrap();
    let _ = s.write_all(&vec![b'x'; 500_000]);
    drop(s);
    let t = Instant::now();
    while f.log_lines().len() < 4 && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        f.log_lines().len(),
        4,
        "the oversized request was logged as refused too"
    );
    assert_eq!(code(&f.client(None, &["status"])), 0);
}

#[test]
fn a_missing_firstboot_is_an_error_not_a_crash() {
    let f = start(Some(Identity::Panel), "exit 0", |c| {
        c.firstboot_bin = "/nonexistent/firstboot".into()
    });
    let o = f.client(None, &["status"]);
    assert_eq!(code(&o), 127);
    assert_eq!(f.log_lines()[0]["outcome"], "error");
}
