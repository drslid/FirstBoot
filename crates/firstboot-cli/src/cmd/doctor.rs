//! `firstboot doctor`: diagnose the machine, report memory per FirstBoot component, and write a redacted bundle for an issue.

use clap::Args;
use firstboot_core::{exit, Tag};
use serde_json::{json, Value};

use super::common::{self, UnitState};
use super::{check, ports, status};
use crate::cx::Cx;
use crate::redact;
use crate::sys::{proc, Cmd};
use crate::util;

#[derive(Args, Debug)]
#[command(
    about = "Diagnose, memory report, a redacted bundle for an issue",
    long_about = "Without options: checks the machine and the tools FirstBoot needs and says what is missing or failing.\n--memory: the memory each FirstBoot component really uses (proportional set size from /proc), against its budget for the profile.\n--bundle: writes a .tar.gz with versions, the status, the ports, the check, recent logs of FirstBoot's services and their\nconfiguration, with secrets removed (keys, tokens, passwords, e-mail addresses, public addresses cut to /24). Read it before you\nattach it to a public issue.",
    after_long_help = "Examples:\n  firstboot doctor\n  firstboot doctor --memory\n  firstboot doctor --bundle\n  firstboot doctor --bundle --out /root/report.tar.gz"
)]
pub struct Opts {
    /// The memory report per component
    #[arg(long)]
    memory: bool,
    /// Write a redacted bundle for a bug report
    #[arg(long)]
    bundle: bool,
    /// Where to write the bundle (default: ./firstboot-bundle-<time>.tar.gz)
    #[arg(long, value_name = "FILE", requires = "bundle")]
    out: Option<String>,
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("doctor", |cx| {
        Ok(if opts.memory {
            memory(cx)
        } else if opts.bundle {
            bundle(cx, opts.out)?
        } else {
            diagnose(cx)
        })
    })
}

fn memory(cx: &mut Cx) -> i32 {
    let profile = common::profile(cx);
    let idx = proc::profile_index(&profile);
    let procs = proc::scan(&cx.path("/proc"));
    if procs.is_empty() {
        cx.warn("cannot read /proc", "run as root to see every process");
        return exit::FAILED;
    }
    let mut over = 0;
    let mut total_kb = 0;
    for c in proc::COMPONENTS {
        let (n, kb) = proc::total(&procs, c);
        total_kb += kb;
        let budget = c.budget_mb[idx];
        if n == 0 {
            cx.emit(
                Tag::Skip,
                c.label,
                Some("not running"),
                json!({"kind":"memory","id":c.id,"processes":0,"pss_kb":0,"budget_mb":budget}),
            );
            continue;
        }
        let mb = kb / 1024;
        let is_over = mb > budget;
        over += usize::from(is_over);
        let engine_note =
            if c.id == "engine" && is_over && procs.iter().any(|p| p.comm.starts_with("dockerd")) {
                " (Docker is the fallback engine; Kiri uses far less)"
            } else {
                ""
            };
        let hint = if is_over {
            format!(" · over its {budget} MiB budget for `{profile}`{engine_note}: see firstboot profile show")
        } else {
            format!(" · budget {budget} MiB")
        };
        cx.emit(
            if is_over { Tag::Warn } else { Tag::Ok },
            c.label,
            Some(&format!("{mb} MiB in {n} process{}{hint}", if n == 1 { "" } else { "es" })),
            json!({"kind":"memory","id":c.id,"processes":n,"pss_kb":kb,"budget_mb":budget,"over":is_over}),
        );
    }
    let avail = cx
        .ctx
        .read("/proc/meminfo")
        .ok()
        .flatten()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("MemAvailable:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        })
        .unwrap_or(0);
    cx.emit(
        Tag::Ok,
        "FirstBoot's components together",
        Some(&format!(
            "{} MiB · {} MiB available on the machine · profile {profile}",
            total_kb / 1024,
            avail / 1024
        )),
        json!({"kind":"memory_total","pss_kb":total_kb,"available_kb":avail,"profile":profile}),
    );
    if over > 0 {
        cx.next("firstboot profile show");
    }
    i32::from(over > 0)
}

const TOOLS: &[(&str, &str)] = &[
    ("ss", "lists open ports (iproute2)"),
    ("nft", "the firewall (nftables)"),
    ("wg", "the VPN (wireguard-tools)"),
    ("cscli", "CrowdSec"),
    ("docker", "the container CLI (Kiri or Docker)"),
    ("restic", "backups"),
    ("nginx", "the proxy"),
    ("blocky", "ad blocking"),
    ("curl", "notifications and downloads"),
    ("tar", "bundles and backups"),
];

fn diagnose(cx: &mut Cx) -> i32 {
    let mut bad = 0;
    let os = firstboot_core::sys::os_release(&cx.ctx.root);
    cx.emit(
        Tag::Ok,
        "Operating system",
        Some(
            os.get("PRETTY_NAME")
                .map(String::as_str)
                .unwrap_or("unknown"),
        ),
        json!({"kind":"doctor","what":"os","id":os.get("ID"),"version":os.get("VERSION_ID")}),
    );
    cx.emit(
        Tag::Ok,
        "FirstBoot",
        Some(env!("CARGO_PKG_VERSION")),
        json!({"kind":"doctor","what":"version","version":env!("CARGO_PKG_VERSION")}),
    );
    if cx.ctx.live() && !firstboot_core::sys::is_root() {
        bad += 1;
        cx.warn(
            "not running as root",
            "some checks cannot see everything: try sudo firstboot doctor",
        );
    }
    if cx.ctx.sandbox {
        cx.line(
            Tag::Skip,
            "sandbox mode",
            Some("host-wide settings are reported, not written"),
        );
    }
    cx.emit(
        if firstboot_core::sys::systemd_is_init() || !cx.ctx.live() {
            Tag::Ok
        } else {
            Tag::Warn
        },
        "systemd",
        Some(if firstboot_core::sys::systemd_is_init() {
            "is PID 1"
        } else {
            "is not PID 1"
        }),
        json!({"kind":"doctor","what":"systemd"}),
    );
    for (tool, what) in TOOLS {
        let have = cx.sys.which(tool) || (*tool == "docker" && cx.sys.which("kiri"));
        // a missing tool is only a problem when the piece that needs it is installed: report, do not fail
        cx.emit(
            if have { Tag::Ok } else { Tag::Skip },
            tool,
            Some(&if have {
                format!("found · {what}")
            } else {
                format!("not installed · {what}")
            }),
            json!({"kind":"doctor","what":"tool","tool":tool,"found":have}),
        );
    }
    match firstboot_core::State::load(&cx.ctx.state_path()) {
        Ok(s) => cx.ok("State file", &format!("{} steps recorded", s.steps.len())),
        Err(e) => {
            bad += 1;
            cx.warn("The state file cannot be read", &format!("{e:#}"));
        }
    }
    if let Some(o) = cx.query(Cmd::new("systemctl").args(["--failed", "--no-legend", "--plain"])) {
        let failed: Vec<String> = o
            .stdout
            .lines()
            .filter_map(|l| l.split_whitespace().next().map(String::from))
            .collect();
        if failed.is_empty() {
            cx.ok("No failed service", "");
        } else {
            bad += 1;
            cx.emit(
                Tag::Warn,
                &format!("{} failed services", failed.len()),
                Some(&failed.join(", ")),
                json!({"kind":"doctor","what":"failed_units","units":failed}),
            );
        }
    }
    if let Some(Some(kb)) = Some(firstboot_core::sys::disk_free_kb("/")) {
        let tag = if kb < 1_000_000 { Tag::Warn } else { Tag::Ok };
        bad += usize::from(tag == Tag::Warn);
        cx.emit(
            tag,
            "Free disk space",
            Some(&util::fmt_bytes(kb * 1024)),
            json!({"kind":"doctor","what":"disk","free_kb":kb}),
        );
    }
    cx.info(
        "More: firstboot doctor --memory   ·   firstboot check   ·   firstboot doctor --bundle",
    );
    i32::from(bad > 0)
}

fn render(records: &[Value]) -> String {
    let mut out = String::new();
    for r in records {
        let tag = r["tag"].as_str().unwrap_or("");
        let msg = r["message"].as_str().unwrap_or("");
        let ev = r["evidence"].as_str().unwrap_or("");
        out.push_str(&format!(
            "[{tag}] {msg}{}\n",
            if ev.is_empty() {
                String::new()
            } else {
                format!("  ({ev})")
            }
        ));
    }
    out
}

/// Files copied into a bundle (after redaction). Never the vault, `.env` files, WireGuard keys, tokens or notification topics.
const BUNDLE_FILES: &[&str] = &[
    "/etc/os-release",
    "/etc/ssh/sshd_config",
    "/etc/blocky/blocky.yml",
    "/etc/firstboot/profile.json",
    "/etc/firstboot/updates.json",
    "/etc/firstboot/domains.json",
    "/etc/firstboot/backup.json",
    "/var/lib/firstboot/state.json",
    "/var/lib/firstboot/update-history.json",
    "/var/lib/firstboot/backup-status.json",
];

const BUNDLE_UNITS: &[&str] = &[
    "firstboot",
    "ssh",
    "nftables",
    "crowdsec",
    "crowdsec-firewall-bouncer",
    "wg-quick@wg0",
    "blocky",
    "nginx",
    "kiri",
    "docker",
];

fn bundle(cx: &mut Cx, out: Option<String>) -> anyhow::Result<i32> {
    let out = out.unwrap_or_else(|| format!("firstboot-bundle-{}.tar.gz", cx.now));
    let out_path = std::path::PathBuf::from(&out);
    let abs = if out_path.is_absolute() {
        out_path
    } else {
        std::env::current_dir()?.join(out_path)
    };
    let stage = std::path::PathBuf::from(format!("{}.staging", abs.display()));
    let name = "firstboot-bundle";
    let root = stage.join(name);
    if cx.ctx.dry_run {
        cx.line(Tag::Skip, &format!("would write {}", abs.display()), None);
        return Ok(exit::DONE);
    }
    std::fs::create_dir_all(&root)?;
    let mut files = 0;
    let mut redactions = 0;
    let mut put = |rel: &str, text: &str| -> anyhow::Result<()> {
        let clean = redact::redact(text);
        if clean.trim_end() != text.trim_end() {
            redactions += 1;
        }
        let p = root.join(rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(p, clean)?;
        files += 1;
        Ok(())
    };

    put("README.txt", "A FirstBoot bundle. Secrets (keys, tokens, passwords, e-mail addresses) were removed and public addresses cut to /24,\nbut read the files before you share them. It holds no vault, no .env file, no WireGuard key and no backup password.\n")?;
    let mut versions = format!("firstboot {}\n", env!("CARGO_PKG_VERSION"));
    for (prog, args) in [
        ("uname", vec!["-a"]),
        ("nft", vec!["--version"]),
        ("wg", vec!["--version"]),
        ("nginx", vec!["-v"]),
        ("restic", vec!["version"]),
        ("blocky", vec!["version"]),
        ("cscli", vec!["version"]),
        ("docker", vec!["--version"]),
    ] {
        if let Some(o) = cx.query(Cmd::new(prog).args(args)) {
            versions.push_str(&format!("{prog}: {}{}\n", o.stdout.trim(), o.stderr.trim()));
        }
    }
    put("versions.txt", &versions)?;
    for rel in BUNDLE_FILES {
        if let Some(t) = cx.ctx.read(rel)? {
            put(&format!("files{rel}"), &t)?;
        }
    }
    for entry in std::fs::read_dir(cx.path("/etc/ssh/sshd_config.d"))
        .into_iter()
        .flatten()
        .flatten()
    {
        if let Ok(t) = std::fs::read_to_string(entry.path()) {
            put(
                &format!(
                    "files/etc/ssh/sshd_config.d/{}",
                    entry.file_name().to_string_lossy()
                ),
                &t,
            )?;
        }
    }
    for entry in std::fs::read_dir(cx.path("/etc/nginx/conf.d/firstboot-apps"))
        .into_iter()
        .flatten()
        .flatten()
    {
        if let Ok(t) = std::fs::read_to_string(entry.path()) {
            put(
                &format!(
                    "files/etc/nginx/conf.d/firstboot-apps/{}",
                    entry.file_name().to_string_lossy()
                ),
                &t,
            )?;
        }
    }
    for app in common::app_names(cx) {
        if let Some(t) = cx.ctx.read(&format!("/srv/apps/{app}/stack.yml"))? {
            put(&format!("files/srv/apps/{app}/stack.yml"), &t)?;
        }
    }
    if let Some(o) = cx.query(Cmd::new("nft").args(["list", "ruleset"])) {
        put("nft-ruleset.txt", &o.stdout)?;
    }
    if let Some(o) = cx.query(Cmd::new("wg").arg("show")) {
        put("wg-show.txt", &o.stdout)?;
    }
    // the same reports a person would read
    let (_, st) = cx.capture(status::run);
    put("status.txt", &render(&st))?;
    let (_, pr) = cx.capture(|cx| ports::run(ports::Opts::all(), cx));
    put("ports.txt", &render(&pr))?;
    let (_, ck) = cx.capture(|cx| check::run(check::Opts::report(), cx));
    put("check.txt", &render(&ck))?;
    for unit in BUNDLE_UNITS {
        if common::unit_state(cx, unit) == UnitState::NotInstalled {
            continue;
        }
        if let Some(o) = cx.query(Cmd::new("journalctl").args([
            "-u",
            unit,
            "-n",
            "200",
            "--no-pager",
            "-o",
            "short-iso",
        ])) {
            if o.ok() && !o.stdout.trim().is_empty() {
                put(&format!("journal/{unit}.txt"), &o.stdout)?;
            }
        }
    }
    let status = cx.mutate(Cmd::new("tar").args([
        "-czf",
        &abs.to_string_lossy(),
        "-C",
        &stage.to_string_lossy(),
        name,
    ]));
    let _ = std::fs::remove_dir_all(&stage);
    match status {
        Some(o) if o.ok() => {}
        Some(o) => return Ok(cx.fail("cannot write the bundle", &o.reason())),
        None => return Ok(cx.fail("tar is not installed", "")),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&abs, std::fs::Permissions::from_mode(0o600));
    }
    cx.emit(Tag::Ok, "Bundle written", Some(&abs.to_string_lossy()), json!({"kind":"bundle","path":abs.to_string_lossy(),"files":files,"files_with_redactions":redactions}));
    cx.info("Secrets were removed, but read it before you attach it to a public issue.");
    Ok(exit::DONE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    #[test]
    fn memory_is_grouped_per_component_against_the_budget() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        for (pid, comm, pss) in [(10, "nginx", 4096), (12, "blocky", 90_000), (13, "bash", 1)] {
            let p = d.path().join("proc").join(pid.to_string());
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(p.join("smaps_rollup"), format!("Pss: {pss} kB\n")).unwrap();
        }
        std::fs::write(
            d.path().join("proc/meminfo"),
            "MemTotal: 2000000 kB\nMemAvailable: 900000 kB\n",
        )
        .unwrap();
        std::fs::create_dir_all(d.path().join("etc/firstboot")).unwrap();
        std::fs::write(
            d.path().join("etc/firstboot/profile.json"),
            r#"{"profile":"lite"}"#,
        )
        .unwrap();
        assert_eq!(
            memory(&mut cx),
            1,
            "blocky is over its lite budget: {:?}",
            tags(&cx)
        );
        let b = cx.records.iter().find(|r| r["id"] == "blocky").unwrap();
        assert_eq!(
            (
                b["pss_kb"].clone(),
                b["budget_mb"].clone(),
                b["over"].clone()
            ),
            (json!(90_000), json!(30), json!(true))
        );
        let n = cx.records.iter().find(|r| r["id"] == "nginx").unwrap();
        assert_eq!(n["over"], false);
        assert!(cx
            .records
            .iter()
            .any(|r| r["id"] == "crowdsec" && r["processes"] == 0));
    }

    /// The fake for everything except `tar`, which really runs.
    struct Hybrid(FakeSys);
    impl crate::sys::Sys for Hybrid {
        fn run(&self, cmd: &Cmd) -> Option<Out> {
            if cmd.prog == "tar" {
                crate::sys::RealSys.run(cmd)
            } else {
                self.0.run(cmd)
            }
        }
        fn stream(&self, cmd: &Cmd, f: &mut dyn FnMut(&str) -> bool) -> Option<i32> {
            self.0.stream(cmd, f)
        }
        fn interactive(&self, cmd: &Cmd) -> Option<i32> {
            self.0.interactive(cmd)
        }
        fn http(
            &self,
            m: &str,
            a: &str,
            p: &str,
            b: Option<&str>,
        ) -> Result<(u16, String), String> {
            self.0.http(m, a, p, b)
        }
        fn resolve(&self, n: &str) -> Vec<std::net::IpAddr> {
            self.0.resolve(n)
        }
        fn which(&self, p: &str) -> bool {
            self.0.which(p)
        }
    }

    #[test]
    fn a_bundle_holds_no_planted_secret() {
        const SECRETS: &[&str] = &[
            "hunter2-supersecret",
            "YNqHbfBQKaGvzefSZ4q6mVa3gZzDi6tsLLWb7e8P3H8=",
            "AKIAIOSFODNN7EXAMPLE",
            "anna.private@example.com",
            "s3cr3tTopicValue",
            "fbmcp_0123456789abcdef0123456789abcdef",
        ];
        let (mut cx, d, _s) = cx_with(FakeSys::new().on("journalctl -u nginx", Out::good("2026-12-05T10:00:00+0000 nginx: token=s3cr3tTopicValue from anna.private@example.com\n")).on("systemctl show", Out::good("loaded\nactive\n")).on("nft list ruleset", Out::good("table inet x {}\n")));
        cx.sys = Box::new(Hybrid(FakeSys::new().on("journalctl -u nginx", Out::good("2026-12-05T10:00:00+0000 nginx: token=s3cr3tTopicValue from anna.private@example.com\n")).on("systemctl show", Out::good("loaded\nactive\n")).on("nft list ruleset", Out::good("table inet x {}\n"))));
        for (rel, text) in [
            ("etc/blocky/blocky.yml", "ports:\n  http: 10.44.0.1:4000\nupstreams:\n  password: hunter2-supersecret\n"),
            ("var/lib/firstboot/state.json", "{\"steps\":{},\"owner\":\"anna.private@example.com\",\"AWS_KEY\":\"AKIAIOSFODNN7EXAMPLE\"}"),
            ("etc/wireguard/wg0.conf", "[Interface]\nPrivateKey = YNqHbfBQKaGvzefSZ4q6mVa3gZzDi6tsLLWb7e8P3H8=\n"),
            ("etc/firstboot/alerts.json", "{\"ntfy\":{\"topic\":\"s3cr3tTopicValue\"}}"),
            ("etc/firstboot/mcp/clients.json", "fbmcp_0123456789abcdef0123456789abcdef"),
            ("var/lib/firstboot/vault/backup.pass", "hunter2-supersecret"),
            ("srv/apps/blog/stack.yml", "services:\n  web:\n    image: x:1\n    environment:\n      DB_PASSWORD: hunter2-supersecret\n"),
            ("srv/apps/blog/.env", "API_KEY=hunter2-supersecret\n"),
        ] {
            let f = d.path().join(rel);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, text).unwrap();
        }
        let out = d.path().join("bundle.tar.gz");
        assert_eq!(
            bundle(&mut cx, Some(out.to_string_lossy().into_owned())).unwrap(),
            0,
            "{:?}",
            tags(&cx)
        );
        assert!(
            !d.path().join("bundle.tar.gz.staging").exists(),
            "the staging folder is removed"
        );
        let x = d.path().join("extracted");
        std::fs::create_dir_all(&x).unwrap();
        assert!(std::process::Command::new("tar")
            .args(["-xzf"])
            .arg(&out)
            .arg("-C")
            .arg(&x)
            .status()
            .unwrap()
            .success());
        let mut text = String::new();
        let mut names = Vec::new();
        let mut stack = vec![x.clone()];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                if e.path().is_dir() {
                    stack.push(e.path());
                } else {
                    names.push(e.path().to_string_lossy().into_owned());
                    text.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
                }
            }
        }
        for secret in SECRETS {
            assert!(!text.contains(secret), "the bundle leaks {secret}");
        }
        assert!(
            !names.iter().any(|n| n.contains("vault")
                || n.ends_with(".env")
                || n.contains("wg0.conf")
                || n.contains("alerts.json")
                || n.contains("clients.json")),
            "{names:?}"
        );
        assert!(
            text.contains("[redacted]") && text.contains("10.44.0.1:4000"),
            "it is still useful"
        );
        assert!(
            names.iter().any(|n| n.ends_with("journal/nginx.txt"))
                && names.iter().any(|n| n.ends_with("status.txt"))
        );
    }

    #[test]
    fn diagnose_names_the_missing_tools() {
        let (mut cx, _d, _s) = cx_with(FakeSys::new().missing("cscli").missing("blocky"));
        let _ = diagnose(&mut cx);
        assert!(cx
            .records
            .iter()
            .any(|r| r["tool"] == "cscli" && r["found"] == false));
        assert!(cx
            .records
            .iter()
            .any(|r| r["tool"] == "nft" && r["found"] == true));
    }
}
