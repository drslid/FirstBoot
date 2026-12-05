//! `firstboot backup`: encrypted, deduplicated backups with restic, to SFTP, S3 (Cloudflare R2) or a local folder.
//!
//! One repository password for all targets lives in `/var/lib/firstboot/vault/backup.pass` (0600), generated at the first
//! target and shown once. S3 keys are in `/var/lib/firstboot/vault/backup-<target>.env` (0600). Neither is ever printed,
//! logged or passed on a command line.

use std::collections::BTreeMap;

use anyhow::Result;
use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::common;
use crate::cx::Cx;
use crate::sys::{restic, Cmd};
use crate::util;

const CONFIG: &str = "/etc/firstboot/backup.json";
const STATUS: &str = "/var/lib/firstboot/backup-status.json";
const PASS: &str = "/var/lib/firstboot/vault/backup.pass";
const SFTP_KEY: &str = "/var/lib/firstboot/vault/backup_ed25519";
const KNOWN_HOSTS: &str = "/var/lib/firstboot/vault/backup_known_hosts";
const SCRATCH: &str = "/var/lib/firstboot/restore-test";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Target {
    pub name: String,
    /// `sftp`, `s3` or `local`
    pub kind: String,
    /// The restic repository: `sftp:user@host:/path`, `s3:https://host/bucket`, or a folder.
    pub repo: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub targets: Vec<Target>,
    /// Extra folders to back up besides the defaults.
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TargetStatus {
    #[serde(default)]
    pub last_attempt: u64,
    #[serde(default)]
    pub last_success: u64,
    #[serde(default)]
    pub last_snapshot: String,
    #[serde(default)]
    pub last_test: u64,
    #[serde(default)]
    pub last_error: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Status {
    #[serde(default)]
    pub targets: BTreeMap<String, TargetStatus>,
}

impl Status {
    pub fn last_success(&self) -> Option<u64> {
        self.targets
            .values()
            .map(|t| t.last_success)
            .filter(|t| *t > 0)
            .max()
    }

    pub fn last_test(&self) -> Option<u64> {
        self.targets
            .values()
            .map(|t| t.last_test)
            .filter(|t| *t > 0)
            .max()
    }
}

pub fn load_status(cx: &Cx) -> Status {
    cx.read_json(STATUS).unwrap_or_default()
}

#[derive(Args, Debug)]
#[command(
    about = "Back up now, list, test a restore",
    long_about = "Encrypted, deduplicated backups with restic to any number of targets (SFTP, S3-compatible storage such as Cloudflare R2,\nor a local folder). What is saved: FirstBoot's state, the VPN keys and devices, the apps and their data under /srv/apps,\nthe nginx files for the apps. The encryption password is generated once and shown once: keep a copy away from this server.",
    after_long_help = "Examples:\n  firstboot backup targets add offsite sftp:backup@storage.example.com:/srv/firstboot\n  firstboot backup targets add r2 s3:https://ACCOUNT.r2.cloudflarestorage.com/my-bucket --access-key-id KEYID\n  firstboot backup now\n  firstboot backup list\n  firstboot backup test\n  firstboot backup restore --include /etc/firstboot --to /root/restore"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd2,
}

#[derive(Subcommand, Debug)]
enum Cmd2 {
    /// Run a backup now
    Now {
        /// Only this target
        #[arg(long)]
        target: Option<String>,
    },
    /// List the snapshots
    List {
        #[arg(long)]
        target: Option<String>,
    },
    /// Restore the latest snapshot into a scratch folder and check it
    Test {
        #[arg(long)]
        target: Option<String>,
    },
    /// Restore files from a snapshot (into a folder; --in-place puts them back where they were)
    Restore {
        /// A snapshot id from `backup list` (the latest by default)
        snapshot: Option<String>,
        #[arg(long)]
        target: Option<String>,
        /// Restore only this path (repeatable)
        #[arg(long, value_name = "PATH")]
        include: Vec<String>,
        /// Where to restore (default: /var/lib/firstboot/restored/<snapshot>)
        #[arg(long, value_name = "DIR")]
        to: Option<String>,
        /// Overwrite the live files
        #[arg(long)]
        in_place: bool,
    },
    /// Where backups go: list, add, remove
    Targets {
        #[command(subcommand)]
        action: Option<TargetsCmd>,
    },
}

#[derive(Subcommand, Debug)]
enum TargetsCmd {
    /// List the targets and how each did last time
    List,
    /// Add a target and create its repository
    #[command(
        after_long_help = "Examples:\n  firstboot backup targets add offsite sftp:backup@storage.example.com:/srv/firstboot\n  firstboot backup targets add r2 s3:https://ACCOUNT.r2.cloudflarestorage.com/my-bucket --access-key-id KEYID\n  firstboot backup targets add usb /mnt/usb/backups"
    )]
    Add {
        /// A short name
        name: String,
        /// sftp:user@host:/path, s3:https://host/bucket, or a folder on this machine
        repo: String,
        /// S3 access key id
        #[arg(long)]
        access_key_id: Option<String>,
        /// Read the S3 secret key from standard input instead of asking
        #[arg(long)]
        secret_stdin: bool,
        /// With --json, include the generated repository password (shown once; for the panel only)
        #[arg(long)]
        reveal: bool,
    },
    /// Forget a target (its repository is not touched)
    Remove { name: String },
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("backup", |cx| {
        let cfg: Config = cx.read_json(CONFIG)?;
        Ok(match opts.cmd {
            Cmd2::Now { target } => now(cx, &cfg, target.as_deref())?,
            Cmd2::List { target } => list(cx, &cfg, target.as_deref())?,
            Cmd2::Test { target } => test(cx, &cfg, target.as_deref())?,
            Cmd2::Restore {
                snapshot,
                target,
                include,
                to,
                in_place,
            } => restore(
                cx,
                &cfg,
                snapshot.as_deref(),
                target.as_deref(),
                &include,
                to.as_deref(),
                in_place,
            )?,
            Cmd2::Targets { action } => match action {
                None | Some(TargetsCmd::List) => targets(cx, &cfg),
                Some(TargetsCmd::Add {
                    name,
                    repo,
                    access_key_id,
                    secret_stdin,
                    reveal,
                }) => add_target(cx, cfg, &name, &repo, access_key_id, secret_stdin, reveal)?,
                Some(TargetsCmd::Remove { name }) => remove_target(cx, cfg, &name)?,
            },
        })
    })
}

pub fn kind_of(repo: &str) -> &'static str {
    if repo.starts_with("sftp:") {
        "sftp"
    } else if repo.starts_with("s3:") {
        "s3"
    } else {
        "local"
    }
}

/// `sftp:user@host:/path` or `sftp://user@host:2222//path` gives `(user@host, port)`.
pub fn sftp_host(repo: &str) -> Option<(String, Option<u16>)> {
    let rest = repo.strip_prefix("sftp:")?;
    if let Some(url) = rest.strip_prefix("//") {
        let authority = url.split('/').next()?;
        return Some(match authority.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
                (h.to_string(), p.parse().ok())
            }
            _ => (authority.to_string(), None),
        });
    }
    let (host, _) = rest.split_once(':')?;
    Some((host.to_string(), None))
}

fn plain_host(user_host: &str) -> &str {
    user_host
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(user_host)
        .trim_matches(['[', ']'])
}

fn restic_missing(cx: &mut Cx) -> Option<i32> {
    if cx.sys.which("restic") {
        None
    } else {
        cx.warn(
            "restic is not installed",
            "install it with: apt install restic",
        );
        Some(exit::FAILED)
    }
}

fn pick<'a>(
    cx: &mut Cx,
    cfg: &'a Config,
    only: Option<&str>,
) -> std::result::Result<Vec<&'a Target>, i32> {
    if cfg.targets.is_empty() {
        cx.emit(
            Tag::Warn,
            "there is no backup target yet",
            Some("add one first"),
            json!({"kind":"backup"}),
        );
        cx.next("firstboot backup targets add <name> sftp:user@host:/path");
        return Err(exit::WAITING);
    }
    match only {
        None => Ok(cfg.targets.iter().collect()),
        Some(n) => match cfg.targets.iter().find(|t| t.name == n) {
            Some(t) => Ok(vec![t]),
            None => {
                let names: Vec<&str> = cfg.targets.iter().map(|t| t.name.as_str()).collect();
                Err(cx.fail(
                    &format!("no target named {n}"),
                    &format!("targets: {}", names.join(", ")),
                ))
            }
        },
    }
}

fn s3_env(cx: &Cx, t: &Target) -> Vec<(String, String)> {
    if t.kind != "s3" {
        return vec![];
    }
    let text = cx
        .ctx
        .read(&format!("/var/lib/firstboot/vault/backup-{}.env", t.name))
        .ok()
        .flatten()
        .unwrap_or_default();
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// A restic command for a target: repository, password file, SFTP key and pinned host key.
fn restic_cmd(cx: &Cx, t: &Target) -> Cmd {
    let repo = if t.kind == "local" {
        cx.path(&t.repo).to_string_lossy().into_owned()
    } else {
        t.repo.clone()
    };
    let mut c = Cmd::new("restic")
        .args([
            "-r",
            &repo,
            "--password-file",
            &cx.path(PASS).to_string_lossy(),
        ])
        .envs(&s3_env(cx, t));
    if t.kind == "sftp" {
        let opt = format!(
            "sftp.args=-i {} -o UserKnownHostsFile={} -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes",
            cx.path(SFTP_KEY).display(),
            cx.path(KNOWN_HOSTS).display()
        );
        c = c.args(["-o", &opt]);
    }
    c
}

/// Runs restic politely: low CPU priority when `nice` exists.
fn polite(cx: &Cx, c: Cmd) -> Cmd {
    if !cx.sys.which("nice") {
        return c;
    }
    let mut n = Cmd::new("nice")
        .args(["-n", "10"])
        .arg(&c.prog)
        .args(&c.args);
    n.env = c.env;
    n.stdin = c.stdin;
    n
}

fn record_status(cx: &mut Cx, name: &str, f: impl FnOnce(&mut TargetStatus)) -> Result<()> {
    let mut st = load_status(cx);
    f(st.targets.entry(name.to_string()).or_default());
    cx.write_json(STATUS, &st, 0o644)?;
    Ok(())
}

fn backup_paths(cx: &Cx, cfg: &Config) -> Vec<String> {
    let mut want: Vec<String> = [
        "/etc/firstboot",
        "/var/lib/firstboot",
        "/etc/wireguard",
        "/etc/nginx/conf.d/firstboot-apps",
        "/etc/blocky",
        "/srv/apps",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    want.extend(cfg.paths.iter().cloned());
    want.into_iter().filter(|p| cx.path(p).exists()).collect()
}

fn pre_hooks(cx: &mut Cx) -> bool {
    let mut all_ok = true;
    let Some(rt) = crate::sys::docker::detect(cx) else {
        return true;
    };
    for app in common::app_names(cx) {
        let Ok(Some(doc)) = common::load_stack(cx, &app) else {
            continue;
        };
        let x = crate::stack::x_of(&doc);
        let Some(pre) = x
            .backup
            .as_ref()
            .map(|b| b.pre.clone())
            .filter(|p| !p.trim().is_empty())
        else {
            continue;
        };
        let svc = x
            .public
            .as_ref()
            .map(|p| p.service.clone())
            .or_else(|| {
                doc["services"]
                    .as_object()
                    .and_then(|s| s.keys().next().cloned())
            })
            .unwrap_or_default();
        let dir = cx.path(&common::app_dir(&app));
        let cmd = rt.compose(&app, &dir, &["exec", "-T", &svc, "sh", "-c", &pre]);
        match cx.mutate(cmd) {
            Some(o) if o.ok() => cx.ok(&format!("{app}: pre-backup step"), "done"),
            Some(o) => {
                cx.warn(&format!("{app}: the pre-backup step failed"), &o.reason());
                all_ok = false;
            }
            None => {}
        }
    }
    all_ok
}

fn now(cx: &mut Cx, cfg: &Config, only: Option<&str>) -> Result<i32> {
    if let Some(c) = restic_missing(cx) {
        return Ok(c);
    }
    let targets = match pick(cx, cfg, only) {
        Ok(t) => t,
        Err(c) => return Ok(c),
    };
    let mut worst = exit::DONE;
    let hooks_ok = pre_hooks(cx);
    if !hooks_ok {
        worst = exit::FAILED;
    }
    let paths = backup_paths(cx, cfg);
    if paths.is_empty() {
        return Ok(cx.fail(
            "there is nothing to back up",
            "no FirstBoot or app folder exists",
        ));
    }
    for t in targets {
        cx.emit(
            Tag::Run,
            &format!("Backing up to {}", t.name),
            Some(&t.kind),
            json!({"kind":"backup","target":t.name}),
        );
        let mut c = restic_cmd(cx, t)
            .args(["backup", "--json", "--tag", "firstboot", "--exclude"])
            .arg(&cx.path(PASS).to_string_lossy());
        for p in &paths {
            c = c.arg(&cx.path(p).to_string_lossy());
        }
        let now = cx.now;
        let out = cx.mutate(polite(cx, c));
        match out {
            None => return Ok(restic_missing(cx).unwrap_or(1)),
            Some(o)
                if o.ok() || o.status == 3 && restic::parse_backup_summary(&o.stdout).is_some() =>
            {
                let sum = restic::parse_backup_summary(&o.stdout);
                let partial = o.status == 3;
                let (snap, files, bytes) = sum
                    .map(|s| (s.snapshot_id, s.files, s.bytes))
                    .unwrap_or_default();
                let check = cx.mutate(restic_cmd(cx, t).arg("check"));
                let check_ok = check.as_ref().is_none_or(|o| o.ok());
                record_status(cx, &t.name, |s| {
                    s.last_attempt = now;
                    if !partial && check_ok {
                        s.last_success = now;
                        s.last_error.clear();
                    } else {
                        s.last_error = if partial {
                            "some files could not be read".into()
                        } else {
                            "the repository check failed".into()
                        };
                    }
                    s.last_snapshot = snap.clone();
                })?;
                let tag = if partial || !check_ok {
                    Tag::Warn
                } else {
                    Tag::Ok
                };
                if tag == Tag::Warn {
                    worst = exit::FAILED;
                }
                cx.emit(
                    tag,
                    &format!("Backup to {}", t.name),
                    Some(&format!("snapshot {snap} · {files} files · {} · check {}", util::fmt_bytes(bytes), if check_ok { "ok" } else { "FAILED" })),
                    json!({"kind":"backup","target":t.name,"snapshot":snap,"files":files,"bytes":bytes,"partial":partial,"check_ok":check_ok}),
                );
            }
            Some(o) => {
                let reason = o.reason();
                record_status(cx, &t.name, |s| {
                    s.last_attempt = now;
                    s.last_error = reason.clone();
                })?;
                cx.emit(
                    Tag::Fail,
                    &format!("Backup to {} failed", t.name),
                    Some(&reason),
                    json!({"kind":"backup","target":t.name,"ok":false}),
                );
                worst = exit::FAILED;
            }
        }
    }
    if worst == 0 {
        cx.next("firstboot backup test");
    }
    Ok(worst)
}

fn list(cx: &mut Cx, cfg: &Config, only: Option<&str>) -> Result<i32> {
    if let Some(c) = restic_missing(cx) {
        return Ok(c);
    }
    let targets = match pick(cx, cfg, only) {
        Ok(t) => t,
        Err(c) => return Ok(c),
    };
    let mut worst = 0;
    for t in targets {
        let Some(o) = cx.query(restic_cmd(cx, t).args(["snapshots", "--json"])) else {
            return Ok(restic_missing(cx).unwrap_or(1));
        };
        if !o.ok() {
            cx.emit(
                Tag::Fail,
                &format!("Cannot read {}", t.name),
                Some(&o.reason()),
                json!({"kind":"backup","target":t.name}),
            );
            worst = 1;
            continue;
        }
        let snaps = restic::parse_snapshots(&o.stdout);
        if snaps.is_empty() {
            cx.emit(
                Tag::Skip,
                &format!("{}: no snapshot yet", t.name),
                None,
                json!({"kind":"backup","target":t.name}),
            );
        }
        for s in snaps {
            cx.emit(
                Tag::Ok,
                &format!("{} {}", t.name, s.id),
                Some(&format!("{} · {}", s.time.get(..16).unwrap_or(&s.time).replace('T', " "), s.paths.join(" "))),
                json!({"kind":"snapshot","target":t.name,"id":s.id,"time":s.time,"host":s.host,"paths":s.paths,"tags":s.tags}),
            );
        }
    }
    Ok(worst)
}

fn test(cx: &mut Cx, cfg: &Config, only: Option<&str>) -> Result<i32> {
    if let Some(c) = restic_missing(cx) {
        return Ok(c);
    }
    let targets = match pick(cx, cfg, only) {
        Ok(t) => t,
        Err(c) => return Ok(c),
    };
    let scratch = cx.path(SCRATCH);
    let mut worst = 0;
    for t in targets {
        let _ = std::fs::remove_dir_all(&scratch);
        let known = "/var/lib/firstboot/state.json";
        let c = restic_cmd(cx, t)
            .args(["restore", "latest", "--tag", "firstboot", "--target"])
            .arg(&scratch.to_string_lossy())
            .args(["--include", &cx.path(known).to_string_lossy()]);
        let now = cx.now;
        let Some(o) = cx.mutate(c) else {
            return Ok(restic_missing(cx).unwrap_or(1));
        };
        let restored = scratch.join(cx.path(known).strip_prefix("/").unwrap_or(&cx.path(known)));
        let found = restored.is_file()
            && std::fs::metadata(&restored)
                .map(|m| m.len() > 0)
                .unwrap_or(false);
        let check = cx.mutate(restic_cmd(cx, t).arg("check"));
        let check_ok = check.as_ref().is_none_or(|o| o.ok());
        if !cx.ctx.dry_run {
            let _ = std::fs::remove_dir_all(&scratch);
        }
        let ok = o.ok() && found && check_ok;
        let err = if !o.ok() {
            o.reason()
        } else if !found {
            "the known file was not in the restored data".to_string()
        } else if !check_ok {
            "the repository check failed".into()
        } else {
            String::new()
        };
        if ok {
            record_status(cx, &t.name, |s| s.last_test = now)?;
        }
        if !ok {
            worst = 1;
        }
        cx.emit(
            if ok { Tag::Ok } else { Tag::Fail },
            &format!("Restore test of {}", t.name),
            Some(if ok {
                "restored, the known file is there, the repository is consistent"
            } else {
                &err
            }),
            json!({"kind":"backup_test","target":t.name,"ok":ok}),
        );
    }
    Ok(worst)
}

fn restore(
    cx: &mut Cx,
    cfg: &Config,
    snapshot: Option<&str>,
    only: Option<&str>,
    include: &[String],
    to: Option<&str>,
    in_place: bool,
) -> Result<i32> {
    if let Some(c) = restic_missing(cx) {
        return Ok(c);
    }
    let targets = match pick(cx, cfg, only) {
        Ok(t) => t,
        Err(c) => return Ok(c),
    };
    let t = targets[0];
    let snap = snapshot.unwrap_or("latest");
    if !snap.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Ok(cx.fail("that is not a snapshot id", "see: firstboot backup list"));
    }
    let dest = if in_place {
        crate::confirm_r!(
            cx,
            "Overwrite the live files with the snapshot? This cannot be undone."
        );
        "/".to_string()
    } else {
        to.map(String::from)
            .unwrap_or_else(|| format!("/var/lib/firstboot/restored/{snap}"))
    };
    let mut c = restic_cmd(cx, t)
        .args(["restore", snap, "--target"])
        .arg(&cx.path(&dest).to_string_lossy());
    for i in include {
        c = c.args(["--include", &cx.path(i).to_string_lossy()]);
    }
    let Some(o) = cx.mutate(c) else {
        return Ok(restic_missing(cx).unwrap_or(1));
    };
    if !o.ok() {
        return Ok(cx.fail(&format!("cannot restore from {}", t.name), &o.reason()));
    }
    cx.emit(
        Tag::Ok,
        &format!("Restored {snap} from {}", t.name),
        Some(&dest),
        json!({"kind":"restore","target":t.name,"snapshot":snap,"to":dest}),
    );
    if !in_place {
        cx.info(&format!(
            "The files are in {dest}. Nothing live was changed."
        ));
    }
    Ok(exit::DONE)
}

fn targets(cx: &mut Cx, cfg: &Config) -> i32 {
    if cfg.targets.is_empty() {
        cx.info("No backup target yet.");
        cx.next("firstboot backup targets add <name> sftp:user@host:/path");
        return exit::WAITING;
    }
    let st = load_status(cx);
    let now = cx.now;
    let mut attention = false;
    for t in &cfg.targets {
        let s = st.targets.get(&t.name).cloned().unwrap_or_default();
        let ev = format!(
            "{} · last backup {} · last restore test {}{}",
            t.kind,
            if s.last_success > 0 {
                util::ago(now, s.last_success)
            } else {
                "never".into()
            },
            if s.last_test > 0 {
                util::ago(now, s.last_test)
            } else {
                "never".into()
            },
            if s.last_error.is_empty() {
                String::new()
            } else {
                format!(" · error: {}", s.last_error)
            }
        );
        let stale = s.last_success == 0
            || now.saturating_sub(s.last_success) > 2 * 86_400
            || !s.last_error.is_empty();
        attention |= stale;
        cx.emit(
            if stale { Tag::Warn } else { Tag::Ok },
            &t.name,
            Some(&ev),
            json!({"kind":"target","name":t.name,"type":t.kind,"last_success":(s.last_success>0).then(|| util::rfc3339(s.last_success)),
                   "last_test":(s.last_test>0).then(|| util::rfc3339(s.last_test)),"last_error":s.last_error}),
        );
    }
    i32::from(attention)
}

fn add_target(
    cx: &mut Cx,
    mut cfg: Config,
    name: &str,
    repo: &str,
    key_id: Option<String>,
    secret_stdin: bool,
    reveal: bool,
) -> Result<i32> {
    if !util::valid_slug(name) {
        return Ok(cx.fail("a target name is lowercase letters, digits and dashes", ""));
    }
    if cfg.targets.iter().any(|t| t.name == name) {
        return Ok(cx.fail(
            &format!("{name} already exists"),
            "remove it first: firstboot backup targets remove",
        ));
    }
    let kind = kind_of(repo);
    if kind == "local" && !repo.starts_with('/') {
        return Ok(cx.fail(
            "a local target is an absolute folder",
            "for example /srv/backups",
        ));
    }
    if let Some(c) = restic_missing(cx) {
        return Ok(c);
    }
    let target = Target {
        name: name.into(),
        kind: kind.into(),
        repo: repo.into(),
    };

    if cx.ctx.read(PASS)?.is_none() {
        let pw = util::random_secret(32)?;
        cx.write(PASS, &format!("{pw}\n"), 0o600)?;
        // shown right away: a later step may stop (an SFTP key still to install) and the password must not be lost
        if cx.json() {
            if reveal {
                cx.emit(
                    Tag::Ok,
                    "repository password",
                    Some("shown once"),
                    json!({"kind":"secret","password":pw}),
                );
            }
        } else {
            cx.emit(
                Tag::Warn,
                "Backup password (shown once: write it down away from this server)",
                Some(&pw),
                json!({"kind":"secret_hidden"}),
            );
        }
    }
    match kind {
        "s3" => {
            let Some(key_id) = key_id else {
                return Ok(cx.fail(
                    "an S3 target needs --access-key-id",
                    "the secret key is asked without echo",
                ));
            };
            let secret = if secret_stdin || !cx.inputs.is_empty() {
                cx.read_secret("")
            } else {
                cx.read_secret("S3 secret key")
            };
            let Some(secret) = secret.filter(|s| !s.is_empty()) else {
                return Ok(cx.fail(
                    "no secret key was given",
                    "type it when asked, or use --secret-stdin",
                ));
            };
            cx.write(&format!("/var/lib/firstboot/vault/backup-{name}.env"), &format!("AWS_ACCESS_KEY_ID={key_id}\nAWS_SECRET_ACCESS_KEY={secret}\nAWS_DEFAULT_REGION=auto\n"), 0o600)?;
        }
        "sftp" => {
            if cx.ctx.read(SFTP_KEY)?.is_none() && !cx.ctx.dry_run {
                let key = cx.path(SFTP_KEY);
                if let Some(d) = key.parent() {
                    std::fs::create_dir_all(d)?;
                }
                let o = cx.mutate(
                    Cmd::new("ssh-keygen")
                        .args([
                            "-q",
                            "-t",
                            "ed25519",
                            "-N",
                            "",
                            "-C",
                            "firstboot-backup",
                            "-f",
                        ])
                        .arg(&key.to_string_lossy()),
                );
                if !o.as_ref().is_some_and(|o| o.ok()) {
                    return Ok(cx.fail(
                        "cannot create the backup key",
                        &o.map(|o| o.reason())
                            .unwrap_or_else(|| "ssh-keygen is not installed".into()),
                    ));
                }
            }
            let Some((user_host, port)) = sftp_host(repo) else {
                return Ok(cx.fail("the SFTP address is sftp:user@host:/path", ""));
            };
            let host = plain_host(&user_host).to_string();
            let mut scan = Cmd::new("ssh-keyscan").args(["-T", "10", "-t", "ed25519,rsa,ecdsa"]);
            if let Some(p) = port {
                scan = scan.args(["-p", &p.to_string()]);
            }
            match cx.query(scan.arg(&host)) {
                Some(o) if o.ok() && !o.stdout.trim().is_empty() => {
                    cx.write(KNOWN_HOSTS, &o.stdout, 0o600)?;
                    cx.ok("Host key pinned", &host);
                }
                _ => {
                    return Ok(cx.fail(
                        &format!("cannot reach {host} to pin its host key"),
                        "check the address and that SSH answers",
                    ))
                }
            }
            if let Ok(Some(pubkey)) = cx.ctx.read(&format!("{SFTP_KEY}.pub")) {
                cx.emit(Tag::Run, "Add this public key to the SFTP account's authorized_keys (restricted to the backup folder)", Some(pubkey.trim()), json!({"kind":"public_key","public_key":pubkey.trim()}));
            }
        }
        _ => {
            if !cx.ctx.dry_run {
                std::fs::create_dir_all(cx.path(repo))?;
            }
        }
    }
    let init = cx.mutate(restic_cmd(cx, &target).arg("init"));
    match init {
        Some(o) if o.ok() => cx.ok(
            &format!("Repository created on {name}"),
            "encrypted with the FirstBoot backup password",
        ),
        Some(o)
            if o.stderr.contains("already") || o.stderr.contains("config file already exists") =>
        {
            cx.ok(
                &format!("Repository on {name} already exists"),
                "it will be used as it is",
            )
        }
        Some(o) if kind == "sftp" => {
            // the usual reason: the key is not installed on the SFTP account yet; running the same command again picks up where this stopped
            cx.emit(
                Tag::Warn,
                &format!("Cannot reach the repository on {name} yet"),
                Some(&o.reason()),
                json!({"kind":"backup","target":name,"ready":false}),
            );
            cx.info("If the public key above is not installed on that account, add it, then run the same command again.");
            return Ok(exit::WAITING);
        }
        Some(o) => {
            return Ok(cx.fail(
                &format!("cannot create the repository on {name}"),
                &o.reason(),
            ))
        }
        None => return Ok(restic_missing(cx).unwrap_or(1)),
    }
    cfg.targets.push(target);
    cx.write_json(CONFIG, &cfg, 0o644)?;
    cx.next("firstboot backup now");
    Ok(exit::DONE)
}

fn remove_target(cx: &mut Cx, mut cfg: Config, name: &str) -> Result<i32> {
    if !cfg.targets.iter().any(|t| t.name == name) {
        return Ok(cx.fail(&format!("no target named {name}"), ""));
    }
    crate::confirm_r!(cx, &format!("Forget the target {name}? Its backups stay where they are but FirstBoot stops using them."));
    cfg.targets.retain(|t| t.name != name);
    cx.write_json(CONFIG, &cfg, 0o644)?;
    cx.ok(
        &format!("{name} was removed"),
        "the repository itself was not touched",
    );
    Ok(exit::DONE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    fn setup(d: &tempfile::TempDir) {
        for (p, c) in [
            (
                "etc/firstboot/backup.json",
                r#"{"targets":[{"name":"main","kind":"local","repo":"/srv/bk"}]}"#,
            ),
            ("var/lib/firstboot/state.json", "{}"),
            ("var/lib/firstboot/vault/backup.pass", "pw\n"),
        ] {
            let f = d.path().join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, c).unwrap();
        }
    }

    #[test]
    fn repositories_and_hosts() {
        assert_eq!(kind_of("sftp:u@h:/p"), "sftp");
        assert_eq!(kind_of("s3:https://x/y"), "s3");
        assert_eq!(kind_of("/srv/bk"), "local");
        assert_eq!(
            sftp_host("sftp:backup@storage.example.com:/srv/fb"),
            Some(("backup@storage.example.com".into(), None))
        );
        assert_eq!(
            sftp_host("sftp://backup@h.example:2222//srv/fb"),
            Some(("backup@h.example".into(), Some(2222)))
        );
        assert_eq!(plain_host("backup@h.example"), "h.example");
    }

    #[test]
    fn now_runs_restic_and_records_the_result() {
        let summary = "{\"message_type\":\"summary\",\"snapshot_id\":\"abcdef0123\",\"total_files_processed\":7,\"total_bytes_processed\":2048}\n";
        let sys = FakeSys::new()
            .on("nice -n 10 restic", Out::good(summary))
            .on("restic", Out::good(""))
            .missing("docker")
            .missing("kiri");
        let (mut cx, d, s) = cx_with(sys);
        setup(&d);
        let code = run(
            Opts {
                cmd: Cmd2::Now { target: None },
            },
            &mut cx,
        );
        assert_eq!(code, 0, "{:?}", tags(&cx));
        let st = load_status(&cx);
        assert_eq!(st.targets["main"].last_snapshot, "abcdef01");
        assert!(st.targets["main"].last_success > 0);
        let calls = s.calls().join("\n");
        assert!(calls.contains("backup --json --tag firstboot"), "{calls}");
        assert!(
            calls.contains("--password-file"),
            "the password is read from a file, not passed: {calls}"
        );
        assert!(!calls.contains("pw"), "{calls}");
    }

    #[test]
    fn a_failed_backup_exits_1_and_says_why() {
        let sys = FakeSys::new()
            .on(
                "nice -n 10 restic",
                Out::with(1, "", "Fatal: unable to open repository"),
            )
            .on("restic", Out::good(""))
            .missing("docker")
            .missing("kiri");
        let (mut cx, d, _s) = cx_with(sys);
        setup(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Now { target: None }
                },
                &mut cx
            ),
            1
        );
        assert!(has(&cx, "fail", "failed"));
        assert!(load_status(&cx).targets["main"]
            .last_error
            .contains("unable to open"));
    }

    #[test]
    fn missing_restic_and_missing_targets_are_plain() {
        let (mut cx, d, _s) = cx_with(FakeSys::new().missing("restic"));
        setup(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Now { target: None }
                },
                &mut cx
            ),
            1
        );
        assert!(has(&cx, "warn", "restic is not installed"));
        let (mut cx2, _d2, _s2) = cx_with(FakeSys::new());
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Now { target: None }
                },
                &mut cx2
            ),
            3
        );
    }

    #[test]
    fn list_shows_snapshots() {
        let sys = FakeSys::new().on("restic", Out::good(r#"[{"id":"abcdef0123456789","short_id":"abcdef01","time":"2026-12-05T01:00:00Z","hostname":"srv","paths":["/etc/firstboot"],"tags":["firstboot"]}]"#));
        let (mut cx, d, _s) = cx_with(sys);
        setup(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::List { target: None }
                },
                &mut cx
            ),
            0
        );
        assert!(cx
            .records
            .iter()
            .any(|r| r["kind"] == "snapshot" && r["id"] == "abcdef01"));
    }

    #[test]
    fn restore_goes_to_a_folder_not_over_live_files() {
        let (mut cx, d, s) = cx_with(FakeSys::new());
        setup(&d);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Restore {
                        snapshot: Some("abcdef01".into()),
                        target: None,
                        include: vec![],
                        to: None,
                        in_place: false
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(s.called("restic -r"));
        assert!(s
            .calls()
            .iter()
            .any(|c| c.contains("restore abcdef01 --target") && c.contains("restored/abcdef01")));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Restore {
                        snapshot: Some("x; rm -rf /".into()),
                        target: None,
                        include: vec![],
                        to: None,
                        in_place: false
                    }
                },
                &mut cx
            ),
            1
        );
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd2::Restore {
                        snapshot: None,
                        target: None,
                        include: vec![],
                        to: None,
                        in_place: true
                    }
                },
                &mut cx
            ),
            3,
            "in-place needs --yes"
        );
    }

    #[test]
    fn a_new_target_generates_a_password_once_and_hides_it_in_json() {
        let sys = FakeSys::new();
        let (mut cx, d, _s) = cx_with(sys);
        cx.yes = true;
        let code = run(
            Opts {
                cmd: Cmd2::Targets {
                    action: Some(TargetsCmd::Add {
                        name: "local".into(),
                        repo: "/srv/bk".into(),
                        access_key_id: None,
                        secret_stdin: false,
                        reveal: false,
                    }),
                },
            },
            &mut cx,
        );
        assert_eq!(code, 0, "{:?}", tags(&cx));
        let pw =
            std::fs::read_to_string(d.path().join("var/lib/firstboot/vault/backup.pass")).unwrap();
        assert_eq!(pw.trim().len(), 32);
        assert!(!cx.records.iter().any(|r| r.to_string().contains(pw.trim())));
        let cfg: Config = serde_json::from_str(
            &std::fs::read_to_string(d.path().join("etc/firstboot/backup.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.targets[0].kind, "local");
    }

    #[test]
    fn the_s3_secret_never_appears_on_a_command_line() {
        let (mut cx, d, s) = cx_with(FakeSys::new());
        cx.inputs.push_back("TOPSECRETKEY".into());
        let code = run(
            Opts {
                cmd: Cmd2::Targets {
                    action: Some(TargetsCmd::Add {
                        name: "r2".into(),
                        repo: "s3:https://a.r2.cloudflarestorage.com/bk".into(),
                        access_key_id: Some("KEYID".into()),
                        secret_stdin: false,
                        reveal: false,
                    }),
                },
            },
            &mut cx,
        );
        assert_eq!(code, 0, "{:?}", tags(&cx));
        assert!(!s.calls().join(" ").contains("TOPSECRETKEY"));
        let env = std::fs::read_to_string(d.path().join("var/lib/firstboot/vault/backup-r2.env"))
            .unwrap();
        assert!(env.contains("TOPSECRETKEY"));
        assert!(!cx
            .records
            .iter()
            .any(|r| r.to_string().contains("TOPSECRETKEY")));
    }
}
