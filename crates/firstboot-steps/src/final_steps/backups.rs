//! Step 16: backups with restic, to the targets named in the answers.
//!
//! The answer `backup_target` holds one or more targets, separated by commas, spaces or new lines:
//! `sftp:user@host:/path`, `s3:https://<account>.r2.cloudflarestorage.com/<bucket>` (Cloudflare R2: the keys go in the
//! answers `backup_s3_key_id` and `backup_s3_secret`), `rclone:<remote>:<path>` (Google Drive through an rclone remote
//! that is already configured) or an absolute folder on this machine. Without a target the step is skipped, with a note.
//!
//! It stays compatible with `firstboot backup` (`crates/firstboot-cli/src/cmd/backup.rs`): the targets are in
//! `/etc/firstboot/backup.json`, the repository password in `/var/lib/firstboot/vault/backup.pass` (0600), S3 keys in
//! `/var/lib/firstboot/vault/backup-<name>.env`, the SFTP key and the pinned host key in the same vault. The password is
//! shown once, when it is made. The timers call `firstboot backup now` and `firstboot backup test`.

use serde_json::{json, Value};

use anyhow::{anyhow, Context, Result};
use firstboot_core::{Ctx, Risk, Step, StepError, Tag};

use super::util::{self, extra, Profile, LIB_DIR, VAULT_DIR};

pub const CONFIG: &str = "/etc/firstboot/backup.json";
pub const PASS: &str = "/var/lib/firstboot/vault/backup.pass";
const SFTP_KEY: &str = "/var/lib/firstboot/vault/backup_ed25519";
const KNOWN_HOSTS: &str = "/var/lib/firstboot/vault/backup_known_hosts";
const PRUNE_SCRIPT: &str = "/usr/local/lib/firstboot/backup-prune.sh";
const BACKUP_SERVICE: &str = "/etc/systemd/system/firstboot-backup.service";
const BACKUP_TIMER_FILE: &str = "/etc/systemd/system/firstboot-backup.timer";
const TEST_SERVICE: &str = "/etc/systemd/system/firstboot-backup-test.service";
const TEST_TIMER_FILE: &str = "/etc/systemd/system/firstboot-backup-test.timer";
const PRUNE_SERVICE: &str = "/etc/systemd/system/firstboot-backup-prune.service";
const PRUNE_TIMER_FILE: &str = "/etc/systemd/system/firstboot-backup-prune.timer";
const FAILED_SERVICE: &str = "/etc/systemd/system/firstboot-backup-failed.service";
const TIMERS: [&str; 3] = [
    "firstboot-backup.timer",
    "firstboot-backup-test.timer",
    "firstboot-backup-prune.timer",
];
const EXTRA_PATHS: [&str; 2] = ["/var/lib/firstboot-panel", "/var/lib/firstboot-mcp"];

// ---------------------------------------------------------------------------------------------------------------------
// Targets (pure)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub kind: String,
    pub repo: String,
}

/// The kind of a target, or why it is not one.
pub fn classify(repo: &str) -> Result<&'static str, String> {
    let bad_char = repo
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || "'\"`$\\;|&<>*?".contains(c));
    if repo.is_empty() || bad_char {
        return Err(format!(
            "`{repo}` is not a backup target: it has a space or a character that is not allowed"
        ));
    }
    if let Some(rest) = repo.strip_prefix("sftp:") {
        let ok = rest.starts_with("//") && rest.len() > 3
            || rest
                .split_once(':')
                .is_some_and(|(h, p)| h.contains('@') && !p.is_empty());
        return if ok {
            Ok("sftp")
        } else {
            Err(format!(
                "`{repo}`: an SFTP target looks like sftp:user@host:/path"
            ))
        };
    }
    if repo.starts_with("s3:") {
        return if repo.starts_with("s3:https://") && repo.matches('/').count() >= 3 {
            Ok("s3")
        } else {
            Err(format!("`{repo}`: an S3 target looks like s3:https://<account>.r2.cloudflarestorage.com/<bucket>"))
        };
    }
    if let Some(rest) = repo.strip_prefix("rclone:") {
        return if rest.split_once(':').is_some_and(|(r, _)| !r.is_empty()) {
            Ok("rclone")
        } else {
            Err(format!(
                "`{repo}`: an rclone target looks like rclone:<remote>:<path>"
            ))
        };
    }
    if repo.starts_with('/') {
        return Ok("local");
    }
    Err(format!(
        "`{repo}` is not a backup target. Use sftp:user@host:/path, s3:https://..., rclone:<remote>:<path> or an absolute folder"
    ))
}

/// Splits the answer into targets with unique, short names (`offsite`, `r2`, `drive`, `local`, then a number).
pub fn parse_targets(text: &str) -> Result<Vec<Target>, String> {
    let mut targets: Vec<Target> = Vec::new();
    for repo in text
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|t| !t.is_empty())
    {
        let kind = classify(repo)?;
        if targets.iter().any(|t| t.repo == repo) {
            continue;
        }
        let base = match kind {
            "sftp" => "offsite",
            "s3" if repo.contains("r2.cloudflarestorage.com") => "r2",
            "s3" => "s3",
            "rclone" => "drive",
            _ => "local",
        };
        let same = targets
            .iter()
            .filter(|t| t.name == base || t.name.starts_with(&format!("{base}-")))
            .count();
        let name = if same == 0 {
            base.to_string()
        } else {
            format!("{base}-{}", same + 1)
        };
        targets.push(Target {
            name,
            kind: kind.into(),
            repo: repo.into(),
        });
    }
    Ok(targets)
}

/// `sftp:user@host:/path` or `sftp://user@host:2222//path` gives `(host, port)`.
pub fn sftp_host(repo: &str) -> Option<(String, Option<u16>)> {
    let rest = repo.strip_prefix("sftp:")?;
    let authority = match rest.strip_prefix("//") {
        Some(url) => url.split('/').next()?.to_string(),
        None => rest.split_once(':')?.0.to_string(),
    };
    let (host_part, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse().ok())
        }
        _ => (authority.clone(), None),
    };
    let host = host_part
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(&host_part)
        .trim_matches(['[', ']'])
        .to_string();
    (!host.is_empty()).then_some((host, port))
}

fn rclone_remote(repo: &str) -> Option<&str> {
    repo.strip_prefix("rclone:")?
        .split_once(':')
        .map(|(r, _)| r)
}

fn env_file(t: &Target) -> String {
    format!("{VAULT_DIR}/backup-{}.env", t.name)
}

/// The restic arguments that name a repository, as `firstboot backup` builds them.
pub fn repo_args(ctx: &Ctx, t: &Target) -> Vec<String> {
    let repo = if t.kind == "local" {
        ctx.path(&t.repo).to_string_lossy().into_owned()
    } else {
        t.repo.clone()
    };
    let mut a = vec![
        "-r".to_string(),
        repo,
        "--password-file".into(),
        ctx.path(PASS).to_string_lossy().into_owned(),
    ];
    if t.kind == "sftp" {
        a.push("-o".into());
        a.push(format!(
            "sftp.args=-i {} -o UserKnownHostsFile={} -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes",
            ctx.path(SFTP_KEY).display(),
            ctx.path(KNOWN_HOSTS).display()
        ));
    }
    a
}

/// Runs a program with the variables of an env file, one `KEY=value` per line, without putting them on a command line.
const LOADER: &str =
    "f=\"$1\"; shift; while IFS= read -r l; do [ -n \"$l\" ] && export \"$l\"; done < \"$f\"; exec \"$@\"";

/// The program and arguments that run `restic <args>` for a target (S3 keys are loaded from the target's env file).
fn restic_call(ctx: &Ctx, t: &Target, args: &[&str]) -> (String, Vec<String>) {
    let mut full = repo_args(ctx, t);
    full.extend(args.iter().map(|s| s.to_string()));
    if t.kind == "s3" {
        let mut v = vec![
            "-c".to_string(),
            LOADER.to_string(),
            "sh".into(),
            ctx.path(&env_file(t)).to_string_lossy().into_owned(),
            "restic".into(),
        ];
        v.extend(full);
        ("sh".into(), v)
    } else {
        ("restic".into(), full)
    }
}

/// The last line that says something, for an error message.
fn last_line(text: &str) -> &str {
    text.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("no details")
}

/// Runs `restic <args>` for a target. Returns whether it succeeded and its standard error.
fn restic_run(ctx: &mut Ctx, t: &Target, args: &[&str]) -> Result<(bool, String)> {
    let (prog, a) = restic_call(ctx, t, args);
    let refs: Vec<&str> = a.iter().map(String::as_str).collect();
    let out = ctx.run(&prog, &refs)?;
    Ok((out.ok(), out.stderr))
}

// ---------------------------------------------------------------------------------------------------------------------
// The config shared with `firstboot backup` (pure)

/// Adds the targets that are not there yet (by repository) and the extra paths; everything else is kept as it is.
pub fn merge_config(existing: Option<&str>, wanted: &[Target]) -> Result<String> {
    let mut v: Value = match existing {
        Some(t) if !t.trim().is_empty() => {
            serde_json::from_str(t).context("/etc/firstboot/backup.json is not valid JSON")?
        }
        _ => json!({}),
    };
    let obj = v
        .as_object_mut()
        .ok_or_else(|| anyhow!("/etc/firstboot/backup.json is not a JSON object"))?;
    let targets = obj.entry("targets").or_insert_with(|| json!([]));
    let list = targets
        .as_array_mut()
        .ok_or_else(|| anyhow!("`targets` in backup.json is not a list"))?;
    for t in wanted {
        let present = list.iter().any(|e| {
            e.get("repo").and_then(Value::as_str) == Some(&t.repo)
                || e.get("name").and_then(Value::as_str) == Some(&t.name)
        });
        if !present {
            list.push(json!({"name": t.name, "kind": t.kind, "repo": t.repo}));
        }
    }
    let paths = obj.entry("paths").or_insert_with(|| json!([]));
    let plist = paths
        .as_array_mut()
        .ok_or_else(|| anyhow!("`paths` in backup.json is not a list"))?;
    for p in EXTRA_PATHS {
        if !plist.iter().any(|e| e.as_str() == Some(p)) {
            plist.push(json!(p));
        }
    }
    let mut text = serde_json::to_string_pretty(&v)?;
    text.push('\n');
    Ok(text)
}

pub fn config_targets(text: &str) -> Vec<Target> {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return vec![];
    };
    v.get("targets")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|e| {
                    Some(Target {
                        name: e.get("name")?.as_str()?.into(),
                        kind: e.get("kind")?.as_str()?.into(),
                        repo: e.get("repo")?.as_str()?.into(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------------------------------
// Units and the prune script (pure)

fn memory_max(p: Profile) -> &'static str {
    p.pick("384M", "512M", "1G")
}

pub fn render_backup_service(p: Profile) -> String {
    format!(
        "# Written by FirstBoot (step 16). A short-lived job: low priority, bounded memory, an alert if it fails.\n\
[Unit]\n\
Description=FirstBoot backup to every target\n\
After=network-online.target\n\
Wants=network-online.target\n\
OnFailure=firstboot-backup-failed.service\n\
\n\
[Service]\n\
Type=oneshot\n\
ExecStart=/usr/local/bin/firstboot --plain backup now\n\
Nice=10\n\
IOSchedulingClass=idle\n\
MemoryMax={}\n\
TimeoutStartSec=6h\n",
        memory_max(p)
    )
}

pub fn render_backup_timer() -> String {
    "# Written by FirstBoot (step 16). Every night, at a random time after 03:30.\n\
[Unit]\n\
Description=FirstBoot nightly backup\n\
\n\
[Timer]\n\
OnCalendar=*-*-* 03:30:00\n\
RandomizedDelaySec=30min\n\
Persistent=true\n\
\n\
[Install]\n\
WantedBy=timers.target\n"
        .to_string()
}

pub fn render_test_service(p: Profile) -> String {
    format!(
        "# Written by FirstBoot (step 16). Restores the latest snapshot into a scratch folder and checks a known file.\n\
[Unit]\n\
Description=FirstBoot restore test\n\
After=network-online.target\n\
Wants=network-online.target\n\
OnFailure=firstboot-backup-failed.service\n\
\n\
[Service]\n\
Type=oneshot\n\
ExecStart=/usr/local/bin/firstboot --plain backup test\n\
Nice=10\n\
IOSchedulingClass=idle\n\
MemoryMax={}\n\
TimeoutStartSec=2h\n",
        memory_max(p)
    )
}

pub fn render_test_timer() -> String {
    "# Written by FirstBoot (step 16). Monthly.\n\
[Unit]\n\
Description=FirstBoot monthly restore test\n\
\n\
[Timer]\n\
OnCalendar=*-*-01 05:00:00\n\
RandomizedDelaySec=1h\n\
Persistent=true\n\
\n\
[Install]\n\
WantedBy=timers.target\n"
        .to_string()
}

pub fn render_prune_service(p: Profile) -> String {
    format!(
        "# Written by FirstBoot (step 16). Retention: 7 daily, 4 weekly and 6 monthly snapshots on every target.\n\
[Unit]\n\
Description=FirstBoot backup retention\n\
After=network-online.target\n\
OnFailure=firstboot-backup-failed.service\n\
\n\
[Service]\n\
Type=oneshot\n\
ExecStart={PRUNE_SCRIPT}\n\
Nice=10\n\
IOSchedulingClass=idle\n\
MemoryMax={}\n\
TimeoutStartSec=3h\n",
        memory_max(p)
    )
}

pub fn render_prune_timer() -> String {
    "# Written by FirstBoot (step 16). Weekly.\n\
[Unit]\n\
Description=FirstBoot weekly backup retention\n\
\n\
[Timer]\n\
OnCalendar=Sun 04:30\n\
RandomizedDelaySec=30min\n\
Persistent=true\n\
\n\
[Install]\n\
WantedBy=timers.target\n"
        .to_string()
}

/// The alert hook: a failed backup, restore test or retention run tells the owner (a critical alert always goes out).
pub fn render_failed_service() -> String {
    "# Written by FirstBoot (step 16). Started by OnFailure= of the backup units.\n\
[Unit]\n\
Description=FirstBoot: tell the owner a backup job failed\n\
\n\
[Service]\n\
Type=oneshot\n\
ExecStart=/usr/local/bin/firstboot --plain alert send --critical --title \"Backup problem\" \"A backup job failed on %H. Look at: firstboot backup targets\"\n"
        .to_string()
}

fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The retention script: one line per target, regenerated by `firstboot setup` when targets are added.
pub fn render_prune_script(ctx: &Ctx, targets: &[Target]) -> String {
    let mut s = String::from(
        "#!/bin/sh\n# Written by FirstBoot (step 16). Keeps 7 daily, 4 weekly and 6 monthly snapshots on every target.\n\
set -u\n\
status=0\n\
run() {\n\
  envf=$1; shift\n\
  if [ \"$envf\" = \"-\" ]; then restic \"$@\"; else\n\
    ( while IFS= read -r l; do [ -n \"$l\" ] && export \"$l\"; done < \"$envf\"; exec restic \"$@\" )\n\
  fi\n\
}\n",
    );
    for t in targets {
        let envf = if t.kind == "s3" {
            shq(&ctx.path(&env_file(t)).to_string_lossy())
        } else {
            "-".into()
        };
        let args: Vec<String> = repo_args(ctx, t).iter().map(|a| shq(a)).collect();
        s.push_str(&format!(
            "run {envf} {} forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune || status=1\n",
            args.join(" ")
        ));
    }
    s.push_str("exit $status\n");
    s
}

fn files(ctx: &Ctx, p: Profile, targets: &[Target]) -> Vec<(&'static str, String, u32)> {
    vec![
        (BACKUP_SERVICE, render_backup_service(p), 0o644),
        (BACKUP_TIMER_FILE, render_backup_timer(), 0o644),
        (TEST_SERVICE, render_test_service(p), 0o644),
        (TEST_TIMER_FILE, render_test_timer(), 0o644),
        (PRUNE_SERVICE, render_prune_service(p), 0o644),
        (PRUNE_TIMER_FILE, render_prune_timer(), 0o644),
        (FAILED_SERVICE, render_failed_service(), 0o644),
        (PRUNE_SCRIPT, render_prune_script(ctx, targets), 0o755),
    ]
}

// ---------------------------------------------------------------------------------------------------------------------
// The step

pub struct Backups;

fn answered_targets(ctx: &Ctx) -> Result<Vec<Target>, String> {
    parse_targets(extra(ctx, "backup_target").unwrap_or(""))
}

fn existing_targets(ctx: &Ctx) -> Vec<Target> {
    ctx.read(CONFIG)
        .ok()
        .flatten()
        .map(|t| config_targets(&t))
        .unwrap_or_default()
}

/// The answered targets that are not in the config yet.
fn missing(ctx: &Ctx) -> Result<Vec<Target>, String> {
    let have = existing_targets(ctx);
    Ok(answered_targets(ctx)?
        .into_iter()
        .filter(|t| !have.iter().any(|h| h.repo == t.repo))
        .collect())
}

fn say_key_once(ctx: &Ctx, key: &str) {
    ctx.ui.note("");
    ctx.ui.line(
        Tag::Warn,
        "Backup key (shown once: copy it away from this server)",
        Some(key),
    );
    ctx.ui.note(&format!(
        "  It is also kept, root-only, in {PASS}. Without it the backups cannot be read."
    ));
    ctx.ui.note("");
}

fn init_repository(ctx: &mut Ctx, t: &Target) -> Result<(), StepError> {
    let (ok, stderr) = restic_run(ctx, t, &["init"])?;
    if ok || stderr.contains("already") {
        return Ok(());
    }
    if t.kind == "sftp" {
        let key = ctx.read(&format!("{SFTP_KEY}.pub"))?.unwrap_or_default();
        ctx.ui.line(
            Tag::Warn,
            "Add this public key to the SFTP account's authorized_keys (restricted to the backup folder)",
            Some(key.trim()),
        );
        return Err(StepError::Waiting(format!(
            "cannot reach the repository on {} yet ({}): install the public key above on that account, then run `firstboot setup` again (or drop `backup_target` from the answers to skip backups)",
            t.name,
            last_line(&stderr)
        )));
    }
    Err(StepError::Failed(anyhow!(
        "cannot create the repository on {}: {}",
        t.name,
        stderr.trim()
    )))
}

fn prepare_target(ctx: &mut Ctx, t: &Target) -> Result<(), StepError> {
    match t.kind.as_str() {
        "local" => {
            util::create_dir_mode(&ctx.path(&t.repo), 0o700)?;
        }
        "s3" => {
            let (Some(id), Some(secret)) = (
                extra(ctx, "backup_s3_key_id"),
                extra(ctx, "backup_s3_secret"),
            ) else {
                if ctx.read(&env_file(t))?.is_some() {
                    return Ok(());
                }
                return Err(StepError::Waiting(format!(
                    "the target {} needs an access key: set the answers backup_s3_key_id and backup_s3_secret (an R2 token limited to one bucket, object read and write only), then run `firstboot setup` again",
                    t.name
                )));
            };
            if id.contains(['\n', '=']) || secret.contains('\n') {
                return Err(StepError::Refused(
                    "the S3 key or secret has a character that is not allowed".into(),
                ));
            }
            ctx.write_file(
                &env_file(t),
                &format!("AWS_ACCESS_KEY_ID={id}\nAWS_SECRET_ACCESS_KEY={secret}\nAWS_DEFAULT_REGION=auto\n"),
                0o600,
            )?;
        }
        "sftp" => {
            let key = ctx.path(SFTP_KEY);
            if !key.exists() {
                let k = key.to_string_lossy().into_owned();
                ctx.run_ok(
                    "ssh-keygen",
                    &[
                        "-q",
                        "-t",
                        "ed25519",
                        "-N",
                        "",
                        "-C",
                        "firstboot-backup",
                        "-f",
                        &k,
                    ],
                )?;
            }
            let (host, port) = sftp_host(&t.repo)
                .ok_or_else(|| anyhow!("the SFTP address is sftp:user@host:/path"))?;
            let port_s = port.map(|p| p.to_string());
            let mut args = vec!["-T", "10", "-t", "ed25519,rsa,ecdsa"];
            if let Some(p) = &port_s {
                args.extend(["-p", p]);
            }
            args.push(&host);
            let scan = ctx.query("ssh-keyscan", &args)?;
            if !scan.ok() || scan.stdout.trim().is_empty() {
                return Err(StepError::Failed(anyhow!(
                    "cannot reach {host} to pin its host key: check the address and that SSH answers"
                )));
            }
            ctx.write_file(KNOWN_HOSTS, &scan.stdout, 0o600)?;
        }
        "rclone" => {
            let remote = rclone_remote(&t.repo).unwrap_or_default().to_string();
            let remotes = ctx.query("rclone", &["listremotes"])?;
            if !remotes
                .stdout
                .lines()
                .any(|l| l.trim() == format!("{remote}:"))
            {
                return Err(StepError::Waiting(format!(
                    "the rclone remote `{remote}` is not configured: run `rclone config` (for Google Drive on a server without a browser, use `rclone authorize drive` on your own computer and paste the token; your own OAuth client and the drive.file scope are best), then run `firstboot setup` again"
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

impl Step for Backups {
    fn id(&self) -> &'static str {
        "16"
    }
    fn title(&self) -> &'static str {
        "Backups"
    }
    fn risk(&self) -> Risk {
        Risk::Careful
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let Ok(missing) = missing(ctx) else {
            return Ok(None);
        };
        let have = existing_targets(ctx);
        if have.is_empty() && missing.is_empty() {
            return Ok(Some(
                "skipped: no target was given; add one later with `firstboot backup targets add <name> sftp:user@host:/path`".into(),
            ));
        }
        if !missing.is_empty() || util::mode_of(&ctx.path(PASS)) != Some(0o600) {
            return Ok(None);
        }
        for (path, content, mode) in files(ctx, Profile::of(ctx), &have) {
            if !util::file_is(ctx, path, &content, mode) {
                return Ok(None);
            }
        }
        if TIMERS.iter().any(|t| !util::unit_active(ctx, t)) {
            return Ok(None);
        }
        let kinds: Vec<String> = have
            .iter()
            .map(|t| format!("{} ({})", t.name, t.kind))
            .collect();
        Ok(Some(format!(
            "{}; nightly at 03:30, restore test monthly",
            kinds.join(", ")
        )))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let wanted = missing(ctx).map_err(StepError::Refused)?;
        let have = existing_targets(ctx);
        let all: Vec<Target> = have.iter().cloned().chain(wanted.iter().cloned()).collect();
        let mut packages = vec!["restic"];
        if all.iter().any(|t| t.kind == "sftp") {
            packages.push("openssh-client");
        }
        if all.iter().any(|t| t.kind == "rclone") {
            packages.push("rclone");
        }
        util::apt_install(ctx, &packages)?;

        util::create_dir_mode(&ctx.path(VAULT_DIR), 0o700)?;
        if ctx.read(PASS)?.is_none() {
            let key = util::random_secret(32)?;
            ctx.write_file(PASS, &format!("{key}\n"), 0o600)?;
            say_key_once(ctx, &key);
        }

        for t in &wanted {
            prepare_target(ctx, t)?;
            init_repository(ctx, t)?;
        }

        let text = merge_config(ctx.read(CONFIG)?.as_deref(), &wanted)?;
        ctx.write_file(CONFIG, &text, 0o644)?;
        let targets = config_targets(&text);

        util::create_dir_mode(&ctx.path(LIB_DIR), 0o755)?;
        let mut changed = false;
        for (path, content, mode) in files(ctx, Profile::of(ctx), &targets) {
            changed |= ctx.write_file(path, &content, mode)?;
        }
        if changed {
            util::daemon_reload(ctx)?;
        }
        for timer in TIMERS {
            util::enable_now(ctx, timer, false)?;
        }

        // The first run proves the whole chain: backup, check of the repository, restore of a known file.
        if !wanted.is_empty() || ctx.read("/var/lib/firstboot/backup-status.json")?.is_none() {
            ctx.ui.line(
                Tag::Run,
                "first backup",
                Some("this can take a few minutes"),
            );
            ctx.run_ok("/usr/local/bin/firstboot", &["--plain", "backup", "now"])?;
            ctx.run_ok("/usr/local/bin/firstboot", &["--plain", "backup", "test"])?;
        }
        let kinds: Vec<String> = targets
            .iter()
            .map(|t| format!("{} ({})", t.name, t.kind))
            .collect();
        Ok(format!(
            "{}; nightly at 03:30, restore test monthly",
            kinds.join(", ")
        ))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        if !ctx.live() {
            return Ok(());
        }
        for t in existing_targets(ctx) {
            let (prog, args) = restic_call(ctx, &t, &["check"]);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = ctx.query(&prog, &refs)?;
            if !out.ok() {
                return Err(StepError::Failed(anyhow!(
                    "`restic check` fails on {}: {}",
                    t.name,
                    last_line(&out.stderr)
                )));
            }
            let (prog, args) = restic_call(ctx, &t, &["snapshots", "--json"]);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let snaps = ctx.query(&prog, &refs)?;
            let count = serde_json::from_str::<Value>(&snaps.stdout)
                .ok()
                .and_then(|v| v.as_array().map(Vec::len))
                .unwrap_or(0);
            if !snaps.ok() || count == 0 {
                return Err(StepError::Failed(anyhow!(
                    "{} has no snapshot after the first backup",
                    t.name
                )));
            }
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        // The repositories and the key stay (a key that was shown must not be lost); the schedule goes away.
        for t in TIMERS {
            util::stop_disable(ctx, t);
        }
        for f in [
            BACKUP_SERVICE,
            BACKUP_TIMER_FILE,
            TEST_SERVICE,
            TEST_TIMER_FILE,
            PRUNE_SERVICE,
            PRUNE_TIMER_FILE,
            FAILED_SERVICE,
            PRUNE_SCRIPT,
        ] {
            ctx.restore_file(f)?;
        }
        util::daemon_reload(ctx)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use firstboot_core::Ui;

    #[test]
    fn targets_are_classified_and_named() {
        let t = parse_targets("sftp:backup@box.example.com:/srv/fb, s3:https://acc.r2.cloudflarestorage.com/bucket\nrclone:gdrive:firstboot /mnt/usb/backups")
            .unwrap();
        let names: Vec<(&str, &str)> = t
            .iter()
            .map(|t| (t.name.as_str(), t.kind.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("offsite", "sftp"),
                ("r2", "s3"),
                ("drive", "rclone"),
                ("local", "local")
            ]
        );
        let two = parse_targets("sftp:a@h:/x sftp:b@h:/y").unwrap();
        assert_eq!(
            (two[0].name.as_str(), two[1].name.as_str()),
            ("offsite", "offsite-2")
        );
        assert_eq!(parse_targets("").unwrap(), vec![]);
        assert_eq!(
            parse_targets("/a /a").unwrap().len(),
            1,
            "the same repository twice is one target"
        );
    }

    #[test]
    fn nonsense_targets_are_refused_with_the_shapes_that_work() {
        for bad in [
            "ftp://x",
            "sftp:nohost",
            "s3:http://x/b",
            "s3:bucket",
            "rclone:nopath",
            "relative/dir",
            "/a;rm -rf /",
            "/it's",
        ] {
            assert!(parse_targets(bad).is_err(), "{bad}");
        }
        assert!(parse_targets("relative/dir")
            .unwrap_err()
            .contains("absolute folder"));
    }

    #[test]
    fn the_sftp_host_is_found_in_both_forms() {
        assert_eq!(
            sftp_host("sftp:u@box.example.com:/srv"),
            Some(("box.example.com".into(), None))
        );
        assert_eq!(
            sftp_host("sftp://u@box.example.com:2222//srv"),
            Some(("box.example.com".into(), Some(2222)))
        );
        assert_eq!(
            sftp_host("sftp://u@[::1]:22//srv"),
            Some(("::1".into(), Some(22)))
        );
    }

    #[test]
    fn the_config_keeps_what_the_cli_wrote() {
        let existing = r#"{"targets":[{"name":"usb","kind":"local","repo":"/mnt/usb"}],"paths":["/srv/data"],"other":1}"#;
        let wanted = parse_targets("/mnt/usb sftp:u@h:/p").unwrap();
        let out = merge_config(Some(existing), &wanted).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["targets"].as_array().unwrap().len(),
            2,
            "the same repository is not added twice"
        );
        assert_eq!(v["targets"][1]["repo"], "sftp:u@h:/p");
        assert_eq!(v["other"], 1);
        assert!(v["paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "/srv/data" || p == "/var/lib/firstboot-panel"));
        assert_eq!(
            merge_config(Some(&out), &wanted).unwrap(),
            out,
            "a second merge changes nothing"
        );
        assert!(merge_config(Some("[1]"), &wanted).is_err());
    }

    #[test]
    fn restic_arguments_match_the_cli() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(dir.path(), Ui::plain());
        let local = Target {
            name: "local".into(),
            kind: "local".into(),
            repo: "/srv/b".into(),
        };
        let a = repo_args(&ctx, &local);
        assert_eq!(a[0], "-r");
        assert!(
            a[1].ends_with("/srv/b") && a[1].starts_with(dir.path().to_str().unwrap()),
            "a local repository is under the root"
        );
        assert!(a[3].ends_with("var/lib/firstboot/vault/backup.pass"));
        let sftp = Target {
            name: "offsite".into(),
            kind: "sftp".into(),
            repo: "sftp:u@h:/p".into(),
        };
        let a = repo_args(&ctx, &sftp);
        assert!(
            a[5].starts_with("sftp.args=-i ")
                && a[5].contains("StrictHostKeyChecking=yes")
                && a[5].contains("BatchMode=yes")
        );
        let s3 = Target {
            name: "r2".into(),
            kind: "s3".into(),
            repo: "s3:https://a.r2.cloudflarestorage.com/b".into(),
        };
        let (prog, args) = restic_call(&ctx, &s3, &["check"]);
        assert_eq!(prog, "sh");
        assert!(
            args.iter().any(|a| a.ends_with("backup-r2.env"))
                && args.contains(&"restic".to_string())
        );
        assert!(
            !args.iter().any(|a| a.contains("AWS_")),
            "keys never go on a command line"
        );
    }

    #[test]
    fn the_units_are_short_lived_jobs_that_alert_on_failure() {
        let s = render_backup_service(Profile::Lite);
        for want in [
            "OnFailure=firstboot-backup-failed.service",
            "IOSchedulingClass=idle",
            "Nice=10",
            "MemoryMax=384M",
            "backup now",
        ] {
            assert!(s.contains(want), "{want}");
        }
        assert!(render_failed_service().contains("alert send --critical"));
        assert!(render_test_timer().contains("OnCalendar=*-*-01"), "monthly");
        assert!(render_backup_service(Profile::Full).contains("MemoryMax=1G"));
    }

    #[test]
    fn the_prune_script_has_one_line_per_target_and_quotes_everything() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(dir.path(), Ui::plain());
        let t = vec![
            Target {
                name: "local".into(),
                kind: "local".into(),
                repo: "/srv/b".into(),
            },
            Target {
                name: "r2".into(),
                kind: "s3".into(),
                repo: "s3:https://a.r2.cloudflarestorage.com/b".into(),
            },
        ];
        let s = render_prune_script(&ctx, &t);
        assert_eq!(
            s.matches("forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune")
                .count(),
            2
        );
        assert!(
            s.starts_with("#!/bin/sh\n") && s.contains("run - '-r'"),
            "{s}"
        );
        assert!(s.contains("backup-r2.env'"));
    }

    #[test]
    fn without_a_target_the_step_is_skipped_with_a_note() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        let note = Backups.check(&mut ctx).unwrap().unwrap();
        assert!(note.starts_with("skipped: no target"), "{note}");
        assert!(ctx.commands.is_empty());
        ctx.answers
            .extra
            .insert("backup_target".into(), "/srv/backups".into());
        assert!(
            Backups.check(&mut ctx).unwrap().is_none(),
            "a target was asked for"
        );
        ctx.answers
            .extra
            .insert("backup_target".into(), "nonsense".into());
        assert!(matches!(
            Backups.apply(&mut ctx),
            Err(StepError::Refused(_))
        ));
    }
}
