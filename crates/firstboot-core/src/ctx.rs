use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::{safefs, Ui};

/// The user's answers, loaded from `--answers <file>` for unattended runs and for tests.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Answers {
    pub admin_user: Option<String>,
    pub ssh_keys: Vec<String>,
    pub github_user: Option<String>,
    pub trusted_addrs: Vec<String>,
    pub domain: Option<String>,
    pub profile: Option<String>,
    /// Free-form answers for steps that need more.
    pub extra: std::collections::BTreeMap<String, String>,
}

impl Answers {
    pub fn load(path: &Path) -> Result<Answers> {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))
    }
}

pub struct CmdOut {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOut {
    pub fn ok(&self) -> bool {
        self.status == 0
    }
}

/// Everything a step may touch: the root directory, the mode flags and the user's answers.
pub struct Ctx {
    /// `/` on a real server, a temporary directory in tests.
    pub root: PathBuf,
    pub dry_run: bool,
    /// Sandbox mode (a privileged container shares the host kernel): host-wide settings are reported, never written.
    pub sandbox: bool,
    pub answers: Answers,
    pub ui: Ui,
    /// Mutating commands that were requested, in order (used by tests and by `--dry-run`).
    pub commands: Vec<String>,
}

impl Ctx {
    pub fn new(root: impl Into<PathBuf>, ui: Ui) -> Ctx {
        Ctx {
            root: root.into(),
            dry_run: false,
            sandbox: false,
            answers: Answers::default(),
            ui,
            commands: Vec::new(),
        }
    }

    /// True when running against the real machine (not a test root).
    pub fn live(&self) -> bool {
        self.root == Path::new("/")
    }

    pub fn path(&self, abs: &str) -> PathBuf {
        self.root.join(abs.trim_start_matches('/'))
    }

    pub fn state_path(&self) -> PathBuf {
        self.path("/var/lib/firstboot/state.json")
    }

    fn backup_path(&self, abs: &str, suffix: &str) -> PathBuf {
        let name: String = abs.trim_start_matches('/').replace('/', "__");
        self.path("/var/lib/firstboot/backups")
            .join(format!("{name}.{suffix}"))
    }

    pub fn read(&self, abs: &str) -> Result<Option<String>> {
        match std::fs::read_to_string(self.path(abs)) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {abs}")),
        }
    }

    /// Writes a file atomically with the given mode. Returns true when something changed.
    /// The original is saved once in `/var/lib/firstboot/backups` so that `restore_file` can put it back.
    ///
    /// The new file is created exclusively under a random name next to the target and renamed into place, so a link
    /// planted in the folder by a less privileged user is never followed.
    pub fn write_file(&self, abs: &str, content: &str, mode: u32) -> Result<bool> {
        self.write_file_inner(abs, content, mode, None)
    }

    /// Like `write_file`, for a file in a folder that a service user can write, with an owner (`user:group`, names or
    /// numbers). The owner is set on the open file, never by path. A link, a FIFO or any non-regular file found at the
    /// target is replaced, never read or followed. On a test root (not `/`) the owner is not applied.
    pub fn write_file_owned(
        &self,
        abs: &str,
        content: &str,
        mode: u32,
        owner: &str,
    ) -> Result<bool> {
        self.write_file_inner(abs, content, mode, Some(owner))
    }

    /// Reads a file that a less privileged user may control (see `safefs::read_untrusted`): no link, FIFO or device,
    /// at most `max` bytes, UTF-8. `None` when absent.
    pub fn read_untrusted(&self, abs: &str, max: u64) -> Result<Option<String>> {
        match safefs::read_untrusted(&self.path(abs), max)? {
            Some(b) => Ok(Some(
                String::from_utf8(b).with_context(|| format!("{abs} is not UTF-8 text"))?,
            )),
            None => Ok(None),
        }
    }

    fn write_file_inner(
        &self,
        abs: &str,
        content: &str,
        mode: u32,
        owner: Option<&str>,
    ) -> Result<bool> {
        let target = self.path(abs);
        let ids = match owner {
            Some(spec) if self.live() => match self.resolve_owner(spec) {
                Ok(ids) => Some(ids),
                Err(_) if self.dry_run => None,
                Err(e) => return Err(e),
            },
            _ => None,
        };
        let existing = if owner.is_some() {
            self.read_regular(&target)
        } else {
            self.read(abs)?
        };
        let same_mode = mode_of(&target) == Some(mode);
        let same_owner = match (ids, owner) {
            (Some(want), _) => owner_of(&target) == Some(want),
            (None, Some(_)) if self.live() => false,
            _ => true,
        };
        if existing.as_deref() == Some(content) && same_mode && same_owner {
            return Ok(false);
        }
        if self.dry_run {
            return Ok(true);
        }
        let orig = self.backup_path(abs, "orig");
        let absent = self.backup_path(abs, "absent");
        if !orig.exists() && !absent.exists() {
            std::fs::create_dir_all(orig.parent().unwrap())?;
            match existing {
                Some(text) if owner.is_some() => {
                    let mode = mode_of(&target).unwrap_or(0o600);
                    safefs::write_new(&orig, text.as_bytes(), mode, None)?;
                }
                Some(_) => {
                    std::fs::copy(&target, &orig)?;
                }
                None => std::fs::write(&absent, b"")?,
            }
        }
        if let Some(dir) = target.parent() {
            std::fs::create_dir_all(dir)?;
        }
        safefs::write_new(&target, content.as_bytes(), mode, ids)?;
        Ok(true)
    }

    /// The text of a regular file, without following a link or opening anything else; `None` otherwise.
    fn read_regular(&self, target: &Path) -> Option<String> {
        let bytes = safefs::read_untrusted(target, 4 << 20).ok()??;
        String::from_utf8(bytes).ok()
    }

    /// `user:group` as numeric ids, from the passwd and group files of the root.
    fn resolve_owner(&self, spec: &str) -> Result<safefs::Owner> {
        let (user, group) = spec
            .split_once(':')
            .with_context(|| format!("owner `{spec}` is not user:group"))?;
        let uid = lookup_id(&self.path("/etc/passwd"), user)
            .with_context(|| format!("unknown user `{user}`"))?;
        let gid = lookup_id(&self.path("/etc/group"), group)
            .with_context(|| format!("unknown group `{group}`"))?;
        Ok((uid, gid))
    }

    /// Puts back the original of a file written by `write_file` (or removes it if it did not exist).
    pub fn restore_file(&self, abs: &str) -> Result<bool> {
        let target = self.path(abs);
        let orig = self.backup_path(abs, "orig");
        let absent = self.backup_path(abs, "absent");
        if orig.exists() {
            let bytes = std::fs::read(&orig)?;
            let mode = mode_of(&orig).unwrap_or(0o644);
            if let Some(dir) = target.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let owner = std::fs::symlink_metadata(&target)
                .ok()
                .filter(|m| m.is_file())
                .map(|m| (m.uid(), m.gid()));
            safefs::write_new(&target, &bytes, mode, owner)?;
            std::fs::remove_file(&orig)?;
            Ok(true)
        } else if absent.exists() {
            let _ = std::fs::remove_file(&target);
            std::fs::remove_file(&absent)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Runs a read-only command (always executed, even in dry-run).
    pub fn query(&self, prog: &str, args: &[&str]) -> Result<CmdOut> {
        exec(prog, args)
    }

    /// Runs a command that changes the system. Skipped (and recorded) in dry-run and on a test root.
    pub fn run(&mut self, prog: &str, args: &[&str]) -> Result<CmdOut> {
        let line = std::iter::once(prog)
            .chain(args.iter().copied())
            .collect::<Vec<_>>()
            .join(" ");
        self.commands.push(line);
        if self.dry_run || !self.live() {
            return Ok(CmdOut {
                status: 0,
                stdout: String::new(),
                stderr: String::new(),
            });
        }
        exec(prog, args)
    }

    /// Like `run`, but a non-zero status is an error carrying the command's stderr.
    pub fn run_ok(&mut self, prog: &str, args: &[&str]) -> Result<CmdOut> {
        let out = self.run(prog, args)?;
        if !out.ok() {
            bail!(
                "`{prog} {}` failed ({}): {}",
                args.join(" "),
                out.status,
                out.stderr.trim()
            );
        }
        Ok(out)
    }
}

fn exec(prog: &str, args: &[&str]) -> Result<CmdOut> {
    let out = Command::new(prog)
        .args(args)
        .output()
        .with_context(|| format!("running {prog}"))?;
    Ok(CmdOut {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

fn mode_of(p: &Path) -> Option<u32> {
    std::fs::metadata(p)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777)
}

/// Owner of a regular file (not of what a link points to).
fn owner_of(p: &Path) -> Option<safefs::Owner> {
    let m = std::fs::symlink_metadata(p).ok()?;
    m.is_file().then(|| (m.uid(), m.gid()))
}

/// The id in the third field of the `name:x:id:...` line of a passwd or group file; a number is its own id.
fn lookup_id(file: &Path, name: &str) -> Option<u32> {
    if let Ok(n) = name.parse::<u32>() {
        return Some(n);
    }
    for line in std::fs::read_to_string(file).ok()?.lines() {
        let mut f = line.split(':');
        if f.next() == Some(name) {
            return f.nth(1)?.parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn ctx(root: &Path) -> Ctx {
        Ctx::new(root, Ui::plain())
    }

    #[test]
    fn write_file_ignores_a_link_at_the_old_temporary_name() {
        let d = tempfile::tempdir().unwrap();
        let c = ctx(d.path());
        let dir = d.path().join("var/lib/panel");
        std::fs::create_dir_all(&dir).unwrap();
        let victim = d.path().join("etc-ld.so.preload");
        symlink(&victim, dir.join("setup-token.firstboot-tmp")).unwrap();
        assert!(c
            .write_file("/var/lib/panel/setup-token", "t\n", 0o600)
            .unwrap());
        assert!(!victim.exists());
        assert_eq!(mode_of(&dir.join("setup-token")), Some(0o600));
    }

    #[test]
    fn write_file_owned_replaces_a_link_at_the_target() {
        let d = tempfile::tempdir().unwrap();
        let c = ctx(d.path());
        let victim = d.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::fs::create_dir_all(d.path().join("run")).unwrap();
        symlink(&victim, d.path().join("run/allow")).unwrap();
        assert!(c
            .write_file_owned("/run/allow", "deny all;\n", 0o644, "root:root")
            .unwrap());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        let md = std::fs::symlink_metadata(d.path().join("run/allow")).unwrap();
        assert!(md.is_file());
        assert_eq!(md.permissions().mode() & 0o7777, 0o644);
        assert!(!c
            .write_file_owned("/run/allow", "deny all;\n", 0o644, "root:root")
            .unwrap());
    }

    #[test]
    fn restore_file_does_not_write_through_a_link() {
        let d = tempfile::tempdir().unwrap();
        let c = ctx(d.path());
        std::fs::create_dir_all(d.path().join("etc")).unwrap();
        std::fs::write(d.path().join("etc/f"), "orig").unwrap();
        c.write_file("/etc/f", "new", 0o600).unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::fs::remove_file(d.path().join("etc/f")).unwrap();
        symlink(&victim, d.path().join("etc/f")).unwrap();
        assert!(c.restore_file("/etc/f").unwrap());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(
            std::fs::read_to_string(d.path().join("etc/f")).unwrap(),
            "orig"
        );
    }

    #[test]
    fn owners_are_looked_up_in_the_root_files() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("passwd"),
            "root:x:0:0::/root:/bin/sh\nsvc:x:998:997::/:/bin/false\n",
        )
        .unwrap();
        assert_eq!(lookup_id(&d.path().join("passwd"), "svc"), Some(998));
        assert_eq!(lookup_id(&d.path().join("passwd"), "nobody"), None);
        assert_eq!(lookup_id(&d.path().join("passwd"), "42"), Some(42));
    }
}
