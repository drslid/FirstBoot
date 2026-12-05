use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::Ui;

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
    pub fn write_file(&self, abs: &str, content: &str, mode: u32) -> Result<bool> {
        let target = self.path(abs);
        let existing = self.read(abs)?;
        let same_mode = mode_of(&target) == Some(mode);
        if existing.as_deref() == Some(content) && same_mode {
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
                Some(_) => {
                    std::fs::copy(&target, &orig)?;
                }
                None => std::fs::write(&absent, b"")?,
            }
        }
        if let Some(dir) = target.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = target.with_extension("firstboot-tmp");
        std::fs::write(&tmp, content)?;
        set_mode(&tmp, mode)?;
        std::fs::rename(&tmp, &target)?;
        Ok(true)
    }

    /// Puts back the original of a file written by `write_file` (or removes it if it did not exist).
    pub fn restore_file(&self, abs: &str) -> Result<bool> {
        let target = self.path(abs);
        let orig = self.backup_path(abs, "orig");
        let absent = self.backup_path(abs, "absent");
        if orig.exists() {
            std::fs::copy(&orig, &target)?;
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

#[cfg(unix)]
fn mode_of(p: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777)
}
#[cfg(not(unix))]
fn mode_of(_: &Path) -> Option<u32> {
    None
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}
#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) -> Result<()> {
    Ok(())
}
