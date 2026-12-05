//! File primitives for a root process that works next to directories a less privileged user can write to.
//!
//! The rule: never act on a path twice. A file is created exclusively under an unpredictable name, filled and given its
//! owner and mode through the open descriptor, then renamed into place. A symbolic link planted anywhere in the way is
//! replaced or refused, never followed.

use std::fs::{File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{bail, Context, Result};
use rustix::fs::{flock, FlockOperation, OFlags};
use rustix::io::Errno;

/// A numeric user id and group id.
pub type Owner = (u32, u32);

fn nofollow() -> i32 {
    OFlags::NOFOLLOW.bits() as i32
}

fn random_hex(bytes: usize) -> std::io::Result<String> {
    let mut buf = vec![0u8; bytes];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Writes `content` to `target` atomically: a new file next to it (exclusive, no symlink followed, random name, created
/// with `mode`), the owner and mode set on the descriptor, then a rename. Nothing is chmod-ed or chown-ed by path.
pub fn write_new(target: &Path, content: &[u8], mode: u32, owner: Option<Owner>) -> Result<()> {
    let dir = target.parent().unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let (tmp, mut file) = create_tmp(dir, name, mode)?;
    let filled = (|| -> Result<()> {
        file.write_all(content)?;
        if let Some((uid, gid)) = owner {
            let md = file.metadata()?;
            if (md.uid(), md.gid()) != (uid, gid) {
                fchown(&file, Some(uid), Some(gid))
                    .with_context(|| format!("setting the owner of {}", target.display()))?;
            }
        }
        // the umask may have narrowed the mode at creation; the descriptor sets the exact one (after the chown, which can clear bits)
        file.set_permissions(Permissions::from_mode(mode))?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = filled {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        anyhow::Error::new(e).context(format!("renaming into {}", target.display()))
    })
}

fn create_tmp(dir: &Path, name: &str, mode: u32) -> Result<(std::path::PathBuf, File)> {
    for _ in 0..8 {
        let tmp = dir.join(format!(".{name}.{}.firstboot-tmp", random_hex(8)?));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(nofollow())
            .open(&tmp)
        {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("creating a file in {}", dir.display()))
            }
        }
    }
    bail!("cannot create a temporary file in {}", dir.display())
}

/// Reads a regular file that someone else may control: a symbolic link, a FIFO or a device is refused and so is a file
/// larger than `max` bytes. `None` when it does not exist.
pub fn read_untrusted(path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nofollow() | OFlags::NONBLOCK.bits() as i32)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    let md = file.metadata()?;
    if !md.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if md.len() > max {
        bail!("{} is larger than {max} bytes", path.display());
    }
    let mut buf = Vec::new();
    file.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        bail!("{} is larger than {max} bytes", path.display());
    }
    Ok(Some(buf))
}

/// An exclusive advisory lock (`flock`) held until it is dropped.
#[derive(Debug)]
pub struct FileLock {
    _file: File,
}

/// Takes the exclusive lock on `path` (created root-only if missing). With `wait` false it returns `None` at once when
/// another process holds it.
pub fn lock(path: &Path, wait: bool) -> Result<Option<FileLock>> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nofollow())
        .open(path)
        .with_context(|| format!("opening the lock {}", path.display()))?;
    let op = if wait {
        FlockOperation::LockExclusive
    } else {
        FlockOperation::NonBlockingLockExclusive
    };
    loop {
        match flock(&file, op) {
            Ok(()) => return Ok(Some(FileLock { _file: file })),
            Err(Errno::INTR) => continue,
            Err(Errno::WOULDBLOCK) if !wait => return Ok(None),
            Err(e) => {
                return Err(std::io::Error::from(e))
                    .with_context(|| format!("locking {}", path.display()))
            }
        }
    }
}

/// Runs `f` while holding the exclusive lock on `path`, waiting for it if another process has it. Use it around every
/// read-modify-write of a file that more than one process writes.
pub fn with_lock<T>(path: &Path, f: impl FnOnce() -> T) -> Result<T> {
    let _guard = lock(path, true)?;
    Ok(f())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode_of(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn creates_the_file_with_the_exact_mode_whatever_the_umask() {
        let d = tempfile::tempdir().unwrap();
        for mode in [0o600, 0o640, 0o644] {
            let t = d.path().join(format!("f{mode:o}"));
            write_new(&t, b"x", mode, None).unwrap();
            assert_eq!(mode_of(&t), mode);
            assert_eq!(std::fs::read(&t).unwrap(), b"x");
        }
        let entries = std::fs::read_dir(d.path()).unwrap().count();
        assert_eq!(entries, 3, "no temporary file is left behind");
    }

    #[test]
    fn a_symlink_planted_at_the_old_temporary_name_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let victim = d.path().join("victim");
        let t = d.path().join("token");
        std::os::unix::fs::symlink(&victim, d.path().join("token.firstboot-tmp")).unwrap();
        write_new(&t, b"secret", 0o600, None).unwrap();
        assert!(!victim.exists(), "the link target was never created");
        assert!(std::fs::symlink_metadata(&t).unwrap().is_file());
    }

    #[test]
    fn a_symlink_at_the_target_is_replaced_not_written_through() {
        let d = tempfile::tempdir().unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        let t = d.path().join("token");
        std::os::unix::fs::symlink(&victim, &t).unwrap();
        write_new(&t, b"secret", 0o600, None).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(std::fs::read(&t).unwrap(), b"secret");
        assert!(std::fs::symlink_metadata(&t).unwrap().is_file());
    }

    #[test]
    fn the_owner_is_set_on_the_descriptor() {
        let d = tempfile::tempdir().unwrap();
        let probe = d.path().join("probe");
        std::fs::write(&probe, "").unwrap();
        let md = std::fs::metadata(&probe).unwrap();
        let t = d.path().join("owned");
        write_new(&t, b"x", 0o600, Some((md.uid(), md.gid()))).unwrap();
        let got = std::fs::metadata(&t).unwrap();
        assert_eq!((got.uid(), got.gid()), (md.uid(), md.gid()));
    }

    #[test]
    fn read_untrusted_refuses_links_big_files_and_non_files() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, "hello").unwrap();
        assert_eq!(read_untrusted(&f, 10).unwrap().unwrap(), b"hello");
        assert!(read_untrusted(&f, 4).is_err());
        assert!(read_untrusted(&d.path().join("none"), 10)
            .unwrap()
            .is_none());
        let l = d.path().join("l");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert!(read_untrusted(&l, 10).is_err());
        assert!(read_untrusted(d.path(), 10).is_err());
    }

    #[test]
    fn the_lock_is_exclusive() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub/x.lock");
        let first = lock(&p, false).unwrap().expect("free lock");
        assert!(lock(&p, false).unwrap().is_none(), "held: refused");
        drop(first);
        assert!(lock(&p, false).unwrap().is_some(), "released: free again");
        assert_eq!(with_lock(&p, || 7).unwrap(), 7);
    }
}
