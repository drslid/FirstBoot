//! An exclusive advisory lock (`flock`) on a side file, shared by every process that rewrites the
//! same state file (the server and the `firstboot-mcp` commands).
//!
//! The lock file is opened read-only once it exists, so a process that cannot write it (the file was
//! created by root) can still take the lock.

use std::fs::File;
use std::path::{Path, PathBuf};

/// The lock is released when this value is dropped.
pub struct FileLock {
    _file: File,
}

/// `<path>.lock`
pub fn lock_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".lock");
    PathBuf::from(p)
}

fn open_lock_file(path: &Path) -> std::io::Result<File> {
    match File::open(path) {
        Ok(f) => return Ok(f),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        Err(_) => {}
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
    }
    opts.open(path)?;
    File::open(path)
}

/// Wait for the exclusive lock on `<path>.lock`.
#[cfg(unix)]
pub fn lock_for(path: &Path) -> std::io::Result<FileLock> {
    use std::os::unix::io::AsRawFd;
    let file = open_lock_file(&lock_path(path))?;
    loop {
        // SAFETY: `flock` only reads the descriptor, which `file` keeps open.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(FileLock { _file: file });
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(not(unix))]
pub fn lock_for(path: &Path) -> std::io::Result<FileLock> {
    Ok(FileLock {
        _file: open_lock_file(&lock_path(path))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_holder_waits_for_the_first() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.json");
        let first = lock_for(&p).unwrap();
        let p2 = p.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            let _second = lock_for(&p2).unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx
            .recv_timeout(std::time::Duration::from_millis(150))
            .is_err());
        drop(first);
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("the lock was released");
        t.join().unwrap();
    }
}
