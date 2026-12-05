//! Where things live on disk, and how they are written (atomically, with the right mode).

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Everything the ACME client needs to know. All paths are absolute paths on the machine it runs on.
#[derive(Clone, Debug)]
pub struct Config {
    pub directory_url: String,
    /// An e-mail for the CA's account (optional).
    pub contact: Option<String>,
    /// The directory nginx serves under `/.well-known/acme-challenge/` on port 80.
    pub webroot: PathBuf,
    /// `<certs_dir>/<name>/fullchain.pem` and `privkey.pem`.
    pub certs_dir: PathBuf,
    /// One account file per ACME directory (staging, production and a test CA never share a key).
    pub account_dir: PathBuf,
    /// A root certificate to trust for the ACME server's own TLS (a test CA such as Pebble). `None` for a public CA.
    pub ca_file: Option<PathBuf>,
}

impl Config {
    pub fn production(webroot: PathBuf, certs_dir: PathBuf, account_dir: PathBuf) -> Config {
        Config {
            directory_url: crate::LETSENCRYPT_PRODUCTION.into(),
            contact: None,
            webroot,
            certs_dir,
            account_dir,
            ca_file: None,
        }
    }

    pub(crate) fn account_file(&self) -> PathBuf {
        let tag: String = self
            .directory_url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        self.account_dir.join(format!("{tag}.json"))
    }

    pub fn cert_dir(&self, name: &str) -> PathBuf {
        self.certs_dir.join(name)
    }
}

/// Writes `content` to `path` through a temporary file in the same directory, with `mode`, then renames it.
pub(crate) fn write_atomic(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let dir = path.parent().context("a file needs a directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = open_with_mode(&tmp, mode)?;
        f.write_all(content)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn open_with_mode(path: &Path, mode: u32) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))
}

#[cfg(not(unix))]
fn open_with_mode(path: &Path, _mode: u32) -> Result<std::fs::File> {
    std::fs::File::create(path).with_context(|| format!("creating {}", path.display()))
}

#[cfg(unix)]
pub(crate) fn make_dir(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn make_dir(path: &Path, _mode: u32) -> Result<()> {
    std::fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn files_get_their_mode_and_replace_atomically() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a/b/key.pem");
        write_atomic(&p, b"one", 0o600).unwrap();
        write_atomic(&p, b"two", 0o600).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!p.with_extension("tmp").exists());
    }

    #[test]
    fn each_directory_has_its_own_account_file() {
        let mut c = Config::production("/w".into(), "/c".into(), "/a".into());
        let prod = c.account_file();
        c.directory_url = crate::LETSENCRYPT_STAGING.into();
        assert_ne!(prod, c.account_file());
        assert!(prod
            .to_string_lossy()
            .ends_with("acme_v02_api_letsencrypt_org_directory.json"));
    }
}
