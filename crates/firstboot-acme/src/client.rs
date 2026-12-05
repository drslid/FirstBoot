//! The ACME client: account, order, HTTP-01 through the webroot, certificate files, renewal checks.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, CertificateIdentifier, ChallengeType,
    Error as AcmeError, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rustls_pki_types::CertificateDer;
use x509_parser::pem::parse_x509_pem;

use crate::cert::{self, ari_due, lifetime_due, Due};
use crate::store::{make_dir, write_atomic, Config};
use crate::Issued;

fn runtime() -> Result<tokio::runtime::Runtime> {
    crate::init_tls();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn account(cfg: &Config, create: bool) -> Result<Account> {
    let builder = match &cfg.ca_file {
        Some(p) => Account::builder_with_root(p)
            .with_context(|| format!("reading the CA file {}", p.display()))?,
        None => Account::builder()?,
    };
    let file = cfg.account_file();
    if let Ok(bytes) = std::fs::read(&file) {
        let creds: AccountCredentials = serde_json::from_slice(&bytes)
            .with_context(|| format!("reading {}", file.display()))?;
        return Ok(builder.from_credentials(creds).await?);
    }
    if !create {
        bail!("no ACME account yet for {}", cfg.directory_url);
    }
    let contact = cfg.contact.as_ref().map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (account, creds) = builder
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            cfg.directory_url.clone(),
            None,
        )
        .await
        .context("creating the ACME account")?;
    make_dir(&cfg.account_dir, 0o700)?;
    write_atomic(&file, &serde_json::to_vec_pretty(&creds)?, 0o600)?;
    Ok(account)
}

/// A token from the CA becomes a file name: accept only what the RFC allows (base64url).
fn safe_token(token: &str) -> Result<&str> {
    if token.is_empty()
        || token.len() > 128
        || !token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("the CA sent a challenge token that is not base64url");
    }
    Ok(token)
}

fn identifier_of(pem: &str) -> Option<CertificateIdentifier<'static>> {
    let (_, block) = parse_x509_pem(pem.as_bytes()).ok()?;
    CertificateIdentifier::try_from(&CertificateDer::from(block.contents))
        .ok()
        .map(CertificateIdentifier::into_owned)
}

/// Issues a certificate for `name` and writes it to `<certs_dir>/<name>/`. HTTP-01 only: one certificate per name.
pub fn issue(cfg: &Config, name: &str) -> Result<Issued> {
    cert::valid_name(name)?;
    runtime()?.block_on(issue_async(cfg, name))
}

async fn issue_async(cfg: &Config, name: &str) -> Result<Issued> {
    let account = account(cfg, true).await?;
    let dir = cfg.cert_dir(name);
    let chain_path = dir.join("fullchain.pem");
    let key_path = dir.join("privkey.pem");
    let replaces = std::fs::read_to_string(&chain_path)
        .ok()
        .and_then(|p| identifier_of(&p));

    let identifiers = [Identifier::Dns(name.to_string())];
    let mut replaced = false;
    let mut order = match replaces {
        Some(id) => match account
            .new_order(&NewOrder::new(&identifiers).replaces(id))
            .await
        {
            Ok(o) => {
                replaced = true;
                o
            }
            // The CA does not offer ARI, or does not accept the old certificate: a plain new order.
            Err(_) => account.new_order(&NewOrder::new(&identifiers)).await?,
        },
        None => account.new_order(&NewOrder::new(&identifiers)).await?,
    };

    let mut created: Vec<PathBuf> = Vec::new();
    let validated = async {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => bail!("the CA says the authorization for {name} is {other:?}"),
            }
            let mut challenge = authz.challenge(ChallengeType::Http01).ok_or_else(|| anyhow!("the CA offers no HTTP-01 challenge"))?;
            let token = safe_token(&challenge.token)?.to_string();
            let file = cfg.webroot.join(".well-known/acme-challenge").join(&token);
            make_dir(&cfg.webroot.join(".well-known/acme-challenge"), 0o755)?;
            write_atomic(&file, challenge.key_authorization().as_str().as_bytes(), 0o644)?;
            created.push(file);
            challenge.set_ready().await?;
        }
        let status = order.poll_ready(&RetryPolicy::new().timeout(Duration::from_secs(120))).await?;
        if status != OrderStatus::Ready {
            bail!("the CA did not accept the challenge for {name} (order is {status:?}): is port 80 open and does the name point here?");
        }
        Ok(())
    }
    .await;
    for f in &created {
        let _ = std::fs::remove_file(f);
    }
    validated?;

    let key_pem = order.finalize().await?;
    let chain = order
        .poll_certificate(&RetryPolicy::new().timeout(Duration::from_secs(120)))
        .await?;
    let info = cert::parse_pem(&chain)?;
    if !info.names.iter().any(|n| n == name) {
        bail!("the CA's certificate does not name {name}");
    }
    make_dir(&cfg.certs_dir, 0o755)?;
    make_dir(&dir, 0o750)?;
    write_atomic(&key_path, key_pem.as_bytes(), 0o600)?;
    write_atomic(&chain_path, chain.as_bytes(), 0o644)?;
    Ok(Issued {
        name: name.to_string(),
        info,
        fullchain: chain_path,
        privkey: key_path,
        replaced,
    })
}

/// The verdict of a renewal check.
#[derive(Clone, Debug)]
pub struct Renewal {
    pub name: String,
    pub due: Due,
    /// True when the CA's own advice (ARI) decided; false when the two-thirds rule did.
    pub via_ari: bool,
}

/// Asks whether the certificate of `name` should be renewed now: ARI when the CA offers it, two thirds of the lifetime
/// otherwise, and always when less than a day is left.
pub fn renewal_check(cfg: &Config, name: &str, now: i64) -> Result<Renewal> {
    cert::valid_name(name)?;
    let chain_path = cfg.cert_dir(name).join("fullchain.pem");
    let pem = std::fs::read_to_string(&chain_path)
        .with_context(|| format!("reading {}", chain_path.display()))?;
    let info = cert::parse_pem(&pem)?;
    let fallback = lifetime_due(&info, now);
    if now >= info.not_after - 86_400 {
        return Ok(Renewal {
            name: name.into(),
            due: Due::Yes {
                reason: "less than a day of validity is left".into(),
            },
            via_ari: false,
        });
    }
    let Some(id) = identifier_of(&pem) else {
        return Ok(Renewal {
            name: name.into(),
            due: fallback,
            via_ari: false,
        });
    };
    let ari = runtime()?.block_on(async {
        let account = account(cfg, false).await?;
        let (info, _retry) = account.renewal_info(&id).await.map_err(|e| match e {
            AcmeError::Unsupported(what) => anyhow!("the CA does not offer {what}"),
            other => anyhow!(other),
        })?;
        Ok::<_, anyhow::Error>((
            info.suggested_window.start.unix_timestamp(),
            info.suggested_window.end.unix_timestamp(),
        ))
    });
    Ok(match ari {
        Ok((start, end)) => Renewal {
            name: name.into(),
            due: ari_due(&info, start, end, now),
            via_ari: true,
        },
        Err(_) => Renewal {
            name: name.into(),
            due: fallback,
            via_ari: false,
        },
    })
}

/// What happened to one name during `renew_all`.
#[derive(Debug)]
pub enum Outcome {
    Fresh(String),
    Renewed(Issued),
    Failed(String),
}

/// Checks every name under `certs_dir`, renews the ones that are due, and calls `reload` once if any was renewed
/// (the caller runs `nginx -t` and reloads). One failure never stops the others.
pub fn renew_all(cfg: &Config, reload: &mut dyn FnMut() -> Result<()>) -> Vec<(String, Outcome)> {
    let mut names: Vec<String> = std::fs::read_dir(&cfg.certs_dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().join("fullchain.pem").is_file())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    let mut report = Vec::new();
    let mut renewed = false;
    for name in names {
        let outcome = match renewal_check(cfg, &name, now()) {
            Ok(r) if !r.due.is_due() => Outcome::Fresh(r.due.reason().to_string()),
            Ok(_) => match issue(cfg, &name) {
                Ok(i) => {
                    renewed = true;
                    Outcome::Renewed(i)
                }
                Err(e) => Outcome::Failed(format!("{e:#}")),
            },
            Err(e) => Outcome::Failed(format!("{e:#}")),
        };
        report.push((name, outcome));
    }
    if renewed {
        if let Err(e) = reload() {
            report.push(("(reload)".into(), Outcome::Failed(format!("{e:#}"))));
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_that_could_escape_the_webroot_are_refused() {
        assert!(safe_token("abc-DEF_123").is_ok());
        for bad in ["", "../x", "a/b", "a.b", "a b", &"a".repeat(129)] {
            assert!(safe_token(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn renew_all_on_an_empty_directory_does_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::production(
            dir.path().join("w"),
            dir.path().join("c"),
            dir.path().join("a"),
        );
        let mut reloaded = false;
        let report = renew_all(&cfg, &mut || {
            reloaded = true;
            Ok(())
        });
        assert!(report.is_empty() && !reloaded);
    }
}
