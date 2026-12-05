//! Reading a certificate and deciding when it must be renewed. Pure functions, no network.

use anyhow::{anyhow, bail, Context, Result};
use instant_acme::CertificateIdentifier;
use rustls_pki_types::CertificateDer;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;
use x509_parser::pem::parse_x509_pem;

/// What FirstBoot needs to know about a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    pub not_before: i64,
    pub not_after: i64,
    pub names: Vec<String>,
    /// `<AKI>.<serial>`, the identifier that ARI (RFC 9773) uses; `None` when the certificate has no AKI.
    pub ari_id: Option<String>,
    pub serial_hex: String,
}

/// Parses the first certificate of a PEM chain.
pub fn parse_pem(pem: &str) -> Result<CertInfo> {
    let (_, block) =
        parse_x509_pem(pem.as_bytes()).map_err(|e| anyhow!("not a PEM certificate: {e}"))?;
    let (_, cert) =
        parse_x509_certificate(&block.contents).map_err(|e| anyhow!("not a certificate: {e}"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::DNSName(d) = n {
                names.push(d.to_string());
            }
        }
    }
    let der = CertificateDer::from(block.contents.clone());
    let ari_id = CertificateIdentifier::try_from(&der)
        .ok()
        .map(|id| id.to_string());
    Ok(CertInfo {
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        names,
        ari_id,
        serial_hex: cert.raw_serial_as_string(),
    })
}

/// Why a certificate is, or is not, due.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Due {
    No { reason: String },
    Yes { reason: String },
}

impl Due {
    pub fn is_due(&self) -> bool {
        matches!(self, Due::Yes { .. })
    }
    pub fn reason(&self) -> &str {
        match self {
            Due::No { reason } | Due::Yes { reason } => reason,
        }
    }
}

/// Without ARI: renew at two thirds of the certificate's lifetime, never at a fixed number of days
/// (Let's Encrypt moves from 90 to 64 and then 45 days).
pub fn lifetime_due(info: &CertInfo, now: i64) -> Due {
    let life = (info.not_after - info.not_before).max(1);
    let due_at = info.not_before + life * 2 / 3;
    if now >= info.not_after {
        Due::Yes {
            reason: "the certificate has expired".into(),
        }
    } else if now >= due_at {
        Due::Yes {
            reason: format!("past two thirds of its {} day lifetime", life / 86_400),
        }
    } else {
        Due::No {
            reason: format!("valid for {} more days", (info.not_after - now) / 86_400),
        }
    }
}

/// With ARI: renew inside the window the CA suggests. The moment inside the window is spread by the certificate's
/// serial number, so that renewals do not all happen at the same second and a rerun gives the same answer.
pub fn ari_due(info: &CertInfo, window_start: i64, window_end: i64, now: i64) -> Due {
    if now < window_start {
        return Due::No {
            reason: "the CA suggests renewing later (ARI)".into(),
        };
    }
    let span = (window_end - window_start).max(0);
    let offset = if span == 0 {
        0
    } else {
        (fnv(info.serial_hex.as_bytes()) % (span as u64 + 1)) as i64
    };
    if now >= window_start + offset {
        Due::Yes {
            reason: "inside the renewal window the CA suggests (ARI)".into(),
        }
    } else {
        Due::No {
            reason: "inside the ARI window, waiting for this certificate's turn".into(),
        }
    }
}

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// A name that is safe to use as a directory name and as an ACME DNS identifier (no wildcard: HTTP-01 cannot issue one).
pub fn valid_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 253 {
        bail!("a domain name must have 1 to 253 characters");
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        bail!("`{name}` is not a valid domain name");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
    {
        bail!("`{name}`: use lower-case letters, digits, dashes and dots only (no wildcard: HTTP-01 cannot issue one)");
    }
    if name
        .split('.')
        .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        bail!("`{name}` is not a valid domain name");
    }
    Ok(())
}

/// Splits a chain into its certificates, to check that the file is whole.
pub fn count_certs(pem: &str) -> usize {
    pem.matches("-----BEGIN CERTIFICATE-----").count()
}

pub fn read_info(path: &std::path::Path) -> Result<CertInfo> {
    let pem =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse_pem(&pem)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(not_before: i64, not_after: i64) -> CertInfo {
        CertInfo {
            not_before,
            not_after,
            names: vec![],
            ari_id: None,
            serial_hex: "01:02:03".into(),
        }
    }

    #[test]
    fn renews_at_two_thirds_of_any_lifetime() {
        let day = 86_400;
        for life in [90, 64, 45] {
            let i = info(0, life * day);
            assert!(
                !lifetime_due(&i, life * day * 2 / 3 - 1).is_due(),
                "{life} days, just before"
            );
            assert!(
                lifetime_due(&i, life * day * 2 / 3).is_due(),
                "{life} days, at two thirds"
            );
        }
        assert!(lifetime_due(&info(0, 10), 11).is_due());
    }

    #[test]
    fn ari_window_is_respected_and_stable() {
        let i = info(0, 1_000_000);
        assert!(!ari_due(&i, 500, 900, 499).is_due());
        assert!(ari_due(&i, 500, 900, 900).is_due());
        let a = ari_due(&i, 500, 900, 700);
        assert_eq!(a, ari_due(&i, 500, 900, 700));
        assert!(ari_due(&i, 500, 500, 500).is_due());
    }

    #[test]
    fn a_real_certificate_is_read() {
        let mut params = rcgen::CertificateParams::new(vec![
            "example.com".to_string(),
            "www.example.com".to_string(),
        ])
        .unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2026, 4, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let info = parse_pem(&cert.pem()).unwrap();
        assert_eq!(info.names, vec!["example.com", "www.example.com"]);
        assert_eq!(info.not_after - info.not_before, 90 * 86_400);
        assert!(
            info.ari_id.is_none(),
            "a self-signed test certificate has no authority key identifier"
        );
        assert!(!lifetime_due(&info, info.not_before + 59 * 86_400).is_due());
        assert!(lifetime_due(&info, info.not_before + 61 * 86_400).is_due());
        assert_eq!(count_certs(&cert.pem()), 1);
        assert!(parse_pem("not a certificate").is_err());
    }

    #[test]
    fn names_are_checked() {
        assert!(valid_name("example.com").is_ok());
        assert!(valid_name("203-0-113-10.sslip.io").is_ok());
        for bad in [
            "",
            "*.example.com",
            "Example.com",
            "a..b",
            ".a",
            "a/b",
            "../x",
            "-a.com",
            "a b",
        ] {
            assert!(valid_name(bad).is_err(), "{bad}");
        }
    }
}
