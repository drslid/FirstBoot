//! Certificates for FirstBoot, in Rust: ACME with `instant-acme`, HTTP-01 answered through a webroot that nginx serves,
//! certificates stored as `<certs_dir>/<name>/{fullchain.pem,privkey.pem}`, and renewal that follows ACME Renewal
//! Information (RFC 9773) when the CA offers it and two thirds of the lifetime otherwise.
//!
//! The functions block: a short-lived tokio runtime runs inside them, so callers need no async code.

pub mod cert;
mod client;
mod store;

/// Selects `ring` as the process-wide TLS provider (once). Every HTTPS client of FirstBoot calls it first, so that only
/// one crypto library is linked and no client has to guess.
pub fn init_tls() {
    // rustls 0.23.48 marks the `ring` provider as deprecated because it has no post-quantum key exchange; the calls
    // to a CA or to deSEC do not need one, and `ring` keeps the build free of a C toolchain for `aws-lc`.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub use cert::{ari_due, lifetime_due, valid_name, CertInfo, Due};
pub use client::{issue, now, renew_all, renewal_check, Outcome, Renewal};
pub use store::Config;

/// Let's Encrypt directories, for callers that need the URLs.
pub const LETSENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// What `issue` returns.
#[derive(Clone, Debug)]
pub struct Issued {
    pub name: String,
    pub info: CertInfo,
    pub fullchain: std::path::PathBuf,
    pub privkey: std::path::PathBuf,
    /// True when the order told the CA which certificate it replaces (ARI), so the CA can treat it as a renewal.
    pub replaced: bool,
}
