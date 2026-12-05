//! Access tokens: compact JWTs signed with Ed25519 (`alg: EdDSA`).
//!
//! The signing key is a 32-byte seed kept in `signing.key` (mode 0600). Verification is strict:
//! the algorithm is fixed (a token naming any other algorithm, including `none`, is refused),
//! and issuer, audience, expiry and not-before are all checked.

use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::util;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub nbf: u64,
    pub jti: String,
    /// Space-separated scopes.
    pub scope: String,
    pub client_id: String,
    pub grant: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    #[error("malformed token")]
    Malformed,
    #[error("bad signature")]
    Signature,
    #[error("wrong issuer")]
    Issuer,
    #[error("wrong audience")]
    Audience,
    #[error("expired")]
    Expired,
    #[error("not yet valid")]
    NotYetValid,
}

pub struct TokenSigner {
    key: SigningKey,
    kid: String,
}

/// Maximum accepted size of a token, before any parsing.
const MAX_TOKEN_LEN: usize = 2048;
const LEEWAY: u64 = 5;

impl TokenSigner {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let key = SigningKey::from_bytes(&seed);
        let kid = util::sha256_hex(key.verifying_key().as_bytes())[..16].to_string();
        Self { key, kid }
    }

    /// Load the key, creating it (mode 0600) on first start.
    pub fn load_or_create(path: &Path) -> std::io::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(s) => {
                let bytes = util::b64_decode(s.trim())
                    .filter(|b| b.len() == 32)
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "signing.key is not a 32-byte key",
                        )
                    })?;
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&bytes);
                Ok(Self::from_seed(seed))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let seed = util::random_bytes::<32>();
                util::write_atomic(path, util::b64(&seed).as_bytes(), 0o600)?;
                Ok(Self::from_seed(seed))
            }
            Err(e) => Err(e),
        }
    }

    pub fn sign(&self, claims: &Claims) -> String {
        let header = serde_json::json!({"alg":"EdDSA","typ":"at+jwt","kid":self.kid});
        let h = util::b64(header.to_string().as_bytes());
        let p = util::b64(&serde_json::to_vec(claims).expect("claims serialize"));
        let signing_input = format!("{h}.{p}");
        let sig: Signature = self.key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", util::b64(&sig.to_bytes()))
    }

    pub fn verifier(&self) -> TokenVerifier {
        TokenVerifier {
            key: self.key.verifying_key(),
        }
    }
}

#[derive(Clone)]
pub struct TokenVerifier {
    key: VerifyingKey,
}

impl TokenVerifier {
    /// Check signature, issuer, audience and times. Returns the claims.
    pub fn verify(
        &self,
        token: &str,
        issuer: &str,
        audience: &str,
        now: u64,
    ) -> Result<Claims, JwtError> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(JwtError::Malformed);
        }
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(JwtError::Malformed);
        };
        let header: Value =
            serde_json::from_slice(&util::b64_decode(h).ok_or(JwtError::Malformed)?)
                .map_err(|_| JwtError::Malformed)?;
        if header.get("alg").and_then(Value::as_str) != Some("EdDSA") {
            return Err(JwtError::Malformed);
        }
        let sig_bytes = util::b64_decode(s).ok_or(JwtError::Malformed)?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| JwtError::Malformed)?;
        self.key
            .verify_strict(format!("{h}.{p}").as_bytes(), &sig)
            .map_err(|_| JwtError::Signature)?;
        let claims: Claims =
            serde_json::from_slice(&util::b64_decode(p).ok_or(JwtError::Malformed)?)
                .map_err(|_| JwtError::Malformed)?;
        if claims.iss != issuer {
            return Err(JwtError::Issuer);
        }
        if claims.aud != audience {
            return Err(JwtError::Audience);
        }
        if claims.exp.saturating_add(LEEWAY) < now {
            return Err(JwtError::Expired);
        }
        if claims.nbf > now.saturating_add(LEEWAY) {
            return Err(JwtError::NotYetValid);
        }
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(now: u64) -> Claims {
        Claims {
            iss: "https://mcp.example.com".into(),
            sub: "owner".into(),
            aud: "https://mcp.example.com/mcp".into(),
            exp: now + 600,
            iat: now,
            nbf: now,
            jti: "j".into(),
            scope: "read".into(),
            client_id: "c".into(),
            grant: "g".into(),
        }
    }

    #[test]
    fn roundtrip_and_every_check() {
        let s = TokenSigner::from_seed([7; 32]);
        let v = s.verifier();
        let now = 1_000_000;
        let t = s.sign(&claims(now));
        let (iss, aud) = ("https://mcp.example.com", "https://mcp.example.com/mcp");
        assert_eq!(v.verify(&t, iss, aud, now).unwrap().sub, "owner");
        assert_eq!(
            v.verify(&t, "https://evil", aud, now),
            Err(JwtError::Issuer)
        );
        assert_eq!(
            v.verify(&t, iss, "https://mcp.example.com/other", now),
            Err(JwtError::Audience)
        );
        assert_eq!(v.verify(&t, iss, aud, now + 700), Err(JwtError::Expired));
        assert_eq!(
            v.verify(&t, iss, aud, now - 100),
            Err(JwtError::NotYetValid)
        );
        // A token signed by another key is refused.
        let other = TokenSigner::from_seed([8; 32]).sign(&claims(now));
        assert_eq!(v.verify(&other, iss, aud, now), Err(JwtError::Signature));
        // Tampered payload.
        let mut parts: Vec<String> = t.split('.').map(str::to_string).collect();
        let mut c = claims(now);
        c.scope = "admin".into();
        parts[1] = util::b64(&serde_json::to_vec(&c).unwrap());
        assert_eq!(
            v.verify(&parts.join("."), iss, aud, now),
            Err(JwtError::Signature)
        );
    }

    #[test]
    fn refuses_none_and_other_algorithms() {
        let s = TokenSigner::from_seed([7; 32]);
        let v = s.verifier();
        let now = 1_000_000;
        let p = util::b64(&serde_json::to_vec(&claims(now)).unwrap());
        for alg in ["none", "HS256", "RS256"] {
            let h = util::b64(format!("{{\"alg\":\"{alg}\"}}").as_bytes());
            for sig in ["", "AAAA"] {
                let t = format!("{h}.{p}.{sig}");
                assert!(v
                    .verify(
                        &t,
                        "https://mcp.example.com",
                        "https://mcp.example.com/mcp",
                        now
                    )
                    .is_err());
            }
        }
        for junk in ["", "a.b", "a.b.c.d", "....", &"x".repeat(5000)] {
            assert!(v.verify(junk, "i", "a", now).is_err());
        }
    }

    #[test]
    fn key_is_persisted() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("signing.key");
        let a = TokenSigner::load_or_create(&p).unwrap();
        let b = TokenSigner::load_or_create(&p).unwrap();
        let t = a.sign(&claims(10));
        assert!(b
            .verifier()
            .verify(
                &t,
                "https://mcp.example.com",
                "https://mcp.example.com/mcp",
                10
            )
            .is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
