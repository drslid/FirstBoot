//! The redaction layer: nothing that looks like a secret leaves the server.
//!
//! It runs on every result of every tool, on text and on structured data, so a CLI that forgets
//! to hide a value (or a container log that prints one) still cannot leak it to a model.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

pub const MASK: &str = "[redacted]";

static PEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE|SECRET)[A-Z ]*-----.*?(-----END [A-Z ]*-----|$)").unwrap()
});
static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}").unwrap());
static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*").unwrap()
});
static KV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b([A-Za-z0-9_.-]*(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|preshared[_-]?key|credential|authorization|cookie|session[_-]?id|dsn|client[_-]?secret|access[_-]?key)[A-Za-z0-9_.-]*)(\s*[:=]\s*|"\s*:\s*")("[^"]*"|'[^']*'|[^\s,;"'}&]+)"#,
    )
    .unwrap()
});
static URL_CREDS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@").unwrap());
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,}\b").unwrap()
});
static WG_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Za-z0-9+/]{43}=").unwrap());
static LONG_OPAQUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_+/=-]{40,}").unwrap());
static CARD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:\d[ -]?){12,18}\d\b").unwrap());

fn luhn(digits: &str) -> bool {
    let ds: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&ds.len()) {
        return false;
    }
    let sum: u32 = ds
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 {
                    x - 9
                } else {
                    x
                }
            } else {
                *d
            }
        })
        .sum();
    #[allow(clippy::manual_is_multiple_of)]
    // is_multiple_of needs a newer Rust than the workspace minimum
    let valid = sum % 10 == 0;
    valid
}

/// Remove secrets from free text.
pub fn redact_text(input: &str) -> String {
    let s = PEM.replace_all(input, MASK);
    let s = URL_CREDS.replace_all(&s, "${1}[redacted]@");
    let s = BEARER.replace_all(&s, "$1 [redacted]");
    let s = JWT.replace_all(&s, MASK);
    let s = KV.replace_all(&s, |c: &regex::Captures| {
        let sep = &c[4];
        let quoted = c[5].starts_with('"') || c[5].starts_with('\'');
        let q = if quoted { &c[5][..1] } else { "" };
        format!("{}{sep}{q}{MASK}{q}", &c[1])
    });
    let s = EMAIL.replace_all(&s, "[email]");
    let s = WG_KEY.replace_all(&s, MASK);
    // Long opaque strings are secrets unless they are a plain hex digest of an image.
    let s = LONG_OPAQUE.replace_all(&s, |c: &regex::Captures| {
        let m = &c[0];
        let digest = m.len() == 64 && m.bytes().all(|b| b.is_ascii_hexdigit());
        let is_path_like = m.contains('/') && m.matches('/').count() > 2;
        if digest
            || is_path_like
            || !(m.bytes().any(|b| b.is_ascii_digit())
                && m.bytes().any(|b| b.is_ascii_alphabetic()))
        {
            m.to_string()
        } else {
            MASK.to_string()
        }
    });
    CARD.replace_all(&s, |c: &regex::Captures| {
        if luhn(&c[0]) {
            "[card]".to_string()
        } else {
            c[0].to_string()
        }
    })
    .into_owned()
}

fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "api-key",
        "private_key",
        "privatekey",
        "preshared",
        "credential",
        "authorization",
        "cookie",
        "totp",
        "recovery",
        "vault",
        "dsn",
        "env_value",
    ]
    .iter()
    .any(|s| k.contains(s))
}

/// Remove secrets from structured data: values of secret-looking keys, and every string.
pub fn redact_value(v: &mut Value) {
    match v {
        Value::String(s) => *s = redact_text(s),
        Value::Array(a) => a.iter_mut().for_each(redact_value),
        Value::Object(m) => {
            for (k, val) in m.iter_mut() {
                if is_secret_key(k) && !val.is_null() && !val.is_boolean() && !val.is_number() {
                    *val = Value::String(MASK.into());
                } else {
                    redact_value(val);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hides_common_secrets() {
        let cases = [
            "Authorization: Bearer abcdef1234567890abcdef",
            "password=hunter2hunter2",
            "DB_PASSWORD: s3cr3t!",
            "export API_KEY=\"sk-live-1234567890\"",
            "postgres://admin:pa55w0rd@db:5432/app",
            "{\"access_token\":\"abc123def456\"}",
            "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
            "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJvd25lciJ9.c2lnbmF0dXJl",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef\n-----END OPENSSH PRIVATE KEY-----",
            "ghp_0123456789abcdefghijklmnopqrstuvwxyz0123",
        ];
        for c in cases {
            let out = redact_text(c);
            assert!(out.contains(MASK), "not redacted: {c} -> {out}");
            for secret in [
                "abcdef1234567890",
                "hunter2",
                "s3cr3t",
                "sk-live",
                "pa55w0rd",
                "abc123def456",
                "yAnz5TF",
                "c2lnbmF0",
                "ghp_0123",
            ] {
                assert!(!out.contains(secret), "{secret} leaked in {out}");
            }
        }
    }

    #[test]
    fn hides_emails_and_cards_keeps_normal_text() {
        assert_eq!(
            redact_text("mail alice@example.com now"),
            "mail [email] now"
        );
        assert!(redact_text("card 4111 1111 1111 1111 ok").contains("[card]"));
        let normal = "container shop restarted in 3 s, port 8080, version 1.2.3, id 1234567890123";
        assert_eq!(redact_text(normal), normal);
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(redact_text(digest), digest);
    }

    #[test]
    fn hostile_long_inputs_are_redacted_quickly() {
        let started = std::time::Instant::now();
        for s in [
            "A".repeat(64_000),
            "a=".repeat(32_000),
            "password".repeat(8_000),
            "1 ".repeat(32_000),
            format!("{}@{}", "a".repeat(30_000), "b".repeat(30_000)),
            "token ".repeat(10_000),
        ] {
            let _ = redact_text(&s);
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn structured_keys_and_nested_strings() {
        let mut v = json!({"name":"shop","env":{"DB_PASSWORD":"x","PORT":"80"},"api_token":"zzz","list":["token: abcdefgh12345678"],"count":3});
        redact_value(&mut v);
        assert_eq!(v["env"]["DB_PASSWORD"], MASK);
        assert_eq!(v["api_token"], MASK);
        assert_eq!(v["env"]["PORT"], "80");
        assert_eq!(v["count"], 3);
        assert!(!v["list"][0].as_str().unwrap().contains("abcdefgh"));
    }
}
