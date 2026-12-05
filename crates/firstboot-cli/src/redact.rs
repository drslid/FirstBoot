//! Redaction for logs and for `firstboot doctor --bundle`: no secret may leave the machine in a bundle.
//!
//! Three rules, applied line by line: the value after a sensitive key is dropped; a word that looks like a key,
//! a token or a hash is dropped; e-mail addresses, credentials in URLs and the last byte of public IPv4 addresses are masked.

const KEYWORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "privatekey",
    "private_key",
    "presharedkey",
    "preshared",
    "authorization",
    "bearer",
    "credential",
    "access_key",
    "auth_key",
    "cookie",
    "totp",
    "otp_seed",
];

pub const MASK: &str = "[redacted]";

pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        out.push_str(&redact_line(line));
        out.push('\n');
    }
    out
}

pub fn redact_line(line: &str) -> String {
    scan_words(&mask_values(line))
}

fn mask_values(line: &str) -> String {
    // an ASCII-only lowercase copy keeps every byte offset, so the offsets are valid in the original text
    let mut result = line.to_string();
    let mut from = 0;
    loop {
        let lower_now = result.to_ascii_lowercase();
        let Some((kw_pos, kw)) = KEYWORDS
            .iter()
            .filter_map(|k| lower_now[from..].find(k).map(|p| (p + from, *k)))
            .min_by_key(|(p, _)| *p)
        else {
            break;
        };
        let mut i = kw_pos + kw.len();
        let bytes = result.as_bytes();
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
        {
            i += 1;
        }
        // an optional closing quote, spaces, then a separator
        let mut j = i;
        while j < bytes.len()
            && (bytes[j] == b'"' || bytes[j] == b'\'' || bytes[j] == b' ' || bytes[j] == b'\t')
        {
            j += 1;
        }
        if j >= bytes.len() || (bytes[j] != b'=' && bytes[j] != b':') {
            from = kw_pos + kw.len();
            continue;
        }
        j += 1;
        while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
            j += 1;
        }
        let start = j;
        let end = if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
            let q = bytes[j];
            let s = j + 1;
            let e = bytes[s..]
                .iter()
                .position(|b| *b == q)
                .map(|p| s + p)
                .unwrap_or(bytes.len());
            // keep the quotes: mask what is between them
            result.replace_range(s..e, MASK);
            from = s + MASK.len();
            continue;
        } else if kw == "authorization" || kw == "bearer" {
            bytes.len()
        } else {
            bytes[start..]
                .iter()
                .position(|b| *b == b' ' || *b == b',' || *b == b'\t' || *b == b'}')
                .map(|p| start + p)
                .unwrap_or(bytes.len())
        };
        if end > start {
            result.replace_range(start..end, MASK);
        }
        from = start + MASK.len();
    }
    result
}

fn is_separator(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | '<' | '>' | '(' | ')' | ',' | ';' | '[' | ']' | '{' | '}' | '|'
        )
}

fn scan_words(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut word = String::new();
    for c in line.chars() {
        if is_separator(c) {
            out.push_str(&mask_word(&word));
            word.clear();
            out.push(c);
        } else {
            word.push(c);
        }
    }
    out.push_str(&mask_word(&word));
    out
}

fn mask_word(w: &str) -> String {
    if w.is_empty() || w == MASK {
        return w.to_string();
    }
    if let Some((scheme, rest)) = w.split_once("://") {
        if let Some((cred, host)) = rest.split_once('@') {
            if !cred.contains('/') {
                return format!("{scheme}://{MASK}@{}", mask_word(host));
            }
        }
    }
    if is_email(w) {
        return "[email]".into();
    }
    if w.starts_with("AKIA")
        && w.len() == 20
        && w.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        || w.starts_with("fbmcp_")
        || w.starts_with("ghp_")
        || w.starts_with("xoxb-")
    {
        return MASK.into();
    }
    if looks_like_secret(w) {
        return MASK.into();
    }
    if let Some(masked) = mask_ipv4(w) {
        return masked;
    }
    w.to_string()
}

fn is_email(w: &str) -> bool {
    let Some((local, domain)) = w.split_once('@') else {
        return false;
    };
    let tld = domain.rsplit('.').next().unwrap_or("");
    !local.is_empty()
        && local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c))
        && domain.contains('.')
        && tld.len() >= 2
        && tld.chars().all(|c| c.is_ascii_alphabetic())
        && !w.contains("://")
}

/// 32 characters or more of base64, hex or url-safe characters, mixing letters and digits: a key, a token or a hash.
fn looks_like_secret(w: &str) -> bool {
    let w = w.trim_end_matches(':');
    w.len() >= 32
        && !w.starts_with('/')
        && w.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c))
        && w.chars().any(|c| c.is_ascii_digit())
        && w.chars().any(|c| c.is_ascii_alphabetic())
        && w.matches('-').count() < 4
}

fn mask_ipv4(w: &str) -> Option<String> {
    let (host, port) = match w.split_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h, Some(p)),
        Some(_) => return None,
        None => (w, None),
    };
    let ip: std::net::Ipv4Addr = host.parse().ok()?;
    if crate::util::is_private(std::net::IpAddr::V4(ip)) || ip.is_unspecified() {
        return None;
    }
    let o = ip.octets();
    Some(format!(
        "{}.{}.{}.x{}",
        o[0],
        o[1],
        o[2],
        port.map(|p| format!(":{p}")).unwrap_or_default()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WG_KEY: &str = "YNqHbfBQKaGvzefSZ4q6mVa3gZzDi6tsLLWb7e8P3H8=";

    #[test]
    fn values_after_sensitive_keys_are_dropped() {
        let cases = [
            (
                "PrivateKey = YNqHbfBQKaGvzefSZ4q6mVa3gZzDi6tsLLWb7e8P3H8=",
                "hunter2",
            ),
            ("RESTIC_PASSWORD=hunter2-supersecret", "hunter2"),
            ("  \"api_key\": \"abc123secretvalue\",", "abc123secretvalue"),
            ("Authorization: Bearer abc.def.ghi", "abc.def"),
            (
                "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG",
                "wJalr",
            ),
            ("token: s3cr3t", "s3cr3t"),
        ];
        for (line, secret) in cases {
            let r = redact_line(line);
            assert!(!r.contains(secret) && !r.contains(WG_KEY), "{line} -> {r}");
            assert!(r.contains(MASK), "{line} -> {r}");
        }
    }

    #[test]
    fn a_line_with_accents_is_still_masked() {
        let r = redact_line("clé de l'été: password=hunter2 pour Zoë");
        assert!(!r.contains("hunter2"), "{r}");
        assert!(r.starts_with("clé de l'été:"));
    }

    #[test]
    fn json_shape_is_kept() {
        assert_eq!(
            redact_line("{\"token\": \"abc\", \"name\": \"x\"}"),
            "{\"token\": \"[redacted]\", \"name\": \"x\"}"
        );
    }

    #[test]
    fn keys_hashes_emails_and_urls() {
        assert_eq!(
            redact_line(&format!("peer {WG_KEY} connected")),
            "peer [redacted] connected"
        );
        assert_eq!(redact_line("AKIAIOSFODNN7EXAMPLE"), MASK);
        assert_eq!(
            redact_line("mail to anna@example.com now"),
            "mail to [email] now"
        );
        assert_eq!(
            redact_line("repo https://user:pw123@host.example/path"),
            "repo https://[redacted]@host.example/path"
        );
        assert_eq!(
            redact_line("from 203.0.113.77 port 22"),
            "from 203.0.113.x port 22"
        );
        assert_eq!(redact_line("from 10.44.0.2:51820"), "from 10.44.0.2:51820");
        assert_eq!(redact_line("fbmcp_0123456789abcdef"), MASK);
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        for l in [
            "Failed password for root from 10.0.0.5 port 22 ssh2",
            "image louislam/uptime-kuma:1@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "/var/lib/firstboot/backups/etc__ssh__sshd_config.d__00-firstboot.conf.orig",
            "Dec 05 14:00 firstboot[12]: [ OK ] SSH hardened",
            "nginx version: nginx/1.24.0",
        ] {
            assert_eq!(redact_line(l), l);
        }
    }
}
