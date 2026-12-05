//! Strict validation of everything that comes from an AI client.
//!
//! Every value ends up as one `argv` element of the `firstboot` command line (never a shell
//! string), so the rules are narrow on purpose: no leading `-`, no path separators where a name
//! is expected, no control characters, short lengths.

use std::net::IpAddr;
use std::sync::LazyLock;

use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Invalid(pub String);

fn bad<T>(msg: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid(msg.into()))
}

static APP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9-]{0,39}$").unwrap());
static LABEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$").unwrap());
static DURATION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[1-9][0-9]{0,3}[mhd]$").unwrap());
static NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9 ._()'-]{0,39}$").unwrap());
static IMAGE_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9]+([._-][a-z0-9]+)*(:[0-9]{1,5})?(/[a-z0-9]+([._-][a-z0-9]+)*)*$").unwrap()
});
static TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$").unwrap());
static DIGEST_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^sha256:[a-f0-9]{64}$").unwrap());
static COMPONENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9-]{0,29}$").unwrap());

/// An application name: lowercase letters, digits and `-`, at most 40 characters.
pub fn app_name(s: &str) -> Result<String, Invalid> {
    if APP_RE.is_match(s) && !s.ends_with('-') {
        Ok(s.to_string())
    } else {
        bad("an app name uses lowercase letters, digits and '-', 1 to 40 characters, and starts with a letter or digit")
    }
}

pub fn component_name(s: &str) -> Result<String, Invalid> {
    if COMPONENT_RE.is_match(s) {
        Ok(s.to_string())
    } else {
        bad("a component name uses lowercase letters, digits and '-'")
    }
}

/// A public DNS name: at least two labels, lowercase, not an IP address.
pub fn domain(s: &str) -> Result<String, Invalid> {
    let d = s.to_ascii_lowercase();
    if d.len() > 253 || d.parse::<IpAddr>().is_ok() {
        return bad("not a valid domain name");
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 || !labels.iter().all(|l| LABEL_RE.is_match(l)) {
        return bad("not a valid domain name (letters, digits and '-', at least two labels)");
    }
    // The last label must not be all digits (it would read as an address).
    if labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return bad("not a valid domain name");
    }
    Ok(d)
}

/// A container image reference: `registry/name:tag` or `name@sha256:digest`.
pub fn image(s: &str) -> Result<String, Invalid> {
    if s.is_empty() || s.len() > 300 {
        return bad("an image reference is 1 to 300 characters");
    }
    let (rest, digest) = match s.split_once('@') {
        Some((r, d)) => {
            if !DIGEST_RE.is_match(d) {
                return bad("the digest must look like sha256:<64 hex characters>");
            }
            (r, Some(d))
        }
        None => (s, None),
    };
    // A tag is the part after the last ':' when that part has no '/' (a registry port has one).
    let (name, tag) = match rest.rsplit_once(':') {
        Some((n, t)) if !t.contains('/') => (n, Some(t)),
        _ => (rest, None),
    };
    if !IMAGE_NAME_RE.is_match(name) {
        return bad("not a valid image name (lowercase letters, digits, '.', '_', '-' and '/')");
    }
    if let Some(t) = tag {
        if !TAG_RE.is_match(t) {
            return bad("not a valid image tag");
        }
    }
    let _ = digest;
    Ok(s.to_string())
}

/// `30m`, `12h`, `7d`.
pub fn duration(s: &str) -> Result<String, Invalid> {
    if DURATION_RE.is_match(s) {
        Ok(s.to_string())
    } else {
        bad("a duration looks like 30m, 12h or 7d")
    }
}

/// A duration of at most 24 hours: `30m`, `12h`, `1d`.
pub fn day_duration(s: &str) -> Result<String, Invalid> {
    duration(s)?;
    let (n, unit) = s.split_at(s.len() - 1);
    let n: u64 = n.parse().map_err(|_| Invalid("bad duration".into()))?;
    let secs = n * match unit {
        "m" => 60,
        "h" => 3600,
        _ => 86_400,
    };
    if secs <= 86_400 {
        Ok(s.to_string())
    } else {
        bad("at most 24 hours: 30m, 12h or 1d")
    }
}

/// A human label (a device name): short, printable, never starting with a dash.
pub fn label(s: &str) -> Result<String, Invalid> {
    if NAME_RE.is_match(s) {
        Ok(s.to_string())
    } else {
        bad("a name uses letters, digits, spaces and . _ - ( ) ', at most 40 characters, and starts with a letter or digit")
    }
}

/// Free text such as a reason: printable, bounded. The leading `-` is judged after trimming (a
/// space in front must not hide it), and invisible or direction-changing characters are refused.
pub fn text(s: &str, max: usize) -> Result<String, Invalid> {
    if s.chars().count() > max {
        return bad(format!("at most {max} characters"));
    }
    let t = s.trim();
    if s.chars().any(|c| c.is_control() || is_format_char(c)) || t.starts_with('-') {
        return bad("no control or invisible characters, and it must not start with '-'");
    }
    Ok(t.to_string())
}

/// Unicode characters that show nothing or change the direction of the text (bidirectional
/// overrides, zero-width characters, the byte order mark): `char::is_control` does not cover them.
pub fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// A public IP address or CIDR. Loopback, private, link-local and unspecified addresses are refused
/// because banning or trusting them is never what a remote assistant should do. The address is
/// returned in its canonical written form, whatever the caller typed.
pub fn public_address(s: &str) -> Result<String, Invalid> {
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let ip: IpAddr = addr
        .parse()
        .map_err(|_| Invalid("not an IP address".into()))?;
    let mut out = ip.to_string();
    if let Some(p) = prefix {
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return bad("bad prefix length");
        }
        let n: u8 = p.parse().map_err(|_| Invalid("bad prefix length".into()))?;
        let min = if ip.is_ipv4() { 16 } else { 32 };
        if n > max || n < min {
            return bad(format!("the prefix must be between /{min} and /{max}"));
        }
        out = format!("{ip}/{n}");
    }
    if !crate::net::is_public_ip(ip) {
        return bad("this address is not a public internet address");
    }
    Ok(out)
}

/// One public address, with or without a `/32` or `/128` that says the same, returned without the
/// prefix: what an assistant may ban. A wider range is refused.
pub fn public_host(s: &str) -> Result<String, Invalid> {
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let ip: IpAddr = addr
        .parse()
        .map_err(|_| Invalid("not an IP address".into()))?;
    let full = if ip.is_ipv4() { "32" } else { "128" };
    if prefix.is_some_and(|p| p != full) {
        return bad("one address only, not a range");
    }
    public_address(&ip.to_string())
}

pub fn int_in(v: i64, min: i64, max: i64) -> Result<i64, Invalid> {
    if (min..=max).contains(&v) {
        Ok(v)
    } else {
        bad(format!("must be between {min} and {max}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_text_is_trimmed_before_the_dash_test_and_hides_nothing() {
        assert_eq!(
            text("  maintenance window ", 80).unwrap(),
            "maintenance window"
        );
        for no in [
            " --force",
            "\t-x",
            "-x",
            "a\u{202e}b",
            "a\u{200b}b",
            "a\u{2066}b",
            "a\u{feff}",
            "a\nb",
        ] {
            assert!(text(no, 80).is_err(), "{no:?}");
        }
        assert_eq!(text("café, déjà vu", 80).unwrap(), "café, déjà vu");
    }

    #[test]
    fn a_ban_is_one_address_for_at_most_a_day() {
        assert_eq!(public_host("8.8.8.8").unwrap(), "8.8.8.8");
        assert_eq!(public_host("8.8.8.8/32").unwrap(), "8.8.8.8");
        assert_eq!(public_host("2A00:1450::1/128").unwrap(), "2a00:1450::1");
        for no in ["8.8.8.0/24", "8.8.8.8/31", "10.0.0.1", "8.8.8.8/", "x"] {
            assert!(public_host(no).is_err(), "{no:?}");
        }
        for ok in ["30m", "90m", "12h", "24h", "1d", "1440m"] {
            assert!(day_duration(ok).is_ok(), "{ok}");
        }
        for no in ["2d", "25h", "1441m", "7d", "0h", "", "1w", "9999d"] {
            assert!(day_duration(no).is_err(), "{no:?}");
        }
    }

    #[test]
    fn addresses_are_written_back_in_canonical_form() {
        assert_eq!(public_address("8.8.8.8").unwrap(), "8.8.8.8");
        assert_eq!(public_address("8.8.8.0/24").unwrap(), "8.8.8.0/24");
        assert_eq!(
            public_address("2A00:1450:4007::0/48").unwrap(),
            "2a00:1450:4007::/48"
        );
        for no in [
            "8.8.8.0/+24",
            "8.8.8.0/",
            "8.8.8.0/024x",
            "8.8.8.0/ 24",
            "8.8.8.0/-1",
        ] {
            assert!(public_address(no).is_err(), "{no:?}");
        }
    }

    #[test]
    fn app_names() {
        for ok in ["shop", "uptime-kuma", "a1"] {
            assert!(app_name(ok).is_ok(), "{ok}");
        }
        for no in [
            "",
            "-x",
            "x-",
            "Shop",
            "a b",
            "a;b",
            "a/b",
            "../etc",
            "a\nb",
            "$(id)",
            "`id`",
            "a|b",
            "a&b",
            &"x".repeat(41),
            "ünï",
        ] {
            assert!(app_name(no).is_err(), "{no:?}");
        }
    }

    #[test]
    fn domains() {
        assert_eq!(domain("App.Example.com").unwrap(), "app.example.com");
        for no in [
            "localhost",
            "1.2.3.4",
            "a..b.com",
            "-a.com",
            "a-.com",
            "a.com;id",
            "a.com/../x",
            "a b.com",
            "$(id).com",
            "evil.com\n",
            "a.1",
            "a_b.com",
            "*.example.com",
            &format!("{}.com", "a".repeat(64)),
        ] {
            assert!(domain(no).is_err(), "{no:?}");
        }
    }

    #[test]
    fn images() {
        for ok in [
            "nginx",
            "nginx:1.27",
            "ghcr.io/louislam/uptime-kuma:1",
            "registry.example.com:5000/team/app:v1.2.3",
            "alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert!(image(ok).is_ok(), "{ok}");
        }
        for no in [
            "",
            "-v /:/host",
            "nginx --privileged",
            "../../x",
            "nginx:",
            "NGINX",
            "a//b",
            "a:b:c",
            "nginx;id",
            "nginx$(id)",
            "nginx\nfoo",
            "nginx@sha256:abc",
            "/etc/passwd",
            "a/../b",
        ] {
            assert!(image(no).is_err(), "{no:?}");
        }
    }

    #[test]
    fn durations_labels_text() {
        assert!(duration("30m").is_ok() && duration("7d").is_ok());
        for no in ["0m", "30", "m", "-1d", "1d;id", "99999d", "1w"] {
            assert!(duration(no).is_err(), "{no}");
        }
        assert!(label("Phone (Alice)").is_ok());
        for no in ["-rf", "", "a\nb", "a;b", "$(id)", "../x", &"a".repeat(41)] {
            assert!(label(no).is_err(), "{no:?}");
        }
        assert!(text("he is a guest", 200).is_ok());
        assert!(text("--force", 200).is_err() && text("a\u{7}b", 200).is_err());
        assert!(text(&"a".repeat(201), 200).is_err());
    }

    #[test]
    fn addresses() {
        for ok in ["9.9.9.7", "2a00:1450::1", "8.8.8.0/24"] {
            assert!(public_address(ok).is_ok(), "{ok}");
        }
        for no in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "1.2.3.4/8",
            "1.2.3.4/33",
            "x.y",
            "1.2.3.4;id",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0/0",
        ] {
            assert!(public_address(no).is_err(), "{no}");
        }
    }
}
