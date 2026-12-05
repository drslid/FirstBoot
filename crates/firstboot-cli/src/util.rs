//! Small pure helpers: durations, dates, sizes, names, addresses.

use std::net::IpAddr;

/// `30m`, `7d`, `2h`, `45s`, `1w` to seconds. Plain digits are seconds. Returns None for anything else.
pub fn parse_duration(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (num, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => s.split_at(i),
        None => (s, "s"),
    };
    let n: u64 = num.parse().ok()?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => return None,
    };
    n.checked_mul(mult)
}

/// 90 -> `1m`, 7200 -> `2h`, 90000 -> `1d 1h`.
pub fn fmt_duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{secs}s"),
        (0, 0, m) => format!("{m}m"),
        (0, h, 0) => format!("{h}h"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, 0, _) => format!("{d}d"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

/// `3 min ago`, `2 h ago`, `never`.
pub fn ago(now: u64, then: u64) -> String {
    if then == 0 {
        return "never".into();
    }
    let d = now.saturating_sub(then);
    if d < 60 {
        format!("{d} s ago")
    } else if d < 3600 {
        format!("{} min ago", d / 60)
    } else if d < 86_400 {
        format!("{} h ago", d / 3600)
    } else {
        format!("{} d ago", d / 86_400)
    }
}

pub fn fmt_bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Epoch seconds to `2026-12-05 14:43` (UTC).
pub fn fmt_date(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let rem = ts % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60
    )
}

/// RFC 3339 in UTC, as the JSON output carries dates.
pub fn rfc3339(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let rem = ts % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

// Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// App, device and target names: lowercase letters, digits and dashes, 1 to 40 characters, no leading dash.
pub fn valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// A device name as a person types it (`Phone`, `Anna's laptop`) to a slug (`phone`, `annas-laptop`).
pub fn slugify(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if (c == ' ' || c == '-' || c == '_' || c == '.')
            && !out.ends_with('-')
            && !out.is_empty()
        {
            out.push('-');
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out.truncate(40);
    out
}

/// A host name: labels of letters, digits and dashes, at least one dot, 253 characters at most.
pub fn valid_domain(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    s.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) && !s.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// An address or a network (`203.0.113.7`, `10.0.0.0/8`, `2001:db8::/32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Net {
    pub fn parse(s: &str) -> Option<Net> {
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max)?,
            None => max,
        };
        Some(Net { addr, prefix })
    }

    /// The widest network FirstBoot accepts as an exception: /16 for IPv4, /48 for IPv6 (plan, 4.3.3).
    pub fn too_wide(&self) -> bool {
        self.prefix < if self.addr.is_ipv4() { 16 } else { 48 }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix as u32)
                };
                u32::from(n) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix as u32)
                };
                u128::from(n) & mask == u128::from(i) & mask
            }
            _ => false,
        }
    }

    pub fn overlaps(&self, other: &Net) -> bool {
        self.contains(other.addr) || other.contains(self.addr)
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == max {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

/// True for addresses that cannot be reached from the internet.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.octets()[0] == 100 && (64..128).contains(&v.octets()[1])
        }
        IpAddr::V6(v) => {
            v.is_loopback()
                || (v.segments()[0] & 0xfe00) == 0xfc00
                || (v.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Random bytes from the kernel. It fails, instead of returning zeros, when `/dev/urandom` cannot be read: a token or
/// a password made of zeros would be known to everybody.
fn random_bytes(n: usize) -> anyhow::Result<Vec<u8>> {
    random_bytes_from("/dev/urandom", n)
}

fn random_bytes_from(source: &str, n: usize) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open(source)
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| anyhow::anyhow!("cannot read random bytes from {source}: {e}"))?;
    Ok(buf)
}

/// Random bytes from the kernel, as lowercase hex.
pub fn random_hex(bytes: usize) -> anyhow::Result<String> {
    Ok(random_bytes(bytes)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// A readable random secret (letters and digits).
pub fn random_secret(len: usize) -> anyhow::Result<String> {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    Ok(random_bytes(len)?
        .iter()
        .map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char)
        .collect())
}

/// The first dotted number of a version output (`nginx version: nginx/1.24.0 (Ubuntu)` gives `1.24.0`).
pub fn first_version(text: &str) -> Option<String> {
    for tok in text.split(|c: char| {
        !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '~' || c == '+')
    }) {
        let t = tok.trim_start_matches('v');
        if t.contains('.') && t.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return Some(t.trim_end_matches('.').to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn randomness_is_never_zeros() {
        assert_eq!(random_hex(32).unwrap().len(), 64);
        assert_ne!(random_hex(16).unwrap(), random_hex(16).unwrap());
        assert_eq!(random_secret(32).unwrap().len(), 32);
        assert!(random_bytes_from("/nonexistent/urandom", 8).is_err());
        assert!(
            random_bytes_from("/dev/null", 8).is_err(),
            "a source that gives too little is an error, not zeros"
        );
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30m"), Some(1800));
        assert_eq!(parse_duration("7d"), Some(604_800));
        assert_eq!(parse_duration("90"), Some(90));
        assert_eq!(parse_duration("1x"), None);
        assert_eq!(parse_duration(""), None);
        assert_eq!(fmt_duration(90_000), "1d 1h");
        assert_eq!(fmt_duration(1800), "30m");
    }

    #[test]
    fn dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_796_485_404), "2026-12-05T15:43:24Z");
        assert_eq!(fmt_date(86_400 * 366), "1971-01-02 00:00");
    }

    #[test]
    fn names() {
        assert_eq!(slugify("Anna's  Laptop"), "annas-laptop");
        assert_eq!(slugify("Phone"), "phone");
        assert!(valid_slug("uptime-kuma"));
        assert!(!valid_slug("Uptime"));
        assert!(!valid_slug("-x"));
        assert!(valid_domain("status.example.com"));
        assert!(!valid_domain("localhost"));
        assert!(!valid_domain("1.2.3.4"));
        assert!(!valid_domain("a b.com"));
    }

    #[test]
    fn networks() {
        let n = Net::parse("10.0.0.0/8").unwrap();
        assert!(n.too_wide());
        assert!(n.contains("10.1.2.3".parse().unwrap()));
        assert!(!Net::parse("203.0.113.0/24").unwrap().too_wide());
        assert!(Net::parse("2001:db8::/32").unwrap().too_wide());
        assert!(Net::parse("203.0.113.7/33").is_none());
        assert_eq!(
            Net::parse("203.0.113.7").unwrap().to_string(),
            "203.0.113.7"
        );
        assert!(is_private("100.64.1.1".parse().unwrap()));
        assert!(!is_private("203.0.113.7".parse().unwrap()));
    }

    #[test]
    fn versions() {
        assert_eq!(
            first_version("nginx version: nginx/1.24.0 (Ubuntu)").as_deref(),
            Some("1.24.0")
        );
        assert_eq!(
            first_version("restic 0.16.4 compiled with go1.22").as_deref(),
            Some("0.16.4")
        );
        assert_eq!(first_version("nothing"), None);
    }
}
