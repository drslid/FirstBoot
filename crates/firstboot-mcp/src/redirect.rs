//! Which redirect URIs a client may use.
//!
//! Only the assistants FirstBoot is made for are accepted, whatever a client asks for:
//!
//! * ChatGPT: `https://chatgpt.com/connector_platform_oauth_redirect` (the stable address, usable because
//!   this server returns `iss`). The per-connector form `https://chatgpt.com/connector/oauth/{callback_id}`
//!   only with `--allow-chatgpt-callback-ids`, or as an exact address with `--redirect-uri`.
//! * Claude: `https://claude.ai/api/mcp/auth_callback`.
//! * Claude Code (optional): `http://localhost/callback`, `http://127.0.0.1/callback`
//!   and `http://[::1]/callback`, with any port.
//! * Extra exact URIs listed by the owner.

use std::sync::LazyLock;

use regex::Regex;
use url::Url;

use crate::config::Config;

const EXACT: &[&str] = &[
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://claude.ai/api/mcp/auth_callback",
];

static CALLBACK_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/connector/oauth/[A-Za-z0-9_-]{1,128}$").unwrap());

fn is_loopback_host(u: &Url) -> bool {
    matches!(
        u.host_str(),
        Some("localhost") | Some("127.0.0.1") | Some("[::1]")
    )
}

/// May a client be registered with this redirect URI at all?
pub fn allowed(cfg: &Config, uri: &str) -> bool {
    if uri.len() > 300 || uri.chars().any(|c| c.is_control() || c == ' ') {
        return false;
    }
    if EXACT.contains(&uri) || cfg.extra_redirect_uris.iter().any(|e| e == uri) {
        return true;
    }
    let Ok(u) = Url::parse(uri) else { return false };
    if u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
    {
        return false;
    }
    match u.scheme() {
        "https" => cfg.allow_chatgpt_callback_ids && is_chatgpt_callback(&u),
        "http" => cfg.allow_loopback_redirects && is_loopback_host(&u) && u.path() == "/callback",
        _ => false,
    }
}

fn is_chatgpt_callback(u: &Url) -> bool {
    u.scheme() == "https"
        && u.host_str() == Some("chatgpt.com")
        && u.port().is_none()
        && CALLBACK_ID.is_match(u.path())
}

/// Is this ChatGPT's per-connector callback address (accepted only when the owner turned it on or
/// listed that exact address)?
pub fn is_chatgpt_callback_uri(uri: &str) -> bool {
    Url::parse(uri).is_ok_and(|u| is_chatgpt_callback(&u))
}

/// Does the redirect URI of an authorization request match a registered one?
/// Exact match, except that a loopback URI may differ in its port (RFC 8252).
pub fn matches(registered: &[String], requested: &str) -> bool {
    registered.iter().any(|r| {
        if r == requested {
            return true;
        }
        match (Url::parse(r), Url::parse(requested)) {
            (Ok(a), Ok(b)) => {
                a.scheme() == "http"
                    && b.scheme() == "http"
                    && is_loopback_host(&a)
                    && a.host_str() == b.host_str()
                    && a.path() == b.path()
                    && a.query() == b.query()
                    && b.fragment().is_none()
            }
            _ => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(loopback: bool) -> Config {
        let mut c = Config::new("https://mcp.example.com").unwrap();
        c.allow_loopback_redirects = loopback;
        c.allow_chatgpt_callback_ids = true;
        c
    }

    #[test]
    fn chatgpt_callback_ids_are_off_by_default() {
        let c = Config::new("https://mcp.example.com").unwrap();
        let id = "https://chatgpt.com/connector/oauth/AbC_123-x";
        assert!(!allowed(&c, id));
        assert!(allowed(
            &c,
            "https://chatgpt.com/connector_platform_oauth_redirect"
        ));
        assert!(is_chatgpt_callback_uri(id));
        assert!(!is_chatgpt_callback_uri(
            "https://chatgpt.com/connector/oauth/a/b"
        ));
        // The owner can still pin one exact address.
        let mut c = c;
        c.extra_redirect_uris.push(id.to_string());
        assert!(allowed(&c, id));
        assert!(!allowed(&c, "https://chatgpt.com/connector/oauth/other"));
    }

    #[test]
    fn allowlist() {
        let c = cfg(false);
        for ok in [
            "https://chatgpt.com/connector_platform_oauth_redirect",
            "https://chatgpt.com/connector/oauth/AbC_123-x",
            "https://claude.ai/api/mcp/auth_callback",
        ] {
            assert!(allowed(&c, ok), "{ok}");
        }
        for no in [
            "https://evil.example/cb",
            "https://chatgpt.com.evil.example/connector_platform_oauth_redirect",
            "https://chatgpt.com/connector_platform_oauth_redirect/../x",
            "https://chatgpt.com/connector_platform_oauth_redirect?x=1",
            "https://chatgpt.com/connector_platform_oauth_redirect#f",
            "https://chatgpt.com@evil.example/connector_platform_oauth_redirect",
            "https://user:pw@chatgpt.com/connector/oauth/abc",
            "http://chatgpt.com/connector/oauth/abc",
            "https://chatgpt.com/connector/oauth/",
            "https://chatgpt.com/connector/oauth/a/b",
            "https://chatgpt.com:8443/connector/oauth/abc",
            "https://claude.ai/api/mcp/auth_callback/",
            "https://claude.ai/",
            "javascript:alert(1)",
            "http://localhost/callback",
            "",
            "https://claude.ai/api/mcp/auth_callback ",
        ] {
            assert!(!allowed(&c, no), "{no:?}");
        }
    }

    #[test]
    fn loopback_only_when_enabled() {
        let c = cfg(true);
        assert!(allowed(&c, "http://localhost/callback"));
        assert!(allowed(&c, "http://127.0.0.1/callback"));
        assert!(allowed(&c, "http://localhost:53682/callback"));
        assert!(!allowed(&c, "http://localhost/other"));
        assert!(!allowed(&c, "http://evil.localhost.example/callback"));
        assert!(!allowed(&c, "https://localhost/callback"));
    }

    #[test]
    fn exact_matching_with_loopback_port_exception() {
        let reg = vec![
            "https://claude.ai/api/mcp/auth_callback".to_string(),
            "http://127.0.0.1/callback".to_string(),
        ];
        assert!(matches(&reg, "https://claude.ai/api/mcp/auth_callback"));
        assert!(matches(&reg, "http://127.0.0.1:41234/callback"));
        assert!(!matches(
            &reg,
            "https://claude.ai/api/mcp/auth_callback?x=1"
        ));
        assert!(!matches(&reg, "https://claude.ai/api/mcp/auth_callback/"));
        assert!(!matches(&reg, "http://127.0.0.1:41234/other"));
        assert!(!matches(&reg, "http://localhost:41234/callback"));
        assert!(!matches(
            &reg,
            "https://claude.ai:444/api/mcp/auth_callback"
        ));
    }
}
