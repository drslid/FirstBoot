//! Client ID Metadata Documents (CIMD): a client whose `client_id` is an HTTPS URL.
//!
//! The server fetches that URL, which is attacker-controlled input, so the fetch is guarded:
//! HTTPS only, port 443 only, no credentials, no IP literals, only listed hosts (by default
//! `chatgpt.com` and `claude.ai`), every resolved address must be a public one, the connection
//! is pinned to the addresses that were checked (no second lookup), no redirects, a short
//! timeout and a small size limit. Results are cached for an hour.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use url::Url;

use crate::config::Config;
use crate::redirect;
use crate::state::ClientInfo;

pub const MAX_DOC_BYTES: usize = 32 * 1024;
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
pub const CACHE_TTL: Duration = Duration::from_secs(3600);
pub const CACHE_MAX: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CimdError {
    #[error("the client_id URL is not acceptable: {0}")]
    BadUrl(&'static str),
    #[error("the address of the client_id host is not public")]
    Blocked,
    #[error("the metadata document could not be fetched")]
    Fetch,
    #[error("the metadata document is not acceptable: {0}")]
    BadDocument(&'static str),
}

/// Checks the URL form of a `client_id` before any network access.
pub fn validate_client_id_url(cfg: &Config, s: &str) -> Result<Url, CimdError> {
    let bad = CimdError::BadUrl;
    if s.len() > 512 || s.chars().any(|c| c.is_control() || c == ' ') {
        return Err(bad("length or characters"));
    }
    let u = Url::parse(s).map_err(|_| bad("not a URL"))?;
    if u.as_str() != s {
        return Err(bad("not in canonical form"));
    }
    if u.scheme() != "https" {
        return Err(bad("https only"));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(bad("no credentials"));
    }
    if u.fragment().is_some() || u.query().is_some() {
        return Err(bad("no query or fragment"));
    }
    if u.port().is_some_and(|p| p != 443) {
        return Err(bad("port 443 only"));
    }
    if u.path().len() < 2
        || u.path_segments()
            .is_some_and(|mut s| s.any(|p| p == "." || p == ".."))
    {
        return Err(bad("a path is required"));
    }
    let host = match u.host() {
        Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
        Some(_) => return Err(bad("an IP address is not a host name")),
        None => return Err(bad("no host")),
    };
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || !host.contains('.')
    {
        return Err(bad("not a public host name"));
    }
    if !cfg.cimd_any_host && !cfg.cimd_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
        return Err(bad("this host is not allowed to publish client metadata"));
    }
    Ok(u)
}

/// Turn a fetched document into a client, or say why it is refused.
pub fn parse_document(cfg: &Config, url: &Url, body: &[u8]) -> Result<ClientInfo, CimdError> {
    let bad = CimdError::BadDocument;
    if body.len() > MAX_DOC_BYTES {
        return Err(bad("too large"));
    }
    let doc: Value = serde_json::from_slice(body).map_err(|_| bad("not JSON"))?;
    let obj = doc.as_object().ok_or(bad("not an object"))?;
    if obj.get("client_id").and_then(Value::as_str) != Some(url.as_str()) {
        return Err(bad("client_id does not equal the document URL"));
    }
    if obj
        .keys()
        .any(|k| k == "client_secret" || k == "client_secret_expires_at")
    {
        return Err(bad("shared secrets are not allowed"));
    }
    match obj
        .get("token_endpoint_auth_method")
        .and_then(Value::as_str)
    {
        None | Some("none") | Some("private_key_jwt") => {}
        Some(_) => return Err(bad("unsupported token_endpoint_auth_method")),
    }
    if let Some(gt) = obj.get("grant_types").and_then(Value::as_array) {
        if !gt.iter().any(|g| g == "authorization_code") {
            return Err(bad("authorization_code is required"));
        }
    }
    let uris = obj
        .get("redirect_uris")
        .and_then(Value::as_array)
        .ok_or(bad("redirect_uris is required"))?;
    if uris.is_empty() || uris.len() > 10 {
        return Err(bad("redirect_uris needs 1 to 10 entries"));
    }
    let mut redirect_uris = vec![];
    for u in uris {
        let s = u.as_str().ok_or(bad("redirect_uris must be strings"))?;
        if !redirect::allowed(cfg, s) {
            return Err(bad("a redirect URI is not on the allowlist"));
        }
        redirect_uris.push(s.to_string());
    }
    let name = obj
        .get("client_name")
        .and_then(Value::as_str)
        .map(sanitize_name)
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| url.host_str().unwrap_or("client").to_string());
    Ok(ClientInfo {
        client_id: url.as_str().to_string(),
        name,
        redirect_uris,
        created_at: None,
    })
}

/// A name shown on the consent page: printable, short, no invisible or direction-changing characters.
pub fn sanitize_name(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_control() && !crate::validate::is_format_char(*c))
        .collect();
    crate::util::truncate_chars(cleaned.trim(), 80)
}

#[async_trait]
pub trait MetadataFetcher: Send + Sync {
    /// Fetch the document at an already validated URL.
    async fn fetch(&self, url: &Url) -> Result<Vec<u8>, CimdError>;
}

#[async_trait]
pub trait Resolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<IpAddr>>;
}

pub struct SystemResolver;

#[async_trait]
impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<IpAddr>> {
        Ok(tokio::net::lookup_host((host, port))
            .await?
            .map(|a| a.ip())
            .collect())
    }
}

/// The real fetcher: resolves, checks every address, pins the connection, limits the size.
pub struct SafeFetcher {
    pub resolver: Box<dyn Resolver>,
}

impl Default for SafeFetcher {
    fn default() -> Self {
        Self {
            resolver: Box::new(SystemResolver),
        }
    }
}

impl SafeFetcher {
    /// Resolve a host and require that every answer is a public address.
    pub async fn checked_addrs(&self, host: &str) -> Result<Vec<SocketAddr>, CimdError> {
        let ips = tokio::time::timeout(FETCH_TIMEOUT, self.resolver.resolve(host, 443))
            .await
            .map_err(|_| CimdError::Fetch)?
            .map_err(|_| CimdError::Fetch)?;
        if ips.is_empty() || ips.iter().any(|ip| !crate::net::is_public_ip(*ip)) {
            return Err(CimdError::Blocked);
        }
        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 443)).collect())
    }
}

#[async_trait]
impl MetadataFetcher for SafeFetcher {
    async fn fetch(&self, url: &Url) -> Result<Vec<u8>, CimdError> {
        let host = url.host_str().ok_or(CimdError::Fetch)?.to_string();
        let addrs = self.checked_addrs(&host).await?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .https_only(true)
            .no_proxy()
            .resolve_to_addrs(&host, &addrs)
            .user_agent(concat!("firstboot-mcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| CimdError::Fetch)?;
        let mut resp = client
            .get(url.as_str())
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|_| CimdError::Fetch)?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err(CimdError::Fetch);
        }
        let json = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("json"));
        if !json {
            return Err(CimdError::BadDocument("not served as JSON"));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| CimdError::Fetch)? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_DOC_BYTES {
                return Err(CimdError::BadDocument("too large"));
            }
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config::new("https://mcp.example.com").unwrap()
    }

    #[test]
    fn url_rules_block_ssrf_shapes() {
        let c = cfg();
        for ok in [
            "https://chatgpt.com/oauth/client.json",
            "https://claude.ai/oauth/claude-code-client-metadata",
        ] {
            assert!(validate_client_id_url(&c, ok).is_ok(), "{ok}");
        }
        for no in [
            "http://chatgpt.com/oauth/client.json",
            "https://127.0.0.1/client.json",
            "https://[::1]/client.json",
            "https://169.254.169.254/latest/meta-data/",
            "https://2130706433/client.json",
            "https://0x7f.1/client.json",
            "https://localhost/client.json",
            "https://app.localhost/client.json",
            "https://printer.local/client.json",
            "https://metadata.internal/client.json",
            "https://intranet/client.json",
            "https://user:pw@chatgpt.com/oauth/client.json",
            "https://chatgpt.com@evil.example/oauth/client.json",
            "https://chatgpt.com:8443/oauth/client.json",
            "https://chatgpt.com/",
            "https://chatgpt.com",
            "https://chatgpt.com/oauth/client.json?x=1",
            "https://chatgpt.com/oauth/client.json#x",
            "https://chatgpt.com.evil.example/oauth/client.json",
            "https://evil.example/oauth/client.json",
            "file:///etc/passwd",
            "gopher://chatgpt.com/x",
            "https://chatgpt.com/a/../../etc",
            "https://chatgpt.com/oauth/client.json\n",
        ] {
            assert!(validate_client_id_url(&c, no).is_err(), "{no:?}");
        }
        let mut any = cfg();
        any.cimd_any_host = true;
        assert!(validate_client_id_url(&any, "https://client.example.org/meta.json").is_ok());
        assert!(validate_client_id_url(&any, "https://127.0.0.1/meta.json").is_err());
    }

    struct Fixed(Vec<IpAddr>);
    #[async_trait]
    impl Resolver for Fixed {
        async fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }
    }

    #[tokio::test]
    async fn dns_answers_must_all_be_public() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for answers in [
            vec![ip("127.0.0.1")],
            vec![ip("10.0.0.5")],
            vec![ip("169.254.169.254")],
            vec![ip("93.184.216.34"), ip("192.168.1.1")], // a mixed answer is refused
            vec![ip("::1")],
            vec![ip("::ffff:127.0.0.1")],
            vec![],
        ] {
            let f = SafeFetcher {
                resolver: Box::new(Fixed(answers.clone())),
            };
            assert_eq!(
                f.checked_addrs("chatgpt.com").await,
                Err(CimdError::Blocked),
                "{answers:?}"
            );
        }
        let f = SafeFetcher {
            resolver: Box::new(Fixed(vec![ip("93.184.216.34")])),
        };
        assert_eq!(
            f.checked_addrs("chatgpt.com").await.unwrap(),
            vec!["93.184.216.34:443".parse().unwrap()]
        );
    }

    #[tokio::test]
    async fn the_real_fetcher_never_connects_to_a_private_address() {
        let f = SafeFetcher {
            resolver: Box::new(Fixed(vec!["127.0.0.1".parse().unwrap()])),
        };
        let url = Url::parse("https://chatgpt.com/oauth/client.json").unwrap();
        assert_eq!(f.fetch(&url).await, Err(CimdError::Blocked));
    }

    #[test]
    fn document_rules() {
        let c = cfg();
        let url = Url::parse("https://chatgpt.com/oauth/client.json").unwrap();
        let good = serde_json::json!({
            "client_id": url.as_str(), "client_name": "ChatGPT\u{7}",
            "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
            "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"]
        });
        let info = parse_document(&c, &url, good.to_string().as_bytes()).unwrap();
        assert_eq!(info.name, "ChatGPT");
        let mutate = |k: &str, v: Value| {
            let mut d = good.clone();
            d[k] = v;
            d.to_string()
        };
        for bad in [
            mutate("client_id", "https://chatgpt.com/other".into()),
            mutate(
                "redirect_uris",
                serde_json::json!(["https://evil.example/cb"]),
            ),
            mutate("redirect_uris", serde_json::json!([])),
            mutate(
                "redirect_uris",
                serde_json::json!([
                    "https://chatgpt.com/connector_platform_oauth_redirect",
                    "http://localhost/callback"
                ]),
            ),
            mutate("client_secret", "x".into()),
            mutate("token_endpoint_auth_method", "client_secret_basic".into()),
            mutate("grant_types", serde_json::json!(["client_credentials"])),
            "[]".to_string(),
            "not json".to_string(),
            " ".repeat(MAX_DOC_BYTES + 1),
        ] {
            assert!(parse_document(&c, &url, bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
