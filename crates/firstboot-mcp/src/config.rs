//! Configuration, scopes and roles.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

/// Scopes a token can carry. `admin` includes every other scope, and `deploy` includes `operate`.
///
/// `operate` (restart an app, run a backup) is what `firstboot mcp grant --scope operate` gives to a
/// static token; the other scopes are chosen on the sign-in page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Read,
    Operate,
    Deploy,
    Network,
    Security,
    Admin,
}

impl Scope {
    pub const ALL: [Scope; 6] = [
        Scope::Read,
        Scope::Operate,
        Scope::Deploy,
        Scope::Network,
        Scope::Security,
        Scope::Admin,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::Operate => "operate",
            Scope::Deploy => "deploy",
            Scope::Network => "network",
            Scope::Security => "security",
            Scope::Admin => "admin",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Scope::Read => "See the state of the server (nothing can change)",
            Scope::Operate => "Restart an app; run a backup now",
            Scope::Deploy => "Deploy, update and roll back apps (includes operate)",
            Scope::Network => "Add and remove VPN devices; allow or block websites",
            Scope::Security => "Ban one address for up to a day",
            Scope::Admin => "Everything above, plus component updates",
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Scope {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        Scope::ALL.into_iter().find(|sc| sc.as_str() == s).ok_or(())
    }
}

/// A set of scopes where `admin` implies all the others.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeSet(pub Vec<Scope>);

impl ScopeSet {
    pub fn parse(s: &str) -> Self {
        let mut v: Vec<Scope> = s
            .split_whitespace()
            .filter_map(|p| p.parse().ok())
            .collect();
        v.sort();
        v.dedup();
        ScopeSet(v)
    }

    pub fn allows(&self, needed: Scope) -> bool {
        self.0.contains(&Scope::Admin)
            || self.0.contains(&needed)
            || (needed == Scope::Operate && self.0.contains(&Scope::Deploy))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn intersect(&self, other: &ScopeSet) -> ScopeSet {
        ScopeSet(
            Scope::ALL
                .into_iter()
                .filter(|s| self.allows(*s) && other.allows(*s))
                .collect(),
        )
    }

    pub fn to_param(&self) -> String {
        self.0
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Who the token's owner is on the panel. A role caps the scopes of a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Owner,
    Deployer,
    Viewer,
}

impl Role {
    pub fn max_scopes(self) -> ScopeSet {
        match self {
            Role::Owner => ScopeSet(Scope::ALL.to_vec()),
            Role::Deployer => ScopeSet(vec![Scope::Read, Scope::Operate, Scope::Deploy]),
            Role::Viewer => ScopeSet(vec![Scope::Read]),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Deployer => "deployer",
            Role::Viewer => "viewer",
        }
    }

    /// Higher is more powerful.
    pub fn rank(self) -> u8 {
        match self {
            Role::Owner => 2,
            Role::Deployer => 1,
            Role::Viewer => 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Public origin, e.g. `https://mcp.example.com`. No path.
    pub public_url: Url,
    /// `/etc/firstboot/mcp`: `clients.json`, `allow.nft`.
    pub config_dir: PathBuf,
    /// `/var/lib/firstboot/mcp`: signing key, approvals, audit log, `disabled` flag.
    pub state_dir: PathBuf,
    /// `/etc/firstboot/panel/users.json`.
    pub users_file: PathBuf,
    /// Path of the `firstboot` command line.
    pub firstboot_bin: PathBuf,
    pub access_ttl: u64,
    pub refresh_ttl: u64,
    pub code_ttl: u64,
    pub approval_ttl: u64,
    /// Accept Claude Code's loopback redirect URIs (`http://localhost/callback`).
    pub allow_loopback_redirects: bool,
    /// Extra exact redirect URIs the owner trusts.
    pub extra_redirect_uris: Vec<String>,
    /// Accept `https://chatgpt.com/connector/oauth/{callback_id}` for any id. Off by default: anyone
    /// with a ChatGPT account has such an address, so it proves nothing about who is connecting.
    pub allow_chatgpt_callback_ids: bool,
    /// The server is reached through a reverse proxy (nginx), which sets `X-Real-IP`.
    pub behind_proxy: bool,
    /// Peers (TCP) whose `X-Real-IP` is believed. A Unix socket peer is always the proxy.
    pub trusted_proxies: Vec<std::net::IpAddr>,
    /// Hosts allowed to publish a Client ID Metadata Document.
    pub cimd_hosts: Vec<String>,
    pub cimd_any_host: bool,
    /// Extra `Host` header values accepted besides the public host (tests, local VPN listener).
    pub extra_hosts: Vec<String>,
    pub max_clients: usize,
    /// Dynamic client registrations per minute per address, and the burst allowed.
    pub register_per_minute: u32,
    pub register_burst: u32,
    /// Wall-clock budget of one tool call.
    pub call_budget: Duration,
    pub calls_per_minute: u32,
    pub writes_per_minute: u32,
    pub writes_per_day: u32,
    /// Denied requests per minute that switch the endpoint off. 0 means never.
    pub anomaly_threshold: u32,
    /// Accept the static tokens made by `firstboot mcp grant` (`fbmcp_...`, listed in `clients.json`).
    pub static_tokens: bool,
}

impl Config {
    pub fn new(public_url: &str) -> anyhow::Result<Self> {
        let mut url = Url::parse(public_url)?;
        anyhow::ensure!(
            url.scheme() == "https" || url.scheme() == "http",
            "the public URL must be https"
        );
        anyhow::ensure!(
            url.path() == "/" || url.path().is_empty(),
            "the public URL must be an origin without a path"
        );
        anyhow::ensure!(
            url.query().is_none() && url.fragment().is_none() && url.username().is_empty(),
            "the public URL must be a bare origin"
        );
        url.set_path("");
        Ok(Config {
            public_url: url,
            config_dir: "/etc/firstboot/mcp".into(),
            state_dir: "/var/lib/firstboot/mcp".into(),
            users_file: "/etc/firstboot/panel/users.json".into(),
            firstboot_bin: "/usr/local/bin/firstboot".into(),
            access_ttl: 600,
            refresh_ttl: 30 * 86_400,
            code_ttl: 60,
            approval_ttl: 900,
            allow_loopback_redirects: false,
            extra_redirect_uris: vec![],
            allow_chatgpt_callback_ids: false,
            behind_proxy: true,
            trusted_proxies: vec![
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ],
            cimd_hosts: vec!["chatgpt.com".into(), "claude.ai".into()],
            cimd_any_host: false,
            extra_hosts: vec![],
            max_clients: 100,
            register_per_minute: 10,
            register_burst: 5,
            call_budget: Duration::from_secs(55),
            calls_per_minute: 120,
            writes_per_minute: 12,
            writes_per_day: 200,
            anomaly_threshold: 0,
            static_tokens: true,
        })
    }

    pub fn issuer(&self) -> String {
        self.public_url.as_str().trim_end_matches('/').to_string()
    }

    /// The exact URL of the MCP endpoint. It is the `aud` of every token.
    pub fn resource(&self) -> String {
        format!("{}/mcp", self.issuer())
    }

    pub fn host_authority(&self) -> String {
        match (self.public_url.host_str(), self.public_url.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            _ => String::new(),
        }
    }

    /// OAuth clients and grants (this crate's own file).
    pub fn oauth_file(&self) -> PathBuf {
        self.config_dir.join("oauth.json")
    }
    /// The registry of static tokens, owned by `firstboot mcp` (`grant`, `revoke`, `disable`).
    pub fn registry_file(&self) -> PathBuf {
        self.config_dir.join("clients.json")
    }
    pub fn signing_key_file(&self) -> PathBuf {
        self.state_dir.join("signing.key")
    }
    pub fn approvals_dir(&self) -> PathBuf {
        self.state_dir.join("approvals")
    }
    pub fn audit_file(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }
    pub fn disabled_flag(&self) -> PathBuf {
        self.state_dir.join("disabled")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_implies_everything() {
        let s = ScopeSet::parse("admin");
        assert!(s.allows(Scope::Deploy) && s.allows(Scope::Security));
        let r = ScopeSet::parse("read bogus");
        assert!(r.allows(Scope::Read) && !r.allows(Scope::Deploy));
    }

    #[test]
    fn role_caps_scopes() {
        let wanted = ScopeSet::parse("read deploy network");
        let got = wanted.intersect(&Role::Deployer.max_scopes());
        assert_eq!(got.to_param(), "read operate deploy");
    }

    #[test]
    fn config_rejects_paths() {
        assert!(Config::new("https://mcp.example.com/mcp").is_err());
        let c = Config::new("https://mcp.example.com/").unwrap();
        assert_eq!(c.resource(), "https://mcp.example.com/mcp");
        assert_eq!(c.issuer(), "https://mcp.example.com");
    }
}
