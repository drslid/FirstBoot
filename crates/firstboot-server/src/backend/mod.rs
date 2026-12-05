//! The data the panel shows and the actions it can take.
//!
//! The server never runs a command itself: it asks a [`Backend`] a closed list of typed
//! questions ([`Query`]) and gives it a closed list of typed actions ([`Action`]). The
//! production backend ([`CliBackend`]) calls the `firstboot` binary with `--json`; the
//! [`DemoBackend`] holds realistic fixture data and is used by `--demo`, by the tests and by
//! the screenshots.

mod cli;
mod demo;

pub use cli::CliBackend;
pub use demo::DemoBackend;

use crate::auth::Role;
use serde::Deserialize;
use serde_json::Value;
use std::fmt;
use std::net::IpAddr;

#[derive(Debug)]
pub enum BackendError {
    /// The request does not follow the schema.
    Invalid(String),
    NotFound(String),
    /// A safety rule says no.
    Refused(String),
    Failed(String),
    Unavailable(String),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(m)
            | Self::NotFound(m)
            | Self::Refused(m)
            | Self::Failed(m)
            | Self::Unavailable(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for BackendError {}

pub type BackendResult<T> = Result<T, BackendError>;

pub struct Outcome {
    pub data: Value,
    /// Set when the change can be undone: the key of the text the panel shows next to Undo.
    pub undo: Option<&'static str>,
}

impl Outcome {
    pub fn done(data: Value) -> Self {
        Self { data, undo: None }
    }
    pub fn undoable(data: Value, label: &'static str) -> Self {
        Self {
            data,
            undo: Some(label),
        }
    }
}

pub trait Backend: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    fn query(&self, q: &Query) -> BackendResult<Value>;
    fn act(&self, a: &Action) -> BackendResult<Outcome>;
    /// Undo the last reversible change (`firstboot undo`).
    fn undo(&self) -> BackendResult<()>;
}

#[derive(Debug, Clone, Default)]
pub struct QueryFilter {
    pub device: Option<String>,
    pub status: Option<String>,
    pub text: Option<String>,
    pub kind: Option<String>,
    pub list: Option<String>,
    /// Only rows newer than this id (the live stream).
    pub after: Option<u64>,
    /// Only rows older than this id (infinite scroll).
    pub before: Option<u64>,
    pub limit: usize,
}

/// Everything the screens read.
#[derive(Debug, Clone)]
pub enum Query {
    Home,
    Apps,
    App {
        name: String,
    },
    AppLogs {
        name: String,
        lines: usize,
    },
    Catalogue,
    Devices,
    DeviceActivity {
        id: String,
    },
    Blocking,
    QueryLog(QueryFilter),
    Stats {
        range: String,
        device: Option<String>,
    },
    Why {
        domain: String,
        device: Option<String>,
    },
    Exposure,
    Blocked,
    Trusted,
    Check,
    Updates,
    Backups,
    Alerts,
    Profile,
    McpClients,
}

impl Query {
    /// The deployer role sees apps and logs; a viewer sees everything but changes nothing.
    pub fn allowed_for(&self, role: Role) -> bool {
        match role {
            Role::Owner | Role::Viewer => true,
            Role::Deployer => matches!(
                self,
                Self::Home | Self::Apps | Self::App { .. } | Self::AppLogs { .. } | Self::Catalogue
            ),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeploySpec {
    /// `catalogue`, `compose` or `image`.
    pub source: String,
    pub name: String,
    #[serde(default)]
    pub catalogue_id: Option<String>,
    #[serde(default)]
    pub compose: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub public: bool,
    #[serde(default)]
    pub domain: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NewDevice {
    pub name: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default = "default_group")]
    pub group: String,
    /// `split` (default) or `full`.
    #[serde(default = "default_tunnel")]
    pub tunnel: String,
    /// Guest access that ends by itself: hours from now.
    #[serde(default)]
    pub guest_hours: Option<u32>,
}

fn default_group() -> String {
    "default".into()
}
fn default_tunnel() -> String {
    "split".into()
}

/// Everything the screens change.
#[derive(Debug, Clone)]
pub enum Action {
    AppDeploy(DeploySpec),
    AppUpdate {
        name: String,
    },
    AppRollback {
        name: String,
    },
    AppRestart {
        name: String,
    },
    AppExposure {
        name: String,
        public: bool,
    },
    DeviceAdd(NewDevice),
    DeviceRevoke {
        id: String,
    },
    DeviceLevel {
        id: String,
        level: String,
    },
    BlockingPause {
        minutes: u32,
        device: Option<String>,
    },
    BlockingResume,
    ListToggle {
        id: String,
        enabled: bool,
    },
    ListAdd {
        name: Option<String>,
        url: Option<String>,
        catalogue_id: Option<String>,
    },
    ListRemove {
        id: String,
    },
    ListsRefresh,
    RuleAdd {
        kind: String,
        domain: String,
        minutes: Option<u32>,
    },
    RuleRemove {
        id: String,
    },
    ExposureSet {
        id: String,
        open: bool,
    },
    BanAdd {
        address: String,
        minutes: u32,
        reason: Option<String>,
    },
    BanRemove {
        address: String,
    },
    TrustAdd {
        address: String,
        reason: Option<String>,
        days: Option<u32>,
    },
    TrustRemove {
        address: String,
    },
    CheckFix {
        id: String,
    },
    UpdateCheck,
    UpdateApply {
        component: String,
    },
    UpdateRollback {
        component: String,
    },
    BackupNow {
        target: Option<String>,
    },
    BackupTest {
        target: String,
    },
    AlertTest {
        channel: String,
    },
    AlertQuiet {
        from: String,
        to: String,
    },
    ProfileSet {
        profile: String,
    },
    McpRevoke {
        id: String,
    },
}

impl Action {
    /// The app a deployer must hold a grant for, if the action is about one.
    pub fn app(&self) -> Option<&str> {
        match self {
            Self::AppDeploy(d) => Some(&d.name),
            Self::AppUpdate { name } | Self::AppRollback { name } | Self::AppRestart { name } => {
                Some(name)
            }
            _ => None,
        }
    }

    /// Whether a deployer may take it (once the grant is checked). Hiding or exposing an app
    /// is a domain and defence matter, so it stays with the owner.
    pub fn deployer_ok(&self) -> bool {
        matches!(
            self,
            Self::AppDeploy(_)
                | Self::AppUpdate { .. }
                | Self::AppRollback { .. }
                | Self::AppRestart { .. }
        )
    }

    /// One short line for the audit log. Never carries a secret or a pasted file.
    pub fn describe(&self) -> String {
        match self {
            Self::AppDeploy(d) => format!("app.deploy {} ({})", d.name, d.source),
            Self::AppUpdate { name } => format!("app.update {name}"),
            Self::AppRollback { name } => format!("app.rollback {name}"),
            Self::AppRestart { name } => format!("app.restart {name}"),
            Self::AppExposure { name, public } => {
                format!("app.{} {name}", if *public { "expose" } else { "hide" })
            }
            Self::DeviceAdd(d) => format!("vpn.add {}", d.name),
            Self::DeviceRevoke { id } => format!("vpn.revoke {id}"),
            Self::DeviceLevel { id, level } => format!("vpn.level {id} {level}"),
            Self::BlockingPause { minutes, device } => {
                format!(
                    "block.pause {minutes}m {}",
                    device.as_deref().unwrap_or("everyone")
                )
            }
            Self::BlockingResume => "block.resume".into(),
            Self::ListToggle { id, enabled } => {
                format!("block.list.{} {id}", if *enabled { "on" } else { "off" })
            }
            Self::ListAdd {
                name,
                url,
                catalogue_id,
            } => format!(
                "block.list.add {}",
                catalogue_id
                    .as_deref()
                    .or(url.as_deref())
                    .or(name.as_deref())
                    .unwrap_or("?")
            ),
            Self::ListRemove { id } => format!("block.list.remove {id}"),
            Self::ListsRefresh => "block.lists.refresh".into(),
            Self::RuleAdd { kind, domain, .. } => format!("block.{kind} {domain}"),
            Self::RuleRemove { id } => format!("block.rule.remove {id}"),
            Self::ExposureSet { id, open } => {
                format!("ports.{} {id}", if *open { "open" } else { "close" })
            }
            Self::BanAdd { address, .. } => format!("ban.add {address}"),
            Self::BanRemove { address } => format!("ban.remove {address}"),
            Self::TrustAdd { address, .. } => format!("trust.add {address}"),
            Self::TrustRemove { address } => format!("trust.remove {address}"),
            Self::CheckFix { id } => format!("check.fix {id}"),
            Self::UpdateCheck => "update.check".into(),
            Self::UpdateApply { component } => format!("update.apply {component}"),
            Self::UpdateRollback { component } => format!("update.rollback {component}"),
            Self::BackupNow { target } => {
                format!("backup.now {}", target.as_deref().unwrap_or("all"))
            }
            Self::BackupTest { target } => format!("backup.test {target}"),
            Self::AlertTest { channel } => format!("alert.test {channel}"),
            Self::AlertQuiet { from, to } => format!("alert.quiet {from}-{to}"),
            Self::ProfileSet { profile } => format!("profile.set {profile}"),
            Self::McpRevoke { id } => format!("mcp.revoke {id}"),
        }
    }

    /// The strict schema: every argument is checked before any backend sees it.
    pub fn validate(&self) -> BackendResult<()> {
        let bad = |m: &str| Err(BackendError::Invalid(m.to_string()));
        match self {
            Self::AppDeploy(d) => {
                check_name(&d.name)?;
                match d.source.as_str() {
                    "catalogue" => {
                        check_id(d.catalogue_id.as_deref().unwrap_or(""))?;
                    }
                    "compose" => {
                        let c = d.compose.as_deref().unwrap_or("");
                        if c.trim().is_empty() || c.len() > 64 * 1024 {
                            return bad("compose file is empty or too large");
                        }
                    }
                    "image" => check_image(d.image.as_deref().unwrap_or(""))?,
                    _ => return bad("unknown source"),
                }
                if let Some(domain) = d.domain.as_deref().filter(|s| !s.is_empty()) {
                    check_domain(domain)?;
                }
                Ok(())
            }
            Self::AppUpdate { name }
            | Self::AppRollback { name }
            | Self::AppRestart { name }
            | Self::AppExposure { name, .. } => check_name(name),
            Self::DeviceAdd(d) => {
                check_label(&d.name)?;
                if let Some(o) = &d.owner {
                    if o.len() > 60 {
                        return bad("owner too long");
                    }
                }
                check_id(&d.group)?;
                if !matches!(d.tunnel.as_str(), "split" | "full") {
                    return bad("tunnel must be split or full");
                }
                if matches!(d.guest_hours, Some(0) | Some(8761..)) {
                    return bad("guest access must last 1 hour to 1 year");
                }
                Ok(())
            }
            Self::DeviceRevoke { id } => check_id(id),
            Self::DeviceLevel { id, level } => {
                check_id(id)?;
                if matches!(level.as_str(), "off" | "counters" | "domains") {
                    Ok(())
                } else {
                    bad("level must be off, counters or domains")
                }
            }
            Self::BlockingPause { minutes, device } => {
                if !matches!(*minutes, 1..=1440) {
                    return bad("pause must last 1 to 1440 minutes");
                }
                device.as_deref().map_or(Ok(()), check_id)
            }
            Self::BlockingResume | Self::ListsRefresh | Self::UpdateCheck => Ok(()),
            Self::ListToggle { id, .. } | Self::ListRemove { id } | Self::RuleRemove { id } => {
                check_id(id)
            }
            Self::ListAdd {
                name,
                url,
                catalogue_id,
            } => {
                if let Some(n) = name {
                    check_label(n)?;
                }
                match (url, catalogue_id) {
                    (Some(u), None) => check_url(u),
                    (None, Some(c)) => check_id(c),
                    _ => bad("give a URL or a catalogue entry"),
                }
            }
            Self::RuleAdd {
                kind,
                domain,
                minutes,
            } => {
                if !matches!(kind.as_str(), "allow" | "deny") {
                    return bad("kind must be allow or deny");
                }
                check_domain(domain)?;
                if matches!(minutes, Some(0) | Some(525_601..)) {
                    return bad("duration out of range");
                }
                Ok(())
            }
            Self::ExposureSet { id, .. } | Self::CheckFix { id } | Self::McpRevoke { id } => {
                check_id(id)
            }
            Self::BanAdd {
                address,
                minutes,
                reason,
            } => {
                check_address(address)?;
                if !matches!(*minutes, 1..=525_600) {
                    return bad("ban must last 1 minute to 1 year");
                }
                reason.as_deref().map_or(Ok(()), check_label)
            }
            Self::BanRemove { address } | Self::TrustRemove { address } => check_address(address),
            Self::TrustAdd {
                address,
                reason,
                days,
            } => {
                check_address(address)?;
                if matches!(days, Some(0) | Some(3651..)) {
                    return bad("duration out of range");
                }
                reason.as_deref().map_or(Ok(()), check_label)
            }
            Self::UpdateApply { component } | Self::UpdateRollback { component } => {
                check_id(component)
            }
            Self::BackupNow { target } => target.as_deref().map_or(Ok(()), check_id),
            Self::BackupTest { target } => check_id(target),
            Self::AlertTest { channel } => check_id(channel),
            Self::AlertQuiet { from, to } => {
                if valid_clock(from) && valid_clock(to) {
                    Ok(())
                } else {
                    bad("times must look like 22:00")
                }
            }
            Self::ProfileSet { profile } => {
                if matches!(profile.as_str(), "lite" | "standard" | "full") {
                    Ok(())
                } else {
                    bad("profile must be lite, standard or full")
                }
            }
        }
    }
}

fn valid_clock(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 5
        && b[2] == b':'
        && s[..2].parse::<u8>().is_ok_and(|h| h < 24)
        && s[3..].parse::<u8>().is_ok_and(|m| m < 60)
}

pub fn check_name(s: &str) -> BackendResult<()> {
    let ok = !s.is_empty()
        && s.len() <= 31
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    ok.then_some(()).ok_or_else(|| {
        BackendError::Invalid("a name uses lowercase letters, digits and dashes".into())
    })
}

pub fn check_id(s: &str) -> BackendResult<()> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    ok.then_some(())
        .ok_or_else(|| BackendError::Invalid("not a valid identifier".into()))
}

pub fn check_label(s: &str) -> BackendResult<()> {
    let ok = !s.trim().is_empty() && s.chars().count() <= 60 && !s.chars().any(char::is_control);
    ok.then_some(())
        .ok_or_else(|| BackendError::Invalid("a label is 1 to 60 characters".into()))
}

pub fn check_image(s: &str) -> BackendResult<()> {
    let ok = !s.is_empty()
        && s.len() <= 200
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | ':' | '.' | '-' | '_' | '@'));
    ok.then_some(())
        .ok_or_else(|| BackendError::Invalid("not a valid image reference".into()))
}

pub fn check_domain(s: &str) -> BackendResult<()> {
    let ok = !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    ok.then_some(())
        .ok_or_else(|| BackendError::Invalid("not a valid domain name".into()))
}

pub fn check_url(s: &str) -> BackendResult<()> {
    let rest = s
        .strip_prefix("https://")
        .ok_or_else(|| BackendError::Invalid("a list address starts with https://".into()))?;
    let ok = s.len() <= 500 && !rest.is_empty() && s.chars().all(|c| c.is_ascii_graphic());
    ok.then_some(())
        .ok_or_else(|| BackendError::Invalid("not a valid list address".into()))
}

/// An IPv4 or IPv6 address, or a network in CIDR form.
pub fn check_address(s: &str) -> BackendResult<()> {
    let (ip, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (s, None),
    };
    let parsed: IpAddr = ip
        .parse()
        .map_err(|_| BackendError::Invalid("not an IP address".into()))?;
    if let Some(p) = prefix {
        let max = if parsed.is_ipv4() { 32 } else { 128 };
        if !p.parse::<u8>().is_ok_and(|p| p <= max) {
            return Err(BackendError::Invalid("not a valid network prefix".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_rejects_what_the_ui_never_sends() {
        assert!(check_name("shop").is_ok());
        assert!(check_name("../etc").is_err());
        assert!(check_name("Shop").is_err());
        assert!(check_address("203.0.113.9").is_ok());
        assert!(check_address("2001:db8::/32").is_ok());
        assert!(check_address("203.0.113.9/40").is_err());
        assert!(check_address("example.com").is_err());
        assert!(check_domain("ads.example.net").is_ok());
        assert!(check_domain("a b.example").is_err());
        assert!(check_url("http://lists.example/a.txt").is_err());
        assert!(Action::AlertQuiet {
            from: "25:00".into(),
            to: "08:00".into()
        }
        .validate()
        .is_err());
    }
}
