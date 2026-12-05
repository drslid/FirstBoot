//! What the first steps learn about the machine and the later steps need (profile, addresses, the admin user).
//! Stored in `/var/lib/firstboot/facts.json` (`0600`). It holds no secret.

use anyhow::{Context, Result};
use firstboot_core::Ctx;
use serde::{Deserialize, Serialize};

use super::util::STATE_DIR;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Profile {
    Lite,
    Standard,
    Full,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Lite => "lite",
            Profile::Standard => "standard",
            Profile::Full => "full",
        }
    }

    pub fn parse(s: &str) -> Option<Profile> {
        match s.trim() {
            "lite" => Some(Profile::Lite),
            "standard" => Some(Profile::Standard),
            "full" => Some(Profile::Full),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Facts {
    pub os: String,
    pub virt: String,
    pub sandbox: bool,
    pub ram_mb: u64,
    pub profile: String,
    pub provider: String,
    /// The SSH client address of the person running the installer (a ban exemption, never an access rule).
    pub user_addr: Option<String>,
    /// Addresses of the server on its default routes.
    pub public_addrs: Vec<String>,
    pub admin_user: Option<String>,
}

impl Facts {
    pub fn path() -> String {
        format!("{STATE_DIR}/facts.json")
    }

    pub fn load(ctx: &Ctx) -> Result<Facts> {
        match ctx.read(&Facts::path())? {
            Some(t) => serde_json::from_str(&t).context("reading facts.json"),
            None => Ok(Facts::default()),
        }
    }

    pub fn save(&self, ctx: &Ctx) -> Result<bool> {
        ctx.write_file(
            &Facts::path(),
            &(serde_json::to_string_pretty(self)? + "\n"),
            0o600,
        )
    }

    pub fn profile(&self) -> Profile {
        Profile::parse(&self.profile).unwrap_or(Profile::Lite)
    }

    /// The fields step 00 owns (the other fields are filled by later steps).
    pub fn same_preflight(&self, other: &Facts) -> bool {
        self.os == other.os
            && self.virt == other.virt
            && self.sandbox == other.sandbox
            && self.profile == other.profile
            && self.provider == other.provider
            && self.user_addr == other.user_addr
            && self.public_addrs == other.public_addrs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_round_trip_and_default_profile_is_the_safest() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        assert_eq!(Facts::load(&ctx).unwrap().profile(), Profile::Lite);
        let f = Facts {
            profile: "standard".into(),
            user_addr: Some("203.0.113.7".into()),
            ..Facts::default()
        };
        assert!(f.save(&ctx).unwrap());
        assert!(!f.save(&ctx).unwrap());
        assert_eq!(Facts::load(&ctx).unwrap(), f);
    }
}
