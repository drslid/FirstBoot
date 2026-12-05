//! What the first steps learn about the machine and the later steps need (profile, addresses, the admin user).
//! Stored in `/var/lib/firstboot/facts.json` (`0600`). It holds no secret.

use anyhow::{Context, Result};
use firstboot_core::Ctx;
use serde::{Deserialize, Serialize};

use super::util::STATE_DIR;

/// The profile the owner chose later with `firstboot profile set`: `{"profile":"lite"}`. It wins over what step 00 detected
/// (`facts.json`), and every step that depends on the profile reads it through `Facts` or `Profile::of`.
pub const PROFILE_OVERRIDE: &str = "/etc/firstboot/profile.json";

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
    /// The owner's override, read by `load` and never saved here (`profile` stays what step 00 detected).
    #[serde(skip)]
    pub profile_override: Option<Profile>,
}

impl Facts {
    pub fn path() -> String {
        format!("{STATE_DIR}/facts.json")
    }

    pub fn load(ctx: &Ctx) -> Result<Facts> {
        let mut facts: Facts = match ctx.read(&Facts::path())? {
            Some(t) => serde_json::from_str(&t).context("reading facts.json")?,
            None => Facts::default(),
        };
        facts.profile_override = profile_override(ctx);
        Ok(facts)
    }

    pub fn save(&self, ctx: &Ctx) -> Result<bool> {
        ctx.write_file(
            &Facts::path(),
            &(serde_json::to_string_pretty(self)? + "\n"),
            0o600,
        )
    }

    /// The profile in force: the owner's override, else what step 00 detected, else the safest.
    pub fn profile(&self) -> Profile {
        self.profile_override
            .or_else(|| Profile::parse(&self.profile))
            .unwrap_or(Profile::Lite)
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

/// The override of `/etc/firstboot/profile.json`, when it is valid and the machine has the memory for it.
pub fn profile_override(ctx: &Ctx) -> Option<Profile> {
    let text = ctx.read(PROFILE_OVERRIDE).ok().flatten()?;
    let p = serde_json::from_str::<serde_json::Value>(&text)
        .ok()?
        .get("profile")?
        .as_str()
        .and_then(Profile::parse)?;
    match firstboot_core::sys::mem_total_kb().and_then(|kb| super::preflight::judge_ram(kb).ok()) {
        Some((fit, _)) if p > fit => None,
        _ => Some(p),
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

    #[test]
    fn the_owners_override_wins_and_is_never_saved_into_the_facts() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        let f = Facts {
            profile: "standard".into(),
            ..Facts::default()
        };
        f.save(&ctx).unwrap();
        assert_eq!(Facts::load(&ctx).unwrap().profile(), Profile::Standard);
        // a smaller profile is always allowed
        ctx.write_file(PROFILE_OVERRIDE, "{\"profile\":\"lite\"}", 0o644)
            .unwrap();
        let loaded = Facts::load(&ctx).unwrap();
        assert_eq!(loaded.profile(), Profile::Lite);
        assert_eq!(
            loaded.profile, "standard",
            "facts.json keeps what step 00 detected"
        );
        assert_eq!(profile_override(&ctx), Some(Profile::Lite));
        loaded.save(&ctx).unwrap();
        assert!(ctx
            .read(&Facts::path())
            .unwrap()
            .unwrap()
            .contains("\"standard\""));
        assert!(!ctx
            .read(&Facts::path())
            .unwrap()
            .unwrap()
            .contains("profile_override"));
        // garbage is ignored
        for bad in ["not json", "{\"profile\":\"huge\"}", "{}"] {
            ctx.write_file(PROFILE_OVERRIDE, bad, 0o644).unwrap();
            assert_eq!(profile_override(&ctx), None, "{bad}");
            assert_eq!(Facts::load(&ctx).unwrap().profile(), Profile::Standard);
        }
    }
}
