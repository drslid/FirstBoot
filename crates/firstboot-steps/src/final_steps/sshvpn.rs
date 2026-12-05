//! Step 19: SSH through the VPN only (optional). Off unless the answer `ssh_vpn_only` is `true`.
//!
//! It is the most dangerous step of the journey, so it does nothing by itself that the CLI does not already guard:
//! it checks that a registered device shook hands in the last three minutes and that SSH answers on the VPN address,
//! then calls `firstboot ssh vpn-only` (which repeats the anti-lockout checks, closes public SSH and arms a 5-minute
//! dead-man's timer). The step then ends in `Waiting` until the owner confirms from a NEW session that came through
//! the VPN (`firstboot ssh vpn-only --confirm`): only that makes the rule permanent. Without the confirmation the
//! rule lifts itself and the next run starts again. `ssh_confirm = unattended` does not apply here: nobody can confirm
//! a connection that was never made.
//!
//! Answers: `ssh_vpn_only` (`true`), `ssh_vpn_wait_seconds` (how long to wait for a fresh handshake, default 0).

use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use anyhow::anyhow;
use firstboot_core::{Ctx, Risk, Step, StepError};
use serde_json::Value;

use super::util::{self, extra, extra_true};

const TABLE: &str = "firstboot_sshvpn";
const UNIT: &str = "firstboot-sshvpn.service";
const DEADMAN_TIMER: &str = "firstboot-sshvpn-deadman.timer";
const REGISTRY: &str = "/etc/firstboot/devices/devices.json";
/// A device counts as connected when its last handshake is this recent (the CLI uses the same limit).
pub const HANDSHAKE_MAX_AGE: u64 = 180;

/// True when a device of the registry made a handshake in the last `HANDSHAKE_MAX_AGE` seconds.
/// `dump` is the output of `wg show wg0 latest-handshakes`: one `public-key<TAB>unix-time` per line.
pub fn recent_handshake(dump: &str, device_keys: &[String], now: u64) -> Option<u64> {
    dump.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            Some((f.next()?, f.next()?.parse::<u64>().ok()?))
        })
        .filter(|(key, t)| {
            *t > 0
                && now.saturating_sub(*t) <= HANDSHAKE_MAX_AGE
                && device_keys.iter().any(|k| k == key)
        })
        .map(|(_, t)| t)
        .max()
}

pub fn device_keys(registry_json: &str) -> Vec<String> {
    serde_json::from_str::<Value>(registry_json)
        .ok()
        .and_then(|v| v.get("devices").cloned())
        .and_then(|d| d.as_array().cloned())
        .map(|a| {
            a.iter()
                .filter_map(|d| {
                    d.get("public_key")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .collect()
        })
        .unwrap_or_default()
}

const CLI_PEERS: &str = "/etc/firstboot/vpn/peers.json";

/// The CLI's device list (`{"peers": [...]}`) with the devices of step 09 added (by public key). Nothing is removed.
pub fn peers_with_devices(existing: Option<&str>, registry_json: &str) -> String {
    let mut v: Value = existing
        .and_then(|t| serde_json::from_str(t).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));
    let known: Vec<String> = v
        .get("peers")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|p| {
                    p.get("public_key")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .collect()
        })
        .unwrap_or_default();
    let mut peers: Vec<Value> = v
        .get("peers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let devices = serde_json::from_str::<Value>(registry_json)
        .ok()
        .and_then(|r| r.get("devices").cloned());
    for d in devices
        .as_ref()
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(key), Some(name), Some(address)) = (
            d.get("public_key").and_then(Value::as_str),
            d.get("name").and_then(Value::as_str),
            d.get("address").and_then(Value::as_str),
        ) else {
            continue;
        };
        if !known.iter().any(|k| k == key) {
            peers.push(serde_json::json!({
                "name": name,
                "public_key": key,
                "address": address,
                "created_at": d.get("created").and_then(Value::as_u64).unwrap_or(0),
                "full_tunnel": d.get("full_tunnel").and_then(Value::as_bool).unwrap_or(false),
            }));
        }
    }
    v["peers"] = Value::Array(peers);
    let mut text = serde_json::to_string_pretty(&v).unwrap_or_default();
    text.push('\n');
    text
}

/// The CLI's device list while the registry of step 09 is lent to it. The previous content comes back afterwards.
struct CliPeers {
    previous: Option<String>,
    lent: bool,
}

impl CliPeers {
    fn lend(ctx: &Ctx, registry_json: &str) -> anyhow::Result<CliPeers> {
        let previous = ctx.read(CLI_PEERS)?;
        let merged = peers_with_devices(previous.as_deref(), registry_json);
        if ctx.dry_run || previous.as_deref() == Some(merged.as_str()) {
            return Ok(CliPeers {
                previous,
                lent: false,
            });
        }
        let path = ctx.path(CLI_PEERS);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("firstboot-tmp");
        std::fs::write(&tmp, merged)?;
        util::set_mode(&tmp, 0o644)?;
        std::fs::rename(&tmp, &path)?;
        Ok(CliPeers {
            previous,
            lent: true,
        })
    }

    fn give_back(self, ctx: &Ctx) {
        if !self.lent {
            return;
        }
        let path = ctx.path(CLI_PEERS);
        match self.previous {
            Some(text) => {
                let _ = std::fs::write(&path, text);
            }
            None => {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// True when something that speaks SSH answers on the address.
fn ssh_answers(addr: SocketAddr) -> bool {
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(4)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
    let mut banner = [0u8; 4];
    s.read_exact(&mut banner).is_ok() && &banner == b"SSH-"
}

fn table_exists(ctx: &Ctx) -> bool {
    ctx.query("nft", &["list", "table", "inet", TABLE])
        .map(|o| o.ok())
        .unwrap_or(false)
}

pub struct SshVpnOnly;

impl SshVpnOnly {
    fn wants(ctx: &Ctx) -> bool {
        extra_true(ctx, "ssh_vpn_only")
    }
}

fn handshake_now(ctx: &Ctx) -> Option<u64> {
    let keys = device_keys(&ctx.read(REGISTRY).ok().flatten().unwrap_or_default());
    let dump = ctx
        .query("wg", &["show", "wg0", "latest-handshakes"])
        .ok()
        .filter(|o| o.ok())?;
    recent_handshake(&dump.stdout, &keys, util::now())
}

fn confirm_message(ctx: &Ctx, vpn: std::net::Ipv4Addr) -> String {
    let user = util::admin_user(ctx).unwrap_or_else(|| "<you>".into());
    format!(
        "public SSH is closed for 5 minutes. Open a NEW session through the VPN (`ssh {user}@{vpn}`), run `sudo firstboot ssh vpn-only --confirm` there to keep it, then run `firstboot setup` again. If you do nothing, public SSH opens again by itself"
    )
}

impl Step for SshVpnOnly {
    fn id(&self) -> &'static str {
        "19"
    }
    fn title(&self) -> &'static str {
        "SSH through the VPN only"
    }
    fn risk(&self) -> Risk {
        Risk::Dangerous
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        if !Self::wants(ctx) {
            return Ok(Some(
                "off by choice: public SSH stays as step 04 left it (hardened). The answer ssh_vpn_only=true turns it on".into(),
            ));
        }
        if util::unit_enabled(ctx, UNIT) && table_exists(ctx) {
            return Ok(Some(
                "SSH answers through the VPN only (confirmed from a session that came through the VPN)".into(),
            ));
        }
        Ok(None)
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let vpn = util::vpn_address(ctx)?;
        if table_exists(ctx) {
            return Err(StepError::Waiting(confirm_message(ctx, vpn)));
        }

        let wait: u64 = extra(ctx, "ssh_vpn_wait_seconds")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut seen = handshake_now(ctx);
        if seen.is_none() && wait > 0 {
            util::wait_until(wait, || {
                seen = handshake_now(ctx);
                seen.is_some()
            });
        }
        if seen.is_none() {
            return Err(StepError::Waiting(
                "no registered device made a handshake in the last 3 minutes: connect your phone or laptop to the VPN now, then run `firstboot setup` again".into(),
            ));
        }
        if !ssh_answers(SocketAddr::from((vpn, 22))) {
            return Err(StepError::Refused(format!(
                "SSH does not answer on the VPN address {vpn}: public SSH stays open so that you cannot lose access"
            )));
        }

        // The CLI looks for devices in its own registry (`/etc/firstboot/vpn/peers.json`), which step 09 does not write.
        // The registry of step 09 is lent to it for this one call, and the file is put back as it was.
        let registry = ctx.read(REGISTRY)?.unwrap_or_default();
        let lent = CliPeers::lend(ctx, &registry)?;
        let out = ctx.run(
            "/usr/local/bin/firstboot",
            &["--plain", "--yes", "ssh", "vpn-only"],
        );
        lent.give_back(ctx);
        let out = out?;
        match out.status {
            0 => Err(StepError::Waiting(confirm_message(ctx, vpn))),
            4 => Err(StepError::Refused(format!(
                "`firstboot ssh vpn-only` refused: {}",
                out.stdout
                    .lines()
                    .chain(out.stderr.lines())
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join(" | ")
            ))),
            code => Err(StepError::Failed(anyhow!(
                "`firstboot ssh vpn-only` failed ({code}): {}",
                out.stdout
                    .lines()
                    .chain(out.stderr.lines())
                    .map(str::trim)
                    .rfind(|l| !l.is_empty())
                    .unwrap_or("no details")
            ))),
        }
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        if !ctx.live() {
            return Ok(());
        }
        if !table_exists(ctx) || !util::unit_enabled(ctx, UNIT) {
            return Err(StepError::Failed(anyhow!(
                "the SSH rule is not in place and permanent"
            )));
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        // Only an unconfirmed rule is taken back: a confirmed one is the owner's decision.
        if table_exists(ctx) && !util::unit_enabled(ctx, UNIT) {
            let _ = ctx.run(
                "/usr/local/bin/firstboot",
                &["--plain", "--yes", "ssh", "vpn-only", "--off"],
            );
            let _ = ctx.run("systemctl", &["stop", DEADMAN_TIMER]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use firstboot_core::Ui;

    const KEY: &str = "AAAA1111aaaa2222BBBB3333bbbb4444CCCC5555cccc=";

    #[test]
    fn only_a_registered_device_with_a_fresh_handshake_counts() {
        let keys = vec![KEY.to_string()];
        let now = 1_800_000_000;
        let fresh = format!("{KEY}\t{}\n", now - 30);
        assert_eq!(recent_handshake(&fresh, &keys, now), Some(now - 30));
        let old = format!("{KEY}\t{}\n", now - 181);
        assert_eq!(
            recent_handshake(&old, &keys, now),
            None,
            "more than 3 minutes ago"
        );
        let never = format!("{KEY}\t0\n");
        assert_eq!(
            recent_handshake(&never, &keys, now),
            None,
            "a peer that never connected"
        );
        let stranger = format!("ZZZZ\t{}\n", now - 5);
        assert_eq!(
            recent_handshake(&stranger, &keys, now),
            None,
            "a key that is not a registered device"
        );
        assert_eq!(recent_handshake("garbage", &keys, now), None);
    }

    #[test]
    fn the_registry_gives_the_device_keys() {
        let json = format!(
            r#"{{"subnet":"10.44.0.0/24","devices":[{{"name":"phone","public_key":"{KEY}"}},{{"name":"x"}}]}}"#
        );
        assert_eq!(device_keys(&json), vec![KEY.to_string()]);
        assert!(device_keys("nope").is_empty());
    }

    #[test]
    fn the_cli_gets_the_devices_of_step_09_without_losing_its_own() {
        let registry = format!(
            r#"{{"devices":[{{"name":"phone","address":"10.44.0.2","public_key":"{KEY}","created":5}}]}}"#
        );
        let merged = peers_with_devices(None, &registry);
        let v: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(v["peers"][0]["name"], "phone");
        assert_eq!(v["peers"][0]["public_key"], KEY);
        let own = r#"{"peers":[{"name":"laptop","public_key":"OTHER","address":"10.44.0.3","created_at":1}]}"#;
        let both: Value = serde_json::from_str(&peers_with_devices(Some(own), &registry)).unwrap();
        assert_eq!(both["peers"].as_array().unwrap().len(), 2);
        assert_eq!(
            peers_with_devices(Some(&merged), &registry),
            merged,
            "a device is never added twice"
        );
    }

    #[test]
    fn it_is_off_unless_the_answers_ask_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        let note = SshVpnOnly.check(&mut ctx).unwrap().unwrap();
        assert!(note.starts_with("off by choice"), "{note}");
        ctx.answers
            .extra
            .insert("ssh_vpn_only".into(), "false".into());
        assert!(SshVpnOnly
            .check(&mut ctx)
            .unwrap()
            .unwrap()
            .starts_with("off"));
        ctx.answers
            .extra
            .insert("ssh_vpn_only".into(), "true".into());
        assert!(
            SshVpnOnly.check(&mut ctx).unwrap().is_none(),
            "asked for, not done"
        );
        assert_eq!(SshVpnOnly.risk(), Risk::Dangerous);
    }

    #[test]
    fn without_a_recent_handshake_nothing_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        ctx.answers
            .extra
            .insert("ssh_vpn_only".into(), "true".into());
        match SshVpnOnly.apply(&mut ctx) {
            Err(StepError::Waiting(m)) => assert!(m.contains("handshake"), "{m}"),
            other => panic!("{other:?}"),
        }
        assert!(
            ctx.commands.is_empty(),
            "no command that changes the machine ran"
        );
    }
}
