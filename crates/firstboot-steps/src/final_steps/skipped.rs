//! Step 15: the sign-ups and choices that were skipped, in one list.
//!
//! The list is built from the answers and from what earlier steps left on disk (never from steps 16 and 17, which run
//! after this one), so a second run writes the same file. It never blocks: the user can finish an item now or later.
//! The list is kept in `/var/lib/firstboot/skipped.json` for the panel and for the summary of step 20.

use firstboot_core::{Ctx, Risk, Step, StepError, Tag};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::util::{self, extra, extra_true};

const FILE: &str = "/var/lib/firstboot/skipped.json";
const ALERTS: &str = "/etc/firstboot/alerts.json";
const BACKUP: &str = "/etc/firstboot/backup.json";
const MCP_REGISTRY: &str = "/etc/firstboot/mcp/clients.json";
const HEARTBEAT_ENV: &str = "/etc/firstboot/heartbeat.env";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub what: String,
    pub finish: String,
}

fn item(id: &str, what: &str, finish: &str) -> Item {
    Item {
        id: id.into(),
        what: what.into(),
        finish: finish.into(),
    }
}

/// What is known about the choices, as plain facts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub domain: bool,
    pub mcp_registry_disabled: bool,
    pub backup_target: bool,
    pub alert_channel: bool,
    pub heartbeat: bool,
    pub ssh_vpn_only: bool,
}

pub fn list(f: &Facts) -> Vec<Item> {
    let mut v = Vec::new();
    if !f.domain {
        v.push(item(
            "domain",
            "No domain: the panel and your apps have no HTTPS name, and remote AI assistants cannot reach the MCP server.",
            "firstboot domain add",
        ));
    } else if f.mcp_registry_disabled {
        v.push(item(
            "mcp-remote",
            "The public MCP endpoint is switched off: no remote assistant can connect (the local VPN mode works).",
            "firstboot mcp enable",
        ));
    }
    if !f.backup_target {
        v.push(item(
            "backup",
            "No backup target: nothing is copied away from this server.",
            "firstboot backup targets add offsite sftp:user@host:/path",
        ));
    }
    if !f.alert_channel {
        v.push(item(
            "alerts",
            "No alert channel: nothing can reach you when something needs you.",
            "firstboot alert set ntfy --random-topic",
        ));
    }
    if !f.heartbeat {
        v.push(item(
            "heartbeat",
            "No outside heartbeat: nobody notices if the server goes silent.",
            "set the answer heartbeat_url (healthchecks.io gives one) and run: firstboot setup",
        ));
    }
    if !f.ssh_vpn_only {
        v.push(item(
            "ssh-vpn",
            "Public SSH stays on (hardened). Closing it so that only the VPN can reach SSH is optional.",
            "firstboot ssh vpn-only",
        ));
    }
    v
}

fn json_has(ctx: &Ctx, abs: &str, pointer: &str) -> bool {
    ctx.read(abs)
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.pointer(pointer).cloned())
        .map(|v| {
            !v.is_null()
                && v != Value::Bool(false)
                && v.as_array().map(|a| !a.is_empty()).unwrap_or(true)
        })
        .unwrap_or(false)
}

fn facts(ctx: &Ctx) -> Facts {
    let wants_ntfy = extra(ctx, "ntfy").is_some() || extra(ctx, "ntfy_topic").is_some();
    Facts {
        domain: util::verified_domain(ctx).is_some(),
        mcp_registry_disabled: json_has(ctx, MCP_REGISTRY, "/disabled"),
        backup_target: extra(ctx, "backup_target").is_some() || json_has(ctx, BACKUP, "/targets"),
        alert_channel: wants_ntfy
            || extra(ctx, "alert_email").is_some()
            || json_has(ctx, ALERTS, "/ntfy")
            || json_has(ctx, ALERTS, "/email"),
        heartbeat: extra(ctx, "heartbeat_url").is_some() || ctx.path(HEARTBEAT_ENV).is_file(),
        ssh_vpn_only: extra_true(ctx, "ssh_vpn_only"),
    }
}

fn render(items: &[Item]) -> String {
    let mut text = serde_json::to_string_pretty(&serde_json::json!({"version": 1, "items": items}))
        .unwrap_or_default();
    text.push('\n');
    text
}

/// The skipped items recorded by this step (used by the summary).
pub fn recorded(ctx: &Ctx) -> Vec<Item> {
    ctx.read(FILE)
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| serde_json::from_value(v.get("items")?.clone()).ok())
        .unwrap_or_default()
}

pub struct SkippedItems;

impl Step for SkippedItems {
    fn id(&self) -> &'static str {
        "15"
    }
    fn title(&self) -> &'static str {
        "Skipped items"
    }
    fn risk(&self) -> Risk {
        Risk::Safe
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let items = list(&facts(ctx));
        if !util::file_is(ctx, FILE, &render(&items), 0o644) {
            return Ok(None);
        }
        Ok(Some(summary(&items)))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let items = list(&facts(ctx));
        util::create_dir_mode(&ctx.path(util::STATE_DIR), 0o700)?;
        ctx.write_file(FILE, &render(&items), 0o644)?;
        if items.is_empty() {
            return Ok("nothing was skipped".into());
        }
        ctx.ui.note("");
        ctx.ui
            .note("  Left for later (none of this blocks the setup):");
        for i in &items {
            ctx.ui.line(Tag::Skip, &i.what, Some(&i.finish));
        }
        ctx.ui.note("");
        Ok(summary(&items))
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        ctx.restore_file(FILE)?;
        Ok(())
    }
}

fn summary(items: &[Item]) -> String {
    if items.is_empty() {
        return "nothing was skipped".into();
    }
    let ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
    format!(
        "{} left for later ({}); list in {FILE}",
        items.len(),
        ids.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use firstboot_core::Ui;

    #[test]
    fn everything_skipped_is_listed_with_the_command_to_finish() {
        let items = list(&Facts::default());
        let ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, ["domain", "backup", "alerts", "heartbeat", "ssh-vpn"]);
        assert!(items
            .iter()
            .all(|i| !i.finish.is_empty() && !i.what.is_empty()));
    }

    #[test]
    fn a_finished_choice_leaves_the_list() {
        let all = Facts {
            domain: true,
            mcp_registry_disabled: false,
            backup_target: true,
            alert_channel: true,
            heartbeat: true,
            ssh_vpn_only: true,
        };
        assert!(list(&all).is_empty());
        let off = Facts {
            mcp_registry_disabled: true,
            ..all
        };
        assert_eq!(
            list(&off)[0].id,
            "mcp-remote",
            "with a domain but the endpoint off, the one command is `mcp enable`"
        );
    }

    #[test]
    fn it_never_blocks_and_a_second_run_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        assert!(SkippedItems.check(&mut ctx).unwrap().is_none());
        let note = SkippedItems.apply(&mut ctx).unwrap();
        assert!(note.starts_with("5 left for later"), "{note}");
        assert!(SkippedItems.check(&mut ctx).unwrap().is_some());
        assert!(!ctx
            .write_file(FILE, &render(&list(&facts(&ctx))), 0o644)
            .unwrap());
        assert_eq!(recorded(&ctx).len(), 5);
    }

    #[test]
    fn answers_and_files_count_as_choices_made() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), Ui::plain());
        ctx.answers
            .extra
            .insert("backup_target".into(), "/srv/backups".into());
        ctx.answers.extra.insert("ntfy".into(), "random".into());
        let f = facts(&ctx);
        assert!(f.backup_target && f.alert_channel && !f.heartbeat);
        std::fs::create_dir_all(ctx.path("/etc/firstboot")).unwrap();
        std::fs::write(ctx.path(BACKUP), r#"{"targets":[]}"#).unwrap();
        ctx.answers.extra.clear();
        assert!(!facts(&ctx).backup_target, "an empty list is no target");
        std::fs::write(
            ctx.path(BACKUP),
            r#"{"targets":[{"name":"a","kind":"local","repo":"/x"}]}"#,
        )
        .unwrap();
        assert!(facts(&ctx).backup_target);
    }
}
