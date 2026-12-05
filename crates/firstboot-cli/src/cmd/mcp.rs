//! `firstboot mcp`: which AI assistants may act on this server. The registry is a JSON file the MCP server reads.

use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::cx::Cx;
use crate::sys::Cmd as Command;
use crate::util;

pub const REGISTRY: &str = "/etc/firstboot/mcp/clients.json";
/// `firstboot-mcp` runs as its own user and cannot read a root-only file, so the registry (hashes of tokens, no secret)
/// is also published, mode 0640, in the folder that the MCP server is started with. Step 14 makes that folder; without
/// it (a machine where the MCP server is not installed) nothing is published.
const RUN_DIR: &str = "/etc/firstboot/mcp/run";
const RUN_REGISTRY: &str = "/etc/firstboot/mcp/run/clients.json";
/// Owner of the files the MCP server's user reads.
const MCP_OWNER: &str = "root:firstboot-mcp";
/// The scopes of the MCP server (`firstboot-mcp`, `Scope::ALL`), which the OAuth consent screen offers too.
pub const SCOPES: &[&str] = &["read", "operate", "deploy", "network", "security", "admin"];

/// Where the MCP server (`firstboot-mcp`, step 14) keeps its files: OAuth grants, approvals and its state.
const MCP_CONFIG_DIR: &str = RUN_DIR;
const MCP_STATE_DIR: &str = "/var/lib/firstboot-mcp";
/// The users the MCP server may ask for a password and a code, written from the panel's state by `sync-users`.
const USERS_FILE: &str = "/etc/firstboot/panel/users.json";
const PANEL_STATE: &str = "/var/lib/firstboot-panel/state.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Client {
    pub id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
    pub token_sha256: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Registry {
    #[serde(default)]
    pub disabled: bool,
    /// Why every client is off (`lockdown` is lifted again by `firstboot unlock`; a manual `disable` is not).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_by: Option<String>,
    #[serde(default)]
    pub clients: Vec<Client>,
}

impl Client {
    pub fn active(&self, now: u64) -> bool {
        !self.revoked && self.expires_at.is_none_or(|e| e > now)
    }
}

pub fn hash_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Writes the registry (root only) and, when the MCP server's folder exists, the copy it reads.
fn save_registry(cx: &mut Cx, reg: &Registry) -> anyhow::Result<()> {
    cx.write_json(REGISTRY, reg, 0o600)?;
    if cx.ctx.path(RUN_DIR).is_dir() {
        let mut text = serde_json::to_string_pretty(reg)?;
        text.push('\n');
        cx.write_owned(RUN_REGISTRY, &text, 0o640, MCP_OWNER)?;
    }
    Ok(())
}

#[derive(Args, Debug)]
#[command(
    about = "AI assistants allowed to act on this server",
    long_about = "Controls which AI assistants (ChatGPT, Claude, ...) may use this server's MCP endpoint. Each assistant gets its own token with\nscopes and an expiry; the token is shown once and only its hash is stored. Dangerous actions still wait for your approval:\nlist and approve them with `firstboot mcp approvals`. Secrets are never sent to an assistant.\n\nScopes: read (see the state), operate (restart an app, run a backup), deploy (deploy, update and roll back apps), network (VPN\ndevices, allow or block websites), security (ban a single address for up to 24 hours), admin (everything above, plus component updates).",
    after_long_help = "Examples:\n  firstboot mcp status\n  firstboot mcp grant claude --scope read\n  firstboot mcp grant claude --scope read,operate --for 30d\n  firstboot mcp revoke claude\n  firstboot mcp disable"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Is MCP access on, and how many assistants hold a token
    Status,
    /// List the assistants and their scopes
    Clients,
    /// Give an assistant a token (shown once)
    Grant {
        /// A name for the assistant, such as `claude`
        name: String,
        /// Scopes, comma separated: read, operate, deploy, network, security, admin
        #[arg(long, default_value = "read", value_delimiter = ',')]
        scope: Vec<String>,
        /// How long the token lasts (30d by default, 90d at most with admin)
        #[arg(long = "for", value_name = "DURATION", default_value = "30d")]
        duration: String,
        /// With --json, include the token in the output (for the panel; an assistant must never ask for this)
        #[arg(long)]
        reveal: bool,
    },
    /// Take a token back
    Revoke {
        /// The name or the id
        who: String,
    },
    /// Switch every assistant off until `mcp enable`
    Disable,
    /// Switch assistants on again
    Enable,
    /// Actions an assistant asked for that wait for your decision
    Approvals {
        #[command(subcommand)]
        action: Option<ApprovalsCmd>,
    },
    /// Copy the panel's users where the MCP server reads them (run by a systemd path unit)
    #[command(hide = true)]
    SyncUsers,
    /// Check the address list `firstboot-mcp` wrote and install it for nginx (run by the daily refresh unit, as root)
    #[command(hide = true)]
    InstallAllowlist,
}

#[derive(Subcommand, Debug)]
enum ApprovalsCmd {
    /// The actions waiting for a decision
    List,
    /// One action in full
    Show { id: String },
    /// Approve an action (needs the owner's name and a current authenticator code)
    Approve {
        id: String,
        #[arg(long)]
        user: String,
        #[arg(long)]
        code: String,
    },
    /// Refuse an action (the owner's code is needed too)
    Deny {
        id: String,
        #[arg(long)]
        user: String,
        #[arg(long)]
        code: String,
    },
}

pub fn run(opts: Opts, cx: &mut Cx) -> i32 {
    cx.guard("MCP", |cx| {
        let mut reg: Registry = cx.read_json(REGISTRY)?;
        Ok(match opts.cmd {
            Cmd::Status => status(cx, &reg),
            Cmd::Clients => clients(cx, &reg),
            Cmd::Approvals { action } => approvals(cx, action),
            Cmd::SyncUsers => sync_users(cx)?,
            Cmd::InstallAllowlist => install_allowlist(cx),
            Cmd::Grant {
                name,
                scope,
                duration,
                reveal,
            } => grant(cx, &mut reg, &name, &scope, &duration, reveal)?,
            Cmd::Revoke { who } => revoke(cx, &mut reg, &who)?,
            Cmd::Disable => set_disabled(cx, &mut reg, true, "owner")?,
            Cmd::Enable => set_disabled(cx, &mut reg, false, "owner")?,
        })
    })
}

fn client_record(cx: &mut Cx, c: &Client) {
    let now = cx.now;
    let state = if c.revoked {
        "revoked".to_string()
    } else if c.expires_at.is_some_and(|e| e <= now) {
        "expired".into()
    } else {
        "active".to_string()
    };
    let ev = format!(
        "{} · {} · {}",
        c.scopes.join(","),
        state,
        c.expires_at
            .map(|e| format!("until {}", util::fmt_date(e)))
            .unwrap_or_else(|| "no expiry".into())
    );
    let tag = if state == "active" {
        Tag::Ok
    } else {
        Tag::Skip
    };
    cx.emit(
        tag,
        &c.name,
        Some(&ev),
        json!({"kind":"client","type":"token","id":c.id,"scopes":c.scopes,"created_at":util::rfc3339(c.created_at),
               "expires_at":c.expires_at.map(util::rfc3339),"revoked":c.revoked,"state":state}),
    );
}

fn status(cx: &mut Cx, reg: &Registry) -> i32 {
    let now = cx.now;
    let active: Vec<&Client> = reg.clients.iter().filter(|c| c.active(now)).collect();
    let soon = active
        .iter()
        .filter(|c| c.expires_at.is_some_and(|e| e < now + 7 * 86_400))
        .count();
    let mut attention = false;
    if reg.disabled {
        cx.emit(
            Tag::Skip,
            "MCP access is off",
            Some(reg.disabled_by.as_deref().unwrap_or("switched off")),
            json!({"kind":"mcp","enabled":false}),
        );
    } else {
        cx.emit(
            Tag::Ok,
            "MCP access is on",
            Some(&format!("{} assistants with a token", active.len())),
            json!({"kind":"mcp","enabled":true,"clients":active.len()}),
        );
    }
    if cx.lockdown_active() {
        cx.warn(
            "lockdown is on",
            "assistants are switched off; firstboot unlock lifts it",
        );
        attention = true;
    }
    if soon > 0 {
        cx.warn(
            &format!("{soon} tokens end within a week"),
            "firstboot mcp grant <name> makes a new one",
        );
        attention = true;
    }
    for c in active
        .iter()
        .filter(|c| c.scopes.iter().any(|s| s == "admin"))
    {
        cx.warn(
            &format!("{} holds the admin scope", c.name),
            "revoke it when it is not needed: firstboot mcp revoke",
        );
    }
    i32::from(attention)
}

fn clients(cx: &mut Cx, reg: &Registry) -> i32 {
    let grants = oauth_grants(cx);
    if reg.clients.is_empty() && grants.is_empty() {
        cx.info("No assistant has a token. Give one with: firstboot mcp grant <name>");
        return exit::DONE;
    }
    for c in reg.clients.clone() {
        client_record(cx, &c);
    }
    for g in &grants {
        grant_record(cx, g);
    }
    exit::DONE
}

/// `firstboot-mcp` with the folders of this machine (under `--root` in tests), then its own arguments.
fn mcp_cmd(cx: &Cx, args: &[&str]) -> Command {
    let path = |p: &str| cx.path(p).to_string_lossy().into_owned();
    Command::new("firstboot-mcp")
        .args(["--config-dir".to_string(), path(MCP_CONFIG_DIR)])
        .args(["--state-dir".to_string(), path(MCP_STATE_DIR)])
        .args(["--users-file".to_string(), path(USERS_FILE)])
        .args(args)
}

/// The OAuth grants of ChatGPT, Claude and the like, one JSON object per line of `firstboot-mcp clients`.
/// Empty when the MCP server is not installed (nothing could have been granted then).
fn oauth_grants(cx: &Cx) -> Vec<Value> {
    match cx.query(mcp_cmd(cx, &["clients"])) {
        Some(o) if o.ok() => o
            .stdout
            .lines()
            .filter_map(|l| serde_json::from_str(l.trim()).ok())
            .collect(),
        _ => vec![],
    }
}

fn grant_record(cx: &mut Cx, g: &Value) {
    let text = |k: &str| g.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let revoked = g.get("revoked").is_some_and(|r| !r.is_null());
    let scopes: Vec<String> = text("scopes")
        .split_whitespace()
        .map(String::from)
        .collect();
    let state = if revoked { "revoked" } else { "active" };
    let last_used = g.get("last_used").and_then(Value::as_str).map(String::from);
    let ev = format!(
        "{} · {} · {} · last used {}",
        scopes.join(","),
        state,
        text("user"),
        last_used.as_deref().unwrap_or("never")
    );
    let name = match text("client") {
        n if n.is_empty() => text("client_id"),
        n => n,
    };
    cx.emit(
        if revoked { Tag::Skip } else { Tag::Ok },
        &name,
        Some(&ev),
        json!({"kind":"client","type":"oauth","id":text("grant_id"),"client_id":text("client_id"),"user":text("user"),
               "role":text("role"),"scopes":scopes,"created_at":text("created"),"last_used_at":last_used,
               "expires_at":Value::Null,"revoked":revoked,"state":state}),
    );
}

/// Revokes the OAuth grants that `who` names: a grant id, a client id, or a client's name. Returns how many were revoked.
fn revoke_oauth(cx: &mut Cx, who: &str) -> usize {
    let text = |g: &Value, k: &str| g.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let grants: Vec<Value> = oauth_grants(cx)
        .into_iter()
        .filter(|g| g.get("revoked").is_none_or(Value::is_null))
        .collect();
    let wanted = util::slugify(who);
    let ids: Vec<String> = grants
        .iter()
        .filter(|g| {
            text(g, "grant_id") == who
                || text(g, "client_id") == who
                || util::slugify(&text(g, "client")) == wanted
        })
        .map(|g| text(g, "grant_id"))
        .collect();
    let mut revoked = 0;
    for id in ids.iter().filter(|i| valid_id(i)) {
        if let Some(o) = cx.mutate(mcp_cmd(cx, &["revoke", id])) {
            revoked += o
                .stdout
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
                .find_map(|v| v.get("revoked").and_then(Value::as_u64))
                .unwrap_or(0) as usize;
        }
    }
    revoked
}

/// An id, a user name or a code that is safe as an argument: no option, no space, no control character.
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn approvals(cx: &mut Cx, action: Option<ApprovalsCmd>) -> i32 {
    if !cx.sys.which("firstboot-mcp") {
        cx.warn(
            "the MCP server is not installed",
            "run the setup (step 14) to install it",
        );
        return exit::FAILED;
    }
    match action.unwrap_or(ApprovalsCmd::List) {
        ApprovalsCmd::List => {
            let Some(o) = cx.query(mcp_cmd(cx, &["approvals", "list"])) else {
                return cx.fail("firstboot-mcp cannot run", "");
            };
            if !o.ok() {
                return cx.fail("cannot read the approvals", &o.reason());
            }
            let items: Vec<Value> = o
                .stdout
                .lines()
                .filter_map(|l| serde_json::from_str(l.trim()).ok())
                .collect();
            if items.is_empty() {
                cx.info("Nothing is waiting for your approval.");
            }
            for a in &items {
                let text = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                let pending = a.get("status").and_then(Value::as_str) == Some("pending");
                let left = a.get("expires_in").and_then(Value::as_u64).unwrap_or(0);
                let ev = format!(
                    "{} · asked by {} · {} · {left}s left",
                    text("tool"),
                    text("client"),
                    text("status")
                );
                cx.emit(
                    if pending { Tag::Warn } else { Tag::Skip },
                    &text("summary"),
                    Some(&ev),
                    json!({"kind":"approval","id":text("id"),"status":a.get("status"),"tool":text("tool"),"client":text("client"),
                           "requested_by":text("requested_by"),"expires_in":left}),
                );
            }
            if items
                .iter()
                .any(|a| a.get("status").and_then(Value::as_str) == Some("pending"))
            {
                cx.next("firstboot mcp approvals approve <id> --user <you> --code <6 digits>");
            }
            exit::DONE
        }
        ApprovalsCmd::Show { id } => {
            if !valid_id(&id) {
                return cx.fail("that is not an approval id", "see: firstboot mcp approvals");
            }
            let Some(o) = cx.query(mcp_cmd(cx, &["approvals", "show", &id])) else {
                return cx.fail("firstboot-mcp cannot run", "");
            };
            if !o.ok() {
                return cx.fail(&format!("no approval {id}"), &o.reason());
            }
            let detail: Value = serde_json::from_str(&o.stdout).unwrap_or(Value::Null);
            let summary = detail
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or("approval")
                .to_string();
            cx.emit(
                Tag::Ok,
                &summary,
                None,
                json!({"kind":"approval","id":id,"detail":detail}),
            );
            exit::DONE
        }
        ApprovalsCmd::Approve { id, user, code } => decide(cx, "approve", &id, &user, &code),
        ApprovalsCmd::Deny { id, user, code } => decide(cx, "deny", &id, &user, &code),
    }
}

/// Approving needs the owner's name and a current authenticator code: the code is the confirmation.
fn decide(cx: &mut Cx, verb: &str, id: &str, user: &str, code: &str) -> i32 {
    if !valid_id(id)
        || !valid_id(user)
        || !code.chars().all(|c| c.is_ascii_digit() || c == ' ')
        || code.trim().is_empty()
    {
        cx.emit(
            Tag::Fail,
            "give the approval id, --user <your name> and --code <the 6 digits of your authenticator app>",
            None,
            json!({"usage":true}),
        );
        return exit::USAGE;
    }
    let code: String = code.split_whitespace().collect();
    let Some(o) = cx.mutate(mcp_cmd(
        cx,
        &["approvals", verb, id, "--user", user, "--code", &code],
    )) else {
        return cx.fail("firstboot-mcp cannot run", "");
    };
    if !o.ok() {
        return cx.fail(&format!("the action was not {verb}d"), &o.reason());
    }
    let status = serde_json::from_str::<Value>(o.stdout.trim())
        .ok()
        .and_then(|v| v.get("status").and_then(Value::as_str).map(String::from));
    cx.emit(
        Tag::Ok,
        &format!("Action {verb}d"),
        status.as_deref(),
        json!({"kind":"approval","id":id,"status":status}),
    );
    exit::DONE
}

/// The panel keeps its users in its own `state.json`; the MCP server reads `users.json` with other field names.
/// Only the users that can sign in (a password hash and an authenticator secret) are copied.
pub fn convert_users(panel_state: &str) -> anyhow::Result<String> {
    let v: Value = serde_json::from_str(panel_state)?;
    let users: Vec<Value> = v
        .get("users")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|u| {
                    let field =
                        |k: &str| u.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
                    Some(json!({
                        "username": field("name")?,
                        "role": field("role")?,
                        "password_hash": field("pw_hash")?,
                        "totp_secret": field("totp_secret")?,
                    }))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut text = serde_json::to_string_pretty(&json!({"version": 1, "users": users}))?;
    text.push('\n');
    Ok(text)
}

/// Installs the address list of the public MCP endpoint: step 14's check of what the unprivileged `firstboot-mcp` wrote.
/// An error exits non-zero, so that the refresh unit shows as failed.
fn install_allowlist(cx: &mut Cx) -> i32 {
    use firstboot_steps::mcp_api::{install_allowlist, AllowlistOutcome};
    if cx.ctx.live() && !firstboot_core::sys::is_root() {
        return cx.fail(
            "this needs root",
            "run: sudo firstboot mcp install-allowlist",
        );
    }
    match install_allowlist(&cx.ctx) {
        Ok(AllowlistOutcome::Installed) => {
            cx.ok("MCP address list", "checked and installed");
            exit::DONE
        }
        Ok(AllowlistOutcome::Unchanged) => {
            cx.ok("MCP address list", "already up to date");
            exit::DONE
        }
        Ok(AllowlistOutcome::NoCandidate) => {
            cx.ok("MCP address list", "no new list to install");
            exit::DONE
        }
        Err(e) => cx.fail("the MCP address list was not installed", &format!("{e:#}")),
    }
}

fn sync_users(cx: &mut Cx) -> anyhow::Result<i32> {
    let Some(state) = cx.ctx.read(PANEL_STATE)? else {
        cx.info("The panel has no users yet.");
        return Ok(exit::DONE);
    };
    let text = convert_users(&state)?;
    // the owner is set on the open file, never by path: the folder is one the MCP server's user can write
    let changed = cx.write_owned(USERS_FILE, &text, 0o640, MCP_OWNER)?;
    cx.ok(
        "MCP users",
        if changed {
            "updated"
        } else {
            "already up to date"
        },
    );
    Ok(exit::DONE)
}

fn grant(
    cx: &mut Cx,
    reg: &mut Registry,
    name: &str,
    scopes: &[String],
    duration: &str,
    reveal: bool,
) -> anyhow::Result<i32> {
    let name = util::slugify(name);
    if !util::valid_slug(&name) {
        return Ok(cx.fail("give the assistant a name made of letters and digits", ""));
    }
    for s in scopes {
        if !SCOPES.contains(&s.as_str()) {
            cx.emit(
                Tag::Fail,
                &format!("`{s}` is not a scope"),
                Some("use: read, operate, deploy, network, security, admin"),
                json!({"usage":true}),
            );
            return Ok(exit::USAGE);
        }
    }
    let Some(secs) = util::parse_duration(duration).filter(|s| *s >= 60) else {
        cx.emit(
            Tag::Fail,
            &format!("`{duration}` is not a duration"),
            Some("try 7d or 30d"),
            json!({"usage":true}),
        );
        return Ok(exit::USAGE);
    };
    let admin = scopes.iter().any(|s| s == "admin");
    if secs > if admin { 90 } else { 365 } * 86_400 {
        return Ok(cx.refuse(
            "that token would last too long",
            if admin {
                "admin tokens last 90 days at most"
            } else {
                "tokens last 365 days at most"
            },
        ));
    }
    if cx.lockdown_active() {
        return Ok(cx.refuse(
            "lockdown is on",
            "no new token while the server is locked down; firstboot unlock first",
        ));
    }
    if reg
        .clients
        .iter()
        .any(|c| c.name == name && c.active(cx.now))
    {
        return Ok(cx.fail(
            &format!("{name} already has an active token"),
            &format!("firstboot mcp revoke {name} first"),
        ));
    }
    if scopes.iter().any(|s| s != "read") {
        if let Err(code) = cx.confirm(&format!(
            "Give {name} the right to change things ({})?",
            scopes.join(", ")
        )) {
            return Ok(code);
        }
    }
    let token = format!("fbmcp_{}", util::random_hex(32)?);
    let client = Client {
        id: util::random_hex(4)?,
        name: name.clone(),
        scopes: scopes.to_vec(),
        created_at: cx.now,
        expires_at: Some(cx.now + secs),
        revoked: false,
        token_sha256: hash_token(&token),
    };
    reg.clients.push(client.clone());
    save_registry(cx, reg)?;
    client_record(cx, &client);
    if cx.json() {
        if reveal {
            cx.emit(
                Tag::Ok,
                "token",
                Some("shown once"),
                json!({"kind":"token","id":client.id,"token":token}),
            );
        }
    } else {
        cx.emit(
            Tag::Ok,
            "Token (shown once, copy it now)",
            Some(&token),
            json!({"kind":"token_hidden"}),
        );
    }
    cx.info("Paste it into the assistant's MCP settings. Only its hash is stored here.");
    cx.next("firstboot mcp clients");
    Ok(exit::DONE)
}

fn revoke(cx: &mut Cx, reg: &mut Registry, who: &str) -> anyhow::Result<i32> {
    let mut hit = 0;
    for c in reg
        .clients
        .iter_mut()
        .filter(|c| (c.name == who || c.id == who) && !c.revoked)
    {
        c.revoked = true;
        hit += 1;
    }
    let grants = revoke_oauth(cx, who);
    if hit == 0 && grants == 0 {
        return Ok(cx.fail(
            &format!("no active assistant named {who}"),
            "see: firstboot mcp clients",
        ));
    }
    if hit > 0 {
        save_registry(cx, reg)?;
    }
    cx.ok(
        &format!("{who} was revoked"),
        if hit > 0 {
            "its token no longer works"
        } else {
            "its sign-in no longer works"
        },
    );
    Ok(exit::DONE)
}

pub fn set_disabled(cx: &mut Cx, reg: &mut Registry, off: bool, by: &str) -> anyhow::Result<i32> {
    if !off && cx.lockdown_active() && by == "owner" {
        return Ok(cx.refuse(
            "lockdown is on",
            "firstboot unlock switches assistants on again",
        ));
    }
    reg.disabled = off;
    reg.disabled_by = off.then(|| by.to_string());
    save_registry(cx, reg)?;
    if off {
        cx.ok(
            "MCP access is off",
            "every assistant is refused until: firstboot mcp enable",
        );
    } else {
        cx.ok(
            "MCP access is on",
            "assistants with a valid token work again",
        );
    }
    Ok(exit::DONE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    fn load(d: &tempfile::TempDir) -> Registry {
        serde_json::from_str(
            &std::fs::read_to_string(d.path().join("etc/firstboot/mcp/clients.json")).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn grant_stores_only_the_hash_and_shows_the_token_once() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        let code = run(
            Opts {
                cmd: Cmd::Grant {
                    name: "Claude".into(),
                    scope: vec!["read".into()],
                    duration: "7d".into(),
                    reveal: true,
                },
            },
            &mut cx,
        );
        assert_eq!(code, 0);
        let reg = load(&d);
        let token = cx.records.iter().find(|r| r["kind"] == "token").unwrap()["token"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(token.starts_with("fbmcp_"));
        assert_eq!(reg.clients[0].token_sha256, hash_token(&token));
        let file =
            std::fs::read_to_string(d.path().join("etc/firstboot/mcp/clients.json")).unwrap();
        assert!(!file.contains(&token));
        assert_eq!(reg.clients[0].expires_at, Some(1_800_000_000 + 7 * 86_400));
    }

    #[test]
    fn json_hides_the_token_without_reveal() {
        let (mut cx, _d, _s) = cx_with(FakeSys::new());
        run(
            Opts {
                cmd: Cmd::Grant {
                    name: "claude".into(),
                    scope: vec!["read".into()],
                    duration: "7d".into(),
                    reveal: false,
                },
            },
            &mut cx,
        );
        assert!(!cx.records.iter().any(|r| r.to_string().contains("fbmcp_")));
    }

    #[test]
    fn dangerous_scopes_need_confirmation_and_admin_is_short() {
        let (mut cx, _d, _s) = cx_with(FakeSys::new());
        let code = run(
            Opts {
                cmd: Cmd::Grant {
                    name: "a".into(),
                    scope: vec!["operate".into()],
                    duration: "7d".into(),
                    reveal: false,
                },
            },
            &mut cx,
        );
        assert_eq!(code, 3, "no --yes and no terminal");
        cx.yes = true;
        let code = run(
            Opts {
                cmd: Cmd::Grant {
                    name: "b".into(),
                    scope: vec!["admin".into()],
                    duration: "200d".into(),
                    reveal: false,
                },
            },
            &mut cx,
        );
        assert_eq!(code, 4);
        let code = run(
            Opts {
                cmd: Cmd::Grant {
                    name: "c".into(),
                    scope: vec!["root".into()],
                    duration: "7d".into(),
                    reveal: false,
                },
            },
            &mut cx,
        );
        assert_eq!(code, 2);
    }

    #[test]
    fn revoke_and_disable() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        run(
            Opts {
                cmd: Cmd::Grant {
                    name: "claude".into(),
                    scope: vec!["read".into()],
                    duration: "7d".into(),
                    reveal: false,
                },
            },
            &mut cx,
        );
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd::Revoke {
                        who: "claude".into()
                    }
                },
                &mut cx
            ),
            0
        );
        assert!(load(&d).clients[0].revoked);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd::Revoke {
                        who: "claude".into()
                    }
                },
                &mut cx
            ),
            1
        );
        run(Opts { cmd: Cmd::Disable }, &mut cx);
        assert!(load(&d).disabled);
        run(Opts { cmd: Cmd::Enable }, &mut cx);
        assert!(!load(&d).disabled);
    }

    #[test]
    fn status_warns_during_lockdown() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        std::fs::create_dir_all(d.path().join("var/lib/firstboot")).unwrap();
        std::fs::write(d.path().join("var/lib/firstboot/lockdown.json"), "{}").unwrap();
        assert_eq!(run(Opts { cmd: Cmd::Status }, &mut cx), 1);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd::Grant {
                        name: "x".into(),
                        scope: vec!["read".into()],
                        duration: "7d".into(),
                        reveal: false
                    }
                },
                &mut cx
            ),
            4
        );
    }

    const GRANT: &str = r#"{"grant_id":"g1","client":"Claude","client_id":"c1","user":"ana","role":"owner","scopes":"read operate","created":"2026-12-01T10:00:00Z","last_used":null,"revoked":null}"#;

    fn with_grant() -> FakeSys {
        FakeSys::new().on("firstboot-mcp", Out::good(&format!("{GRANT}\n")))
    }

    #[test]
    fn clients_lists_the_oauth_grants_after_the_tokens() {
        let (mut cx, _d, s) = cx_with(with_grant());
        run(
            Opts {
                cmd: Cmd::Grant {
                    name: "laptop".into(),
                    scope: vec!["read".into()],
                    duration: "7d".into(),
                    reveal: false,
                },
            },
            &mut cx,
        );
        cx.records.clear();
        assert_eq!(run(Opts { cmd: Cmd::Clients }, &mut cx), 0);
        let kinds: Vec<(&str, &str)> = cx
            .records
            .iter()
            .map(|r| {
                (
                    r["kind"].as_str().unwrap(),
                    r["type"].as_str().unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(kinds, [("client", "token"), ("client", "oauth")]);
        let g = &cx.records[1];
        assert_eq!(
            (g["message"].as_str(), g["id"].as_str(), g["state"].as_str()),
            (Some("Claude"), Some("g1"), Some("active"))
        );
        assert_eq!(g["scopes"], json!(["read", "operate"]));
        assert!(
            s.calls()
                .iter()
                .any(|c| c.starts_with("firstboot-mcp --config-dir") && c.ends_with(" clients")),
            "{:?}",
            s.calls()
        );
    }

    #[test]
    fn revoke_reaches_a_grant_by_id_by_client_name_or_client_id() {
        for who in ["g1", "Claude", "c1"] {
            let sys = FakeSys::new().on(
                "firstboot-mcp",
                Out::good(&format!("{GRANT}\n{{\"revoked\":1}}\n")),
            );
            let (mut cx, _d, s) = cx_with(sys);
            let code = run(
                Opts {
                    cmd: Cmd::Revoke { who: who.into() },
                },
                &mut cx,
            );
            assert_eq!(code, 0, "{who}");
            assert!(
                s.calls().iter().any(|c| c.ends_with(" revoke g1")),
                "{who}: {:?}",
                s.calls()
            );
        }
        let (mut cx, _d, s) = cx_with(FakeSys::new().missing("firstboot-mcp"));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd::Revoke {
                        who: "nobody".into()
                    }
                },
                &mut cx
            ),
            1,
            "the old answer when there is nothing to revoke"
        );
        assert!(!s.calls().iter().any(|c| c.contains(" revoke ")));
    }

    #[test]
    fn approvals_list_show_and_decide_go_through_firstboot_mcp() {
        let item = r#"{"id":"a1","status":"pending","tool":"vpn_add","summary":"Add the device laptop","client":"Claude","requested_by":"ana","expires_in":600}"#;
        let sys = FakeSys::new().on("firstboot-mcp", Out::good(&format!("{item}\n")));
        let (mut cx, _d, _s) = cx_with(sys);
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd::Approvals { action: None }
                },
                &mut cx
            ),
            0
        );
        let a = cx.records.iter().find(|r| r["kind"] == "approval").unwrap();
        assert_eq!(
            (a["id"].as_str(), a["tool"].as_str(), a["tag"].as_str()),
            (Some("a1"), Some("vpn_add"), Some("warn"))
        );

        let sys = FakeSys::new().on(
            "firstboot-mcp",
            Out::good("{\"id\":\"a1\",\"status\":\"approved\"}\n"),
        );
        let (mut cx, _d, s) = cx_with(sys);
        let decide = |id: &str, code: &str| Opts {
            cmd: Cmd::Approvals {
                action: Some(ApprovalsCmd::Approve {
                    id: id.into(),
                    user: "ana".into(),
                    code: code.into(),
                }),
            },
        };
        assert_eq!(run(decide("a1", "123 456"), &mut cx), 0);
        assert!(
            s.calls()
                .iter()
                .any(|c| c.ends_with("approvals approve a1 --user ana --code 123456")),
            "{:?}",
            s.calls()
        );
        assert_eq!(
            run(decide("--all", "123456"), &mut cx),
            2,
            "an id that looks like an option is a usage error"
        );
        assert_eq!(run(decide("a1", "12x"), &mut cx), 2);
    }

    #[test]
    fn approvals_say_so_when_the_mcp_server_is_missing() {
        let (mut cx, _d, _s) = cx_with(FakeSys::new().missing("firstboot-mcp"));
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd::Approvals { action: None }
                },
                &mut cx
            ),
            1
        );
        assert!(has(&cx, "warn", "not installed"));
    }

    #[test]
    fn the_panels_users_become_the_mcp_users_file() {
        let state = r#"{"users":[
            {"name":"ana","role":"owner","pw_hash":"$argon2id$x","totp_secret":"JBSWY3DP","last_step":5,"recovery":["h"],"created_at":1},
            {"name":"half","role":"viewer","pw_hash":"$argon2id$y"}],
            "sessions":[{"token_hash":"s"}],"enrolments":[{"token_hash":"e"}]}"#;
        let out = convert_users(state).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["version"], 1);
        assert_eq!(
            v["users"].as_array().unwrap().len(),
            1,
            "a user without an authenticator cannot sign in"
        );
        assert_eq!(
            v["users"][0],
            json!({"username":"ana","role":"owner","password_hash":"$argon2id$x","totp_secret":"JBSWY3DP"})
        );
        assert!(
            !out.contains("recovery") && !out.contains("token_hash"),
            "sessions and recovery codes are not copied"
        );
        assert!(convert_users("not json").is_err());
    }

    #[test]
    fn sync_users_writes_the_file_for_the_mcp_group() {
        let (mut cx, d, s) = cx_with(FakeSys::new());
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd::SyncUsers
                },
                &mut cx
            ),
            0,
            "no panel yet: nothing to do"
        );
        assert!(!d.path().join("etc/firstboot/panel/users.json").exists());
        std::fs::create_dir_all(d.path().join("var/lib/firstboot-panel")).unwrap();
        std::fs::write(
            d.path().join("var/lib/firstboot-panel/state.json"),
            r#"{"users":[{"name":"ana","role":"owner","pw_hash":"h","totp_secret":"S"}]}"#,
        )
        .unwrap();
        assert_eq!(
            run(
                Opts {
                    cmd: Cmd::SyncUsers
                },
                &mut cx
            ),
            0
        );
        let path = d.path().join("etc/firstboot/panel/users.json");
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("\"username\": \"ana\""));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert!(
            !s.calls().iter().any(|c| c.starts_with("chgrp")),
            "the group is set on the open file, never by path"
        );
    }

    #[test]
    fn install_allowlist_installs_a_valid_candidate_and_fails_on_a_bad_one() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        let cand = d.path().join("var/lib/firstboot-mcp/allow.candidate.conf");
        let root_list = d.path().join("etc/firstboot/mcp/allow.root.conf");
        let go = |cx: &mut Cx| {
            run(
                Opts {
                    cmd: Cmd::InstallAllowlist,
                },
                cx,
            )
        };
        assert_eq!(go(&mut cx), 0, "no candidate yet is not an error");
        assert!(std::fs::read_to_string(&root_list)
            .unwrap()
            .contains("deny all;"));
        std::fs::create_dir_all(cand.parent().unwrap()).unwrap();
        std::fs::write(&cand, "allow 160.79.104.0/21;\ndeny all;\n").unwrap();
        assert_eq!(go(&mut cx), 0);
        assert!(std::fs::read_to_string(&root_list)
            .unwrap()
            .contains("allow 160.79.104.0/21;"));
        std::fs::write(&cand, "allow 0.0.0.0/0;\ndeny all;\n").unwrap();
        assert_ne!(go(&mut cx), 0, "a bad list fails, so the unit shows failed");
        assert!(
            !std::fs::read_to_string(&root_list)
                .unwrap()
                .contains("0.0.0.0/0"),
            "and the installed list is untouched"
        );
    }

    #[test]
    fn the_registry_stays_root_only_and_the_mcp_server_gets_a_copy_it_can_read() {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |p: std::path::PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        run(Opts { cmd: Cmd::Disable }, &mut cx);
        assert_eq!(mode(d.path().join("etc/firstboot/mcp/clients.json")), 0o600);
        assert!(
            !d.path().join("etc/firstboot/mcp/run/clients.json").exists(),
            "no MCP server, no copy"
        );
        std::fs::create_dir_all(d.path().join("etc/firstboot/mcp/run")).unwrap();
        run(Opts { cmd: Cmd::Enable }, &mut cx);
        let copy = d.path().join("etc/firstboot/mcp/run/clients.json");
        assert_eq!(mode(copy.clone()), 0o640);
        assert_eq!(
            std::fs::read_to_string(copy).unwrap(),
            std::fs::read_to_string(d.path().join("etc/firstboot/mcp/clients.json")).unwrap()
        );
    }

    #[test]
    fn grant_accepts_the_six_scopes_of_the_mcp_server() {
        // the names are those of `Scope` in the MCP server, which the OAuth consent screen offers
        let source = include_str!("../../../firstboot-mcp/src/config.rs");
        let from_server: Vec<&str> = source
            .lines()
            .filter_map(|l| {
                l.trim()
                    .strip_prefix("Scope::")
                    .and_then(|r| r.split_once("=> \""))
                    .and_then(|(_, n)| n.strip_suffix("\","))
                    .filter(|n| !n.contains(' '))
            })
            .collect();
        let mut want: Vec<&str> = from_server.clone();
        want.sort();
        want.dedup();
        let mut have: Vec<&str> = SCOPES.to_vec();
        have.sort();
        assert_eq!(
            have, want,
            "the CLI and the MCP server must offer the same scopes"
        );
        let (mut cx, _d, _s) = cx_with(FakeSys::new());
        cx.yes = true;
        let all: Vec<String> = SCOPES.iter().map(|s| s.to_string()).collect();
        let code = run(
            Opts {
                cmd: Cmd::Grant {
                    name: "claude".into(),
                    scope: all,
                    duration: "30d".into(),
                    reveal: false,
                },
            },
            &mut cx,
        );
        assert_eq!(code, 0, "{:?}", tags(&cx));
        for scope in ["network", "security"] {
            let (mut cx, _d, _s) = cx_with(FakeSys::new());
            cx.yes = true;
            let code = run(
                Opts {
                    cmd: Cmd::Grant {
                        name: "x".into(),
                        scope: vec![scope.into()],
                        duration: "30d".into(),
                        reveal: false,
                    },
                },
                &mut cx,
            );
            assert_eq!(code, 0, "{scope}");
        }
    }
}
