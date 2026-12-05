//! Approvals: how a dangerous action waits for the owner.
//!
//! # Flow
//!
//! 1. An assistant calls a dangerous tool. The server writes a *pending* record and answers
//!    `approval_required` with the record's id and a plain summary. Nothing has run.
//! 2. The owner approves or denies it with their second factor: `firstboot-mcp approvals approve <id>`
//!    (or the panel, which edits the same file). The assistant's own token cannot do this: no tool
//!    exists for it.
//! 3. The assistant calls the same tool again with the same arguments and `approval_id`. The server
//!    checks the record (approved, not expired, same tool, same arguments, same grant), marks it
//!    `consumed` and only then runs the action. An approval works once.
//!
//! # File format: `/var/lib/firstboot/mcp/approvals/<id>.json`
//!
//! ```json
//! { "id": "apr_Zk3b9QwX1mLp4Rt8", "tool": "vpn_add", "args": { "name": "Phone" },
//!   "args_hash": "<sha256 hex>", "summary": "Add the VPN device \"Phone\"",
//!   "client_id": "...", "client_name": "ChatGPT", "grant_id": "g_...", "requested_by": "owner",
//!   "status": "pending",          // pending | approved | denied | consumed
//!   "created_at": 1796485404, "expires_at": 1796486304,
//!   "decided_at": null, "decided_by": null }
//! ```
//!
//! The panel marks a record approved by setting `status`, `decided_at` and `decided_by` after it
//! has verified the owner's TOTP (or passkey). A record past `expires_at` is never honoured.

use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::util;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pending,
    Approved,
    Denied,
    Consumed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approval {
    pub id: String,
    pub tool: String,
    pub args: Value,
    pub args_hash: String,
    pub summary: String,
    pub client_id: String,
    pub client_name: String,
    pub grant_id: String,
    pub requested_by: String,
    pub status: Status,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub decided_at: Option<u64>,
    #[serde(default)]
    pub decided_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    #[error("no such approval")]
    NotFound,
    #[error("this approval is still waiting for the owner")]
    StillPending,
    #[error("the owner denied this action")]
    Denied,
    #[error("this approval has expired")]
    Expired,
    #[error("this approval was already used")]
    AlreadyUsed,
    #[error("this approval is for a different action")]
    Mismatch,
    #[error("too many actions are waiting for approval")]
    TooManyPending,
    #[error("the approval store failed: {0}")]
    Io(String),
}

pub struct ApprovalStore {
    dir: PathBuf,
    ttl: u64,
    lock: Mutex<()>,
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 20
        && id.starts_with("apr_")
        && id[4..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Hash of the tool and its meaningful arguments (not `approval_id`, `dry_run` or `idempotency_key`).
pub fn args_hash(tool: &str, args: &Value) -> String {
    let mut a = args.clone();
    if let Value::Object(m) = &mut a {
        for k in ["approval_id", "dry_run", "idempotency_key"] {
            m.remove(k);
        }
    }
    util::sha256_hex(
        format!("{tool}\n{}", serde_json::to_string(&a).unwrap_or_default()).as_bytes(),
    )
}

const MAX_PENDING_PER_GRANT: usize = 10;

impl ApprovalStore {
    pub fn new(dir: impl Into<PathBuf>, ttl: u64) -> Self {
        Self {
            dir: dir.into(),
            ttl,
            lock: Mutex::new(()),
        }
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn write(&self, a: &Approval) -> Result<(), ApprovalError> {
        let data = serde_json::to_vec_pretty(a).map_err(|e| ApprovalError::Io(e.to_string()))?;
        util::write_atomic(&self.path(&a.id), &data, 0o640)
            .map_err(|e| ApprovalError::Io(e.to_string()))
    }

    pub fn get(&self, id: &str) -> Result<Approval, ApprovalError> {
        if !valid_id(id) {
            return Err(ApprovalError::NotFound);
        }
        let raw = std::fs::read(self.path(id)).map_err(|_| ApprovalError::NotFound)?;
        serde_json::from_slice(&raw).map_err(|e| ApprovalError::Io(e.to_string()))
    }

    pub fn list(&self) -> Vec<Approval> {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return vec![];
        };
        let mut v: Vec<Approval> = rd
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok())
            .collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        v
    }

    fn pending_for(&self, grant_id: &str, now: u64) -> usize {
        self.list()
            .iter()
            .filter(|a| a.grant_id == grant_id && a.status == Status::Pending && a.expires_at > now)
            .count()
    }

    /// Delete records that expired or were used more than a day ago.
    pub fn purge(&self, now: u64) {
        for a in self.list() {
            if a.expires_at + 86_400 < now {
                let _ = std::fs::remove_file(self.path(&a.id));
            }
        }
    }

    pub fn create(
        &self,
        tool: &str,
        args: &Value,
        summary: &str,
        client: (&str, &str),
        grant_id: &str,
        user: &str,
    ) -> Result<Approval, ApprovalError> {
        let _g = self.lock.lock().unwrap();
        let now = util::now();
        self.purge(now);
        if self.pending_for(grant_id, now) >= MAX_PENDING_PER_GRANT {
            return Err(ApprovalError::TooManyPending);
        }
        let mut clean = args.clone();
        crate::redact::redact_value(&mut clean);
        let a = Approval {
            id: util::random_token::<12>("apr_"),
            tool: tool.to_string(),
            args: clean,
            args_hash: args_hash(tool, args),
            summary: summary.to_string(),
            client_id: client.0.to_string(),
            client_name: client.1.to_string(),
            grant_id: grant_id.to_string(),
            requested_by: user.to_string(),
            status: Status::Pending,
            created_at: now,
            expires_at: now + self.ttl,
            decided_at: None,
            decided_by: None,
        };
        self.write(&a)?;
        Ok(a)
    }

    /// Record the owner's decision. Only a pending, unexpired record can be decided.
    pub fn decide(&self, id: &str, approve: bool, by: &str) -> Result<Approval, ApprovalError> {
        let _g = self.lock.lock().unwrap();
        let mut a = self.get(id)?;
        let now = util::now();
        if a.expires_at <= now {
            return Err(ApprovalError::Expired);
        }
        if a.status != Status::Pending {
            return Err(ApprovalError::AlreadyUsed);
        }
        a.status = if approve {
            Status::Approved
        } else {
            Status::Denied
        };
        a.decided_at = Some(now);
        a.decided_by = Some(by.to_string());
        self.write(&a)?;
        Ok(a)
    }

    /// Use an approval for exactly this call. It cannot be used twice.
    pub fn consume(
        &self,
        id: &str,
        tool: &str,
        args: &Value,
        grant_id: &str,
    ) -> Result<Approval, ApprovalError> {
        let _g = self.lock.lock().unwrap();
        let mut a = self.get(id)?;
        if a.grant_id != grant_id || a.tool != tool || a.args_hash != args_hash(tool, args) {
            return Err(ApprovalError::Mismatch);
        }
        match a.status {
            Status::Pending => return Err(ApprovalError::StillPending),
            Status::Denied => return Err(ApprovalError::Denied),
            Status::Consumed => return Err(ApprovalError::AlreadyUsed),
            Status::Approved => {}
        }
        if a.expires_at <= util::now() {
            return Err(ApprovalError::Expired);
        }
        a.status = Status::Consumed;
        self.write(&a)?;
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn store(ttl: u64) -> (tempfile::TempDir, ApprovalStore) {
        let d = tempfile::tempdir().unwrap();
        let s = ApprovalStore::new(d.path().join("approvals"), ttl);
        (d, s)
    }

    #[test]
    fn new_approval_waits_for_the_owner() {
        let (_d, s) = store(900);
        let args = json!({"name":"Phone"});
        let a = s
            .create(
                "vpn_add",
                &args,
                "Add Phone",
                ("c", "ChatGPT"),
                "g1",
                "owner",
            )
            .unwrap();
        assert!(valid_id(&a.id));
        assert!(matches!(
            s.consume(&a.id, "vpn_add", &args, "g1"),
            Err(ApprovalError::StillPending)
        ));
    }

    #[test]
    fn decision_binds_tool_args_and_grant() {
        let (_d, s) = store(900);
        let args = json!({"name":"Phone"});
        let a = s
            .create(
                "vpn_add",
                &args,
                "Add Phone",
                ("c", "ChatGPT"),
                "g1",
                "owner",
            )
            .unwrap();
        assert!(matches!(
            s.consume(&a.id, "vpn_add", &args, "g1"),
            Err(ApprovalError::StillPending)
        ));
        s.decide(&a.id, true, "owner").unwrap();
        assert!(matches!(
            s.consume(&a.id, "vpn_add", &json!({"name":"Laptop"}), "g1"),
            Err(ApprovalError::Mismatch)
        ));
        assert!(matches!(
            s.consume(&a.id, "vpn_revoke", &args, "g1"),
            Err(ApprovalError::Mismatch)
        ));
        assert!(matches!(
            s.consume(&a.id, "vpn_add", &args, "g2"),
            Err(ApprovalError::Mismatch)
        ));
        // dry_run, approval_id and idempotency_key do not change what was approved.
        let same = json!({"name":"Phone","approval_id":a.id,"idempotency_key":"k"});
        assert!(s.consume(&a.id, "vpn_add", &same, "g1").is_ok());
        assert!(matches!(
            s.consume(&a.id, "vpn_add", &args, "g1"),
            Err(ApprovalError::AlreadyUsed)
        ));
    }

    #[test]
    fn denied_expired_and_bad_ids() {
        let (_d, s) = store(900);
        let args = json!({});
        let a = s
            .create("backup_now", &args, "x", ("c", "n"), "g", "u")
            .unwrap();
        s.decide(&a.id, false, "owner").unwrap();
        assert!(matches!(
            s.consume(&a.id, "backup_now", &args, "g"),
            Err(ApprovalError::Denied)
        ));
        assert!(matches!(
            s.decide(&a.id, true, "owner"),
            Err(ApprovalError::AlreadyUsed)
        ));
        for bad in [
            "../../etc/passwd",
            "apr_",
            "apr_/../../x1234567890",
            "",
            "apr_ZZZZZZZZZZZZZZZZZZ",
        ] {
            assert!(matches!(s.get(bad), Err(ApprovalError::NotFound)), "{bad}");
        }
        let (_d2, s0) = store(0);
        let b = s0
            .create("backup_now", &args, "x", ("c", "n"), "g", "u")
            .unwrap();
        assert!(matches!(
            s0.decide(&b.id, true, "o"),
            Err(ApprovalError::Expired)
        ));
    }

    #[test]
    fn backlog_is_capped_and_secrets_are_not_stored() {
        let (_d, s) = store(900);
        let a = s
            .create(
                "vpn_add",
                &json!({"name":"x","api_token":"supersecretvalue1"}),
                "s",
                ("c", "n"),
                "g",
                "u",
            )
            .unwrap();
        let raw = std::fs::read_to_string(s.path(&a.id)).unwrap();
        assert!(!raw.contains("supersecretvalue1"));
        for _ in 0..9 {
            s.create("vpn_add", &json!({}), "s", ("c", "n"), "g", "u")
                .unwrap();
        }
        assert!(matches!(
            s.create("vpn_add", &json!({}), "s", ("c", "n"), "g", "u"),
            Err(ApprovalError::TooManyPending)
        ));
    }
}
