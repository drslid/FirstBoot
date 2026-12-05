//! Re-checking the person behind a grant, every time the grant is used.
//!
//! A grant keeps the role and a fingerprint of the credentials of the user who signed in. On every
//! request and every refresh the user is looked up again in `users.json` (a cheap, cached read). The
//! grant is revoked, for good, when that user is missing or disabled, has a lower role than the
//! grant, or has a new password or authenticator secret since the grant was made. When
//! `users.json` cannot be read nothing is revoked, but the request is refused.

use serde_json::json;

use crate::state::AppState;
use crate::store::GrantRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The grant was revoked (now, or it already was): answer as for any revoked grant.
    Revoked(&'static str),
    /// `users.json` could not be read: try again later.
    Unavailable,
}

pub fn enforce(st: &AppState, grant: &GrantRecord, ip: &str) -> Result<(), Refusal> {
    let Ok(status) = st.users.lookup(&grant.user) else {
        return Err(Refusal::Unavailable);
    };
    let why = match status {
        None => "user_missing_or_disabled",
        Some(s) if s.role.rank() < grant.role.rank() => "user_demoted",
        Some(s) => match grant.cred_version.as_deref() {
            Some(v) if v == s.cred_version => return Ok(()),
            Some(_) => "credentials_changed",
            None => {
                st.clients
                    .pin_cred_version(&grant.grant_id, &s.cred_version);
                return Ok(());
            }
        },
    };
    if st.clients.revoke_grant(&grant.grant_id) {
        st.audit.log(
            "grant_revoked",
            json!({"grant": grant.grant_id, "client_id": grant.client_id, "user": grant.user, "by": "user_check", "why": why, "ip": ip}),
        );
    }
    Err(Refusal::Revoked(why))
}
