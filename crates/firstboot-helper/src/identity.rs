//! Who is on the other end of the socket: the user id the kernel reports (`SO_PEERCRED`), mapped to a client identity.

use std::os::unix::net::UnixStream;

use crate::Identity;

pub const PANEL_USER: &str = "firstboot-panel";
pub const MCP_USER: &str = "firstboot-mcp";

/// The user id of the process that connected, as the kernel saw it when it called `connect`.
pub fn peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
    let cred = rustix::net::sockopt::socket_peercred(stream)?;
    Ok(cred.uid.as_raw())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityMap {
    pairs: Vec<(u32, Identity)>,
}

impl IdentityMap {
    pub fn from_pairs(pairs: &[(u32, Identity)]) -> Self {
        Self {
            pairs: pairs.to_vec(),
        }
        .cleaned()
    }

    /// Reads `name:x:uid:gid:...` lines. A user that is missing is simply not an identity.
    pub fn from_passwd(text: &str, panel_user: &str, mcp_user: &str) -> Self {
        let mut pairs = Vec::new();
        for line in text.lines() {
            let mut f = line.split(':');
            let (Some(name), Some(_), Some(uid)) = (f.next(), f.next(), f.next()) else {
                continue;
            };
            let Ok(uid) = uid.parse::<u32>() else {
                continue;
            };
            if name == panel_user {
                pairs.push((uid, Identity::Panel));
            } else if name == mcp_user {
                pairs.push((uid, Identity::Mcp));
            }
        }
        Self { pairs }.cleaned()
    }

    /// Root is never a client, and a user id that would be two identities is none.
    fn cleaned(mut self) -> Self {
        let all = self.pairs.clone();
        self.pairs
            .retain(|(uid, who)| *uid != 0 && all.iter().all(|(u, w)| u != uid || w == who));
        self
    }

    pub fn lookup(&self, uid: u32) -> Option<Identity> {
        self.pairs.iter().find(|(u, _)| *u == uid).map(|(_, w)| *w)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
firstboot-panel:x:998:998::/var/lib/firstboot-panel:/usr/sbin/nologin\n\
firstboot-mcp:x:997:997::/var/lib/firstboot-mcp:/usr/sbin/nologin\n\
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
broken line\n\
nobody:x:notanumber:1::/:/bin/false\n";

    #[test]
    fn the_two_service_users_are_identities_and_nobody_else() {
        let m = IdentityMap::from_passwd(PASSWD, PANEL_USER, MCP_USER);
        assert_eq!(m.lookup(998), Some(Identity::Panel));
        assert_eq!(m.lookup(997), Some(Identity::Mcp));
        for uid in [0, 33, 1000, 999, u32::MAX] {
            assert_eq!(m.lookup(uid), None, "uid {uid}");
        }
    }

    #[test]
    fn root_and_shared_user_ids_are_never_identities() {
        let root = "firstboot-panel:x:0:0::/:/bin/sh\n";
        assert_eq!(
            IdentityMap::from_passwd(root, PANEL_USER, MCP_USER).lookup(0),
            None
        );
        let twins = "firstboot-panel:x:500:5::/:/bin/sh\nfirstboot-mcp:x:500:5::/:/bin/sh\n";
        assert_eq!(
            IdentityMap::from_passwd(twins, PANEL_USER, MCP_USER).lookup(500),
            None
        );
        assert_eq!(
            IdentityMap::from_pairs(&[(0, Identity::Panel)]).lookup(0),
            None
        );
    }

    #[test]
    fn a_missing_user_is_not_an_identity() {
        let m = IdentityMap::from_passwd("root:x:0:0::/:/bin/sh\n", PANEL_USER, MCP_USER);
        assert_eq!(m, IdentityMap::default());
    }

    #[test]
    fn the_kernel_reports_our_own_user_id() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), rustix::process::getuid().as_raw());
    }
}
