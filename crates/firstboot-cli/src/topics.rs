//! `firstboot help <topic>`: short guides in plain words.

pub const TOPICS: &[(&str, &str)] = &[
    ("deploy", "Put an app on your server"),
    ("domains", "Give an app a name and a certificate"),
    ("vpn", "Add a phone or a laptop to your private network"),
    ("backup", "Back up your server and test the restore"),
    ("mcp", "Let an AI assistant help, safely"),
    ("lockdown", "Something looks wrong: close everything now"),
];

pub fn text(topic: &str) -> Option<&'static str> {
    Some(match topic {
        "deploy" => DEPLOY,
        "domains" => DOMAINS,
        "vpn" => VPN,
        "backup" => BACKUP,
        "mcp" => MCP,
        "lockdown" => LOCKDOWN,
        _ => return None,
    })
}

/// The closest topic to a mistyped one.
pub fn suggest(topic: &str) -> Option<&'static str> {
    TOPICS
        .iter()
        .map(|(t, _)| *t)
        .find(|t| t.starts_with(topic) || topic.starts_with(t) || distance(t, topic) <= 2)
}

fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur.push((prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost));
        }
        prev = cur;
    }
    prev[b.len()]
}

const DEPLOY: &str = "\
Put an app on your server

You need: FirstBoot installed. For a public name, a domain that points to this server (firstboot help domains).

From the catalogue (small, well-known apps):
  firstboot app deploy --list                     see what is there
  firstboot app deploy uptime-kuma --domain status.example.com

A Compose file you already have:
  firstboot app deploy ./compose.yaml --name blog --domain blog.example.com

One image from a registry:
  firstboot app deploy ghcr.io/me/api:1.4.2 --port 3000 --domain api.example.com

Before anything starts you see the summary: the image (pinned by digest), the memory limit, the data folder
/srv/apps/<name>/data and what was refused (privileged containers, the engine socket, host networking, ports on every address).

Day two:
  firstboot app list                      what runs
  firstboot app logs shop -f              read the logs
  firstboot app env shop set API_KEY      a secret, typed without echo
  firstboot app update shop               a newer image, with a health check
  firstboot app rollback shop             go back to the version before
  firstboot app hide shop                 reachable through the VPN only
  firstboot app remove shop               stop it; the data stays (--purge deletes it after a last backup)

If it fails: read the logs (firstboot app logs <name>); check the name (firstboot domain check <name>);
look at the memory left (firstboot doctor --memory).
Undo: firstboot app remove <name>.
";

const DOMAINS: &str = "\
Give an app a name and a certificate

You need: a domain you own, or a free name from deSEC.

1. firstboot domain add example.com
   It prints the two records to create at your DNS provider: an A record for the name and one wildcard A record
   (*.example.com), both pointing to this server. No token and no delegation are needed.
2. firstboot domain check example.com
   It looks up the name and a random name under the wildcard and says what it sees.
3. firstboot domain attach shop shop.example.com
   It writes the proxy file for the app and asks for the certificate (HTTP-01: port 80 stays open).

If the check fails: the record is not there yet (DNS can take minutes), it points to another address, or the machine
has a private address behind a public one (use --server-ip).
Undo: firstboot domain remove shop.example.com.
";

const VPN: &str = "\
Add a phone or a laptop to your private network

  firstboot vpn add \"Phone\"            a QR code in the terminal: scan it with the WireGuard app
  firstboot vpn add \"Guest\" --guest 7d   a device that stops working by itself after 7 days
  firstboot vpn list                   who is there, last handshake, traffic
  firstboot vpn qr phone               show the code again
  firstboot vpn revoke phone           the device can no longer connect

Every device has a fixed address, and its DNS goes through the VPN, so ad blocking works and you can see which
device looks up what. This is recorded for security and kept 30 days: tell the people who use your VPN.
Split tunnel is the default (only your server's network goes through the VPN); --full-tunnel sends everything.
";

const BACKUP: &str = "\
Back up your server and test the restore

  firstboot backup targets add offsite sftp:backup@storage.example.com:/srv/firstboot
  firstboot backup now                  encrypted, deduplicated (restic)
  firstboot backup list
  firstboot backup test                 restore the latest snapshot into a scratch folder and check it
  firstboot backup restore --include /etc/firstboot --to /root/restore

The encryption password is generated once and shown once: write it down somewhere other than this server.
A backup nobody tested is a hope: run `firstboot backup test` every month.
";

const MCP: &str = "\
Let an AI assistant help, safely

  firstboot mcp grant claude --scope read          a token that can only look (shown once)
  firstboot mcp grant claude --scope read,operate --for 30d
  firstboot mcp clients                             who has access, and until when
  firstboot mcp revoke claude                       take it back
  firstboot mcp disable                             switch every assistant off

Scopes: read (default), operate (restart an app, run a backup), deploy (deploy, update, roll back), network (VPN devices,
allowed and blocked websites), security (ban a single address for up to 24 hours), admin (everything, plus component updates).
Dangerous actions always wait for your approval: firstboot mcp approvals. Secrets are never sent to an assistant.
";

const LOCKDOWN: &str = "\
Something looks wrong: close everything now

  firstboot lockdown        every public port closes except WireGuard; running connections (yours) stay up
  firstboot lockdown --keep after you checked that the VPN works: make it permanent
  firstboot unlock          open again

A dead-man timer (10 minutes by default) lifts the lockdown by itself unless you confirm with --keep, so a mistake
cannot lock you out. Lockdown also switches the MCP assistants off and pauses deploys and automatic updates.
Then: firstboot check, firstboot ban list, firstboot doctor --bundle.
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_topic_has_text_and_typos_are_caught() {
        for (t, _) in TOPICS {
            assert!(text(t).is_some());
        }
        assert_eq!(suggest("depoy"), Some("deploy"));
        assert_eq!(suggest("domain"), Some("domains"));
        assert_eq!(suggest("zzzzzz"), None);
    }
}
