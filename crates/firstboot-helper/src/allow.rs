//! The closed list of what each client may ask for.
//!
//! A request is a list of words for the `firstboot` command. It is accepted only when its words match one entry of the
//! table of the caller's identity, every other word is a flag that entry names, and every value fits the shape its
//! position asks for. Nothing is escaped or repaired: a word that does not fit refuses the whole request.
//! Flags are written as two words (`--for 7d`); the `--flag=value` form is not on any table, so it is refused.

use std::net::IpAddr;
use std::str::FromStr;

use crate::Identity;

pub const MAX_ARGS: usize = 32;
pub const MAX_ARG_BYTES: usize = 256;
pub const MAX_STDIN: usize = 256 * 1024;

/// The shape of one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An app or setting name: `[a-z0-9][a-z0-9._-]{0,62}`.
    Name,
    /// An identifier of a device, a list or a rule: letters, digits and `._:-`, 64 at most.
    Id,
    /// Text for people (a device name, a reason): 1 to 60 or 200 characters, nothing invisible, no leading dash.
    Label,
    Text,
    Domain,
    /// An IP address, or a network no wider than a /16 (IPv4) or /32 (IPv6).
    Addr,
    /// An IP address, or a network no wider than a /24 (IPv4) or /64 (IPv6): what may be banned or trusted.
    AddrNarrow,
    /// One IP address, no network.
    Host,
    Port,
    /// `30s`, `15m`, `24h`, `7d`.
    Dur,
    /// A duration of 24 hours at most (`1440m`, `24h`, `1d`).
    DurDay,
    Num,
    /// `256m`, `1g`.
    Size,
    /// A container image reference. Never a path.
    Image,
    /// An `https://` address with a domain name, a plain path and no credentials.
    Url,
    /// A list identifier or an `https://` address.
    UrlOrId,
    /// `HH:MM-HH:MM`.
    Quiet,
    /// Exactly one of these words.
    Is(&'static [&'static str]),
}

#[derive(Clone, Copy, Debug)]
pub struct Flag {
    pub name: &'static str,
    /// `None` for a switch.
    pub value: Option<Kind>,
    pub repeat: bool,
}

const fn sw(name: &'static str) -> Flag {
    Flag {
        name,
        value: None,
        repeat: false,
    }
}
const fn val(name: &'static str, kind: Kind) -> Flag {
    Flag {
        name,
        value: Some(kind),
        repeat: false,
    }
}
const fn rep(name: &'static str, kind: Kind) -> Flag {
    Flag {
        name,
        value: Some(kind),
        repeat: true,
    }
}

/// Does the command change the machine?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Never,
    Always,
    /// Only when this flag is present.
    With(&'static str),
    /// Unless this flag is present.
    Unless(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub words: &'static [&'static str],
    /// The positional values in order, each with "may be left out".
    pub pos: &'static [(Kind, bool)],
    pub flags: &'static [Flag],
    pub change: Change,
    /// May carry text on standard input (`--compose -`).
    pub stdin: bool,
    /// Gets the long time limit.
    pub long: bool,
    /// Flags that must be present.
    pub require: &'static [&'static str],
}

const fn e(
    words: &'static [&'static str],
    pos: &'static [(Kind, bool)],
    flags: &'static [Flag],
    change: Change,
) -> Entry {
    Entry {
        words,
        pos,
        flags,
        change,
        stdin: false,
        long: false,
        require: &[],
    }
}

const fn long(mut x: Entry) -> Entry {
    x.long = true;
    x
}

const fn requires(mut x: Entry, flags: &'static [&'static str]) -> Entry {
    x.require = flags;
    x
}

use Change::{Always, Never};
use Kind::*;

const REQ: bool = false;
const OPT: bool = true;

/// What the panel (a signed-in owner, deployer or viewer behind a password and a one-time code) may run.
pub static PANEL: &[Entry] = &[
    // --- reads
    e(&["status"], &[], &[], Never),
    e(&["ports"], &[], &[sw("--all")], Never),
    e(&["check"], &[], &[val("--fix", Id)], Change::With("--fix")),
    e(&["app", "list"], &[], &[], Never),
    e(&["app", "catalogue"], &[], &[], Never),
    e(
        &["app", "logs"],
        &[(Name, REQ), (Name, OPT)],
        &[val("--tail", Num), val("--lines", Num)],
        Never,
    ),
    e(&["vpn", "list"], &[], &[], Never),
    e(&["vpn", "activity"], &[(Id, REQ)], &[], Never),
    e(&["block", "status"], &[], &[], Never),
    e(&["block", "lists"], &[], &[], Never),
    e(
        &["block", "log"],
        &[],
        &[
            val("--limit", Num),
            val("--device", Id),
            val("--status", Name),
            val("--search", Text),
        ],
        Never,
    ),
    e(
        &["block", "stats"],
        &[],
        &[val("--range", Dur), val("--device", Id)],
        Never,
    ),
    e(
        &["block", "why"],
        &[(Domain, REQ)],
        &[val("--device", Id)],
        Never,
    ),
    e(&["ban", "list"], &[], &[sw("--all")], Never),
    e(&["ban", "why"], &[(Addr, REQ)], &[], Never),
    e(&["trust", "list"], &[], &[], Never),
    e(&["update", "check"], &[], &[], Never),
    e(&["backup", "list"], &[], &[val("--target", Name)], Never),
    e(&["backup", "targets"], &[(Is(&["list"]), OPT)], &[], Never),
    e(&["alert", "status"], &[], &[], Never),
    e(&["profile", "show"], &[], &[], Never),
    e(&["mcp", "clients"], &[], &[], Never),
    // `undo` restores the newest backup of whatever FirstBoot changed last, installer-owned files included: the panel
    // may only list it.
    requires(e(&["undo"], &[], &[sw("--list")], Never), &["--list"]),
    // --- apps
    Entry {
        stdin: true,
        ..long(e(
            &["app", "deploy"],
            &[(Image, OPT)],
            &[
                val("--template", Name),
                val("--image", Image),
                val("--compose", Is(&["-"])),
                val("--name", Name),
                rep("--domain", Domain),
                val("--port", Port),
                val("--service", Name),
                val("--memory", Size),
                sw("--vpn-only"),
                sw("--expose"),
                val("--wait", Num),
                sw("--list"),
            ],
            Always,
        ))
    },
    long(e(
        &["app", "update"],
        &[(Name, REQ)],
        &[val("--image", Image)],
        Always,
    )),
    long(e(&["app", "rollback"], &[(Name, REQ)], &[], Always)),
    e(&["app", "restart"], &[(Name, REQ)], &[], Always),
    e(&["app", "hide"], &[(Name, REQ)], &[], Always),
    e(
        &["app", "expose"],
        &[(Name, REQ)],
        &[rep("--domain", Domain)],
        Always,
    ),
    // --- devices
    e(
        &["vpn", "add"],
        &[(Label, REQ)],
        &[
            sw("--reveal"),
            val("--group", Id),
            sw("--full-tunnel"),
            val("--owner", Label),
            val("--guest", Dur),
        ],
        Always,
    ),
    e(&["vpn", "qr"], &[(Id, REQ)], &[sw("--reveal")], Never),
    e(&["vpn", "revoke"], &[(Id, REQ)], &[], Always),
    e(
        &["vpn", "level"],
        &[(Id, REQ), (Is(&["off", "counters", "domains"]), REQ)],
        &[],
        Always,
    ),
    // --- ad blocking
    e(
        &["block", "pause"],
        &[(Dur, OPT)],
        &[val("--device", Id)],
        Always,
    ),
    e(&["block", "resume"], &[], &[], Always),
    e(
        &["block", "allow"],
        &[(Domain, REQ)],
        &[val("--for", Dur), sw("--remove")],
        Always,
    ),
    e(
        &["block", "deny"],
        &[(Domain, REQ)],
        &[val("--for", Dur), sw("--remove")],
        Always,
    ),
    e(
        &["block", "lists", "add"],
        &[(UrlOrId, REQ)],
        &[val("--name", Label)],
        Always,
    ),
    e(&["block", "lists", "remove"], &[(Id, REQ)], &[], Always),
    e(&["block", "lists", "enable"], &[(Id, REQ)], &[], Always),
    e(&["block", "lists", "disable"], &[(Id, REQ)], &[], Always),
    e(&["block", "lists", "refresh"], &[], &[], Always),
    e(&["block", "rules", "remove"], &[(Id, REQ)], &[], Always),
    // --- defence
    e(
        &["ban", "add"],
        &[(AddrNarrow, REQ)],
        &[val("--for", Dur), val("--reason", Text)],
        Always,
    ),
    e(&["ban", "remove"], &[(Addr, REQ)], &[], Always),
    e(
        &["trust", "add"],
        &[(AddrNarrow, REQ)],
        &[
            val("--for", Dur),
            val("--reason", Text),
            val("--name", Label),
        ],
        Always,
    ),
    e(&["trust", "remove"], &[(Addr, REQ)], &[], Always),
    // --- updates, backups, settings. `update apply` always names a component and never `firstboot` itself.
    long(e(&["update", "apply"], &[(Name, REQ)], &[], Always)),
    long(e(&["update", "rollback"], &[(Name, REQ)], &[], Always)),
    long(e(&["backup", "now"], &[], &[val("--target", Name)], Always)),
    long(e(
        &["backup", "test"],
        &[],
        &[val("--target", Name)],
        Always,
    )),
    e(&["alert", "test"], &[(Name, REQ)], &[], Always),
    e(&["alert", "quiet"], &[(Quiet, REQ)], &[], Always),
    e(&["profile", "set"], &[(Name, REQ)], &[], Always),
    e(&["mcp", "revoke"], &[(Id, REQ)], &[], Always),
];

/// What the MCP server (an AI client that an owner approved) may run: a strict subset of the panel's list. No secret
/// is ever returned to it (`--reveal`), no compose file or other text comes in, and it cannot touch the defence
/// settings, the block lists, the open ports, the backup tests, the profile or other clients.
pub static MCP: &[Entry] = &[
    e(&["status"], &[], &[], Never),
    e(&["ports"], &[], &[], Never),
    e(&["check"], &[], &[], Never),
    e(&["app", "list"], &[], &[], Never),
    e(
        &["app", "logs"],
        &[(Name, REQ)],
        &[val("--tail", Num), val("--lines", Num)],
        Never,
    ),
    e(&["vpn", "list"], &[], &[], Never),
    e(&["block", "status"], &[], &[], Never),
    e(&["block", "why"], &[(Domain, REQ)], &[], Never),
    e(&["ban", "list"], &[], &[], Never),
    e(&["trust", "list"], &[], &[], Never),
    e(&["backup", "list"], &[], &[], Never),
    e(&["update", "check"], &[], &[], Never),
    long(e(
        &["app", "deploy"],
        &[(Name, REQ)],
        &[val("--image", Image), rep("--domain", Domain)],
        Always,
    )),
    long(e(
        &["app", "update"],
        &[(Name, REQ)],
        &[val("--image", Image)],
        Always,
    )),
    long(e(&["app", "rollback"], &[(Name, REQ)], &[], Always)),
    e(&["app", "restart"], &[(Name, REQ)], &[], Always),
    e(
        &["vpn", "add"],
        &[(Label, REQ)],
        &[val("--guest", Dur)],
        Always,
    ),
    e(&["vpn", "revoke"], &[(Id, REQ)], &[], Always),
    e(&["block", "allow"], &[(Domain, REQ)], &[], Always),
    e(&["block", "deny"], &[(Domain, REQ)], &[], Always),
    long(e(&["backup", "now"], &[], &[], Always)),
    long(e(&["update", "apply"], &[(Name, REQ)], &[], Always)),
    // One address for at most a day: an AI client cannot ban an admin's network, and a mistake ends by itself. Nothing
    // here can trust an address (that would exempt it from the defences for good).
    requires(
        e(
            &["ban", "add"],
            &[(Host, REQ)],
            &[val("--for", DurDay)],
            Always,
        ),
        &["--for"],
    ),
];

pub fn table(who: Identity) -> &'static [Entry] {
    match who {
        Identity::Panel => PANEL,
        Identity::Mcp => MCP,
    }
}

/// A request that passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The words to give to `firstboot`, without `--json` and `--plain` (the helper adds them).
    pub args: Vec<String>,
    pub mutating: bool,
    pub stdin: bool,
    pub long: bool,
    /// Commands of one group that change something run one at a time.
    pub group: &'static str,
}

/// Is this char one that nobody sees or that reorders text?
fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
}

fn digits(s: &str, max_len: usize) -> Option<u64> {
    (!s.is_empty() && s.len() <= max_len && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn plain_chars(s: &str, extra: &str, first_alnum: bool, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && !s.contains("..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
        && (!first_alnum || s.starts_with(|c: char| c.is_ascii_alphanumeric()))
}

fn domain_ok(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && IpAddr::from_str(s).is_err()
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn addr_ok(s: &str, min_v4: u64, min_v6: u64) -> bool {
    let (host, prefix) = match s.split_once('/') {
        Some((h, p)) => (h, Some(p)),
        None => (s, None),
    };
    let Ok(ip) = IpAddr::from_str(host) else {
        return false;
    };
    if host.contains('%') || ip.is_unspecified() {
        return false;
    }
    match prefix {
        None => true,
        Some(p) => {
            let Some(n) = digits(p, 3) else { return false };
            n <= if ip.is_ipv4() { 32 } else { 128 }
                && n >= if ip.is_ipv4() { min_v4 } else { min_v6 }
        }
    }
}

/// A duration of `s`, `m`, `h` or `d` that is at most one day.
fn day_or_less(s: &str) -> bool {
    if !Dur.accepts(s) {
        return false;
    }
    let (n, unit) = s.split_at(s.len() - 1);
    let n: u64 = n.parse().unwrap_or(u64::MAX);
    let secs = match unit {
        "s" => n,
        "m" => n.saturating_mul(60),
        "h" => n.saturating_mul(3600),
        _ => n.saturating_mul(86_400),
    };
    secs <= 86_400
}

fn image_ok(s: &str) -> bool {
    s.len() <= 200
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && !s.ends_with('/')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/:._@-".contains(&b))
        && !s.contains("..")
        && !s.contains("//")
        && s.split('/')
            .all(|seg| seg.starts_with(|c: char| c.is_ascii_alphanumeric()))
}

fn url_ok(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let (host, path) = rest.split_once('/').map_or((rest, ""), |(h, p)| (h, p));
    s.len() <= 200
        && domain_ok(host)
        && !path.contains("..")
        && !path.contains("//")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~/-".contains(&b))
}

fn quiet_ok(s: &str) -> bool {
    let time = |t: &str| {
        t.len() == 5
            && t.as_bytes()[2] == b':'
            && digits(&t[..2], 2).is_some_and(|h| h < 24)
            && digits(&t[3..], 2).is_some_and(|m| m < 60)
    };
    s.is_ascii() && s.len() == 11 && s.as_bytes()[5] == b'-' && time(&s[..5]) && time(&s[6..])
}

fn text_ok(s: &str, max_chars: usize) -> bool {
    let n = s.chars().count();
    n >= 1
        && n <= max_chars
        && s.starts_with(|c: char| c.is_alphanumeric())
        && !s.ends_with(char::is_whitespace)
        && !s.chars().any(invisible)
}

impl Kind {
    pub fn accepts(self, s: &str) -> bool {
        match self {
            Name => {
                plain_chars(s, "._-", true, 63) && !s.contains(|c: char| c.is_ascii_uppercase())
            }
            Id => plain_chars(s, "._:-", true, 64),
            Label => text_ok(s, 60),
            Text => text_ok(s, 200),
            Domain => domain_ok(s),
            Addr => addr_ok(s, 16, 32),
            AddrNarrow => addr_ok(s, 24, 64),
            Host => !s.contains('/') && addr_ok(s, 32, 128),
            Port => digits(s, 5).is_some_and(|p| (1..=65535).contains(&p)) && !s.starts_with('0'),
            Dur => {
                if !s.is_ascii() {
                    return false;
                }
                let (n, unit) = s.split_at(s.len().saturating_sub(1));
                matches!(unit, "s" | "m" | "h" | "d")
                    && digits(n, 5).is_some_and(|v| v > 0)
                    && !n.starts_with('0')
            }
            Num => digits(s, 6).is_some(),
            DurDay => day_or_less(s),
            Size => {
                if !s.is_ascii() {
                    return false;
                }
                let (n, unit) = s.split_at(s.len().saturating_sub(1));
                matches!(unit, "k" | "m" | "g")
                    && digits(n, 6).is_some_and(|v| v > 0)
                    && !n.starts_with('0')
            }
            Image => image_ok(s),
            Url => url_ok(s),
            UrlOrId => url_ok(s) || Id.accepts(s),
            Quiet => quiet_ok(s),
            Is(words) => words.contains(&s),
        }
    }
}

/// Flags of every command that can change something.
static CONFIRM: [Flag; 2] = [sw("--yes"), sw("--dry-run")];

/// Global flags the helper owns: it adds `--json` and `--plain` itself, so a caller's copies are dropped.
const OWNED: [&str; 2] = ["--json", "--plain"];

/// Checks `argv` for `who`.
pub fn check(who: Identity, argv: &[String]) -> Result<Plan, String> {
    if argv.is_empty() {
        return Err("no command".into());
    }
    if argv.len() > MAX_ARGS {
        return Err(format!("more than {MAX_ARGS} words"));
    }
    for (i, a) in argv.iter().enumerate() {
        if a.is_empty() || a.len() > MAX_ARG_BYTES {
            return Err(format!(
                "word {} is empty or longer than {MAX_ARG_BYTES} bytes",
                i + 1
            ));
        }
        if a.chars().any(invisible) {
            return Err(format!(
                "word {} has a control or invisible character",
                i + 1
            ));
        }
    }
    let words: Vec<&String> = argv
        .iter()
        .filter(|a| !OWNED.contains(&a.as_str()))
        .collect();
    let entry = table(who)
        .iter()
        .filter(|en| {
            words.len() >= en.words.len()
                && en.words.iter().zip(&words).all(|(w, a)| *w == a.as_str())
        })
        .max_by_key(|en| en.words.len())
        .ok_or_else(|| "this command is not on the list for this caller".to_string())?;

    let mut positionals = 0usize;
    let mut seen: Vec<&str> = Vec::new();
    let mut flags_present: Vec<&str> = Vec::new();
    let mut args: Vec<String> = entry.words.iter().map(|w| w.to_string()).collect();
    let can_change = entry.change != Change::Never;
    let mut i = entry.words.len();
    while i < words.len() {
        let a = words[i].as_str();
        if a.starts_with('-') {
            let globals: &[Flag] = if can_change { &CONFIRM } else { &[] };
            let flag = entry
                .flags
                .iter()
                .chain(globals)
                .find(|f| f.name == a)
                .ok_or_else(|| format!("the flag in word {} is not allowed here", i + 1))?;
            if !flag.repeat && seen.contains(&flag.name) {
                return Err(format!("{} is given twice", flag.name));
            }
            seen.push(flag.name);
            flags_present.push(flag.name);
            args.push(a.to_string());
            i += 1;
            if let Some(kind) = flag.value {
                let v = words
                    .get(i)
                    .ok_or_else(|| format!("{} needs a value", flag.name))?;
                if !kind.accepts(v) {
                    return Err(format!("the value of {} is not valid", flag.name));
                }
                args.push(v.to_string());
                i += 1;
            }
        } else {
            let Some((kind, _)) = entry.pos.get(positionals) else {
                return Err("too many arguments".into());
            };
            if !kind.accepts(a) {
                return Err(format!("word {} is not valid here", i + 1));
            }
            positionals += 1;
            args.push(a.to_string());
            i += 1;
        }
    }
    let required = entry.pos.iter().filter(|(_, optional)| !optional).count();
    if positionals < required {
        return Err("an argument is missing".into());
    }
    if let Some(f) = entry.require.iter().find(|f| !flags_present.contains(f)) {
        return Err(format!("{f} is required here"));
    }
    // `update apply` without a name would also update FirstBoot itself, and `firstboot` is that component.
    if (entry.words == ["update", "apply"] || entry.words == ["update", "rollback"])
        && args.get(2).is_some_and(|c| c == "firstboot" || c == "self")
    {
        return Err("FirstBoot is not updated through the helper".into());
    }
    let mutating = match entry.change {
        Change::Never => false,
        Change::Always => true,
        Change::With(f) => flags_present.contains(&f),
        Change::Unless(f) => !flags_present.contains(&f),
    };
    Ok(Plan {
        args,
        mutating,
        stdin: entry.stdin,
        long: entry.long,
        group: entry.words[0],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split(' ')
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect()
    }

    fn ok(who: Identity, s: &str) -> Plan {
        check(who, &v(s)).unwrap_or_else(|e| panic!("`{s}` should pass for {who:?}: {e}"))
    }

    fn no(who: Identity, argv: &[&str]) {
        let a: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        assert!(
            check(who, &a).is_err(),
            "{argv:?} should be refused for {who:?}"
        );
    }

    #[test]
    fn accepted_panel_requests() {
        for s in [
            "status",
            "--json --plain status",
            "ports",
            "ports --all",
            "check",
            "check --fix ssh-root-login --yes",
            "app list",
            "app logs shop --lines 100",
            "app logs shop web --tail 50",
            "app deploy uptime-kuma --yes",
            "app deploy --template uptime-kuma --expose --domain status.example.com --yes",
            "app deploy ghcr.io/me/api:1.4.2 --port 3000 --domain api.example.com --domain b.example.com --yes",
            "app deploy --image nginx@sha256:0123abcd --name web --memory 256m --yes",
            "app deploy --compose - --name blog --yes",
            "app update shop --yes",
            "app expose shop --domain shop.example.com --yes",
            "vpn list",
            "vpn add Phone --reveal --yes --group default --guest 7d",
            "vpn add Léa's-phone --yes",
            "vpn revoke dev_01.a --yes",
            "vpn level dev-1 domains --yes",
            "block pause 30m --device Phone --yes",
            "block allow cdn.example.com --for 60m --yes",
            "block lists add https://lists.example.org/hosts.txt --name Ads --yes",
            "block lists add oisd --yes",
            "block lists refresh --yes",
            "block log --limit 50 --search ads --status blocked",
            "ban add 198.51.100.4 --for 1440m --reason spam --yes",
            "ban add 198.51.100.0/24 --yes",
            "ban add 2001:db8::1 --yes",
            "ban add 2001:db8::/64 --yes",
            "trust add 192.0.2.7 --yes",
            "trust add 192.0.2.7 --for 30d --reason my-office --yes",
            "trust remove 192.0.2.7 --yes",
            "update apply nginx --yes",
            "backup now --target local --yes",
            "alert quiet 22:00-07:00 --yes",
            "profile set standard --yes",
            "undo --list",
        ] {
            ok(Identity::Panel, s);
        }
    }

    #[test]
    fn accepted_mcp_requests() {
        for s in [
            "status",
            "check",
            "app logs shop --tail 20",
            "app deploy shop --image nginx:1.27 --domain shop.example.com --yes",
            "vpn add Phone --guest 7d --yes",
            "ban add 192.0.2.7 --for 1h --yes",
            "ban add 192.0.2.7 --for 1d --yes",
            "ban add 2001:db8::7 --for 1440m --yes",
            "backup now --yes",
        ] {
            ok(Identity::Mcp, s);
        }
    }

    #[test]
    fn everything_not_listed_is_refused() {
        for who in [Identity::Panel, Identity::Mcp] {
            for argv in [
                &["setup"][..],
                &["uninstall"],
                &["self-update"],
                &["update", "self"],
                &["update", "policy", "nginx", "auto"],
                &["resume"],
                &["lockdown"],
                &["unlock"],
                &["ssh", "vpn-only"],
                &["doctor", "--bundle"],
                &["domain", "add", "example.com"],
                &["cert", "renew"],
                &["app", "remove", "shop", "--purge"],
                &["app", "shell", "shop"],
                &["app", "env", "shop", "set", "KEY"],
                &["app", "follow", "shop"],
                &["backup", "restore"],
                &["backup", "targets", "add"],
                &["completions", "bash"],
                &["help"],
                &["stack", "list"],
                &["dns", "status"],
                &["audit"],
                &["status", "extra"],
                &["--yes", "status"],
                &["--", "status"],
                &["-y", "status"],
                &["sh", "-c", "id"],
                &["/bin/sh"],
            ] {
                no(who, argv);
            }
        }
        no(Identity::Panel, &["update", "apply", "firstboot", "--yes"]);
        no(Identity::Panel, &["update", "apply", "--yes"]);
        no(Identity::Panel, &["update", "apply", "self"]);
        no(Identity::Panel, &["update", "rollback", "firstboot"]);
    }

    #[test]
    fn forbidden_flags_are_refused_for_both() {
        for who in [Identity::Panel, Identity::Mcp] {
            for flag in [
                "--root",
                "--answers",
                "--allow-unsafe",
                "--ignore-memory",
                "--from-file",
                "-q",
                "--quiet",
            ] {
                no(who, &["app", "deploy", "shop", flag, "x", "--yes"]);
                no(who, &["status", flag, "x"]);
            }
        }
        no(Identity::Panel, &["status", "--root", "/tmp/x"]);
        no(Identity::Panel, &["--root", "/tmp/x", "status"]);
        no(
            Identity::Panel,
            &["app", "list", "--answers", "/etc/shadow"],
        );
        no(Identity::Panel, &["--answers=/etc/shadow", "status"]);
    }

    #[test]
    fn the_mcp_gets_a_strictly_smaller_list_and_no_secrets() {
        for m in MCP {
            let p = PANEL
                .iter()
                .find(|p| p.words == m.words)
                .unwrap_or_else(|| panic!("{:?} is MCP-only", m.words));
            assert!(m.pos.len() <= p.pos.len());
            assert!(!m.stdin || p.stdin);
            for f in m.flags {
                assert!(
                    p.flags.iter().any(|g| g.name == f.name),
                    "{} of {:?}",
                    f.name,
                    m.words
                );
                assert!(!matches!(
                    f.name,
                    "--reveal" | "--root" | "--answers" | "--compose"
                ));
            }
            assert!(!m.stdin);
        }
        assert!(MCP.len() < PANEL.len());
        for argv in [
            &["vpn", "add", "Phone", "--reveal"][..],
            &["vpn", "qr", "Phone"],
            &["vpn", "level", "dev", "off"],
            &["app", "deploy", "--compose", "-"],
            &["app", "expose", "shop"],
            &["app", "hide", "shop"],
            &["block", "lists", "add", "oisd"],
            &["block", "pause", "5m"],
            &["ban", "remove", "198.51.100.4"],
            &["trust", "remove", "192.0.2.7"],
            &["check", "--fix", "time-sync"],
            &["update", "rollback", "nginx"],
            &["backup", "test"],
            &["alert", "quiet", "22:00-07:00"],
            &["profile", "set", "lite"],
            &["mcp", "revoke", "abc"],
            &["undo"],
            &["undo", "--yes"],
            &["undo", "--list"],
            &["trust", "add", "192.0.2.7", "--for", "1h"],
            &["trust", "add", "192.0.2.7"],
            &["ban", "add", "192.0.2.7"],
            &["ban", "add", "192.0.2.7", "--for", "25h"],
            &["ban", "add", "192.0.2.7", "--for", "2d"],
            &["ban", "add", "192.0.2.7", "--for", "9999d"],
            &["ban", "add", "192.0.2.0/24", "--for", "1h"],
            &["ban", "add", "198.51.0.0/16", "--for", "1h"],
            &["ban", "add", "2001:db8::/64", "--for", "1h"],
            &["ban", "add", "192.0.2.7", "--for", "1h", "--reason", "x"],
        ] {
            no(Identity::Mcp, argv);
        }
    }

    #[test]
    fn injection_attempts_are_refused() {
        let hostile = [
            "--flag=$(id)",
            "$(id)",
            "`id`",
            "a;b",
            "a|b",
            "a&b",
            "a b",
            "x\ny",
            "x\ry",
            "x\0y",
            "x\ty",
            "../etc/passwd",
            "..",
            "a/../b",
            "/etc/shadow",
            "-rf",
            "--help",
            "--version",
            "-",
            "\u{202E}gnp.exe",
            "a\u{200B}b",
            "a\u{FEFF}",
            "\u{0430}pp",
            "ex\u{0430}mple.com",
            "example\u{FF0E}com",
            "\u{FF11}92.0.2.7",
            "tcp\u{2024}80",
            "~root",
            "{{x}}",
            "a'b",
            "a\"b",
            "a\\b",
            "${HOME}",
        ];
        for h in hostile {
            for argv in [
                vec!["app", "restart", h],
                vec!["app", "update", h, "--yes"],
                vec!["block", "why", h],
                vec!["block", "allow", h],
                vec!["trust", "add", h],
                vec!["ban", "add", h],
                vec!["vpn", "revoke", h],
                vec!["backup", "now", "--target", h],
                vec!["profile", "set", h],
            ] {
                let a: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
                assert!(check(Identity::Panel, &a).is_err(), "{argv:?}");
            }
        }
        // a value that looks like a flag is never taken for a value
        no(
            Identity::Panel,
            &["trust", "add", "192.0.2.7", "--reason", "--yes"],
        );
        no(
            Identity::Panel,
            &["trust", "add", "192.0.2.7", "--for", "--reason"],
        );
        no(Identity::Panel, &["backup", "now", "--target", "--yes"]);
        // the equals form is on no table
        no(
            Identity::Panel,
            &["trust", "add", "192.0.2.7", "--reason=x"],
        );
        no(Identity::Panel, &["app", "update", "--yes=1", "shop"]);
        no(Identity::Panel, &["app", "deploy", "--image=evil", "--yes"]);
        // text for people may hold punctuation and accents, but never a control or a bidi character
        no(
            Identity::Panel,
            &["trust", "add", "192.0.2.7", "--reason", "ok\u{202E}evil"],
        );
        no(
            Identity::Panel,
            &["trust", "add", "192.0.2.7", "--reason", "-leading"],
        );
        no(
            Identity::Panel,
            &["trust", "add", "192.0.2.7", "--reason", "trailing "],
        );
        no(
            Identity::Panel,
            &["trust", "add", "192.0.2.7", "--reason", ""],
        );
        ok(
            Identity::Panel,
            "trust add 192.0.2.7 --reason bébé's-office_(Paris)",
        );
    }

    #[test]
    fn shapes_are_strict() {
        for bad in [
            "app restart Shop",
            "app restart -shop",
            "app restart .shop",
            "app restart shop..x",
            "app restart a/b",
            "app restart 0123456789012345678901234567890123456789012345678901234567890123456789",
            "app deploy ./compose.yml",
            "app deploy /srv/apps/x/stack.yml",
            "app deploy etc/passwd --yes extra",
            "app deploy ghcr.io/../x",
            "app deploy ghcr.io//x",
            "app deploy x --port 0",
            "app deploy x --port 65536",
            "app deploy x --port 08080",
            "app deploy x --port -1",
            "app deploy x --memory 0m",
            "app deploy x --memory 256",
            "app deploy x --domain localhost",
            "app deploy x --domain -a.example.com",
            "app deploy x --domain a_b.example.com",
            "app deploy x --domain 192.0.2.1",
            "app deploy x --compose file.yml",
            "app deploy x --compose -x",
            "app deploy x --yes --yes",
            "trust add 192.0.2.256",
            "trust add 192.0.2.7/8",
            "trust add 192.0.2.0/23",
            "trust add 198.51.0.0/16",
            "trust add 2001:db8::/48",
            "ban add 198.51.100.0/23",
            "ban add 2001:db8::/32",
            "trust add 0.0.0.0",
            "trust add 0.0.0.0/0",
            "trust add ::/0",
            "trust add ::",
            "trust add fe80::1%eth0",
            "trust add 192.0.2.7/33",
            "trust add 2001:db8::/16",
            "trust add example.com",
            "trust add 192.0.2.7 --for 0h",
            "trust add 192.0.2.7 --for 5",
            "trust add 192.0.2.7 --for 5w",
            "trust add 192.0.2.7 --for 123456d",
            "block lists add http://lists.example.org/x",
            "block lists add https://user:pw@lists.example.org/x",
            "block lists add https://lists.example.org:8443/x",
            "block lists add https://192.0.2.1/x",
            "block lists add https://lists.example.org/../x",
            "block lists add https://lists.example.org/x?a=b",
            "block lists add file:///etc/passwd",
            "block log --limit abc",
            "alert quiet 25:00-07:00",
            "alert quiet 22:00-07:60",
            "alert quiet 2200-0700",
            "vpn level dev maximum",
            "app logs",
            "app logs a b c",
        ] {
            let a = v(bad);
            assert!(
                check(Identity::Panel, &a).is_err(),
                "`{bad}` should be refused"
            );
        }
    }

    #[test]
    fn size_limits() {
        let long = "a".repeat(MAX_ARG_BYTES + 1);
        no(Identity::Panel, &["app", "restart", &long]);
        let longest = "a".repeat(63);
        ok(Identity::Panel, &format!("app restart {longest}"));
        let mut many = vec!["app".to_string(), "deploy".to_string()];
        many.extend(vec!["--yes".to_string(); MAX_ARGS]);
        assert!(check(Identity::Panel, &many).is_err());
        let text = "é".repeat(61);
        no(Identity::Panel, &["vpn", "add", &text]);
        assert!(check(Identity::Panel, &[]).is_err());
        assert!(check(Identity::Panel, &["".to_string()]).is_err());
        no(Identity::Panel, &["status", ""]);
    }

    #[test]
    fn plans_say_what_runs_how() {
        let p = ok(
            Identity::Panel,
            "--json --plain app deploy uptime-kuma --yes",
        );
        assert_eq!(p.args, v("app deploy uptime-kuma --yes"));
        assert!(p.mutating && p.long && p.stdin && p.group == "app");
        let r = ok(Identity::Panel, "status");
        assert!(!r.mutating && !r.long && r.group == "status");
        assert!(!ok(Identity::Panel, "check").mutating);
        assert!(ok(Identity::Panel, "check --fix time-sync --yes").mutating);
        assert!(!ok(Identity::Panel, "undo --list").mutating);
        // the panel cannot roll back the newest backup, whatever that file is
        no(Identity::Panel, &["undo"]);
        no(Identity::Panel, &["undo", "--yes"]);
        assert!(!ok(Identity::Panel, "block lists").mutating);
        assert!(ok(Identity::Panel, "block lists refresh").mutating);
        assert!(ok(Identity::Panel, "backup now").long);
        assert!(!ok(Identity::Panel, "ban add 198.51.100.4").stdin);
        // reads take neither --yes nor --dry-run
        no(Identity::Panel, &["status", "--yes"]);
        no(Identity::Panel, &["app", "list", "--dry-run"]);
    }
}
