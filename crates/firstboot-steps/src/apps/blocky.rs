//! Step 10: private DNS with Blocky, bound to the VPN address and to localhost, with a client name for every VPN
//! device, a CSV query log per client for the panel, and a small default set of lists chosen by the memory profile.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use anyhow::{anyhow, Context};
use firstboot_core::{Ctx, Risk, Step, StepError, Tag};

use super::components::BLOCKY;
use super::dns::{self, T_A};
use super::util::{self, extra, Profile, Subnet};
use super::wireguard;

const BIN: &str = "/usr/local/bin/blocky";
pub const CONFIG: &str = "/etc/blocky/blocky.yml";
pub const DENY_FILE: &str = "/etc/blocky/lists/custom-deny.txt";
pub const ALLOW_FILE: &str = "/etc/blocky/lists/custom-allow.txt";
const UNIT_FILE: &str = "/etc/systemd/system/blocky.service";
const UNIT: &str = "blocky.service";
pub const LOG_DIR: &str = "/var/log/blocky";
/// A name that is always blocked, so that the step can prove that blocking works without depending on a download.
pub const SELFTEST_NAME: &str = "selftest.firstboot.invalid";

pub struct List {
    pub id: &'static str,
    pub title: &'static str,
    pub url: &'static str,
}

/// The curated catalogue. These are third-party feeds that Blocky refreshes itself, so they cannot be pinned by
/// checksum; they can only add names to block, never change the code that runs.
///
/// Blocky blocks a plain `example.com` line for that exact name only, and a `*.example.com` line for the name and all
/// its subdomains. Measured on Blocky 0.38.0: with a HaGeZi "wildcard" file, `sub.listed.example` was answered while
/// `listed.example` was blocked. OISD's `domainswild` files carry the `*.` prefix, so they are the default.
pub const CATALOGUE: &[List] = &[
    List {
        id: "oisd-small",
        title: "OISD small: ads, trackers, malware; made not to break sites (wildcards)",
        url: "https://small.oisd.nl/domainswild",
    },
    List {
        id: "oisd-big",
        title: "OISD big: a wider set of ads, trackers and malware (wildcards)",
        url: "https://big.oisd.nl/domainswild",
    },
    List {
        id: "hagezi-pro",
        title: "HaGeZi Multi PRO: ads, trackers, malware (exact names only)",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
    },
    List {
        id: "stevenblack",
        title: "StevenBlack unified hosts (exact names only)",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    },
];

/// The default lists by profile: `lite` stays small because it has about 1 GB of RAM for everything.
pub fn default_list_ids(profile: Profile) -> &'static [&'static str] {
    match profile {
        Profile::Lite => &["oisd-small"],
        Profile::Standard => &["oisd-big"],
        Profile::Full => &["oisd-big", "hagezi-pro"],
    }
}

pub fn lists_by_ids(ids: &[&str]) -> Result<Vec<&'static List>, String> {
    ids.iter()
        .map(|id| {
            CATALOGUE
                .iter()
                .find(|l| l.id == *id)
                .ok_or_else(|| format!("`{id}` is not in the list catalogue"))
        })
        .collect()
}

pub struct Limits {
    pub memory_high: &'static str,
    pub memory_max: &'static str,
    pub gomemlimit: &'static str,
    pub gogc: u8,
    pub cache_items: u32,
}

pub fn limits(profile: Profile) -> Limits {
    match profile {
        Profile::Lite => Limits {
            memory_high: "90M",
            memory_max: "120M",
            gomemlimit: "80MiB",
            gogc: 50,
            cache_items: 10_000,
        },
        Profile::Standard => Limits {
            memory_high: "130M",
            memory_max: "150M",
            gomemlimit: "120MiB",
            gogc: 75,
            cache_items: 50_000,
        },
        Profile::Full => Limits {
            memory_high: "230M",
            memory_max: "256M",
            gomemlimit: "200MiB",
            gogc: 100,
            cache_items: 200_000,
        },
    }
}

pub struct Opts {
    pub vpn_address: Ipv4Addr,
    pub clients: Vec<(String, Ipv4Addr)>,
    pub lists: Vec<&'static List>,
    pub upstreams: Vec<String>,
    pub bootstrap: Vec<String>,
    pub profile: Profile,
}

pub const DEFAULT_UPSTREAMS: &[&str] = &["tcp-tls:dns.quad9.net", "tcp-tls:one.one.one.one"];
pub const DEFAULT_BOOTSTRAP: &[&str] = &["tcp+udp:9.9.9.9", "tcp+udp:1.1.1.1"];

pub fn render_config(o: &Opts) -> String {
    let l = limits(o.profile);
    let mut y = String::new();
    y.push_str(
        "# Written by FirstBoot (step 10). The panel renders this file from its own model and validates it with\n",
    );
    y.push_str("# `blocky validate` before it applies it. Put your own exceptions in /etc/blocky/lists/.\n");
    y.push_str("ports:\n");
    y.push_str(&format!(
        "  dns:\n    - {}:53\n    - 127.0.0.1:53\n",
        o.vpn_address
    ));
    y.push_str("  http: 127.0.0.1:4000\n");
    y.push_str("  freeBind: true # the VPN address may come up after Blocky starts\n");
    y.push_str(
        "upstreams:\n  init:\n    strategy: fast\n  strategy: parallel_best\n  timeout: 3s\n  groups:\n    default:\n",
    );
    for u in &o.upstreams {
        y.push_str(&format!("      - {u}\n"));
    }
    y.push_str("bootstrapDns:\n");
    for b in &o.bootstrap {
        y.push_str(&format!("  - upstream: {b}\n"));
    }
    y.push_str("blocking:\n  denylists:\n    ads:\n");
    for list in &o.lists {
        y.push_str(&format!("      - {} # {}\n", list.url, list.id));
    }
    y.push_str(&format!("      - {DENY_FILE}\n"));
    y.push_str(&format!(
        "    firstboot-selftest:\n      - |\n        {SELFTEST_NAME}\n"
    ));
    y.push_str(&format!("  allowlists:\n    ads:\n      - {ALLOW_FILE}\n"));
    y.push_str("  clientGroupsBlock:\n    default:\n      - ads\n      - firstboot-selftest\n");
    y.push_str("  blockType: zeroIp\n  blockTTL: 1m\n  loading:\n    strategy: fast\n    refreshPeriod: 24h\n    downloads:\n      timeout: 60s\n      attempts: 3\n      cooldown: 10s\n");
    y.push_str(&format!(
        "caching:\n  minTime: 5m\n  maxTime: 30m\n  maxItemsCount: {}\n  prefetching: false\n",
        l.cache_items
    ));
    if !o.clients.is_empty() {
        y.push_str("clientLookup:\n  clients:\n");
    }
    for (name, ip) in &o.clients {
        y.push_str(&format!("    {name}:\n      - {ip}\n"));
    }
    y.push_str(&format!(
        "queryLog:\n  type: csv-client\n  target: {LOG_DIR}\n  logRetentionDays: 14\n  fields:\n    - clientIP\n    - clientName\n    - responseReason\n    - question\n    - duration\n"
    ));
    y.push_str(
        "prometheus:\n  enable: false\nlog:\n  level: warn\n  format: text\n  privacy: false\n",
    );
    y
}

pub fn render_unit(profile: Profile) -> String {
    let l = limits(profile);
    format!(
        "# Written by FirstBoot (step 10).\n\
[Unit]\n\
Description=Blocky DNS filter (FirstBoot)\n\
Documentation=https://0xerr0r.github.io/blocky/\n\
After=network-online.target wg-quick@wg0.service\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
User=blocky\n\
Group=blocky\n\
ExecStart={BIN} --config {CONFIG}\n\
Restart=on-failure\n\
RestartSec=3\n\
Environment=GOMEMLIMIT={gomem}\n\
Environment=GOGC={gogc}\n\
MemoryHigh={high}\n\
MemoryMax={max}\n\
AmbientCapabilities=CAP_NET_BIND_SERVICE\n\
CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n\
NoNewPrivileges=yes\n\
ProtectSystem=strict\n\
ProtectHome=yes\n\
PrivateTmp=yes\n\
PrivateDevices=yes\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
ProtectKernelLogs=yes\n\
ProtectControlGroups=yes\n\
ProtectClock=yes\n\
ProtectHostname=yes\n\
ProtectProc=invisible\n\
ProcSubset=pid\n\
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n\
RestrictNamespaces=yes\n\
RestrictRealtime=yes\n\
RestrictSUIDSGID=yes\n\
LockPersonality=yes\n\
SystemCallArchitectures=native\n\
SystemCallFilter=@system-service\n\
SystemCallFilter=~@privileged @resources\n\
UMask=0027\n\
LogsDirectory=blocky\n\
LogsDirectoryMode=0750\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        gomem = l.gomemlimit,
        gogc = l.gogc,
        high = l.memory_high,
        max = l.memory_max,
    )
}

/// Reads `ss -H -lnup`/`-lntp` lines and returns what listens on port 53 on an address Blocky wants, if it is not Blocky.
pub fn port53_conflicts(ss: &str, wanted: &[Ipv4Addr]) -> Vec<String> {
    ss.lines()
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            let local = cols.iter().find(|c| c.ends_with(":53"))?;
            let ip = local.trim_end_matches(":53");
            let covers = ip == "*"
                || ip == "0.0.0.0"
                || ip == "[::]"
                || ip
                    .parse::<Ipv4Addr>()
                    .map(|a| wanted.contains(&a))
                    .unwrap_or(false);
            let owner = cols.last().copied().unwrap_or("");
            (covers && !owner.contains("\"blocky\""))
                .then(|| format!("{local} {owner}").trim().to_string())
        })
        .collect()
}

pub struct Blocky;

fn opts(ctx: &Ctx) -> Result<Opts, StepError> {
    let profile = Profile::of(ctx);
    let reg = wireguard::load_registry(ctx)?;
    let subnet = match &reg {
        Some(r) => Subnet::parse(&r.subnet)?,
        None => Subnet::of(ctx)?,
    };
    let mut clients: Vec<(String, Ipv4Addr)> = Vec::new();
    if let Some(r) = &reg {
        for d in &r.devices {
            clients.push((
                d.name.clone(),
                d.address
                    .parse()
                    .with_context(|| format!("device {} has a bad address", d.name))?,
            ));
        }
    }
    let ids: Vec<&str> = match extra(ctx, "blocky_lists") {
        Some(s) => s
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect(),
        None => default_list_ids(profile).to_vec(),
    };
    let lists = lists_by_ids(&ids).map_err(|e| anyhow!(e))?;
    let upstreams = match extra(ctx, "dns_upstreams") {
        Some(s) => s
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        None => DEFAULT_UPSTREAMS.iter().map(|s| s.to_string()).collect(),
    };
    Ok(Opts {
        vpn_address: subnet.server(),
        clients,
        lists,
        upstreams,
        bootstrap: DEFAULT_BOOTSTRAP.iter().map(|s| s.to_string()).collect(),
        profile,
    })
}

fn installed_version(ctx: &Ctx) -> Option<String> {
    let out = ctx
        .query(&ctx.path(BIN).to_string_lossy(), &["version"])
        .ok()
        .filter(|o| o.ok())?;
    out.stdout
        .lines()
        .find_map(|l| l.strip_prefix("Version:"))
        .map(|v| v.trim().trim_start_matches('v').to_string())
}

fn ask(ip: IpAddr, name: &str) -> anyhow::Result<dns::Response> {
    dns::query(ip, 53, name, T_A, true, Duration::from_secs(3))
}

impl Step for Blocky {
    fn id(&self) -> &'static str {
        "10"
    }
    fn title(&self) -> &'static str {
        "Private DNS"
    }
    fn risk(&self) -> Risk {
        Risk::Safe
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let o = opts(ctx)?;
        if installed_version(ctx).as_deref() != Some(BLOCKY.version) {
            return Ok(None);
        }
        if ctx.read(CONFIG)?.as_deref() != Some(render_config(&o).as_str())
            || ctx.read(UNIT_FILE)?.as_deref() != Some(render_unit(o.profile).as_str())
        {
            return Ok(None);
        }
        if !util::unit_active(ctx, UNIT) {
            return Ok(None);
        }
        Ok(Some(format!(
            "blocky {} on {}:53, {} list(s), {} device name(s)",
            BLOCKY.version,
            o.vpn_address,
            o.lists.len(),
            o.clients.len()
        )))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let o = opts(ctx)?;
        let arch = util::arch(ctx)?;
        let pinned = BLOCKY
            .pinned(arch)
            .ok_or_else(|| anyhow!("no Blocky build is pinned for {arch}"))?;

        let titles: Vec<&str> = o.lists.iter().map(|l| l.title).collect();
        ctx.ui
            .line(Tag::Run, "block lists", Some(&titles.join("; ")));
        let ss = ctx
            .query("ss", &["-H", "-lnup"])
            .ok()
            .map(|o| o.stdout)
            .unwrap_or_default();
        let conflicts = port53_conflicts(&ss, &[o.vpn_address, Ipv4Addr::LOCALHOST]);
        if !conflicts.is_empty() {
            return Err(StepError::Refused(format!(
                "port 53 is already used by {}: stop it first (Blocky must own port 53 on {} and 127.0.0.1)",
                conflicts.join(", "),
                o.vpn_address
            )));
        }

        let mut changed = false;
        if installed_version(ctx).as_deref() != Some(BLOCKY.version) {
            let archive = util::download_verified(ctx, &pinned)?;
            let out_dir = format!("/var/cache/firstboot/downloads/blocky-{}", BLOCKY.version);
            util::create_dir_mode(&ctx.path(&out_dir), 0o700)?;
            ctx.run_ok(
                "tar",
                &[
                    "-xzf",
                    &archive.to_string_lossy(),
                    "-C",
                    &ctx.path(&out_dir).to_string_lossy(),
                    "blocky",
                ],
            )?;
            changed |=
                util::install_binary(ctx, &ctx.path(&format!("{out_dir}/blocky")), BIN, 0o755)?;
        }

        util::ensure_system_user(ctx, "blocky", "/nonexistent")?;
        util::create_dir_mode(&ctx.path("/etc/blocky/lists"), 0o755)?;
        ctx.write_file(
            DENY_FILE,
            "# One domain or *.wildcard per line. Blocked for every device. Managed by the panel.\n",
            0o644,
        )?;
        ctx.write_file(
            ALLOW_FILE,
            "# One domain or *.wildcard per line. Never blocked, even when a list has it. Managed by the panel.\n",
            0o644,
        )?;
        changed |= ctx.write_file(CONFIG, &render_config(&o), 0o644)?;
        let unit_changed = ctx.write_file(UNIT_FILE, &render_unit(o.profile), 0o644)?;
        changed |= unit_changed;
        if unit_changed {
            util::daemon_reload(ctx)?;
        }

        // Blocky checks its own file before it is used.
        let bin = ctx.path(BIN).to_string_lossy().into_owned();
        let v = ctx.query(
            &bin,
            &["validate", "--config", &ctx.path(CONFIG).to_string_lossy()],
        )?;
        if !v.ok() {
            return Err(StepError::Failed(anyhow!(
                "`blocky validate` rejects the generated configuration: {}{}",
                v.stdout.trim(),
                v.stderr.trim()
            )));
        }

        util::enable_now(ctx, UNIT, changed && util::unit_active(ctx, UNIT))?;
        Ok(format!(
            "blocky {} on {}:53 and 127.0.0.1:53",
            BLOCKY.version, o.vpn_address
        ))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let o = opts(ctx)?;
        let local = IpAddr::from(Ipv4Addr::LOCALHOST);
        let blocked = util::wait_until(45, || {
            ask(local, SELFTEST_NAME)
                .map(|r| r.a_records() == vec![Ipv4Addr::UNSPECIFIED])
                .unwrap_or(false)
        });
        if !blocked {
            return Err(StepError::Failed(anyhow!(
                "Blocky does not answer on 127.0.0.1:53, or does not block the self-test name {SELFTEST_NAME}"
            )));
        }
        let resolves = util::wait_until(30, || {
            ask(local, "example.com")
                .map(|r| r.rcode == 0 && !r.answers.is_empty())
                .unwrap_or(false)
        });
        if !resolves {
            return Err(StepError::Failed(anyhow!("Blocky blocks, but cannot resolve example.com: its upstream resolvers are not reachable from this server")));
        }
        // The VPN address answers as soon as wg0 holds it.
        let on_vpn = ctx
            .query("ip", &["-4", "-o", "addr", "show"])
            .map(|o2| o2.stdout.contains(&format!("{}/", o.vpn_address)))
            .unwrap_or(false);
        if on_vpn && ask(IpAddr::from(o.vpn_address), SELFTEST_NAME).is_err() {
            return Err(StepError::Failed(anyhow!(
                "Blocky does not answer on the VPN address {}",
                o.vpn_address
            )));
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        util::stop_disable(ctx, UNIT);
        for f in [UNIT_FILE, CONFIG, DENY_FILE, ALLOW_FILE, BIN] {
            ctx.restore_file(f)?;
        }
        util::daemon_reload(ctx)?;
        if !ctx.dry_run {
            // Only if nothing else is in them: the directories this step made.
            let _ = std::fs::remove_dir(ctx.path("/etc/blocky/lists"));
            let _ = std::fs::remove_dir(ctx.path("/etc/blocky"));
        }
        if ctx.read(UNIT_FILE)?.is_some() && ctx.read(CONFIG)?.is_some() {
            let _ = ctx.run("systemctl", &["restart", UNIT]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts_for(profile: Profile) -> Opts {
        Opts {
            vpn_address: Ipv4Addr::new(10, 44, 0, 1),
            clients: vec![
                ("phone".into(), Ipv4Addr::new(10, 44, 0, 2)),
                ("laptop".into(), Ipv4Addr::new(10, 44, 0, 3)),
            ],
            lists: lists_by_ids(default_list_ids(profile)).unwrap(),
            upstreams: DEFAULT_UPSTREAMS.iter().map(|s| s.to_string()).collect(),
            bootstrap: DEFAULT_BOOTSTRAP.iter().map(|s| s.to_string()).collect(),
            profile,
        }
    }

    #[test]
    fn config_listens_only_on_the_vpn_address_and_localhost() {
        let c = render_config(&opts_for(Profile::Standard));
        assert!(c.contains("- 10.44.0.1:53\n    - 127.0.0.1:53\n"));
        assert!(c.contains("http: 127.0.0.1:4000"), "the API is local only");
        assert!(
            !c.contains("0.0.0.0:53") && !c.contains("dns: 53"),
            "never the wildcard address"
        );
        assert!(c.contains("freeBind: true"));
    }

    #[test]
    fn config_names_every_device_and_logs_per_client() {
        let c = render_config(&opts_for(Profile::Standard));
        assert!(c.contains("    phone:\n      - 10.44.0.2\n    laptop:\n      - 10.44.0.3\n"));
        assert!(c.contains("type: csv-client") && c.contains("target: /var/log/blocky"));
        assert!(c.contains("clientName") && c.contains("responseReason"));
    }

    #[test]
    fn config_without_devices_has_no_empty_client_block() {
        let mut o = opts_for(Profile::Lite);
        o.clients.clear();
        let c = render_config(&o);
        assert!(!c.contains("clientLookup"), "{c}");
        assert!(c.contains("queryLog:"));
    }

    #[test]
    fn lists_follow_the_profile() {
        assert_eq!(default_list_ids(Profile::Lite), &["oisd-small"]);
        assert!(render_config(&opts_for(Profile::Lite)).contains("small.oisd.nl/domainswild"));
        assert!(!render_config(&opts_for(Profile::Lite)).contains("big.oisd.nl"));
        assert!(render_config(&opts_for(Profile::Full)).contains("pro-onlydomains.txt"));
        assert!(lists_by_ids(&["nope"]).is_err());
        assert!(CATALOGUE.iter().all(|l| l.url.starts_with("https://")));
    }

    #[test]
    fn the_selftest_name_is_blocked_and_allow_lists_exist() {
        let c = render_config(&opts_for(Profile::Standard));
        assert!(c.contains(SELFTEST_NAME) && c.contains(ALLOW_FILE) && c.contains(DENY_FILE));
    }

    #[test]
    fn unit_is_hardened_and_limited_by_profile() {
        let u = render_unit(Profile::Lite);
        for needle in [
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
            "User=blocky",
            "MemoryMax=120M",
            "GOMEMLIMIT=80MiB",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        ] {
            assert!(u.contains(needle), "{needle}");
        }
        assert!(
            render_unit(Profile::Standard).contains("MemoryMax=150M")
                && render_unit(Profile::Standard).contains("GOMEMLIMIT=120MiB")
        );
    }

    #[test]
    fn a_foreign_listener_on_port_53_is_found() {
        let ss = "UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=1,fd=1))\n\
                  UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"dnsmasq\",pid=2,fd=4))\n\
                  UNCONN 0 0 10.44.0.1:53 0.0.0.0:* users:((\"blocky\",pid=3,fd=7))\n";
        let c = port53_conflicts(ss, &[Ipv4Addr::new(10, 44, 0, 1), Ipv4Addr::LOCALHOST]);
        assert_eq!(c.len(), 1, "{c:?}");
        assert!(c[0].contains("dnsmasq"));
        assert!(port53_conflicts(
            "UNCONN 0 0 127.0.0.54:53 0.0.0.0:*\n",
            &[Ipv4Addr::LOCALHOST]
        )
        .is_empty());
    }

    #[test]
    fn check_is_false_on_an_empty_machine() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        assert!(Blocky.check(&mut ctx).unwrap().is_none());
    }
}
