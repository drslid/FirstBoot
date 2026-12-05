# 0001: CrowdSec on a 1 GB machine

Status: accepted, 5 December 2026. Measured in Docker on one shared host (see "Limits of this measurement").
Plan references: 3 (owner's decisions), 4.3 (CrowdSec), 5 (memory budget). The owner's rule stays: CrowdSec runs on every
profile. This ADR sets the tuning, the real budget, and the keys to ship. It does not reopen the engine choice.

Related: ADR 0003 (steps 00 to 08 run in the sandbox) found the same things from the installer side: the first community
list is not immediate, `cscli metrics` needs Prometheus, `MemoryMax=128M` kills the engine at start.

## Context

Published data says CrowdSec idles at about 18 MB. Plan 4.3.2 asked for a measurement on a 1 GB machine with the profile's
collections, under a scan, with the bouncer, next to nginx, a DNS filter, a FirstBoot-sized Rust process and two small
applications. The question is how tight the tuning has to be and what budget CrowdSec gets, not whether it stays.

## Method

Host: Linux 5.15.0-1089-azure, 8 vCPU, 32 GB, Docker 24.0.2 with `userns-remap`, cgroup v1. One container
`fb-measure-cs` from Ubuntu 24.04 with systemd as PID 1 (`run-vps.sh`), started with `--userns=host --privileged
--cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock --memory 1g --memory-swap 1g`.
Inside it: the packages below, nginx (distribution package, 1 worker), and stand-ins started as systemd units
(`crowdsec/stack.sh`):

| Stand-in | What it is |
|---|---|
| DNS filter | Blocky v0.38.0 (release binary), `GOMEMLIMIT=80MiB`, one list of 80,609 names (StevenBlack unified hosts), checked: `doubleclick.net` answers `0.0.0.0` |
| Rust process | a static C program that touches 60 MiB and sleeps (resident 61 MB) |
| 2 small apps | two `python3` processes with 40 MiB of live data each (50 MB PSS each) |

Install (`crowdsec/`): the script from `https://install.crowdsec.net` was downloaded to a file (15,666 bytes, sha256
`b0fb1162…5591`), read in full, then run from the file. It does three things: writes
`/etc/apt/sources.list.d/crowdsec_crowdsec.list` with `deb [signed-by=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg]
https://packagecloud.io/crowdsec/crowdsec/any/ any main`, downloads the key from
`https://packagecloud.io/crowdsec/crowdsec/gpgkey`, and runs `apt-get update`. Key: RSA 4096, created 2021-06-09,
fingerprint `6A89 E3C2 303A 901A 8899 71D3 376E D532 6E93 CD0C`; `apt-get update` verified the repository's signed
metadata with it. I did not find this fingerprint published on docs.crowdsec.net or packagecloud.io, so it is checked
against nothing outside the download itself: FirstBoot should pin it in its source and compare. Then
`apt-get install crowdsec crowdsec-firewall-bouncer-nftables` gave **crowdsec 1.8.2** (build 2026-10-27, Go 1.27.1 per its
metrics) and **crowdsec-firewall-bouncer-nftables 0.0.38**, with the collections `linux`, `sshd`, `nginx`,
`base-http-scenarios`, `http-cve`, `whitelist-good-actors` (about 55 scenarios and 10 parsers; the package enabled the nginx ones
because nginx was already installed). On disk: `crowdsec` 114 MB, `cscli` 113 MB, bouncer 16 MB, data directory 110 MB
(GeoLite2 City and ASN), `/usr/lib/crowdsec` 105 MB.

Memory: container cgroup counters from the host (`memory.usage_in_bytes`, `memory.stat`), and per process
`/proc/<pid>/smaps_rollup` read as root inside the container (`memstat.sh`, `pss.sh`). Reported: **PSS**, **anon** (private
memory, the number that does not depend on the page cache), and **hwm** (`VmHWM`, the peak RSS of the process since it
started). PSS includes the file-backed pages of the 114 MB executable that happen to be resident: 66 MB on a fresh install
with free memory, 11 to 17 MB when the cgroup is under pressure. Compare **anon** between runs.

Experiments (`crowdsec/matrix.sh`): each starts from the same state (default packaged configuration plus a journald
acquisition, sharing of signals off), changes one thing, restarts the engine, waits 110 s, then reads the engine and the
bouncer. All changes are drop-ins (`config.yaml.local`, bouncer `.yaml.local`, systemd drop-ins), never edits of packaged
files. Sharing was set to off in every experiment (`api.server.online_client.sharing: false`) so that synthetic
attacks from documentation addresses were never sent to the community.

Replay (`crowdsec/burst.py`, `burst.sh`): 5,000 failed-ssh lines from 250 documentation addresses (198.51.100.0/24,
203.0.113.0/24, 192.0.2.0/24), sent with `logger -t sshd` into journald, then 5,000 nginx probing lines (`/.env`,
`/wp-login.php`, scanners' user agents) from 200 of the same addresses appended to `/var/log/nginx/access.log`. The engine
read the journal through `journalctl` filtered on `SYSLOG_IDENTIFIER` `sshd`, `sshd-session`, `sudo` and read nginx's two
log files. 250 addresses were banned (the `cscli decisions list` default limit of 100 hid this in the `decisions=` column
of the raw files).

Bouncer and nftables tests: `crowdsec/nft-tests.sh`, `allowlist-existing.sh`, `where.sh`.

## Results

### 1. As installed, no tuning

The first three rows are the packaged defaults untouched (signal sharing on); the experiments of section 3 have sharing off.

| Moment | Engine PSS | Engine anon | Bouncer PSS | Bouncer anon |
|---|---:|---:|---:|---:|
| 6 min after install, nothing else running | 187.0 MB | 120.8 MB | 25.5 MB | 11.1 MB |
| 7 min after install | 181.9 | 115.6 | 23.7 | 10.6 |
| 10 min after the stack started (nginx, 2 apps, DNS filter, 60 MB process), no community list yet | 128.1 | 116.8 | 15.7 | 10.7 |
| Default config again after many restarts by the experiments (community list loaded): first and last run | 168 and 136 | 114 and 119 | 32 and 31 | 23 and 25 |

So **CrowdSec 1.8.2 is not an 18 MB process**: 115 to 125 MB private memory idle with the packaged collections, 130 to
190 MB PSS depending on the page cache. The bouncer is 11 to 12 MB private memory without the community list and 23 to 25
MB with it (about 15,000 addresses, all untuned).

### 2. Replaying the scan, no tuning (default packaged config + journald acquisition)

| Moment | Engine anon | Engine PSS | Engine hwm | Bouncer PSS |
|---|---:|---:|---:|---:|
| Before | 127 | 144 | 176 | 30 |
| After 5,000 ssh lines (+16 s, engine idle again) | 203 | 229 | 230 | 24 |
| After 5,000 nginx probing lines (+11 s) | 255 | 280 | 284 | 22 |
| 30 s later | 248 | 273 | 284 | 18 |

The engine finished each burst in about 10 to 17 s. It does not give memory back within 30 s. Peak: **284 MB resident**
for the engine alone. The journald source reported 4.32 k lines read for the 5,000 sent (journald held all 5,000; the
reason was not investigated); the nginx file source read all 5,000. cgroup usage for the whole container reached 619 MiB
(page cache included), `failcnt` stayed 0.

### 3. Each memory setting of plan 4.3.6, one at a time

Key names were checked in the installed version two ways: `crowdsec -t` rejects an unknown key with exit code 1
(`field crowdsec_servise not found in type csconfig.Config`, `field pipline not found in type csconfig.CrowdsecServiceCfg`),
so a key that loads is a key that exists, and `cscli config show --key …` printed the effective values
(`results/crowdsec-config-key-check*.txt`). Idle, 110 s after start, engine anon in MB (noise between identical runs
is about ±8 MB: the unchanged default measured 114, 119 and 127):

| Setting | Exact key | Exists in 1.8.2 | Engine anon, idle | Verdict |
|---|---|---|---:|---|
| none (default + journald) | | | 114 to 127 | reference |
| `GOMEMLIMIT` 80 MiB / 64 MiB | `Environment=GOMEMLIMIT=64MiB` in a systemd drop-in | yes (process environment checked) | 103 / 118 | **no effect at idle**; it caps the Go heap only (46 MB of the 115), see 4 |
| `GOGC=50` | `Environment=GOGC=50` | yes | 100 | small gain (one run) |
| one routine each | `crowdsec_service.pipeline.{parser,bucket,output}.routines: 1` | yes: setting 3 started three goroutines of each kind (log lines `Starting parser routine idx=0..2`) | 123 | none: **1 is already the default** in 1.8.2. The old `crowdsec_service.parser_routines` still exists |
| Prometheus off | `prometheus.enabled: false` | yes | 120 | none; side effect: `cscli metrics` stops working |
| local database | `db_config.use_wal: true`, `max_open_conns: 4`, `flush.max_items: 1000`, `flush.max_age: 1d`, `flush.metrics_max_age: 6h` | yes (values printed by `cscli config show`) | 120 | none |
| collections: without `http-cve` | `cscli collections remove crowdsecurity/http-cve` | yes | 87 | **−27 MB** (30 CVE scenarios), but see 4 |
| collections: without `http-cve`, `base-http-scenarios`, `nginx` | same | yes | 92 | −22 MB |
| acquisition limited to journald (`sshd`, `sshd-session`, `sudo`) and nginx's files | `acquis.d/journal.yaml` (below) instead of `setup.linux.yaml` | yes | 97 | −17 to −25 MB |
| `MALLOC_ARENA_MAX=2` / `=1` | `Environment=MALLOC_ARENA_MAX=1` | yes (glibc variable; the binary is static, the effect is visible) | 86 / 78 | **−35 to −45 MB, the largest single gain** |
| bouncer `update_frequency: 60s` | `update_frequency` in `bouncers/crowdsec-firewall-bouncer.yaml(.local)` | yes | engine: none; bouncer anon 23 (was 23) | no memory effect; delays bans |
| bouncer `GOMEMLIMIT=16MiB` | drop-in on `crowdsec-firewall-bouncer.service` | yes | bouncer anon 23 → 13 | **−10 MB** on the bouncer |
| hub updates on a timer, not resident | | not tested | | |

Where the engine's memory goes (`results/crowdsec-where-does-it-go.txt`): the Go runtime reports 46 MB held in total
(heap in use 27 MB, 20 MB live), while the process holds 114 MB private memory. The rest sits outside the Go heap, mostly in 64 MB-aligned anonymous regions of 6 to 20 MB each, the signature of glibc
`malloc` arenas created per thread (the static binary embeds SQLite through cgo, and the `go-re2` regexp engine through
WebAssembly; which of them owns the memory is my inference, not measured). `GOMEMLIMIT` cannot see that memory, and
`MALLOC_ARENA_MAX` removed about 40 MB of it. With the agent
switched off (`crowdsec_service.enable: false`: local API and database only) the process holds 32 MB private memory, so
the parsers, scenarios and buckets cost about 85 MB.

### 4. Replaying the scan, with the settings that matter

Peak = engine `VmHWM` after both bursts (MB, resident, includes about 20 to 50 MB of reclaimable executable pages);
idle anon before the burst; anon after the nginx burst.

| Configuration | Idle anon | Anon after both bursts | Peak resident |
|---|---:|---:|---:|
| Default (journald acquisition added) | 127 | 248 | **284** |
| `GOMEMLIMIT=64MiB` only | 123 | 183 | 226 |
| `MALLOC_ARENA_MAX=1` only | 70 | 198 | 259 |
| **Tuned set (section "Decision")** | 68 | 125 | **175** |
| Tuned set without `http-cve` | 79 | 139 | 170 |

The two caps work on different memory and need each other: with both, the peak is 110 MB lower than the default and
the memory after the burst is half. Removing `http-cve` on top of the tuned set shows no gain beyond the noise (79 against
68 idle, 170 against 175 peak), so it stays on every profile. The burst itself costs the tuned engine about 55 MB more
private memory (68 → 125), freed slowly.

### 5. The whole 1 GB container

Tuned configuration, bouncer holding 15,000 addresses, nginx, 2 apps, DNS filter, 60 MB process, 10 minutes after start
(`results/crowdsec-C1-tuned-loaded-10min.txt`):

| Process | PSS (anon) |
|---|---:|
| crowdsec engine | 92.0 MB (74.9) |
| crowdsec-firewall-bouncer | 13.3 (7.0) |
| 60 MB Rust stand-in | 61.7 (61.5) |
| 2 apps (python3) | 50.0 + 50.0 |
| Blocky, 80,609 names | 11.6 (9.6; peak resident 36 at load time) |
| systemd, journald, journalctl, getty, nginx (distribution package, idle) | about 22 |
| **Sum of PSS** | **298 MiB** |

cgroup: 354 MiB used, 73 MiB of that page cache, so 281 MiB without it; `failcnt` 0. During the tuned scan the cgroup
reached 538 MiB with 154 MiB of page cache (384 MiB without). The distribution's nginx used 2 MB here; the nginx.org build
with the shipped configuration measured 10 MB idle and 14 to 28 MB under load in ADR 0002, so use 14 MB for nginx.

Budget for a real 1 GB machine, using measured numbers and adding what the container does not contain (my estimate for
the real operating system and kernel, FirstBoot and Kiri, not measured):

| Piece | Idle | Worst measured |
|---|---:|---:|
| CrowdSec engine, tuned | 92 | 175 |
| Bouncer, tuned, 15,000 addresses | 13 | 25 |
| nginx.org, 1 worker (ADR 0002) | 10 | 28 |
| DNS filter, 80,000 names | 12 | 36 |
| 60 MB Rust stand-in | 62 | 62 |
| 2 small apps (50 MB each) | 100 | 100 |
| systemd, journald, others in the container | 17 | 17 |
| **Measured total** | **306** | **443** |
| Real OS and kernel, FirstBoot panel, Kiri (estimate: 200 to 300) | 250 | 250 |
| **Estimated total of about 1,000 MB usable** | **about 560** | **about 690** |

### 6. Community list, bouncer and nftables

- **No enrolment is needed to receive the community list.** `cscli capi status` answered at once ("You can successfully
  interact with Central API"). The first pull at install returned `0 new entries (expected if you just installed crowdsec)`;
  a pull 28 minutes later (at an engine start) returned **15,000 entries without any account, with signal sharing off**
  (`added 15000 entries`): 14,553 IPv4 and 441 IPv6 elements in the nftables sets `crowdsec-blacklists-CAPI` and
  `crowdsec6-blacklists-CAPI`. A restart pulls again only if the last pull is old enough: pulls happened after 21, 28 and
  47 minutes, none after 3 or 8 minutes. The log announces the scheduled pull as "once after 1 h 55 min, then every 2 h".
  Enrolment (the Console) is not needed for this list; I did not test the blocklists a Console account can subscribe to.
- **I lost the community list while testing and did not find the cause.** At 16:19:06 the bouncer logged
  `14994 decisions deleted`, and two later restarts did not pull it back. In the same period I had run
  `cscli decisions delete --all`, `cscli allowlists add/delete`, and several restarts. Consequence: FirstBoot must never
  call `decisions delete --all`; it deletes by address or by origin. Because of this I could **not** confirm that an
  allowlisted address already in the community set is removed from the set; that remains open (plan 4.3.2 point 4).
- **Bouncer layout.** Packaged defaults: `mode: nftables`, `update_frequency: 10s`, tables `ip crowdsec` and `ip6 crowdsec6`,
  chains `crowdsec-chain-input` and `crowdsec-chain-forward` (`nftables_hooks: input, forward`) at priority
  `filter - 10`, one set per origin (`crowdsec-blacklists-CAPI`, `-crowdsec`, `-cscli`, `-cscli-import`), each with a
  counter, rule `ip saddr @set counter drop`. The forward hook should also drop banned addresses on traffic to published
  container ports (by design, not tested).
- **Ban and unban** (`cscli decisions add --ip 192.0.2.1 --duration 5m`, bouncer set to `update_frequency: 30s`, 3 runs):
  in the set after 8.9, 25.9 and 26.2 s; removed after 28.5, 30.7 and 29.9 s. So the delay is up to one update
  interval: with the default 10 s, at most about 10 s.
- **Allowlist** (`cscli allowlists create/add/check`): `cscli decisions add` for an allowlisted address is refused
  (`192.0.2.50 is allowlisted by item 192.0.2.50 from fb-measure (my own address), use --bypass-allowlist to add the decision
  anyway`); `cscli allowlists check` explains why; adding an address that already had a decision printed
  `1 decisions deleted by allowlists` and the address left the nftables set after 30 s.
- **An early `accept` in another table does not protect an address from the bouncer.** Address `10.99.99.1` was banned
  (HTTP request from it dropped, `000`), then I added `table inet fbtest` with a chain at priority −20 (before the
  bouncer's −10) and `ip saddr 10.99.99.1 accept`: the request was still dropped. A verdict `accept` ends only its own chain;
  the bouncer's later chain drops. **The plan's 4.3.3 ("an early `accept` in FirstBoot's nftables table") does not work as
  written. Exceptions have to be in CrowdSec's allowlist** (where they are honoured, see above), or FirstBoot must drop banned
  addresses itself in the same chain that accepts exceptions (bouncer `nftables.ipv4.set-only: true` with `table:` pointing
  at FirstBoot's table: not tested).
- **A list of about 15,000 addresses** (`cscli decisions import`, 15,000 addresses from 198.18.0.0/15, on top of the
  community list): import 14.8 s, set complete 23 s after the start; bouncer anon 14.4 → 18.8 MB (+4.4), engine +0.5 MB;
  container kernel memory (`memory.kmem.usage_in_bytes`) +404 kB (this kernel does not seem to charge set elements to the
  cgroup, so the kernel side of the set is not measured); `nft list table ip crowdsec` 0.87 s;
  `cscli decisions list` 0.94 s; a full stream read by a restarting bouncer is 2.9 MB; the bouncer after a restart with
  the full list: 28 MB PSS (15 anon) untuned. The community list alone moved the untuned bouncer from 10.7 to 23 MB anon.

## Decision

CrowdSec 1.8.2 and `crowdsec-firewall-bouncer-nftables` stay on every profile. On `lite` they are tuned as below and
**budgeted at 100 MB resident (idle) and 200 MB (peak during a scan) for the engine plus the bouncer**; on `standard` the
same configuration is used with the memory limits left as they are (nothing gained from larger values) and no collection
is removed. `lite` fits a 1 GB machine; the installer needs no 2 GB fallback for CrowdSec on this evidence, provided the
hosted applications stay near the 100 MB total measured here.

Exact configuration to ship:

`/etc/crowdsec/config.yaml.local` (strict: a typo is a fatal error at `crowdsec -t`, which the unit already runs before start):

```yaml
crowdsec_service:
  pipeline:
    parser: { routines: 1 }
    bucket: { routines: 1 }
    output: { routines: 1 }
db_config:
  use_wal: true
  max_open_conns: 4
  flush:
    max_items: 1000
    max_age: 1d
    metrics_max_age: 6h
prometheus:
  enabled: false      # no memory gain; chosen for a smaller surface, then `cscli metrics` is unusable (the panel reads the local API)
```

`/etc/systemd/system/crowdsec.service.d/firstboot-memory.conf`:

```ini
[Service]
Environment=GOMEMLIMIT=64MiB
Environment=MALLOC_ARENA_MAX=1
MemoryHigh=192M
MemoryMax=256M
```

`/etc/systemd/system/crowdsec-firewall-bouncer.service.d/firstboot-memory.conf`:

```ini
[Service]
Environment=GOMEMLIMIT=16MiB
Environment=MALLOC_ARENA_MAX=1
MemoryHigh=64M
MemoryMax=96M
```

`/etc/crowdsec/acquis.d/firstboot.yaml` (and move `acquis.d/setup.linux.yaml`, which lists `/var/log/messages`,
`/var/log/syslog` and `/var/log/kern.log`, out of the way; keep nginx's `setup.nginx.yaml` or its equivalent):

```yaml
source: journalctl
journalctl_filter:
  - "SYSLOG_IDENTIFIER=sshd"
  - "SYSLOG_IDENTIFIER=sshd-session"
  - "SYSLOG_IDENTIFIER=sudo"
labels:
  type: syslog
```

Collections on every profile: `crowdsecurity/linux`, `sshd`, `nginx`, `base-http-scenarios`, `http-cve`,
`whitelist-good-actors`; no AppSec. Install them with `cscli collections install` explicitly: the package enables the nginx
ones only if nginx is already installed. The bouncer keeps its default `update_frequency: 10s` (a longer interval saved no
memory). The limits are not tighter than this on purpose: `MemoryMax=128M` kills the engine at start (ADR 0003, and in my
tuned run the cgroup sat at 134,225,920 bytes of a 134,217,728 limit); the measured peak resident is 175 MB, of which
only 125 MB is private memory.

Exceptions (4.3.3) are CrowdSec allowlists only (`cscli allowlists`). FirstBoot's own nftables table cannot override
the bouncer with an `accept`.

## Consequences

- The plan's 18 MB figure and its "at most 150 MB on `standard`" need rewording: idle 100 MB, scan peak 200 MB for engine
  and bouncer; the budget gate ("refuse if it does not fit") can compare the measured peak resident of the engine with 230 MB
  as ADR 0003 does.
- FirstBoot ships two systemd drop-ins and one acquisition file, and validates generated configuration with
  `crowdsec -t -error` before reload.
- The installer must say that CrowdSec needs a few hundred MB of disk (about 460 MB of binaries and data).
- Plan 4.3.3's "early `accept`" line has to change to "allowlist". The panel's exceptions screen writes allowlist entries.
- The panel reads the local API (alerts, decisions, allowlists) and must not call `decisions delete --all`.
- The community list arrives after the first pull (28 minutes in this test, up to about 2 hours): the installer says so and
  the "no enrolment" claim of plan 4.3.2 point 2 is confirmed, with that delay.
- The 60 MB Rust process and two 50 MB applications fit with about 350 to 450 MB to spare. Applications of 150 MB or more
  each would not leave room for the burst peak: the profile screen should show the engine's peak, not only its idle size.

## Limits of this measurement

- **A container, not a VPS.** The container's kernel is the host's 5.15 and its RAM is 32 GB: Go and glibc size
  themselves from the host's 8 CPUs and RAM (that is why `MALLOC_ARENA_MAX` matters so much here; on a 1 vCPU VPS glibc
  creates fewer arenas and the default engine may already be smaller than 115 MB). The container holds no real
  `sshd`, `cron`, `unattended-upgrades`, `cloud-init`, `rsyslog`, `snapd` or Kiri; the real operating system cost
  (my estimate of 200 to 300 MB with kernel structures, page tables and slab) is not measured. cgroup v1 was used; MemoryHigh
  is not enforced the same way there as on cgroup v2, so a real machine may reclaim earlier.
- **Shared, busy host.** Load average 15 to 17 on 8 cores, 345 MB free memory at the start (page cache was squeezed: the
  engine's file-backed pages varied from 11 to 66 MB for that reason). Identical runs differ by ±8 MB anon; every
  difference under about 15 MB in the tables is noise. Each experiment is one run of 110 s, not a series.
- **Synthetic traffic.** The scan is generated: 5,000 + 5,000 well-formed lines in under a second from documentation
  addresses, not real attackers; no real ssh, no real nginx traffic, no slow scans over days, no hundreds of thousands of
  lines, no IPv6 sources, no CDN headers. The journald datasource read 4.32 k of the 5,000 ssh lines (unexplained), and
  250 addresses were banned. Real attackers also trigger `rdns` and `geoip-enrich` lookups on public addresses; the
  documentation addresses may not exercise them the same way. Memory grows with active buckets: a scan from tens of
  thousands of addresses will cost more than 250.
- **10-minute windows.** Idle figures are 6 to 10 minutes after start; the engine's heap shrinks slowly (115 MB at 7 min,
  about 100 at 10 min in one run). Memory over days (decisions database, `max_items`, leaks, hub updates on a timer) is
  not measured.
- **What I could not test without an account or a long wait:** enrolment in the Console and its extra blocklists; whether
  the community list shrinks to the "Lite" size when signals are not shared (I received 15,000 with sharing off, so
  the plan's "about 3,000 when it does not share" looks wrong for this version: re-check on a clean machine); an
  allowlisted address already in the community set; the 2-hour scheduled pull (only restart-triggered pulls were seen).
- **Only Ubuntu 24.04 with OpenSSH from the distribution.** Not Debian 12 or Ubuntu 22.04. Debian's rsyslog and
  `/var/log/auth.log` layout would need the file source instead of journald. `sshd-session` was added to the filter for
  OpenSSH 9.8 and later; this container has no sshd, so that identifier was not exercised.
- Blocky here is a stand-in with the real binary but a quiet resolver (a few queries): its resident size under real DNS
  load, with caching, and with the plan's bigger lists will be higher than 12 MB. The "Rust process" and the apps are
  ballast with a fixed size, not real workloads.
- The `set-only` design for exceptions, the `crowdsec-firewall-bouncer-iptables` flavour, AppSec, the plan's
  `simulation.yaml` learning mode, and the memory cost of the bouncer on IPv6-only lists were not tested.
- The synthetic import of 15,000 decisions added origin `cscli-import` sets; the community list itself was not present
  during that test (see section 6), so the combined effect of the real list plus 15,000 more was not measured; the two
  effects were measured separately.
