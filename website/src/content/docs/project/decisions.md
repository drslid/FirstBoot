---
title: "Decisions and measurements"
description: "The main decisions behind FirstBoot in short, with links to the records (ADR 0001 to 0006) that say what was measured, on which machine, and what that machine cannot prove."
---

Each record in `docs/adr/` says what was decided, how it was measured or tried, on which machine, and what that machine cannot prove. The measurements come from a shared Docker host, so ratios are reliable and absolute values are not. All records are dated 5 December 2026.

## The records

| # | Record | Question answered |
|---|---|---|
| 0001 | [CrowdSec on a 1 GB machine](https://github.com/drslid/FirstBoot/blob/main/docs/adr/0001-crowdsec-on-1gb.md) | Does CrowdSec fit next to apps on a small VPS, and with which settings? |
| 0002 | [nginx with ACME done by FirstBoot](https://github.com/drslid/FirstBoot/blob/main/docs/adr/0002-nginx-with-acme.md) | Is nginx fast and small enough to replace Caddy, and does the whole certificate flow work without it? |
| 0003 | [Notes from steps 00 to 08](https://github.com/drslid/FirstBoot/blob/main/docs/adr/0003-base-steps-notes.md) | What did running the base steps for real teach? |
| 0004 | [Notes from steps 09 to 13](https://github.com/drslid/FirstBoot/blob/main/docs/adr/0004-apps-steps-notes.md) | The same for WireGuard, DNS, the runtime, the proxy and domains |
| 0005 | [Notes from steps 14 to 20](https://github.com/drslid/FirstBoot/blob/main/docs/adr/0005-final-steps-notes.md) | The same for the panel, MCP server, backups, alerts, audit and summary |
| 0006 | [The root helper](https://github.com/drslid/FirstBoot/blob/main/docs/adr/0006-root-helper.md) | How can the panel and the MCP server change the machine without being root? |

## Decisions in short

### Memory is a requirement

A 1 GB VPS is the smallest target. Every component has a measured budget, each profile sets limits, and claims about memory need a measurement and the machine it was taken on. See [Profiles and memory](/FirstBoot/reference/profiles-and-memory/).

### CrowdSec on every profile (ADR 0001)

- CrowdSec 1.8.2 and its nftables bouncer stay on every profile, 1 GB servers included. If they do not fit, the installer asks for a bigger VPS. It never switches to a weaker engine.
- Measured, CrowdSec is not an 18 MB process: 115 to 125 MB of private memory idle with the packaged collections, and 284 MB resident at the peak of a synthetic scan. Two caps (`GOMEMLIMIT` and `MALLOC_ARENA_MAX`) bring the peak to 175 MB.
- On `lite`, the engine and the bouncer are budgeted at 100 MB idle and 200 MB at the peak of a scan.
- Exceptions are CrowdSec allowlists. An early `accept` in another nftables table cannot protect an address from the bouncer, which drops later.
- FirstBoot never calls `cscli decisions delete --all`. In one test it lost the community list and the cause was not found.
- The community list needs no account, and arrives after the first pull, not at install.

### nginx, with ACME done by FirstBoot (ADR 0002)

- nginx replaces Caddy: 10 MB idle against 44 MB, and 1.4 to 4 times the throughput in the measurement. The owner's gate was at least 90 % of Caddy's throughput, a p99 no more than 10 ms worse and idle memory under 15 MB. Throughput passed in all 14 comparisons, and p99 in 13 of 14, the exception being within noise.
- FirstBoot does ACME itself in Rust (`instant-acme`, in the `firstboot-acme` crate), through HTTP-01 and a webroot nginx serves. It needs no access to your DNS. Renewal follows ACME Renewal Information when the CA offers it, and two thirds of the lifetime otherwise.
- The upstream pool of the proxy is a correctness setting: a pool smaller than the number of connections made both servers collapse at 400 connections.
- Port 80 stays open for the challenge.

### Notes that changed the plan (ADR 0003 to 0005)

A short selection of what running the steps for real found:

- CrowdSec's first community list is not immediate, and `cscli metrics` needs the Prometheus endpoint, so FirstBoot reads the local API.
- `MemoryMax=128M` kills the CrowdSec engine at start. The limit is 256M on `lite`.
- The bouncer registers itself only if the engine's API answers when its package installs, so the step installs the engine, waits for the API, then the bouncer.
- `sshd` reads `sshd_config.d` first-match-wins, so the hardening file is named `00-firstboot.conf` and the step checks the effective values with `sshd -T`.
- Blocky matches `example.com` for that name only. Only `*.example.com` blocks subdomains, so the default lists are OISD's wildcard files.
- Kiri binds loopback ports 80 and 443 for its own routers, so step 11 moves them. Kiri publishes ports from its own process, and Docker's published ports skip the input chain, so FirstBoot guards `DOCKER-USER`.
- In nginx, `return` runs before `allow` and `deny`, so the VPN-only snippet tests a `geo` variable.
- A `listen 10.44.0.1:80` next to a wildcard `listen 80` is not a second socket: check nginx's configuration, not `ss`.
- Each service has its own runtime folder, because a shared one is re-owned by whichever service starts last.

### A root helper with an allowlist (ADR 0006)

The panel and the MCP server never run as root. They send the words of a `firstboot` command to a small root daemon, which runs it only if it is on a closed list for that caller. The command line is already the contract, so there is no second list of verbs. The protection is the list, not the sandbox of the unit. See [Architecture](/FirstBoot/reference/architecture/#the-root-helper).

### Other decisions

| Topic | Decision |
|---|---|
| Language | Rust for everything FirstBoot ships. Only `install.sh`, a short POSIX script that runs on a bare machine, is shell |
| Container engine | Kiri (`kiri-lite`), with Docker Engine as the tested fallback, chosen by a conformance check that runs a real container and a real Compose stack |
| DNS filter | Blocky, managed by the panel. No in-house filter |
| Admin access | WireGuard with one QR code per device, split tunnel by default, DNS through the server. The panel is on the VPN address only |
| SSH | Public SSH hardened first, then an optional "VPN only" mode with an anti-lockout check |
| Public surface | Only SSH, the web ports, WireGuard and the MCP endpoint. No public REST API |
| MCP | One hardened public endpoint, no vendor tunnels. OAuth 2.1, scopes, roles, approvals, an audit log and a panic button |
| Domains | A free deSEC name, your own domain (two `A` records, checked before the next step), or an sslip.io test name |
| Backups | restic, encrypted, to SFTP, Cloudflare R2 or Google Drive (through rclone), with a monthly restore test |
| Panel | Svelte, compiled and embedded in one Rust binary. Five entries: Home, Apps, Network, Security and System |
| Apps | Containers only: OCI images and Compose files. Stacks never publish on every address by default |
| Safety | A dead-man's switch for SSH and the firewall, idempotent steps, a second run that changes nothing |
| Sandbox | Host-wide settings are never written from a container |
| Licence | Apache-2.0 |
| Words | English only, every interface string in a catalogue so that a translation is one more file |

## Where the code differs from a record

Two records describe a configuration that the code does not yet match: ADR 0001's CrowdSec settings, and ADR 0002's nginx from nginx.org with larger upstream pools. The differences, and the other known gaps, are on [Status and scope](/FirstBoot/project/status/#known-gaps).

## Adding a record

A new decision gets the next number in `docs/adr/`, with the same shape: the question, the method, the machine, the result, the decision, the consequences and the limits of the measurement. Say what the machine cannot prove. See [Contributing](/FirstBoot/project/contributing/).
