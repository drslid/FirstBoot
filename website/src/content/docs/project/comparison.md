---
title: "Comparison"
description: "An honest comparison of FirstBoot with Coolify, Dokploy and CapRover, and with hardening scripts such as Lynis, ssh-audit and Ansible baselines: what each is for, where FirstBoot differs, and where the others are better."
---

FirstBoot is not a replacement for every tool on this page. It is built for one job: a small server that stays locked down while it runs your apps, and that an assistant can operate without a public admin page. Pick the tool that fits your job. Everything here is as of December 2026, and the other projects change: check their documentation.

## What each tool is for

| Tool | What it is | Source |
|---|---|---|
| **FirstBoot** | Hardens one Ubuntu or Debian VPS, gives it a private WireGuard network, and runs apps as containers behind nginx. A private panel, a command line and an MCP server manage it. | [Home](/FirstBoot/) |
| **Coolify** | An open source, self-hostable platform for deploying applications, databases and services on servers you connect over SSH. A dashboard and an API drive Docker. One instance can manage several servers. | [coolify.io/docs/core/what-is-coolify](https://coolify.io/docs/core/what-is-coolify) |
| **Dokploy** | An open source alternative to Heroku, Vercel and Netlify, built on Docker and Traefik. Applications, databases and Docker Compose. | [docs.dokploy.com/docs/core](https://docs.dokploy.com/docs/core) |
| **CapRover** | An open source PaaS on Docker Swarm with an nginx front, a dashboard, a command line and a catalogue of one-click apps. | [caprover.com](https://caprover.com/) |
| **Hardening scripts** | Lynis audits a Linux host and reports what to improve. ssh-audit checks an SSH server's configuration. Ansible hardening collections apply a baseline to many hosts. | [Lynis](https://cisofy.com/lynis/), [ssh-audit](https://github.com/jtesta/ssh-audit), [dev-sec hardening collection](https://github.com/dev-sec/ansible-collection-hardening) |

## Where FirstBoot is different

- **Hardening comes first.** The installer's first nine steps secure SSH, the firewall, the kernel and the defence engine before any app exists. Each dangerous step has a dead-man's switch and an undo. The tools above start from a server you have already prepared.
- **The admin side is private.** The panel and Blocky listen on the VPN address only. There is no public administration page and no public REST API. For comparison, Dokploy's installation guide lists port 3000 as the dashboard's port, and CapRover's guide opens the dashboard on port 3000 and tells you to restrict public access to it once HTTPS works. You can firewall those too, but it is a step you take; in FirstBoot it is the default.
- **CrowdSec on every profile, 1 GB included.** FirstBoot measured CrowdSec on a 1 GB budget and tuned it for it ([ADR 0001](https://github.com/drslid/FirstBoot/blob/main/docs/adr/0001-crowdsec-on-1gb.md)).
- **A VPN with ad blocking, per device.** WireGuard with a QR code per device, guests that expire, and a DNS filter that shows what each device looks up.
- **An MCP server with approvals.** ChatGPT, Claude and other clients can look after the server through OAuth, scopes, roles, approvals with a second factor, a panic button and an audit log. The command line is the contract for the panel and the assistant alike.
- **A small, fixed footprint.** The panel runs in about 4 MB with demo data, the root helper in about 4 MB, and FirstBoot's own processes have set memory limits per profile. See [Profiles and memory](/FirstBoot/reference/profiles-and-memory/).
- **Privilege is split.** The panel and the MCP server never run as root. They ask a helper that accepts a closed list of commands.

## Where the others are better

Be honest with yourself about this list. It is longer.

- **Maturity and community.** Coolify, Dokploy and CapRover have been used by many people for longer, and have more documentation, more reported problems fixed and more answers online. FirstBoot is alpha, has had no independent audit, and has been proven only in a Docker sandbox, not on a fleet of real servers ([Status and scope](/FirstBoot/project/status/)).
- **Build from source.** Coolify deploys from a Git repository, a Dockerfile, a Compose file or an image. CapRover builds on the server from a captain definition. FirstBoot deploys images and Compose files; you build on your laptop or in GitHub Actions.
- **More than one server.** Coolify manages several servers from one instance, and CapRover can add Swarm workers. FirstBoot manages one VPS, and has no fleet mode.
- **Catalogues.** CapRover lists more than 300 one-click apps. Coolify has one-click services. FirstBoot has six catalogue apps.
- **Databases and organisation.** Coolify and Dokploy treat databases as resources they manage, and Coolify groups resources into projects and environments. FirstBoot has one catalogue database (PostgreSQL), three roles (owner, deployer, viewer) and one server.
- **A larger interface.** FirstBoot's panel has five entries and aims to stay small. The others have more screens.
- **Platforms.** FirstBoot supports Ubuntu 22.04 and later, and Debian 12 and later, on a KVM VPS. Coolify's documentation lists more distributions.
- **Auditing depth.** Lynis and the Ansible hardening collections cover far more settings than FirstBoot's 23-point check, and the collections can apply a baseline to many hosts at once. FirstBoot's check is a short list that explains itself, not a compliance benchmark.

## Memory

Only figures with a source are given here. They are not comparable: they come from different machines, different methods and, for the others, from the projects' own documentation.

| Project | Figure | Source |
|---|---|---|
| CapRover | "Typical idle footprint on a 1,024 MiB Ubuntu server": about 220 MiB for Ubuntu and Docker Engine, about 130 MiB for CapRover and nginx, about 674 MiB left for apps. Documented minimum: 1 GiB of RAM and 5 GiB of disk. | [caprover.com](https://caprover.com/), [get started](https://caprover.com/docs/get-started.html) |
| Coolify | Documented minimum: 2 CPU cores, 2 GB of RAM and 10 GB of disk. | [coolify.io/docs/start-with-self-hosted](https://coolify.io/docs/start-with-self-hosted) |
| Dokploy | Documented minimum: at least 2 GB of RAM and 30 GB of disk. | [docs.dokploy.com/docs/core/installation](https://docs.dokploy.com/docs/core/installation) |
| FirstBoot | Minimum 1 GB of RAM and 10 GB of free disk. On a shared Docker host, ADR 0001 measured about 306 MB idle for CrowdSec, nginx, a DNS filter, a 60 MB process and two 50 MB apps, and estimated about 560 MB for a whole 1 GB server with the operating system, the panel and Kiri. | [ADR 0001](https://github.com/drslid/FirstBoot/blob/main/docs/adr/0001-crowdsec-on-1gb.md) |

A documented minimum is a promise about what is enough to start, not a measurement of what the software uses. FirstBoot has not measured the other projects, so it makes no claim about which one uses less.

## Which to choose

| If you want | Choose |
|---|---|
| A server that is locked down by default, with a private admin side, and a few apps in containers | FirstBoot |
| An assistant that can operate the server with approvals | FirstBoot |
| To deploy from Git on one or many servers | Coolify or Dokploy |
| A mature Swarm-based platform and a large one-click catalogue | CapRover |
| To audit or harden servers you already run, or a whole fleet | Lynis, ssh-audit, Ansible baselines |
| Both | Install FirstBoot, then run Lynis or ssh-audit against it to see what they think |

None of these tools replaces your provider's cloud firewall, backups you have restored at least once, or reading what you deploy.
