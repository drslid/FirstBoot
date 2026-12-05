<p align="center">
  <img src="docs/assets/logo.svg" alt="FirstBoot: a power symbol whose stem is a terminal cursor, and the word firstboot" width="560">
</p>

<p align="center">
  <strong>Turn a blank VPS into a locked-down, app-ready server.</strong>
  <br>
  Free, open source and self-hosted, with a guided installation, a private panel and an MCP server.
</p>

<p align="center">
  <a href="https://github.com/drslid/FirstBoot/actions/workflows/ci.yml"><img src="https://github.com/drslid/FirstBoot/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/drslid/FirstBoot/releases"><img src="https://img.shields.io/github/v/release/drslid/FirstBoot?include_prereleases&label=release&color=4FE3A1" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/status-alpha-f2b84b" alt="Alpha status">
  <img src="https://img.shields.io/badge/built%20with-Rust-0a100d?logo=rust&logoColor=4FE3A1" alt="Built with Rust">
  <img src="https://img.shields.io/badge/CrowdSec-on%20every%20profile-4FE3A1" alt="CrowdSec on every profile">
  <img src="https://img.shields.io/badge/platform-amd64%20%7C%20arm64-17314a" alt="amd64 and arm64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0b1724" alt="Apache 2.0 License"></a>
</p>

> [!IMPORTANT]
> FirstBoot is alpha software. Test it on a non-critical VPS before relying on it. It has not been audited, and it does not replace your provider's own firewall.

## Quick install

You need:

- a fresh **KVM** VPS running Ubuntu 22.04 or later, or Debian 12 or later, with a public IPv4 address;
- `root` access, or a user with passwordless `sudo`;
- at least 1 GB of RAM (2 GB recommended) and 10 GB of free disk;
- an SSH key (or a GitHub name that has one);
- the [WireGuard](https://www.wireguard.com/install/) app on your phone;
- a domain, optional: FirstBoot can give you a free [deSEC](https://desec.io) name.

Run this on the VPS. It downloads the release, checks its checksum, then starts the guided setup:

```bash
curl -fsSL https://github.com/drslid/FirstBoot/releases/latest/download/install.sh | sh
```

To pin a version: `FIRSTBOOT_VERSION=0.1.0 sh install.sh`.

The installer asks for an SSH public key, whether you have a domain, and which extras you want. It then:

1. checks the system, the virtualisation, the memory and the disk, and refuses what cannot work;
2. secures SSH, the firewall and the kernel, each dangerous step with an automatic undo;
3. starts CrowdSec with its firewall bouncer, on every size of VPS;
4. sets up WireGuard (a QR code for your phone) and Blocky for ad blocking;
5. installs the container runtime and nginx, and gets HTTPS certificates by itself;
6. opens the private panel over the VPN and prints a recovery sheet.

If the connection drops, run `firstboot setup` again: it resumes where it stopped, and a second run changes nothing.

<p align="center">
  <img src="docs/assets/journey.png" alt="Diagram of the installer's steps: preflight, secure the base, private access, apps and names, panel and extras" width="640">
</p>

*Green: you answer. Amber: it waits for you (a second login, a QR code scan, DNS records, the first sign-in). Blue and dashed: optional. Grey: automatic.*

At the end, the terminal prints once:

```text
[ OK ] Receipt
       Panel          https://panel.example.com  (reachable on the VPN only)
       SSH            ssh ubuntu@203.0.113.10
       Recovery sheet /root/firstboot-recovery.md  (print it, then delete it)
Next: firstboot app deploy uptime-kuma --domain status.example.com
```

**Detailed procedure:** [Try it on your computer](docs/TRY.md) · [Deploy your first app](docs/guides/01-first-app.md) · [Domains](docs/guides/08-domain.md)

## What FirstBoot is

FirstBoot is a single Rust program for one Ubuntu or Debian VPS. It hardens the machine, gives you a private WireGuard network with ad blocking, runs your apps as containers behind nginx with automatic HTTPS, and stays on the server as a small panel, a command line and an MCP server, so that you, or an AI assistant you trust, can look after it without exposing an administration page to the internet.

<p align="center">
  <img src="docs/assets/architecture.png" alt="Internet traffic reaches nginx on ports 80 and 443 and your containers; devices on the WireGuard network reach the panel, Blocky and SSH; an AI assistant reaches the MCP endpoint through OAuth" width="1200">
</p>

### Included

- A guided, resumable installation with an undo for every dangerous step.
- SSH key-only, an `nftables` firewall, and kernel settings that make a frozen VPS reboot by itself.
- CrowdSec with its firewall bouncer on every profile, 1 GB servers included, with exceptions you control.
- WireGuard with one QR code per device, guest access that expires, and Blocky ad blocking per device.
- A container runtime (Kiri, with Docker as the tested fallback) and nginx with certificates issued and renewed by FirstBoot.
- A private panel with five entries: Home, Apps, Network, Security and System.
- An MCP server behind one hardened public endpoint (OAuth 2.1, approvals for dangerous actions, an audit log) for ChatGPT, Claude and other clients. The panel and the MCP server never run as root: they ask a small root helper that only accepts an allowlist of actions.
- Encrypted backups to SFTP, Cloudflare R2 and Google Drive, with a restore test.
- Three profiles (`lite`, `standard`, `full`) chosen from the memory of your server, changeable later.

<p align="center">
  <img src="docs/assets/screens/home-desktop-night.png" alt="The FirstBoot panel home screen: one sentence about the server, what needs attention, the apps and the devices" width="1200">
</p>

<p align="center">
  <img src="docs/assets/screens/network-devices-desktop-night.png" alt="The Network screen: devices on the VPN with their last handshake and traffic" width="590">
  <img src="docs/assets/screens/security-internet-desktop-night.png" alt="The Security screen: what the internet sees, and why each port is open" width="590">
</p>

<p align="center">
  <img src="docs/assets/screens/home-phone-day.png" alt="The panel on a phone, in the day theme" width="260">
  <img src="docs/assets/screens/network-ad-blocking-phone-night.png" alt="Ad blocking on a phone, in the night theme" width="260">
</p>

*The panel with its demo data (`firstboot-server --demo`). It runs in about 4 MB of memory and ships as one binary.*

## Deploy your first app

```bash
firstboot app deploy uptime-kuma --domain status.example.com
firstboot app logs uptime-kuma
firstboot app rollback uptime-kuma
```

Step-by-step guides, written in plain words, are in [docs/guides](docs/guides/README.md): a Compose file, an image, an app built on your laptop, a deploy on every push to GitHub, a database, secrets, a domain, a private app, a non-web port, e-mail.

## Everyday commands

| Command | What it does |
|---|---|
| `firstboot status` | What is running, what needs you |
| `firstboot app deploy` | Deploys a container or a Compose stack |
| `firstboot vpn add "Phone"` | Adds a device to the VPN, with a QR code |
| `firstboot block why <domain>` | Why a site is blocked, and how to allow it |
| `firstboot check` | Security check, with safe fixes |
| `firstboot ports` | What the internet sees |
| `firstboot backup now` | Backs up now |
| `firstboot lockdown` | Closes everything public except WireGuard, in an incident |
| `firstboot doctor --bundle` | A redacted diagnostic to attach to an issue |

`firstboot --help` lists everything, grouped. Every command takes `--json`, `--plain` and `--dry-run`.

## Architecture

```mermaid
flowchart LR
  Internet[Internet] -->|80 / 443| Nginx[nginx]
  Nginx --> Apps[Your containers]
  Phone[Phone or laptop] -->|WireGuard UDP| VPN[wg0]
  VPN --> Panel[Panel]
  VPN --> Blocky[Blocky DNS]
  VPN -->|SSH, optional| SSH[sshd]
  AI[AI assistant] -->|OAuth, 443| MCP[MCP endpoint]
  Panel --> Helper[Root helper, fixed actions]
  MCP --> Helper
  Helper --> System[nftables, CrowdSec, runtime, backups]
  CrowdSec[CrowdSec bouncer] -.->|blocks bad addresses| Internet
```

Only the web ports, WireGuard, SSH and the MCP endpoint are public. The panel, Blocky and every administration tool listen on the VPN address only. FirstBoot has no public REST API: its interfaces are the command line and the MCP server.

## Documentation

- [Deploy an app, step by step](docs/guides/README.md)
- [Connect ChatGPT or Claude](docs/guides/mcp.md)
- [Try it on your computer](docs/TRY.md)
- [Decisions and measurements](docs/adr/)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Development

```bash
cargo build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Try your change on a throwaway Ubuntu with systemd (see [docs/TRY.md](docs/TRY.md)):

```bash
scripts/sandbox up ubuntu-24
scripts/sandbox install ubuntu-24
```

Run the whole journey for real (blank Ubuntu, a fake phone on WireGuard, a local ACME server, an app on an HTTPS name):

```bash
tests/e2e/journey.sh
```

The workspace contains:

```text
crates/firstboot-core     step runner, state, boot-line output, system helpers
crates/firstboot-steps    the steps of the journey (00 to 20)
crates/firstboot-acme     certificates for nginx, in Rust
crates/firstboot-cli      the `firstboot` command
crates/firstboot-server   the private panel (axum)
crates/firstboot-mcp      the MCP server and its OAuth endpoints
crates/firstboot-helper   the root helper: a short allowlist of actions for the panel and the MCP server
web/                      the panel's interface (Svelte, Tailwind)
catalog/                  app templates and the GitHub Actions deploy workflow
tests/sandbox/            Docker images for Ubuntu, Debian and Alpine
tests/e2e/                the whole journey, run for real in a container
docs/                     guides, decisions, assets
```

## Security and scope

- Administration pages are never public: they listen on the VPN only.
- The MCP endpoint needs OAuth, accepts only the clients you allow and asks you to approve dangerous actions.
- Downloads are checked against pinned checksums; secrets never appear in logs or in a diagnostic bundle.
- FirstBoot does not include a Cloudflare protection layer, a multi-server fleet or apps installed outside containers.

Use FirstBoot only on servers you are allowed to operate. You are responsible for your provider's terms, local law, and the activity logs of the devices on your VPN.

## License

FirstBoot is available under the [Apache License 2.0](LICENSE).
