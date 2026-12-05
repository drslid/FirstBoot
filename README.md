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
  <img src="https://img.shields.io/badge/platform-amd64%20%7C%20arm64-17314a" alt="amd64 and arm64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0b1724" alt="Apache 2.0 License"></a>
</p>

> [!IMPORTANT]
> FirstBoot is alpha software. Test it on a non-critical VPS before relying on it. It has not been audited, and it does not replace your provider's own firewall.

## Quick install

You need:

- a fresh **KVM** VPS running Ubuntu 22.04 or later, or Debian 12 or later, with a public IPv4 address;
- `root`, or a user with passwordless `sudo`, and an SSH key;
- 1 GB of RAM (2 GB recommended) and 10 GB of free disk;
- the [WireGuard](https://www.wireguard.com/install/) app on your phone.

Run this on the VPS. It downloads the release, checks its checksum, then starts the guided setup:

```bash
curl -fsSL https://github.com/drslid/FirstBoot/releases/latest/download/install.sh | sh
```

The installer secures SSH, the firewall and the kernel, starts CrowdSec, sets up WireGuard (a QR code for your phone) and Blocky, installs the container runtime and nginx with automatic HTTPS, and opens the private panel over the VPN. If the connection drops, run `firstboot setup` again: it resumes where it stopped, and a second run changes nothing.

**Detailed procedure:** [Install on a VPS](https://drslid.github.io/FirstBoot/getting-started/install/) · [The installer, step by step](https://drslid.github.io/FirstBoot/getting-started/installer-steps/) · [Try it on your computer](https://drslid.github.io/FirstBoot/getting-started/try-it/)

## What FirstBoot is

One Rust program for one Ubuntu or Debian VPS. It hardens the machine, gives you a private WireGuard network with ad blocking, runs your apps as containers behind nginx with automatic HTTPS, and stays on the server as a small panel, a command line (`firstboot --help`) and an MCP server, so that you, or an AI assistant you trust, can look after it without exposing an administration page to the internet.

<p align="center">
  <img src="docs/assets/screens/home-desktop-night.png" alt="The FirstBoot panel home screen: one sentence about the server, what needs attention, the apps and the devices" width="1200">
</p>

*The panel with demo data. It idles at about 4 MB of memory and ships inside one binary.*

### Included

- A guided, resumable installation with an undo for every dangerous step.
- SSH keys only, an `nftables` firewall, and CrowdSec with its bouncer on every profile, 1 GB servers included.
- WireGuard with one QR code per device, and Blocky ad blocking per device.
- Containers (Kiri, with Docker as the tested fallback) and nginx with certificates issued and renewed by FirstBoot.
- A private panel, a command line, and an MCP server (OAuth 2.1, approvals, an audit log) for ChatGPT, Claude and other clients.
- Encrypted backups to SFTP, Cloudflare R2 and Google Drive.

## Deploy your first app

```bash
firstboot app deploy uptime-kuma --domain status.example.com
```

Thirteen step-by-step guides, in plain words, start at [Your first app](https://drslid.github.io/FirstBoot/guides/first-app/).

## Documentation

The complete documentation lives at **[drslid.github.io/FirstBoot](https://drslid.github.io/FirstBoot/)**:

- [Getting started](https://drslid.github.io/FirstBoot/getting-started/overview/): requirements, install, first sign-in
- [Deploy apps](https://drslid.github.io/FirstBoot/guides/): thirteen guides
- [Run the server](https://drslid.github.io/FirstBoot/operate/panel/): the panel, devices, domains, backups, updates, incidents, AI assistants
- [Reference](https://drslid.github.io/FirstBoot/reference/cli/): every command, the architecture, the security model, ports and files
- [Decisions and measurements](https://drslid.github.io/FirstBoot/project/decisions/)

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
tests/e2e/journey.sh        # the whole journey, for real, in a throwaway Ubuntu with systemd
```

```text
crates/   core, steps, acme, cli, server, mcp, helper (Rust)
web/      the panel's interface (Svelte, Tailwind)
website/  the documentation site (Astro Starlight)
catalog/  app templates and the GitHub Actions deploy workflow
tests/    the Docker sandbox and the end-to-end test
docs/     decisions (ADRs) and assets
```

See [Contributing](CONTRIBUTING.md).

## Security and scope

- Administration pages are never public: they listen on the VPN only.
- The MCP endpoint needs OAuth, accepts only the clients you allow and asks you to approve dangerous actions.
- FirstBoot does not include a Cloudflare protection layer, a multi-server fleet or apps installed outside containers.

Use FirstBoot only on servers you are allowed to operate. You are responsible for your provider's terms, local law, and the activity logs of the devices on your VPN. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

FirstBoot is available under the [Apache License 2.0](LICENSE).
