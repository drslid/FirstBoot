# Security Policy

## Project status

FirstBoot is alpha software. It has not received an independent security audit. Try it on a test VPS first, with nothing important on it.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Use GitHub's **private vulnerability reporting** (the Security tab of this repository, then *Report a vulnerability*). Include:

- the version or commit and the component (installer, helper, panel, MCP server, a step);
- what an attacker needs and what they gain;
- steps to reproduce, or a minimal proof of concept;
- the output of `firstboot doctor --bundle` (it contains no secrets), with any address or domain you want to keep private removed.

Allow time to reproduce and assess the report before publishing details. There is no paid bug bounty yet.

## Never include

Never put these in an issue, a discussion, a screenshot or a diagnostic bundle: SSH private keys, WireGuard private keys, panel passwords, TOTP secrets and recovery codes, MCP access tokens, backup keys, cloud tokens (deSEC, Cloudflare, Google Drive), ntfy topics.

## What FirstBoot protects, and what it does not

- Administration pages are never public: the panel listens on the VPN only.
- The MCP endpoint is the one public door; it needs OAuth, accepts only listed clients, asks the owner to approve dangerous actions and keeps an audit log.
- It does not protect an application you deploy from its own bugs, and it does not replace your provider's cloud firewall.
