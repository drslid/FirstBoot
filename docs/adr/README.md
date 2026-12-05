# Decisions and measurements

Each record says what was decided, how it was measured or tried, on which machine, and what that machine cannot prove. Numbers come from a shared Docker host, so ratios are reliable and absolute values are not.

| # | Record | Question answered |
|---|---|---|
| 0001 | [CrowdSec on a 1 GB machine](0001-crowdsec-on-1gb.md) | Does CrowdSec fit next to apps on a small VPS, and with which settings? |
| 0002 | [nginx with ACME done by FirstBoot](0002-nginx-with-acme.md) | nginx or Caddy, and how are Let's Encrypt certificates automated without Caddy? |
| 0003 | [Steps 00 to 08](0003-base-steps-notes.md) | What running the hardening steps for real showed |
| 0004 | [Steps 09 to 13](0004-apps-steps-notes.md) | What running WireGuard, Blocky, the runtime, nginx and the domain wizard for real showed |
| 0005 | [Steps 14 to 20](0005-final-steps-notes.md) | What running the panel, the MCP server, backups, alerts and the summary for real showed |
| 0006 | [The root helper](0006-root-helper.md) | How the panel and the MCP server change the system without running as root |

## The decisions in short

- **CrowdSec runs on every profile, 1 GB included.** Tuned, the engine uses about 92 MB and the bouncer 13 MB at idle; limits are `MemoryHigh=192M` and `MemoryMax=256M`.
- **nginx, not Caddy.** About 10 MB at idle against 44 MB, and faster at one vCPU. FirstBoot gets and renews the certificates itself (HTTP-01, renewal that follows ARI).
- **Rust for everything FirstBoot ships.** One small binary per role; the panel idles at about 4 MB, the MCP server at about 7 MB.
- **Containers only.** Kiri is the default runtime, with Docker Engine as the tested fallback.
- **One public MCP endpoint, no vendor tunnels**, protected by OAuth 2.1 (ChatGPT cannot send an API key).
- **Nothing public that does not need to be:** the panel, DNS filtering and every administration tool listen on the VPN address only.
