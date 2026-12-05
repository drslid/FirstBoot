---
title: "Keep an app private (VPN only)"
---

**You want:** an admin tool (n8n, Portainer, a dashboard) that only you can reach.

## Steps

```bash
firstboot app hide n8n      # reachable through the VPN only
firstboot app expose n8n    # public again
```

In the panel: **Apps**, the app, **Visibility**.

## What you should see

From the internet, the address no longer answers. With the WireGuard VPN connected on your phone or laptop, it opens as before. `firstboot ports` shows what the internet sees.

## Good to know

New admin tools should start private: deploy with `--vpn-only`.
