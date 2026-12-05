---
title: "A port that is not web"
---

**You want:** a game server (Minecraft `25565/tcp`), MQTT (`1883/tcp`) or anything that is not a website.

## Steps

```bash
firstboot app port game 25565/tcp
```

FirstBoot asks you to confirm (this opens the firewall to the whole internet for that port), opens it, and lists it in **What the internet sees** (`firstboot ports`).

## If it still does not answer

Your hosting provider has its own firewall in front of the server. Open the port there too. Every provider has a "firewall" or "security group" page.

## Undo

`firstboot app port game --close`, or `firstboot app hide game`.
