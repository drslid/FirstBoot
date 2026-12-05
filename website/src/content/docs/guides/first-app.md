---
title: "Your first app from the catalog"
---

**You want:** Uptime Kuma (a status page) running at `https://status.example.com`.

**You need:** FirstBoot installed, and a domain that works (yours, or a free deSEC name; see [Give an app a domain](../domain/)).

## Steps

| In the panel | In a terminal |
|---|---|
| **Apps**, **Deploy an app**, **Catalog**, **Uptime Kuma**. Type `status`. Press **Deploy**. | `firstboot app deploy uptime-kuma --domain status.example.com` |

Before it starts, you see a short summary: the exact image, the memory limit (256 MB), where the data is kept, and that it is backed up every night. Nothing starts until you agree.

## What you should see

```text
[ .. ] Pulling the image
[ .. ] Starting
[ OK ] Healthy
[ OK ] Certificate issued
[ OK ] https://status.example.com
```

Open the address and create your Uptime Kuma account.

## If it fails

- `[FAIL] Certificate`: the name does not point to your server yet. Run `firstboot domain check status.example.com`; it tells you what it sees.
- `[FAIL] Not healthy`: read the logs with `firstboot app logs uptime-kuma`.
- `[WARN] Not enough memory`: your server size has no room left. See `firstboot profile show`.

## Undo

`firstboot app remove uptime-kuma`. Its data is kept unless you add `--purge`.
