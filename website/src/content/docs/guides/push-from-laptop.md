---
title: "An app built on your laptop"
---

**You want:** to send what you just built, without a registry and without SSH.

**You need:** Docker (or Kiri) on your laptop, the WireGuard VPN connected, and a deployer token (`firstboot mcp` and the panel's **System**, **Users** create one).

## Steps

On your laptop:

```bash
docker build -t myapp:dev .
firstboot push myapp:dev --server srv-paris-01 --domain myapp.example.com
```

The image travels over the VPN. FirstBoot checks it, starts it and waits until it is healthy.

## What you should see

`[ OK ] Received`, `[ OK ] Healthy`, `[ OK ] https://myapp.example.com`.

## If it fails

- `[FAIL] Cannot reach the server`: is the VPN connected? Run `firstboot status` on the server through the VPN.
- `[FAIL] Not allowed`: the deployer token may only deploy the apps it was given.

## Undo

`firstboot app rollback myapp`.
