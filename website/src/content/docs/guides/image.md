---
title: "An image from a registry"
---

**You want:** to run an image such as `ghcr.io/me/api:1.4.2`.

**You need:** the image name with a version, the port the app listens on, and a domain.

## Steps

```bash
firstboot app deploy ghcr.io/me/api:1.4.2 --port 3000 --domain api.example.com
```

Private image? Log in once on the server with the runtime's own command. The login is stored by the runtime, not by FirstBoot:

```bash
sudo docker login ghcr.io
```

In the panel: **Apps**, **Deploy an app**, **Image**.

## Good to know

- Use a **version**, not `latest`. FirstBoot pins what it pulled by its digest, so the app does not change under you.
- The app gets a memory limit. Change it with `--memory 512m` if it needs more.

## What you should see

`[ OK ] Healthy`, then `[ OK ] https://api.example.com`.

## Undo

`firstboot app rollback api` or `firstboot app remove api`.
