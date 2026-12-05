---
title: "Deploy on every push to GitHub"
---

**You want:** every push to `main` builds your image and updates the server.

**You need:** a GitHub repository with a `Dockerfile`, and FirstBoot running.

## Steps

1. Copy [`catalog/firstboot-deploy.yml`](https://github.com/drslid/FirstBoot/blob/main/catalog/firstboot-deploy.yml) to `.github/workflows/` in your repository. It builds the image, pushes it to GitHub's registry (GHCR) and signs the build.
2. On the server, tell FirstBoot to follow that image and trust only your repository:

```bash
firstboot app follow myapp ghcr.io/me/myapp:main --require-attestation me/myapp
```

3. Push to `main`.

## What you should see

On every push, within a minute: `[ .. ] New image found`, `[ OK ] Signature checked`, `[ OK ] Healthy`. If the new version is not healthy, FirstBoot **goes back by itself**.

## Undo

`firstboot app follow myapp --off` stops following. `firstboot app rollback myapp` goes back one version.
