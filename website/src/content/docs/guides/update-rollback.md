---
title: "Update and roll back"
---

## Update

```bash
firstboot app update myapp
```

FirstBoot starts the new version next to the old one, waits until it is healthy, then switches. The old version stays for one rollback.

## Roll back

```bash
firstboot app rollback myapp
```

You are back on the previous version in seconds. If an update fails its health check, FirstBoot rolls back **by itself** and tells you.

## FirstBoot and its components

```bash
firstboot update check     # what is outdated
firstboot update apply     # update everything that was tested
firstboot update rollback nginx
```

Each component has a health check and a rollback too. `firstboot update policy` chooses between *notify* (default), *security only* and *automatic*.
