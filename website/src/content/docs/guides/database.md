---
title: "Add a database"
---

**You want:** a PostgreSQL database for your app.

**Small server?** On a 1 GB server prefer **SQLite inside your app**. A database is another process using memory.

## Steps

```bash
firstboot app deploy postgres --name db --vpn-only
firstboot app env myapp set DATABASE_PASSWORD
```

- `--vpn-only` means only your apps and your VPN devices can reach it, never the internet.
- FirstBoot generates the database password. The second command asks you for the value without showing it, so your app can use it as a secret ([Variables and secrets](../secrets/)).
- The database is dumped every night as part of the backup.

## What you should see

`[ OK ] Healthy` for `db`. `firstboot ports` does **not** list it: it is private.

## Undo

`firstboot app remove db` keeps the data. `--purge` deletes it after one last backup.
