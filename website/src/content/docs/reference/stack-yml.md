---
title: "Stack definition"
description: "The stack.yml format that firstboot app uses: a normal Compose file plus an x-firstboot block. Every key, the defaults FirstBoot adds, memory limits, the safety analysis, validation errors and examples."
---

An app on a FirstBoot server is a **stack**: a normal Compose file with one extra top-level key, `x-firstboot`. Compose ignores keys that start with `x-`, so the file still works with `docker compose`. FirstBoot reads the block to know which service is the web one, which name it answers to and how much memory it may use.

You rarely write the block by hand. `firstboot app deploy` builds it from the catalogue, from an image or from your Compose file, shows what it will do and writes it to `/srv/apps/<name>/stack.yml`. This page documents the format as the command line implements it.

## Where it lives

| Path | Content |
|---|---|
| `/srv/apps/<name>/stack.yml` | The stack, with the defaults applied |
| `/srv/apps/<name>/stack.prev.yml` | The version before the last deploy or update, used by `app rollback` |
| `/srv/apps/<name>/.env` | Variables and generated secrets, mode `0600`, never printed |
| `/srv/apps/<name>/data/` | Bind-mounted data. Backed up with the app |

The app name is lowercase letters, digits and dashes, up to 40 characters, not starting or ending with a dash. For a Compose file the name comes from `--name`, or from the name of the folder that holds the file.

## The `x-firstboot` block

All keys are optional. A key that is absent takes the default.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `public.service` | string | the only service with a port | The service nginx talks to |
| `public.port` | integer | the only port found | The port that service listens on inside the container |
| `public.domains` | list of names | none | Public names. Each gets a proxy file and a certificate. |
| `public.host_port` | integer | picked from 18000 to 18999 | The port on loopback (or on the VPN address) that nginx proxies to. A redeploy keeps it. |
| `vpn-only` | boolean | false | Bind the web port to the VPN address and set up no public name |
| `ports` | list | none | Non-web ports the owner confirmed. Each item has `service`, `port` and `protocol` (`tcp` by default). |
| `resources.memory` | size such as `256m` or `1g` | `256m` | Memory limit per container |
| `resources.pids` | integer | 128 | Maximum number of processes per container |
| `resources.cpus` | number | 0.5 | CPU limit per container |
| `healthcheck.path` | path | `/` | The path deploy asks for on the web port; any answer below 500 counts as healthy |
| `backup.pre` | shell command | none | Run with `sh -c` in the public service (or the first service) before each backup, for example a database dump |
| `update` | string | `notify` | The update policy shown by `firstboot app list`. `follow` sets it to `auto`. |
| `follow.image` | image reference | none | The tag `firstboot app follow` tracks |
| `follow.require_attestation` | `owner/repo` | none | Only deploy images attested as built by that GitHub repository (checked with `gh attestation verify`) |

You do not need to write `public` for a Compose file with a single published or exposed port: FirstBoot infers it. With more than one, pass `--service <name> --port <port>` to `app deploy`.

## What FirstBoot adds to every service

Before it starts a stack, FirstBoot rewrites the Compose file with these defaults. A value you set yourself is kept.

| Setting | Default |
|---|---|
| `restart` | `unless-stopped` |
| `mem_limit` and `memswap_limit` | `resources.memory` (256m); memory and swap are the same, so a container cannot swap |
| `pids_limit` | 128 |
| `cpus` | 0.5 |
| `security_opt` | `no-new-privileges:true` is added |
| Named volumes | rewritten to `./data/<volume>` bind mounts, and removed from the top-level `volumes` |
| The web port | published as `127.0.0.1:<host_port>:<port>`, or `<VPN address>:<host_port>:<port>` with `vpn-only` |
| A declared non-web port | published as `0.0.0.0:<port>:<port>/<protocol>`, on every address (Docker's default host address is now the loopback, so it is written out) |
| Any other published port | moved to `127.0.0.1`; the host port is kept, or is the container port if none was given. An explicit host address other than the loopback (or the VPN address of a private app) is replaced by `127.0.0.1` |
| `env_file` | `.env` is added to a service when you store a variable with `app env set` |
| Images | pinned by digest after the pull (`image: repo:tag@sha256:...`) |

Memory is checked before anything starts. The sum of the limits (256 MiB per container that sets none) plus 100 MiB must fit in the memory that is available, or the deploy stops with "Not enough memory". Use a smaller `--memory`, remove an app, or pass `--ignore-memory` if you accept the risk.

## Safety analysis

`firstboot app deploy` analyses the stack before it does anything. The rules are an allowlist: a service key that is not on the list is refused by name, because a Compose file runs as root through `docker compose`.

| Id | Level | Trigger |
|---|---|---|
| `unknown-key` | refuse | a key that is not allowed: at the top (`include`, `name`, ...) or in a service. Allowed service keys: `image`, `build`, `command`, `entrypoint`, `environment`, `env_file`, `ports`, `expose`, `volumes`, `depends_on`, `restart`, `healthcheck`, `working_dir`, `user`, `labels`, `networks`, `network_mode`, `deploy` (limits only), `mem_limit`, `memswap_limit`, `mem_reservation`, `cpus`, `cpu_*`, `pids_limit`, `tmpfs`, `read_only`, `init`, `stop_grace_period`, `stop_signal`, `hostname`, `secrets`, `configs`, `cap_add`, `cap_drop`, `security_opt`, `links`, `logging`, `ulimits`, `shm_size`, `tty`, `stdin_open`, `platform`, `pull_policy`, `profiles`, `scale`, and `x-` extensions |
| `risky-key` | refuse | `devices`, `device_cgroup_rules`, `extends`, `volumes_from`, `external_links`, `cgroup_parent`, `group_add`, `sysctls`, `storage_opt`, `runtime`, `container_name`, `extra_hosts`, `dns`, and a few more, each with its reason |
| `privileged` | refuse | `privileged` set to anything that is not clearly false (`true`, `"true"`, `yes`, `1`, `${VAR}`) |
| `host-namespace` | refuse | `network_mode`, `pid` or `ipc` set to `host`, to a container, or to anything but `none`, `bridge`, `private`, `shareable` or a service of the same file; any `uts` or `userns_mode`; a `cgroup` other than `private` |
| `capabilities` | refuse | any `cap_add` other than `NET_BIND_SERVICE` (matched without case and with or without the `CAP_` prefix) |
| `unconfined` | refuse | a `security_opt` containing `unconfined` |
| `security-opt` | refuse | any other `security_opt` than `no-new-privileges` (`label=disable`, ...) |
| `engine-socket` | refuse | a mount of `docker.sock` or Kiri's socket |
| `host-mount` | refuse | a bind mount that is not under `/srv/apps/<name>/`. The path is checked as written: `..`, `~` and `$` are refused, and `/srv/apps/<name>2` is another folder. A mount option other than `ro`, `rw`, `z`, `Z`, `nocopy`, `cached`, `delegated`, `consistent`, `private`, `rprivate`, `slave`, `rslave` is refused, as is a bind path that leads out of the folder through a symbolic link |
| `volume-driver` | refuse | a top-level volume with `driver_opts`, `external`, `name` or a driver other than `local` (it could bind any folder of the server or reuse another app's data) |
| `network` | refuse | a top-level network with `external`, `name`, `driver_opts` or a driver other than `bridge` |
| `host-file` | refuse | an `env_file`, a build context or Dockerfile, or a top-level `secrets`/`configs` `file` outside `/srv/apps/<name>/`; a `secrets`/`configs` entry that reads the environment or is external |
| `build-key`, `deploy-key`, `logging` | refuse | a `build` key other than `context`, `dockerfile`, `args`, `target`, `labels`, or a remote context; a `deploy` key other than `resources` (cpus, memory, pids), `replicas`, `restart_policy`, `labels`; a logging driver other than `json-file`, `local`, `none` |
| `port-address` | refuse | a published port whose host address is not an IP address |
| `no-image` | refuse | a service with neither `image` nor `build` |
| `latest-tag` | warn | an image with no tag, or `latest`: it is pinned by digest at deploy |
| `build` | warn | a service that builds on the server, which can exhaust memory on a small VPS |
| `plain-secret` | warn | a variable whose name holds `password`, `secret`, `token`, `api_key` or `private_key` and that has a value in the file. The value is never printed. |
| `public-port` | fixed | a port published on every address, or on an explicit public address; it now stays on loopback |
| `limits` | fixed | a service with no memory limit; the default is applied |

A refusal stops the deploy with exit code 4 unless you pass `--allow-unsafe`, which turns refusals into warnings. Warnings do not stop it.

### A Compose file from the panel or from standard input

A file given with `--compose -` (the panel's Compose box) is untrusted. `--allow-unsafe` does not apply to it, and the `x-firstboot` block cannot choose public names (`public.domains`), open ports (`ports`), follow an image (`follow`) or pick the loopback port (`public.host_port`): those keys are ignored with a warning. Names come from `--domain`, and every name is checked as a domain name, lower-cased, and refused when it already belongs to another app, the panel, the MCP endpoint or the server's own domain.

## Examples

### A catalogue app

```bash
firstboot app deploy uptime-kuma --domain status.example.com
```

The catalogue holds six apps, each pinned to a tested tag. The digest is added at deploy.

| Id | Image | Web port | Memory | Private by default |
|---|---|---:|---:|---|
| `uptime-kuma` | `louislam/uptime-kuma:1` | 3001 | 256m | no |
| `vaultwarden` | `vaultwarden/server:1.33.2` | 80 | 128m | no |
| `n8n` | `n8nio/n8n:1.76.1` | 5678 | 512m | yes |
| `forgejo` | `codeberg.org/forgejo/forgejo:11` | 3000 | 512m | no |
| `static-site` | `nginx:1.27-alpine` | 80 | 64m | no |
| `postgres` | `postgres:16-alpine` | none | 256m | yes |

A private app is VPN-only unless you give it a domain. `postgres` has no web port, generates `POSTGRES_PASSWORD` into `.env`, and dumps itself with `pg_dumpall` before each backup. `firstboot app deploy --list` shows the catalogue.

The file written for `uptime-kuma` looks like this (abridged, with an example digest and host port):

```yaml
services:
  app:
    image: louislam/uptime-kuma:1@sha256:0123...abcd
    volumes:
      - ./data:/app/data
    restart: unless-stopped
    mem_limit: 256m
    memswap_limit: 256m
    pids_limit: 128
    cpus: 0.5
    security_opt:
      - no-new-privileges:true
    ports:
      - 127.0.0.1:18412:3001
x-firstboot:
  public:
    service: app
    port: 3001
    domains:
      - status.example.com
    host_port: 18412
  resources:
    memory: 256m
  healthcheck:
    path: /
    interval: 30s
  backup:
    paths:
      - ./data
    pre: ''
  update: notify
```

### A Compose-based app

```bash
firstboot app deploy ./compose.yaml --name blog --service web --port 3000 --domain blog.example.com
```

```yaml
services:
  web:
    image: ghcr.io/me/blog:1.4.2
    environment:
      DATABASE_URL: postgres://blog@db/blog
    depends_on: [db]
  db:
    image: postgres:16-alpine
    volumes:
      - dbdata:/var/lib/postgresql/data
volumes:
  dbdata: {}
x-firstboot:
  public:
    service: web
    port: 3000
    domains: [blog.example.com]
  resources:
    memory: 384m
  healthcheck:
    path: /healthz
```

Here the named volume `dbdata` becomes `./data/dbdata`, both services get the 384m limit and the other defaults, and nginx proxies `blog.example.com` to `web`. Store the database password with `firstboot app env blog set DB_PASSWORD` rather than in the file.

Without the block, the same command line gives the same result: `--service` and `--port` fill `public`, `--domain` fills `public.domains` and `--memory` fills `resources.memory`.

### A VPN-only app

```bash
firstboot app deploy ghcr.io/me/admin:2.0 --name admin --port 3000 --vpn-only
```

```yaml
x-firstboot:
  public:
    service: app
    port: 3000
    host_port: 18700
  vpn-only: true
```

With `vpn-only`, the web port is published on the VPN address (for example `10.44.0.1:18700`), no proxy file and no certificate exist, and `firstboot ports` shows it as private. Reach it over the VPN at `http://10.44.0.1:18700`. `firstboot app hide <name>` turns a public app into this, and `firstboot app expose <name> --domain <name>` turns it back. `--vpn-only` and `--domain` exclude each other.

### An app with a non-web port

```bash
firstboot app deploy ghcr.io/me/game:2.1 --name game
firstboot app port game 25565/tcp
```

`app port` asks you to confirm, then adds the port to `x-firstboot.ports`, to `/etc/firstboot/ports.json` and to the `DOCKER-USER` guard, so the firewall lets it through. It is listed in `firstboot ports` as an app port you confirmed. It refuses 22, 53, 80, 443 and 51820/udp.

```yaml
x-firstboot:
  ports:
    - service: app
      port: 25565
      protocol: tcp
```

### An image

```bash
firstboot app deploy ghcr.io/me/api:1.4.2 --port 3000 --domain api.example.com
```

A single image becomes a stack with one service, `app`, that mounts `./data` at `/data`. Without `--port`, the app has no web port: it is reachable from its own network only.

## Validation errors

| Message | Cause | Exit |
|---|---|---:|
| `` `x` is not a valid app name `` | The name is not lowercase letters, digits and dashes, up to 40 | 2 |
| `` `x` is not a domain name `` | A `--domain` that is not a name such as `status.example.com` | 2 |
| `` `x` is not a memory size `` | A `--memory` that is not like `256m` or `1g` | 2 |
| `--domain and --vpn-only exclude each other` | A VPN-only app has no public name | 2 |
| `a domain needs a web port` | No `--port` and no port to infer | 2 |
| `which service is the web one?` | A Compose file with several ports: pass `--service` and `--port` | 1 |
| `` `x` is not a catalogue app, a file or an image `` | The source matches none of the three | 1 |
| `... is not a usable Compose file` | Invalid YAML, or no `services:` block with at least one service | 1 |
| `the stack asks for something FirstBoot refuses` | One or more `refuse` findings | 4 |
| `Not enough memory` | The limits plus 100 MiB exceed what is available | 4 |
| `lockdown is on` | Deploys are paused until `firstboot unlock` | 4 |
| `cannot pull the images`, `not healthy after N s` | The pull failed, or the health check did not pass in `--wait` seconds (90 by default). The previous stack is restored. | 1 |
