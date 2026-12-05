# 0004: notes from running steps 09 to 13 for real

Status: findings, 5 December 2026. Run in the Docker sandbox (Ubuntu 24.04, systemd as PID 1, sandbox mode on), with
the certificates of a Pebble ACME test server on a Docker network. Anything marked "not proven" needs a KVM VM or a real
domain. Versions are pinned in `crates/firstboot-steps/src/apps/components.rs` (how each value was obtained is in the
comment at the top of that file).

## What was proven

- **09 WireGuard.** `wg-quick@wg0` comes up with `10.44.0.1/24`; the first device (`phone`, `10.44.0.2`) has its QR code
  in the terminal, a `.conf` and a `.png` (mode `0600`). The step ends with exit code 3 until a handshake is seen. A
  second WireGuard peer in a network namespace made a real handshake, and the step finished (`phone first connected`).
- **10 Private DNS.** Blocky 0.38.0 listens on `10.44.0.1:53` and `127.0.0.1:53` only. From the namespace "phone", through
  the tunnel, `example.com` resolves, the self-test name and a name of the OISD list (and its subdomain) answer
  `0.0.0.0`, and the per-client CSV log names the device (`2026-12-05_phone.log`, client name `phone`).
- **11 Runtime.** Kiri 0.3.0 (`kiri-lite`) passes the eight checks of the conformance run (a pinned `hello-world`, a Compose
  stack with a healthcheck, an internal network, name resolution, memory and pid limits, read-only root,
  `no-new-privileges`, restart policy, log caps). **The fallback works:** with Kiri's storage on an overlay filesystem
  the engine cannot mount a container root, the check fails, FirstBoot says so, removes Kiri and installs Docker Engine
  29.10.1 from Docker's apt repository, which passes the same eight checks. The `DOCKER-USER` guard was proven with
  Docker: a connection from outside to a published port is dropped, passes when the port is confirmed in
  `/etc/firstboot/docker-user-allow.conf`, and local access and the containers' own traffic are not touched.
- **12 Reverse proxy.** nginx 1.24 (Ubuntu): an unknown name on port 80 gets the connection closed, on 443 no TLS
  handshake, the ACME path serves the webroot, TLS 1.1 is refused, TLS 1.2 uses ECDHE with GCM. The admin listener
  (`10.44.0.1:80`) answers a VPN source and returns 403 to a source that is not on the VPN.
- **13 Domain wizard.** With an `sslip.io` name, the DNS check through the public resolvers (1.1.1.1, 9.9.9.9, 8.8.8.8)
  passed, then a staging and a real certificate were issued by Pebble through HTTP-01 and the webroot, nginx served
  HTTPS and `curl --cacert <Pebble root>` verified it from another container. With a real domain nobody here owns
  (`example.com`) the step stopped with exit code 3, named the provider (Cloudflare), listed the two records and said
  which record is wrong. A deSEC call with a wrong token reached deSEC and returned a plain-words refusal.
- **Certificates and ARI.** `firstboot-acme` (new crate) uses `instant-acme` 0.8.6 with `ring`. Against Pebble it asks
  for the renewal window (`renewalInfo`), decides from it, and a second order carried `replaces` (the CA accepted it as a
  renewal of the old certificate). Without ARI it renews at two thirds of the lifetime (unit tested for 90, 64 and 45 days).
- **Idempotence.** The live test `apps::live::second_apply_changes_nothing` runs the real `apply` of a finished step again and
  compares the SHA-256, mode and modification time of every file under `/etc/{wireguard,firstboot,blocky,nginx,docker}`,
  `/var/www` and the units: nothing changed for 09, 10, 11, 12 and 13, and no unit changed state.
- **Rollback.** `apps::live::rollback_after_an_injected_failure` applies step 10 (and step 12) for real, fails on
  purpose, and the runner's rollback leaves the same bytes and modes, a stopped Blocky with port 53 free (or the
  distribution's `nginx.conf` back). Step 11's rollback ran for real, without injection, when neither engine passed:
  packages purged, repository, key, `daemon.json`, CLI and units removed.

Not proven: a real Let's Encrypt certificate (no domain), a real deSEC account, WireGuard from a phone, a reboot with
all five steps, the memory budget on a 1 GB machine, Kiri on Debian 12 and Ubuntu 22.04, `arm64`.

## Findings that change the plan

1. **Blocky matches a plain `example.com` line for that name only.** Only `*.example.com` also blocks the subdomains.
   Measured: `listed.example` blocked, `sub.listed.example` answered. The default lists are therefore OISD's
   `domainswild` files (`*.` prefixed); the HaGeZi and StevenBlack lists give exact names only.
2. **Blocky 0.38.0 has a `sqlite` query log target** and `ports.freeBind` (4.2 says there is no SQLite target). FirstBoot
   still writes `csv-client` as the plan says; the panel could read SQLite in WAL mode instead of tailing CSV files.
   `freeBind` lets Blocky start before `wg0` holds its address.
3. **Kiri 0.3.0 binds `127.0.0.1:80` and `:443`** for its `*.kiri.localhost` routers, which nginx needs. Step 11 moves them
   with `kiri domains set --http 18080 --https 18443` (persisted in `/var/lib/kiri-daemon/.kiri/domains.json`).
4. **Kiri publishes a port from its own process** (it shows as `kiri` on `0.0.0.0:8088`), so it goes through the
   firewall's input chain, not through `FORWARD`. Kiri does create `DOCKER-USER` and its own rules once a bridge exists, and
   names its bridges `kiri+`; the guard returns for `kiri+`, `br-+`, `docker0` and `wg0`, and drops only new connections
   that were redirected by a published port (conntrack `DNAT`). Without that, a first version of the guard would have
   cut the containers' own outbound traffic.
5. **Kiri ignores `log-opts` of `/etc/docker/daemon.json`** (it reads registry mirrors there). It caps logs by itself (60 MB
   written, 18 MB kept) and honours `--log-opt` per container. The check measures behaviour; the stack generator must
   still write `logging.options` into every Compose file. The daemon used about 11 MB resident, idle.
6. **`kiri-lite` has no `docker` CLI.** Step 11 adds the static CLI (`docker/docker` from the pinned archive) and the
   Compose plugin, both verified. `/run/docker.sock` is linked to Kiri only if the path is free: a stale socket left by a
   removed Docker made the CLI fail, so the step removes a socket nobody listens on.
7. **Docker 29 stores images in containerd's overlayfs snapshotter, which fails when the host's root is an overlay
   filesystem** (the sandbox, any container). The answer `docker_classic_storage` writes
   `"features": {"containerd-snapshotter": false}`. Kiri needs `/var/lib/kiri` on a real filesystem too (the sandbox
   script should mount a volume or tmpfs on `/var/lib/{kiri,docker,containerd}`; the tests mounted tmpfs by hand).
8. **In nginx, `return` runs before `allow`/`deny`.** The first admin listener answered `200` to a source outside the VPN. The
   `vpn-only` snippet now tests a `geo` variable (`if ($firstboot_vpn = 0) { return 403; }`) and keeps `allow`/`deny`.
9. **Ubuntu's `nginx.conf` already sets `ssl_protocols`, `ssl_prefer_server_ciphers` and `gzip on`**; a second value is an error.
   Step 12 comments those lines out (only at http level) and sets `worker_processes`. Ubuntu 24.04 ships nginx 1.24: no
   HTTP/3 without nginx.org's package (the answer `http3` is refused there). nginx has no `freebind`, so the step sets
   `net.ipv4.ip_nonlocal_bind=1` (a setting of the machine's own network namespace) and orders nginx after `wg-quick@wg0`.
10. **`ctx.write_file` keeps only the first original of a file**, so the rollback of a failed *re-apply* goes back to the
    state before FirstBoot, not to the last good one. Step 13's rollback therefore does nothing for a name that was
    finished by an earlier run.
11. **Crypto providers.** `ureq` 3 and `instant-acme` both pull `rustls`; with `aws-lc-rs` and `ring` both enabled `rustls`
    panics at the first connection. Both use `ring` now (`firstboot_acme::init_tls()`, one provider, no C toolchain).
    `ureq` also reads proxy variables from the environment: the sandbox container had `http_proxy` set, so
    FirstBoot's local checks use `curl --noproxy '*'` and local test servers disable the proxy.
12. **Let's Encrypt limits are counted before the call** (`/var/lib/firstboot/acme-ledger.json`: 4 per name per hour, 20 per
    day) for the real directories; a test CA is not counted.

## Left for the others

- `firstboot cert renew` must call `firstboot_acme::renew_all` (the timer unit `firstboot-cert-renew.timer` runs
  `/usr/local/bin/firstboot cert renew`, twice a day with a random delay). The crate also ships a small
  `firstboot-acme` binary (`issue`, `check`, `renew`) for development.
- `rustfmt.toml` is not in the repository yet; the committed code is formatted with `max_width = 120` and
  `use_small_heuristics = "Max"`, and so are these files.
- The deSEC token is used once and never stored. The dynamic-address updater (4.4.1, point 5) needs a decision on where
  a token with that scope lives.
- `docker_classic_storage`, `runtime` (`kiri` or `docker-ce`), `domain_mode` (`own`, `desec`, `sslip`, `skip`),
  `desec_token`, `public_ip`, `vpn_endpoint`, `device_name`, `http3`, `dns_wait_seconds`, `vpn_wait_seconds`,
  `acme_directory`, `acme_ca_file` and `tls_ca_file` are read from `answers.extra`.
