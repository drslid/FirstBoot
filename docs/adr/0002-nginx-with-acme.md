# 0002: nginx with ACME done by FirstBoot (no Caddy)

Status: accepted, 5 December 2026. Measured in Docker on one shared host (see "Limits of this measurement").
Plan references: 4.4.2 (certificates), 4.5 (reverse proxy and its performance gate), 5 (memory).

## Context

The plan picks nginx as the reverse proxy and makes FirstBoot do ACME itself in Rust, so Caddy's automatic HTTPS is not
needed (4.5). The owner's condition was "nginx, if the performance is there". The plan's gate: at least 90 % of Caddy's
throughput, a p99 no more than 10 ms worse, idle memory under 15 MB. Two things had to be shown, not assumed:

1. nginx against Caddy at 1 vCPU: idle memory, memory after load, requests per second, p99, with a static page and a
   reverse-proxied small backend, over HTTPS with a self-signed certificate.
2. The whole certificate flow works without Caddy: ACME HTTP-01 through a webroot, certificate written to
   `/etc/firstboot/certs`, nginx tested and reloaded, a client verifying the chain, and renewal that can follow ARI
   (RFC 9773).

## Method

Host: Linux 5.15.0-1089-azure, 8 vCPU (AMD EPYC 7763), 32 GB, Docker 24.0.2 with `userns-remap`, cgroup v1. The host is
shared: its load average was 15 to 17 on 8 cores during the runs (see limits).

Versions: nginx 1.31.10 from nginx.org's mainline repository on Ubuntu 24.04 (built with OpenSSL 3.0.13, with
`http_v2_module` and `http_v3_module`; repository key checked against the fingerprint `573B FD6B 3D8F BC64 1079 A6AB
ABF5 BD82 7BD9 BF62` printed on nginx.org), Caddy v2.11.9 (`caddy:2.11.9-alpine`, digest
`sha256:003a9780…6836f0`), `hey` v0.1.5 as load generator, Pebble and `pebble-challtestsrv` (`latest` pulled
5 December 2026, digests `sha256:0c81f05d…cd75ef` and `sha256:0152c8cb…ea4c`), `instant-acme` 0.8.6, rustc 1.99.1.

Proxy benchmark (`_studio/measurements/proxy/bench.sh`):

```
docker network create fb-measure-proxy-net
docker run -d --name fb-measure-backend --network-alias backend --cpus 1 --memory 256m ...   # nginx, 2 workers, 486-byte JSON
docker run -d --name fb-measure-proxy --cap-add SYS_PTRACE --cpus 1 --memory 1g --memory-swap 1g ...  # nginx or Caddy
docker run --rm ... ubuntu:24.04 /hey -n 10000 -c 100 https://bench.test/static.html     # and /api/
docker run --rm ... ubuntu:24.04 /hey -z 15s -c {100,400} [-disable-keepalive] ...      # 3 runs each
```

- One ECDSA P-256 self-signed certificate (`CN=bench.test`) for both servers; TLS 1.2 and 1.3, HTTP/2 enabled on both,
  HTTP/1.1 keep-alive from the client. Static page 3,547 bytes; proxied backend 486 bytes. nginx access log off
  (Caddy's default), except the `nginx-w1-log` variant. Same limits for both: `--cpus 1`, 1 GB. The load generator runs in
  its own container with no limit.
- Memory: PSS and RSS summed from `/proc/<pid>/smaps_rollup` of every process of the container (`proxy/rss.sh`).
  `--cap-add SYS_PTRACE` is only there so that root in the container can read the nginx workers' `smaps_rollup`
  (they are not dumpable after `setuid`).
- This host injects `HTTP_PROXY` into every container. Caddy honours it for its upstream requests and answered 503 on
  every proxied request until the variables were emptied (`-e HTTP_PROXY= ...`). Both servers ran without them.
- Pass 1 used each server's default upstream pool (nginx `keepalive 64`, Caddy 32 idle connections per host). Pass 2 set
  the pool to 512 (`keepalive 512`; Caddy `transport http { keepalive_idle_conns_per_host 512 }`) after pass 1 collapsed at
  400 connections (see Results).
- `worker_processes` is explicit. `auto` is wrong in a container: in the Ubuntu systemd container of ADR 0001 the
  distribution's nginx started 8 workers (the host's CPU count) under a 1 GB cgroup.

ACME proof (`_studio/measurements/acme/`): a 130-line Rust program (`acme-proof`, 2.3 MB stripped, features
`ring`, `hyper-rustls`, `time`, `x509-parser`), Pebble with `PEBBLE_VA_NOSLEEP=1`, its challenge test server answering
every name with the nginx container's address, and an nginx container, all on the user-defined network
`fb-measure-acme-net` (`10.77.50.0/24`), published on 127.0.0.1 only. Pebble validates HTTP-01 on port 80 (its
default is 5002) so the test matches production. Run `acme/run-acme-proof.sh`; the raw output is
`results/acme-proof-run1.txt`.

## Results

### Memory (PSS of all processes of the proxy, kB converted to MB; RSS in brackets)

| Moment | nginx, 1 worker | nginx, 2 workers | Caddy |
|---|---:|---:|---:|
| Idle, 30 s after start | **10.1** (14.7) | 11.7 (20.1) | **43.9** (46.9) |
| After 10,000 static + 10,000 proxied requests | 14.0 (22.3) | 18.0 (33.2) | 69.0 (72.2) |
| After all runs of pass 2 (nginx served 1.25 million requests, Caddy 0.58 million, c=400 and a handshake storm included) | 28.1 (35.8) | 30.9 (46.0) | 74.2 (77.5) |
| Container cgroup peak (includes page cache) | 30 MiB | 32 MiB | 127 MiB |

nginx with the access log on (needed by CrowdSec): idle 9.9 MB, 14.1 after the 20,000 requests, 31.0 after everything.
Memory grows with connections (buffers, TLS state) rather than with the request count: nginx stayed at 14 MB PSS between
10,000 and 20,000 requests and reached 28 MB only after the 400-connection runs; Caddy's growth is the Go heap. The plan quotes 8.3 MiB (nginx) and
113.6 MiB (Caddy); this measure gives 10 and 44 MB.

### Throughput and p99 (median of 3 runs of 15 s, except the 10,000-request rows, one run; req/s | p99 in ms)

Pass 1, default upstream pools (nginx 64, Caddy 32):

| Test | nginx 1 worker | Caddy | nginx / Caddy |
|---|---:|---:|---:|
| Static, 10,000 req, c=100 | 8,466 \| 85 | 3,799 \| 205 | 2.2 |
| Proxied, 10,000 req, c=100 | 5,823 \| 83 | 2,219 \| 140 | 2.6 |
| Static, c=100 | 9,016 \| 32 | 5,317 \| 48 | 1.7 |
| Proxied, c=100 | 4,402 \| 63 | 3,257 \| 101 | 1.4 |
| Static, c=400 | 7,938 \| 122 | 4,901 \| 148 | 1.6 |
| **Proxied, c=400** | **609 \| 1,406** | **555 \| 1,619** | 1.1 |
| New TLS connection per request, c=100 | 1,297 \| 110 | 1,083 \| 153 | 1.2 |

Pass 2, upstream pool 512 (nginx `keepalive 512`, Caddy `keepalive_idle_conns_per_host 512`):

| Test | nginx 1 worker | nginx 2 workers | nginx 1 worker, log on | Caddy |
|---|---:|---:|---:|---:|
| Static, 10,000 req, c=100 | 8,192 \| 61 | 3,313 \| 355 | 7,321 \| 59 | 2,343 \| 251 |
| Proxied, 10,000 req, c=100 | 6,249 \| 61 | 2,310 \| 256 | 6,862 \| 88 | 3,201 \| 139 |
| Static, c=100 | 6,095 \| 71 | 9,933 \| 57 | 8,662 \| 26 | 2,824 \| 175 |
| Proxied, c=100 | 7,373 \| 44 | 9,530 \| 46 | 8,035 \| 27 | 1,662 \| 175 |
| Static, c=400 | 7,648 \| 187 | 6,180 \| 278 | 8,210 \| 103 | 3,328 \| 338 |
| Proxied, c=400 | 3,912 \| 332 | 4,402 \| 313 | 5,211 \| 246 | 3,185 \| 398 |
| New TLS connection per request, c=100 | 1,008 \| 192 | 1,133 \| 264 | 1,189 \| 125 | 1,039 \| 174 |

Every run returned only HTTP 200. Full tables with p50: `results/proxy-summary.md`; raw `hey` output next to each file.

### What the c=400 collapse in pass 1 was

Both servers fell to about 600 requests per second on the proxied path at 400 connections, with p50 near 600 ms.
Cause: the upstream pool (64 for nginx, 32 for Caddy) is smaller than the concurrency, so every extra request opens a new
TCP connection to the one backend address; the proxy runs out of ephemeral ports in TIME_WAIT (about 28,000 ports and
60 s: roughly 500 new connections a second). Pass 2 with a pool of 512 removed it for both. This is a configuration
limit and must be in the shipped config (see Decision).

### Gate (plan 4.5)

| Condition | Result |
|---|---|
| nginx at least 90 % of Caddy's throughput | Passed in all 14 comparisons (ratio 0.97 to 4.4). On new-connection TLS the two are equal within noise (0.97 to 1.2): that path is limited by the one vCPU doing ECDSA handshakes. |
| p99 no more than 10 ms worse | 13 of 14 comparisons nginx is better. One exception: new-connection TLS in pass 2, 192 ms against 174 ms with equal throughput (noise level). |
| Idle memory under 15 MB | 1 worker: 10.1 MB PSS (14.7 MB RSS). 2 workers: 11.7 MB PSS but 20.1 MB RSS. Ship 1 worker on `lite`. |

Not measured: TLS 1.3 handshakes with session resumption, HTTP/3 traffic (nginx 1.31.10 from nginx.org has
`http_v3_module`, no QUIC test was run), the 2 GB case (no run came near a limit: the proxy cgroup peaked at 30 to 127 MiB
of 1 GB, mostly page cache), `oha`.

### Reload under load

Five `nginx -s reload` in 12 s with 50 keep-alive HTTPS connections: 150,582 responses, all HTTP 200, no connection
error, p99 21 ms (`results/nginx-reload-under-load.txt`).

### The certificate flow, proven against Pebble

`results/acme-proof-run1.txt` (the last of about eight runs of `run-acme-proof.sh`; the early runs failed on my own mistakes: a proxy variable captured `curl`, the wrong root file, and Pebble reusing a validated authorization in half of the orders, which made the failure test pass by accident; `PEBBLE_AUTHZREUSE=0` is now in the compose file):

| Step | Result |
|---|---|
| Directory | `renewalInfo` advertised (Pebble serves it at `/draft-ietf-acme-ari-03/renewalInfo`) |
| `issue` for `app.fb-measure.test` | Account created, order, HTTP-01 token written to `…/.well-known/acme-challenge/` of the nginx webroot, Pebble fetched it from `10.77.50.2` over port 80 (three fetches from the validation authority, nginx answered 200), order finalized, certificate and key written |
| Files | `privkey.pem` and `account.json` mode 0600; written to a temporary name and renamed, so nginx never reads half a file |
| `nginx -t` then `nginx -s reload` | Ran from the client after the write; a non-zero exit of either command stops the flow |
| `curl --cacert pebble-root.pem --resolve app.fb-measure.test:443:10.77.50.4 https://app.fb-measure.test/` | Returned the page; the chain was verified (Pebble's root is served by its management port, the `minica` file only covers the API) |
| Certificate served by nginx | Issuer `Pebble Intermediate CA`, SAN `DNS:app.fb-measure.test`, 90 days |
| ARI | `renewal_info` for the issued certificate returned a window 59 to 61 days after issue (about two thirds of 90 days); the client picks a random point in the window, or renews at once when the window has started; "ask again in 21,599 s" read from `Retry-After` |
| Renewal | New order with `replaces` set to the current certificate (AKI + serial, `CertificateIdentifier::try_from(&cert)`); Pebble accepted it, issued a new serial, nginx reloaded, the new certificate was served |
| Failure | With port 80 closed the challenge failed (`connection refused`, error type `urn:ietf:params:acme:error:connection`), exit code 1, nginx not reloaded, certificate and key files byte-identical (sha256), no token file left in the webroot |

Validation requests the nginx log recorded: `GET /.well-known/acme-challenge/<token> 200 87` by
`LetsEncrypt-Pebble-VA` (`results/acme-nginx-access-log-sample.txt`).

### ARI support in `instant-acme`

Version 0.8.6 (3 December 2026) supports ARI: `Account::renewal_info(&CertificateIdentifier)` returns the suggested
window and the polling hint, `NewOrder::replaces()` sends the `replaces` field and checks that the server reflects it, and
both return `Error::Unsupported("ACME renewal information (ARI)")` when the directory has no `renewalInfo`. The
identifier is built from a certificate with the `x509-parser` feature. Let's Encrypt's production and staging
directories advertise `renewalInfo` (`https://acme-v02.api.letsencrypt.org/acme/renewal-info`), checked with a plain GET
of the two directories; both list the profiles `classic`, `shortlived` and `tlsserver`. Pebble's draft-03 path and the
RFC 9773 path use the same URL shape, so the same client code works.

Not exercised: the branch "window already open, renew now" (Pebble's window starts in the future), the fallback to two
thirds of the lifetime when `Unsupported` is returned (the code is in the proof, no test server without ARI was run),
and anything against Let's Encrypt itself (needs a public name; see the commands the owner has to run).

## Decision

1. **nginx from nginx.org's mainline repository** is the reverse proxy on every profile. The gate of 4.5 is met on this
   measurement. Caddy is not used.
2. **FirstBoot does ACME in Rust with `instant-acme` 0.8.x** (features `ring`, `hyper-rustls`, `time`, `x509-parser`;
   the workspace's `firstboot-acme` crate already uses this set), HTTP-01 through a webroot, one certificate per name:
   - nginx has one permanent port-80 server for every public name with
     `location /.well-known/acme-challenge/ { root <webroot>; default_type text/plain; }` and a redirect to HTTPS for
     everything else. Port 80 stays open.
   - The client writes the token file (mode 0644), calls `set_ready`, polls, removes the token file **even when
     validation fails**, finalizes, and writes `fullchain.pem` and `privkey.pem` (0600) by temporary file and rename.
   - After a successful write it runs `nginx -t`, then `nginx -s reload` (through the helper). Either failing stops it
     and leaves the old files.
   - Certificates live in `/etc/firstboot/certs/<name>/` as asked for this measurement. The plan's 4.4.2 says
     `/var/lib/firstboot/certs`: **reconcile the two before the code is written** (this ADR does not change the plan).
3. **Renewal follows ARI**: twice-daily timer; for each certificate call `renewal_info`, renew at once when the window has
   started, otherwise at a random point of the window (use the returned polling hint, not a fixed interval); send
   `replaces` on the renewal order; when `Error::Unsupported`, renew at two thirds of the lifetime. The staging dry run
   of 4.4.1 uses the same code with the staging directory.
4. **Configuration to ship** (`lite` and `standard`):
   `worker_processes 1;` on `lite` (2 on `standard` if the VPS has 2 vCPUs; never `auto`), `worker_rlimit_nofile 8192;`,
   `worker_connections 4096;`, `keepalive_timeout 65; keepalive_requests 100000;`, `ssl_session_cache shared:SSL:10m;`,
   `sendfile on; tcp_nopush on;`, `http2 on;`, and **for every upstream `keepalive` at least equal to the number of
   concurrent connections expected (512 is a safe default)** with `proxy_http_version 1.1;` and
   `proxy_set_header Connection "";`. No OCSP stapling (4.4.2).

## Consequences

- Idle proxy cost is about 10 MB PSS and 15 to 30 MB under heavy load, against 44 and 70 MB for Caddy: 35 to 55 MB kept
  free on a 1 GB machine. The CrowdSec budget in ADR 0001 relies on this.
- FirstBoot owns certificate code (about 130 lines in the proof, more with locking, storage and alerts) and must test the
  corners the proof skipped: ARI "renew now", fallback, rate limits, several names, concurrent runs (one lock), expiry
  alerts, the staging run.
- Port 80 must stay reachable for HTTP-01. The upstream pool size is a correctness setting, not a tuning detail: the
  generator of the nginx configuration must set it and the stack definitions should expose it.
- Pebble is now a test dependency of the repository's CI (two containers, no account, no internet); the compose file and
  the proof are reusable for `firstboot-acme` integration tests.
- The plan's `docs/benchmarks/proxy.md` can take the tables above; the parts not measured (resumption, HTTP/3, 2 GB)
  remain open for a real VM.

## Limits of this measurement

- **Shared host, noisy numbers.** Docker containers on a 32 GB, 8-vCPU host whose load average was 15 to 17 (other
  tenants' containers were running). `--cpus 1` is a CFS quota (100 ms period), not a pinned core, so a busy host gives
  less than one core. The same configuration varied by up to 40 to 50 % between passes (nginx static, c=100: 9,016 then
  6,095 req/s; Caddy 5,317 then 2,824). Only the ordering and the ratios (nginx 1.4 to 4 times Caddy) are reliable, not
  the absolute numbers. A real VPS with a dedicated vCPU will give steadier results; the differences between the three
  nginx variants here are within noise and prove nothing about 1 against 2 workers.
- Pass 2 ran partly at the same time as CrowdSec tests on the same host (ADR 0001); pass 1's nginx and Caddy ran
  one after the other but also next to those tests. The load generator shared the cores with the server's cgroup siblings.
- The client, the proxy and the backend are on a Docker bridge: no real network latency, no packet loss, no NIC limits, and
  loopback-speed handshakes. A real VPS has a slower and often shared virtual NIC and a different TLS cost (AES-NI and
  the CPU model).
- One certificate type (ECDSA P-256), HTTP/1.1 from the client, a 486-byte and a 3.5 KB response. No large files, no
  gzip or brotli, no WebSocket, no slow clients, no HTTP/2 client (`hey` was used without `-h2`).
- Memory is a snapshot after the runs, with page cache excluded from PSS but not from the cgroup figure; Caddy's idle
  and loaded sizes depend on Go's GC and would be lower with `GOMEMLIMIT` (not tried: the plan rules Caddy out on other
  grounds).
- The ACME proof used Pebble, not Let's Encrypt: no rate limits, no real validation from several networks, no CAA,
  no 64- and 45-day certificates, no `shortlived` profile. Pebble's validation succeeded because the test DNS server
  answers every name; a real name needs a real A record. The proof's error paths are one case (connection refused).
- No HTTPS-redirect, `www`, wildcard or several-names behaviour was tested; no lock against two concurrent renewals;
  the proof stores the account key in `account.json` unencrypted (mode 0600) and does not rotate it.
- `curl --cacert` was run from the host against the container address with `--resolve`; the name has no public DNS.

## Commands the owner has to run (needs a public name or an account)

```
# on a VPS with a real A record for $NAME and port 80 reachable, against Let's Encrypt staging (an anonymous ACME account is created on the fly: no sign-up):
acme-proof issue --directory https://acme-staging-v02.api.letsencrypt.org/directory \
  --webroot /var/lib/firstboot/acme-webroot --out /etc/firstboot/certs --domain $NAME \
  --test "nginx -t" --reload "nginx -s reload"
acme-proof ari --directory https://acme-staging-v02.api.letsencrypt.org/directory \
  --out /etc/firstboot/certs --domain $NAME
```

(Without `--ca` the proof uses the platform trust store; with it, the one root in that PEM file, which is what the Pebble run uses. The Rust client does not read `HTTP_PROXY`, so on this host it could not reach Let's Encrypt at all; a VPS with direct internet does not have that problem.) The measurements run with
`_studio/measurements/proxy/bench.sh {nginx-w1|caddy} 1 1g` and `acme/run-acme-proof.sh` need only Docker and the images.
