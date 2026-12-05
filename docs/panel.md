# The panel

The private web panel of FirstBoot: one Rust process (`firstboot-server`) that serves a Svelte 5 interface
embedded in its binary, and a small JSON API under `/api`. The API is private: no documentation, no version,
no support for third parties. Automation goes through the CLI and the MCP server.

```
browser ─► nginx (VPN address) ─► unix socket ─► firstboot-server ─► Backend ─► `firstboot --json …`
                                   (127.0.0.1:PORT in development)
```

The server never listens on `0.0.0.0` (it refuses to start), never runs a command of its own and never touches
the container engine: everything goes through the `Backend` trait.

## Try it in demo mode

```sh
export CARGO_TARGET_DIR=$HOME/.cache/fb-target-panel

cd web && pnpm install && pnpm build && cd ..      # builds web/dist (fails above 150 KB of gzipped JavaScript)
cargo build --release -p firstboot-server          # embeds web/dist in the binary
$CARGO_TARGET_DIR/release/firstboot-server --demo --listen 127.0.0.1:8480
```

Open <http://127.0.0.1:8480>. Demo mode keeps everything in memory and shows the same data as the style study
(`srv-paris-01`, three apps, four devices). Changes stick until the server stops, and **Undo** works.

| User | Role | Password | Authenticator secret (the 6-digit code) |
|---|---|---|---|
| `owner` | owner | `demo-owner-password` | `firstboot-demo-owner` |
| `dev` | deployer for `shop` and `uptime-kuma` | `demo-deployer-password` | `firstboot-demo-deployer` |
| `viewer` | viewer | `demo-viewer-password` | `firstboot-demo-viewer` |

The secrets are plain ASCII: `node web/tests/totp.mjs owner` prints the code to type now. These accounts exist
only with `--demo`.

For the interface itself, `pnpm dev` in `web/` serves it with hot reload and proxies `/api` to the demo server
on port 8480.

## Run it for real

```sh
firstboot-server --socket /run/firstboot/panel.sock --data-dir /var/lib/firstboot/panel
```

* The first start prints the **setup token** once and keeps it in `<data-dir>/setup-token` (mode 0600). Open the
  panel, enter the token, choose a name and a password, pair an authenticator app, keep the 8 recovery codes.
  The file is deleted when the first owner exists.
* `--firstboot-bin` (or `FIRSTBOOT_BIN`) names the `firstboot` command; the panel calls it with `--json --plain`
  and passes `--yes` because the panel has already asked its user (a click, or Undo). Only `vpn add` passes
  `--reveal`, so the WireGuard file is shown once, to a signed-in owner.
* Behind nginx, forward `Host` and `X-Forwarded-Proto`; the cookie is marked `Secure` when the proxy says HTTPS
  (or with `--secure-cookies`):

  ```nginx
  server {
    listen 10.8.0.1:80;                          # the WireGuard address, nothing else
    location / {
      proxy_pass http://unix:/run/firstboot/panel.sock;
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_buffering off;                       # the live DNS log is a server-sent-events stream
    }
  }
  ```

## How the panel reaches the helper

The panel never runs a privileged command and does not run as root. Its `--firstboot-bin` is `/usr/local/bin/firstboot-helper-run`, the
client of the root helper (`firstboot-helper`, see [0006](adr/0006-root-helper.md)). It is called exactly like `firstboot`
(`firstboot-helper-run --json --plain trust add 192.0.2.7 --yes`), sends the words over `/run/firstboot/helper.sock`
(`root:firstboot-helper`, `0660`; the panel's user is in that group) and relays the JSON lines and the exit code.

* The helper identifies the panel by the user id of the process that connected (`SO_PEERCRED`) and runs `firstboot` as
  root only for the commands on the **panel's list** (`crates/firstboot-helper/src/allow.rs`): every word is checked against
  its shape, `setup`, `uninstall`, `self-update`, `--root`, `--answers` and anything unlisted are refused with exit code 4,
  which the panel shows as a refusal. Compose files travel on standard input, never as a path.
* Every request, refused ones too, is one line of `/var/log/firstboot/helper.log` (root, `0600`) with secrets cut out. The
  panel's own audit log is separate and says who in the panel asked.
* A long change (a deploy, a backup) may run up to 15 minutes in the helper; it finishes even if the panel stopped waiting.
  Four commands run at once and one change per command group (`app`, `vpn`, `block`, ...); the rest answer "busy", exit code 75.
* **If the helper is down** the panel keeps working read-only: the client runs the read-only commands itself, as the
  panel's user, and a change answers "helper unavailable" (HTTP 503). Start it with `systemctl start firstboot-helper`.
* Step 14 sets all of this up; to point a panel run by hand at the helper:
  `firstboot-server --socket ... --data-dir ... --firstboot-bin /usr/local/bin/firstboot-helper-run`.

## What is built

| Entry | Screens |
|---|---|
| Sign in | name, password and TOTP code (or a recovery code); first-run setup and invitations pair an authenticator app |
| **Home** | one sentence with the cursor, what needs you (boot lines, one action each), apps, devices, memory; advanced adds components, disk and backups |
| **Apps** | list, detail (status, expose or hide, update, roll back, restart, logs with a follow switch), deploy from the catalogue, a pasted Compose file or an image |
| **Network** | devices (fixed address, last handshake, traffic, guest expiry, add with QR code and file, revoke, per-device activity and what is recorded); ad blocking (lists, allow and deny rules, pause, "why was this blocked?"); activity (statistics, top clients and sites, live query log with filters, CSV export) |
| **Security** | what the internet sees (each entry with why and what guards it, a switch); blocked and trusted addresses; the security check with its score and safe fixes |
| **System** | updates with rollback and history, backups and restore tests, alerts and quiet hours, profile (with a confirmation that lists what changes), theme and view, users and roles with invitations, AI assistants, audit log |

Simple and advanced views are one switch in the top bar (remembered per user). Ctrl or Cmd + K opens the command
palette; on a phone it is the search button. Reversible actions happen at once and a bar offers **Undo** for 10
seconds; the confirmation dialog exists only for what cannot be undone (changing the profile, removing a user).

Not in this version: domains, SSH keys and lockdown screens, WebAuthn passkeys, Web Push subscription, the MCP
public endpoint. Their backend commands are in the plan (sections 4.4, 6.4, 7).

## Security

* Password with argon2id (19 MiB, 2 passes, hashed one at a time on one thread), mandatory TOTP (RFC 6238, a code
  works once, one step of clock drift allowed), recovery codes stored as hashes.
* Five wrong attempts lock the account for 15 minutes, even for the right code. Unknown names lock too and pay
  for a hash, so the answer does not reveal which names exist.
* Session cookie `HttpOnly`, `SameSite=Strict`, `Secure` behind TLS; 8 hours idle, 7 days at most; only a SHA-256
  of the token is stored.
* Every change must carry an `Origin` (or `Sec-Fetch-Site: same-origin`) that matches the host, or it is refused
  and written to the audit log.
* Roles: **owner** everything; **deployer** deploys, updates, rolls back and reads logs of the apps it was
  granted, nothing about devices, defence, domains or updates; **viewer** reads. Users and the audit log are
  owner-only. The last owner cannot be demoted or removed.
* Every argument is checked against a strict schema before a backend sees it (names, addresses, domains, URLs,
  images, durations). Nothing from the browser becomes a shell string.
* Content-Security-Policy without inline scripts or styles, `frame-ancestors 'none'`, no third-party requests.
  Secrets are write-only: the WireGuard private key appears once, in the answer that creates the device.
* The audit log (`audit.log`, JSON lines, 0600) records sign-ins, changes and refusals.

## Tests and proof

```sh
cargo test -p firstboot-server        # auth, lockout, CSRF, roles, handlers on the demo backend, the CLI adapter
cargo clippy -p firstboot-server --all-targets -- -D warnings

cd web && pnpm build                  # checks the strings catalogue, builds, enforces the 150 KB budget
pnpm check                            # svelte-check
node tests/screens.mjs                # starts the demo server, signs in with a computed TOTP code,
                                      # visits every screen, saves docs/assets/screens/<screen>-<phone|desktop>-<night|day>.png
```

`tests/screens.mjs` needs Chrome (`/usr/bin/google-chrome`, or `CHROME=…`) and a release build of the server. It
fails on a console error, a horizontal scroll, a missing keyboard focus ring, a contrast below 4.5:1 on boot
tags and secondary text, a layout shift above 0.05, or a session cookie that is not `HttpOnly` and
`SameSite=Strict`. `SCREENS=home,apps node tests/screens.mjs` runs a few screens.

Phone pictures are 390 px wide at 2x, computer pictures 1440 px wide, both as tall as the page.

## The words

Every string is in `web/src/lib/en/*.ts`, so a translation is one more file with the same keys; `pnpm build`
fails when the code asks for a key that does not exist. Messages that come from the server are record kinds with
parameters (`backup_failed`, `updates_waiting`), which the catalogue turns into words.
