# firstboot-mcp: integration notes (files, commands, services)

For the people wiring `firstboot-cli`, `firstboot-steps` and `firstboot-server` to the MCP server.
User-facing words are in the documentation site (`website/src/content/docs/operate/mcp.md`).

## The process

```text
firstboot-mcp --public-url https://mcp.<domain> serve --socket /run/firstboot/mcp.sock   # or --listen 127.0.0.1:8787
```

- Listens on a Unix socket (mode 0660) or a **loopback** address. Any other address is refused at start.
- Idle RSS about 5 MB. A sign-in needs about 19 MiB for a moment (argon2id) and gives it back.
- Options of `serve`: `--allow-loopback-redirects` (Claude Code), `--redirect-uri <exact>` (repeat), `--allow-chatgpt-callback-ids` (accept `https://chatgpt.com/connector/oauth/<any id>`; off by default), `--cimd-host <host>` (repeat; default `chatgpt.com`, `claude.ai`), `--cimd-any-host`, `--extra-host <Host header>`, `--anomaly-threshold <n>` (denied requests per minute that switch it off; 0 = never, the default), `--access-ttl <s>` (default 600), `--no-static-tokens` (OAuth only), `--trusted-proxy <ip>` (repeat; TCP peers whose `X-Real-IP` is believed, default 127.0.0.1 and ::1), `--no-proxy-headers` (never believe `X-Real-IP`).
- Global options (also environment variables `FIRSTBOOT_MCP_PUBLIC_URL`, `_CONFIG_DIR`, `_STATE_DIR`, `_USERS_FILE`): `--config-dir /etc/firstboot/mcp`, `--state-dir /var/lib/firstboot/mcp` (the CLI starts the server with `/var/lib/firstboot-mcp` and `/etc/firstboot/mcp/run`), `--users-file /etc/firstboot/panel/users.json`.
- Believes `X-Real-IP` only from the proxy: any peer of the Unix socket (0660 is the gate; prefer the socket, `UMask=0007` in the unit makes the window before `chmod` empty), or a TCP peer in `--trusted-proxy` (loopback by default, so any local process can still set it on the loopback listener: do not use `--listen` where untrusted local processes exist).

## Management commands (what `firstboot mcp ...` should call)

`firstboot mcp grant|revoke|clients|disable|enable|status` (already in `firstboot-cli`) manage the **static-token
registry** `clients.json` and the global switch; the MCP server honours both: a `fbmcp_...` bearer is accepted when its
SHA-256 is in the registry (not revoked, not expired, scopes `read`/`operate`/`deploy`/`admin`), and `"disabled": true`
(also set by a lockdown) switches the whole endpoint, OAuth included, to 503. The OAuth connections (ChatGPT, Claude) live in
a second file, `oauth.json`, which only `firstboot-mcp` writes. To show them in `firstboot mcp clients|revoke`, call these:

| `firstboot-mcp` | Output |
|---|---|
| `status` | one JSON line: `enabled`, `active_grants`, `pending_approvals` |
| `clients` | one JSON line per OAuth grant (no secrets) |
| `revoke <grant>` / `--client <id>` / `--all` | `{"revoked": n}` |
| `disable [--revoke-all]` / `enable` | writes / removes `/var/lib/firstboot/mcp/disabled`; the endpoint answers 503 at once |
| `approvals list` / `show <id>` | the pending actions |
| `approvals approve|deny <id> --user U [--code C]` | checks owner role and TOTP in `users.json` (code from stdin when `--code` is left out), through the same lockout and used-code state as the sign-in page (`auth-state.json`), then records the decision |
| `allowlist --fetch [--nginx] [--extra CIDR]` | writes `allow.nft` (or `allow.conf`) atomically; refuses a broken feed (run daily from a timer) |

There is no `firstboot mcp approvals` yet: it should call `firstboot-mcp approvals`. The panel can show and decide approvals by
editing the same files (see below).

Scopes: `read`, `operate` (restart an app, run a backup), `deploy` (includes `operate`), `network`, `security`, `admin` (includes
everything). `operate` exists because `firstboot mcp grant` has it; the sign-in page offers all six.

## Files

| Path | Written by | Format |
|---|---|---|
| `/etc/firstboot/panel/users.json` | panel | see the doc comment of `src/users.rs` (argon2id PHC hash, base32 TOTP secret, role) |
| `/etc/firstboot/mcp/clients.json` | `firstboot mcp` (CLI) | the static-token registry, format in `firstboot-cli/src/cmd/mcp.rs` (`disabled`, `clients[]` with `token_sha256`); read only by `firstboot-mcp` (`src/statics.rs`) |
| `/etc/firstboot/mcp/oauth.json` | firstboot-mcp | OAuth clients and grants, see `src/store.rs`; revoke by setting a grant's `revoked_at` (the server re-reads on change). **Every writer must hold `flock(LOCK_EX)` on `oauth.json.lock` (same folder) while it reads, changes and writes**, or the server's write can undo the revocation; a grant's `apps` list limits a deployer to some apps (`server_status` and `list_apps` are filtered); `cred_version` pins the user's credentials |
| `/var/lib/firstboot/mcp/signing.key` | firstboot-mcp | 32-byte Ed25519 seed, base64url, mode 0600 |
| `/var/lib/firstboot/mcp/approvals/<id>.json` | firstboot-mcp; panel decides | see `src/approvals.rs`; the panel sets `status`, `decided_at`, `decided_by` after verifying TOTP |
| `/var/lib/firstboot/mcp/audit.jsonl` | firstboot-mcp | append-only JSON lines, opened with `O_NOFOLLOW`, mode 0640, rotated at 10 MB keeping `.1` to `.4`; signed-in events, approvals, alerts |
| `/var/lib/firstboot/mcp/audit-public.jsonl` | firstboot-mcp | what unauthenticated requests cause (`auth_failed`, `authorize_*`, `login_failed|throttled`, `client_registered`, `pkce_failed`), once a minute per source and event, 120 a minute in all, rotated at 2 MB keeping `.1`, `.2` |
| `/var/lib/firstboot/mcp/auth-state.json` (+ `.lock`) | firstboot-mcp and `firstboot-mcp approvals` | per user: last TOTP step used, consecutive failures, lock; global hourly counter. Mode 0644 (counters only); readable and writable by every account that runs `approvals`, or sign-in and approvals fail closed |
| `/var/lib/firstboot/mcp/disabled` | panic button | existence = off |
| `/etc/firstboot/mcp/allow.nft`, `allow.conf` | `allowlist` | nftables / nginx include |

Users: the MCP user needs read on `users.json`, read/write on `clients.json` and the state directory.
`users.json` holds TOTP secrets: it must not be readable by anything but `root`, the panel user and the MCP user.

## Commands the tools run (`Backend`)

`CliBackend` runs `firstboot <args> --json --plain` (no shell, empty environment, 1 MiB output cap, time budget below 60 s) after
checking the arguments against the allowlist in `src/backend.rs`. Writers get `--yes` (the MCP layer already did its
approval) or `--dry-run`. It reads the CLI's output as documented in `firstboot-cli/README-api.md`: one JSON object per
line (kept as an array, redacted, size-capped), or one JSON document. Exit codes: 0 = data; 1 = data for `status`, `ports`,
`check` ("needs attention") and a failure for everything else (the message of the `fail` record is returned); 3 = waiting for the
owner; 4 = refused by a safety rule. `--reveal` is never passed.

```text
status | ports | check | app list | app logs <app> --tail N | vpn list | block status | block why <domain> | backup list | update check
app deploy <app> --image <ref> [--domain <d>] | app update <app> [--image <ref>] | app rollback <app> | app restart <app>
vpn add <name> [--guest 7d] | vpn revoke <name> | block allow <domain> | block deny <domain>
backup now | ban add <addr> --for <≤24h> | update apply [<component>]
```

`ban add` takes one address (no range) and a mandatory `--for` of at most 24 hours; `trust add` is not on the list (the root helper's MCP table enforces the same).

Expectations on the CLI (adjust either side if `firstboot-cli/README-api.md` differs, the allowlist is one table):

- `app list` records name the app in `name`, `app` or `message`: that is what the filter for a grant limited to some apps looks at (apps it cannot match are dropped).
- `vpn add --json` must **not** print keys or a configuration; it prints a one-time panel link. A redaction layer also removes anything that looks like a key.
- The MCP process runs as its own unprivileged user. The CLI must accept that user as a role-limited caller (the plan's peer-credential mapping): it may run exactly these commands.

## nginx (public host), systemd, nftables: a starting point

```nginx
limit_req_zone $binary_remote_addr zone=mcp:2m rate=30r/m;
server {
    listen 443 ssl; http2 on;
    server_name mcp.example.com;
    ssl_protocols TLSv1.3;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
    client_max_body_size 64k;
    # include /etc/firstboot/mcp/allow.conf;   # optional, NOT for /authorize
    location ~ ^/(mcp|authorize|token|register|revoke)$ {
        limit_req zone=mcp burst=20 nodelay;
        proxy_pass http://unix:/run/firstboot/mcp.sock;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_buffering off;
        proxy_read_timeout 70s;
    }
    location ~ ^/\.well-known/oauth-(protected-resource(/mcp)?|authorization-server)$ {
        proxy_pass http://unix:/run/firstboot/mcp.sock;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
    location / { return 404; }
}
```

```ini
[Service]
User=firstboot-mcp
ExecStart=/usr/local/bin/firstboot-mcp --public-url https://mcp.example.com serve --socket /run/firstboot/mcp.sock
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/etc/firstboot/mcp /var/lib/firstboot/mcp /run/firstboot
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
MemoryMax=64M
```

`AF_INET`/`AF_INET6` are needed for the metadata fetch of Client ID Metadata Documents and the allowlist refresh; the
fetch is SSRF-guarded in code. The MCP process must also be able to run `/usr/local/bin/firstboot`.

```text
table inet firstboot {
  set mcp_allow  { type ipv4_addr; flags interval; auto-merge; }
  set mcp_allow6 { type ipv6_addr; flags interval; auto-merge; }
}
```

## Known limits (honest list)

- The process that serves the endpoint holds the signing key, reads `users.json` (password hashes and TOTP secrets) and
  can write approval files. If it were taken over, an attacker could mint tokens and approve actions. The plan's split
  (a public process with only a public key, the core signing) is not done here; the process is small, runs as its own user and
  the approval decision is meant to be taken by the panel or the CLI, which are separate processes.
- Replay protection for TOTP is per process (in memory).
- Grants of Client ID Metadata Document clients are listed with the client's URL, not stored in `clients[]`.
