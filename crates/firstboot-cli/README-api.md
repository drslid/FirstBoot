# The `firstboot` command as an API (for the panel and the MCP server)

**Choice: call the binary, do not link the commands.** The panel server and the MCP server run `firstboot --json ...`
as a short-lived child process and read its output. Reasons: a command that panics or exits cannot take the resident
server down, the resident servers stay small (no command code in their memory), the CLI and the panel can never
disagree because they run the same code, and the contract is the same one a shell script uses.

On a server set up by FirstBoot the two resident servers do not start `firstboot` themselves: their `--firstboot-bin` is
`firstboot-helper-run`, which sends the same words to the root helper (a closed list per caller, an audit log; see
`docs/adr/0006-root-helper.md`) and relays the JSON lines and the exit code unchanged. Two more exit codes can come from
it: `75` (the helper is busy, try again) and `127` (no helper; only commands that read still run).

The crate is also a library (`firstboot_cli`), so Rust callers get a typed shortcut:

```rust
let (code, lines) = firstboot_cli::run_json(&["ports"]);           // (i32, Vec<serde_json::Value>)
let (code, lines) = firstboot_cli::run_json_with(&["app", "env", "shop", "set", "API_KEY", "--stdin"],
                                                 &[], Some("the-secret-value\n"));
```

`run_json` starts `$FIRSTBOOT_BIN`, else the `firstboot` next to the running program (or one folder up), else
`/opt/firstboot/current/firstboot`, `/usr/local/bin/firstboot`, `/usr/bin/firstboot`, else `firstboot` from `PATH`.
It adds `--json --plain` itself, closes standard input unless you give some, and never adds `--yes`: pass it only after
your own user has confirmed. A secret (an environment value, an S3 key) goes on **standard input**, never on the command line.

The library also exposes the pieces the other crates may want in-process: `firstboot_cli::cli::command()` (the clap
tree, for docs), `firstboot_cli::redact::redact()` (the redaction used by `doctor --bundle`; use it for any log you
return to a client), `firstboot_cli::topics` (the `help` guides) and `firstboot_cli::util` (durations, networks, names).

## Output

One JSON object per line on standard output, nothing else. Every object has `tag` and `message`:

| `tag` | meaning |
|---|---|
| `ok` `run` `warn` `fail` `skip` | the boot-line states (done, in progress, attention, failed, not applicable) |
| `info` | plain information; `"kind":"next"` carries the next useful command in `message` |
| `data` | a record without a verdict (a log line, a DNS query) |

Optional fields: `evidence` (short text) and `kind` (the record type) with the fields of that record. Fields are only
ever added, never renamed. Text that comes from outside (container and service logs, DNS query names) is carried with
`"untrusted": true`: a caller that feeds a model must mark it as data, never as an instruction.

A command that needs the user to decide prints `{"tag":"warn","kind":"confirm","message":"<the question>"}` and exits
`3`; ask your user, then run it again with `--yes`.

### Records by command

| Command | `kind` and fields |
|---|---|
| `status` | `installation` (`steps`, `done`), `step` (`id`, `status`), `service` (`id`, `state`), `app`, `backup`, `lockdown`, `summary` (`needs_attention`) |
| `ports` | `port` (`protocol`, `port`, `address`, `process`, `reach`: local/private/any, `firewall`: open/closed/interface:wg0/limited/unknown, `internet`, `container`, `why`, `expected`) |
| `check` | `check` (`id`, `status`: pass/fail/skip, `weight`, `why`, `detail`, `fix`: the command or null), `score` (`score`, `failing`) |
| `doctor --memory` | `memory` (`id`, `processes`, `pss_kb`, `budget_mb`, `over`), `memory_total` |
| `doctor --bundle` | `bundle` (`path`, `files`) |
| `trust` / `ban` | `trusted` (`address`, `automatic`, `reason`, `expires_at`, `expired`), `decision` (`address`, `type`, `origin`, `scenario`, `duration`) |
| `vpn` | `peer` (`name`, `address`, `public_key`, `online`, `last_handshake`, `rx_bytes`, `tx_bytes`, `guest_expires_at`, `full_tunnel`; plus `config` only with `--reveal`) |
| `block` | `blocking` (`enabled`, `auto_enable_in`), `why` (`domain`, `blocked`, `group`, `reason`), `list`, `dns_query` (data, untrusted) |
| `app` | `app` (`name`, `running`, `services`, `healthy`, `access`, `domains`, `vpn_only`), `catalogue`, `finding`, `image`, `env` (`key`; never the value), `log` (data, untrusted), `certificate` |
| `domain` | `domain` (`name`, `app`, `certificate`), `dns_record`, `dns_check` (`host`, `ok`, `seen`, `expected`) |
| `ssh` | `ssh_key` (`user`, `type`, `fingerprint`, `label`), `antilockout`, `deadman` |
| `backup` | `target` (`name`, `type`, `last_success`, `last_test`), `backup`, `snapshot`, `backup_test`, `restore` |
| `update` | `component` (`id`, `installed`, `candidate`, `update`, `policy`), `policy` |
| `alert` | `channel`, `quiet`, `alert_test`, `alert` |
| `mcp` | `mcp`, `client` (`id`, `name`, `scopes`, `state`, `expires_at`), `token` (only with `--reveal`) |
| `profile` | `profile` (`id`, `current`, `ram`) |
| `lockdown` | `lockdown` (`active`, `permanent`), `deadman` (`minutes`) |
| `undo` | `change` (`path`, `created_by_firstboot`), `undo` (`path`) |

**Secrets never appear.** Private keys, tokens, environment values, backup passwords and notification topics are not
in any object. The few commands that create a secret (`vpn add`, `vpn qr`, `mcp grant`, `backup targets add`) show it
once on a terminal; with `--json` they return it only when `--reveal` is passed (for the panel, which shows it once
to a logged-in owner). The MCP server must **never** pass `--reveal`. `alert set ntfy --random-topic` shows the topic
on a terminal only.

## Exit codes

`0` done · `1` failed, or something needs attention (`status`, `check`, `ports`, a warning such as `[WARN] CrowdSec is not
installed`) · `2` usage error · `3` waiting for the user (a confirmation is needed and `--yes` was not given, or a step
waits for something the user does) · `4` refused by a safety rule (and nothing was changed).

## Flags that apply to every command

`--json` `--plain` `--yes` `--dry-run` (change nothing, print what would change) `-q` and, for tests, `--root <dir>`
or `FIRSTBOOT_ROOT` (every file path is taken under that directory; commands that change the system are skipped).

## Files and names shared with the other components

| What | Owner and content |
|---|---|
| `/var/lib/firstboot/state.json` | the installer's steps (read by `status`) |
| `/etc/firstboot/exceptions.json` | `{"entries":[{"address","name","reason","added_by","added_at","expires_at","enabled"}]}`; written by `trust`, and applied to CrowdSec's allowlist `firstboot` (`cscli allowlists`). The firewall and nginx steps render it too |
| `/etc/firstboot/mcp/clients.json` | `{"disabled":bool,"disabled_by":"lockdown"?,"clients":[{"id","name","scopes":[..],"created_at","expires_at","revoked","token_sha256"}]}`; the MCP server compares the SHA-256 (lowercase hex) of the presented token with `token_sha256`, refuses everything while `disabled` is true, and checks `scopes`, `expires_at` and `revoked`. Tokens look like `fbmcp_<64 hex>` |
| `/etc/firstboot/vpn/peers.json` | the VPN devices (`name`, `public_key`, `address`, `created_at`, `guest_expires_at`, `full_tunnel`). Client files (they hold the device's private key) are in `/var/lib/firstboot/vpn/clients/<name>.conf` (0600) |
| `/etc/wireguard/wg0.conf` | the server's `[Interface]` is written by the WireGuard step (`Address`, `ListenPort`, `PrivateKey`); `firstboot vpn` owns the block between `# BEGIN firstboot peers` and `# END firstboot peers` and applies it live with `wg set wg0 peer ...`. Optional `/etc/firstboot/vpn/server.json`: `{"endpoint":"vpn.example.com:51820","dns":"10.44.0.1"}` |
| `/etc/blocky/blocky.yml` | written by the Blocky step (step 10): `ports.http` is the API address; it lists `/etc/blocky/lists/custom-allow.txt` as a custom allowlist and `/etc/blocky/lists/custom-deny.txt` as a custom denylist (`firstboot block allow/deny` edit exactly these, then call `POST /api/lists/refresh`), and set `queryLog.type: csv-client` with `target` |
| `/srv/apps/<name>/stack.yml` | Compose plus the `x-firstboot` block of plan section 12; `stack.prev.yml` is the version before the last change (for `rollback`); `.env` (0600); `data/` |
| `/etc/nginx/conf.d/firstboot-apps/<app>.conf` | the proxy file of an app. **The proxy step must make nginx load it**: `include /etc/nginx/conf.d/firstboot-apps/*.conf;` in the `http` block (`firstboot app deploy --domain` warns when `nginx -T` does not list the file). Challenges are served from `/var/lib/firstboot/acme/` |
| `/var/lib/firstboot/certs/<name>/{fullchain,privkey}.pem` | certificates, written by the certificate service; `/var/lib/firstboot/certs/requests/<name>.json` is the request `firstboot` leaves for it (`domain`, `app`, `requested_at`, `challenge`). The vhost gets its port-443 block once both files exist |
| `/etc/firstboot/ports.json` | `[{"app","port","protocol"}]`: the non-web ports the owner confirmed with `app port`; the firewall step reads it (a live rule is also added to `inet firstboot` `input` when that table exists) |
| `/etc/firstboot/nft/lockdown.nft`, `ssh-vpn-only.nft` | the tables `inet firstboot_lockdown` and `inet firstboot_sshvpn` (priority -150 and -90, in front of the main firewall); units `firstboot-lockdown.service`, `firstboot-sshvpn.service` restore them after a reboot once confirmed; the dead-man timers are `firstboot-lockdown-deadman` and `firstboot-sshvpn-deadman` |
| `/var/lib/firstboot/lockdown.json` | exists while lockdown is on: **deploys, updates and new MCP tokens must refuse while it exists**, and the MCP server must refuse everything while `clients.json` says `disabled` |
| `/etc/firstboot/{profile,alerts,updates,backup,domains}.json` | settings of `profile`, `alert` (0600: holds the ntfy topic), `update`, `backup`, `domain`; `/var/lib/firstboot/backup-status.json` holds the last backup and restore test per target; `/var/lib/firstboot/vault/` (0700) holds the backup password, the SFTP key and the S3 keys |
| `/var/lib/firstboot/backups/` | the first copy of every file written through `Ctx::write_file`; `firstboot undo` reads it |

## What each command needs from the machine

Every system interaction goes through `firstboot_cli::sys::Sys`, so the unit tests fake it; a missing piece is reported
in plain words (`[WARN] CrowdSec is not installed`, exit 1) and never crashes. Used programs: `ss`, `nft`, `wg`, `cscli`,
`docker` (Kiri's socket `/run/kiri/docker.sock` is used when it exists) with `docker compose`, `restic`, `nginx`, `systemctl`,
`systemd-run`, `curl` (ntfy, GitHub keys), `msmtp`, `ssh-keygen`, `ssh-keyscan`, `tar`, `journalctl`, `apt-get` and `dpkg-query`.
