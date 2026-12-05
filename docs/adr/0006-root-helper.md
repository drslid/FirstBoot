# 0006: the root helper

Status: built and proven in the Docker sandbox, 5 December 2026 (Ubuntu 24.04, systemd as PID 1). Closes finding 2 of
[0005](0005-final-steps-notes.md): "the panel has no way to run privileged commands".

## Decision

The panel (`firstboot-panel`) and the MCP server (`firstboot-mcp`) keep running without privileges. Whatever has to change
the machine goes through `firstboot-helper`, a small root daemon, which runs the **same `firstboot` command** as root for
the commands on a closed list. It is one crate (`crates/firstboot-helper`, no `unsafe`, `#![forbid(unsafe_code)]`) and one binary
with two modes:

- `firstboot-helper serve`: the daemon, `firstboot-helper.service`, plain `Type=simple`, no network listener.
- `firstboot-helper run [--stdin] -- <firstboot words>`: the client. It stands in for `firstboot`: it prints the JSON lines
  and exits with the command's exit code. Called through a link named `firstboot-helper-run` it takes the words directly
  (`firstboot-helper-run status`), so **the panel and the MCP server are pointed at it with their existing `--firstboot-bin`
  setting; nothing changed in either crate**.

Why not typed actions instead of `firstboot` words (the plan's 6.3 sketch)? The command line is already the contract of
the CLI (`README-api.md`): one grammar for the shell, the panel and the MCP server, and no second list of verbs to keep
in step. The safety comes from the list below, not from the shape of the request.

## How it works

- **Socket.** `/run/firstboot/helper.sock`, the folder `0750` and the socket `0660`, both `root:firstboot-helper`. The
  daemon sets owner and mode itself after it binds (systemd's `RuntimeDirectory=firstboot`, mode `0750`, only makes the
  folder; giving the unit `Group=firstboot-helper` would have made every command run with that group).
- **Identity.** `SO_PEERCRED` through `rustix` (safe API, so no `unsafe` anywhere). The user id is looked up in
  `/etc/passwd` for each connection: `firstboot-panel` is `panel`, `firstboot-mcp` is `mcp`. Anything else is refused,
  root included, and a user id that would be two identities is none.
- **Request.** One JSON line `{"argv":[...],"stdin_b64":...}` (400 KiB at most). The answer is one JSON line:
  `{"exit":N,"stdout":"<the JSON lines>","stderr":..., "truncated":..,"timed_out":..}` or `{"refused":"reason"}` or
  `{"busy":"reason"}`. The client prints `stdout` as it is and exits with `exit`; a refusal is a `fail` record and exit `4`.
- **The list** (`src/allow.rs`, a table in code). Each entry is a command (`app deploy`, `block lists add`, ...), its
  positional values, the flags it knows and whether it changes anything. Every word must fit its shape: names
  `[a-z0-9][a-z0-9._-]{0,62}`, device and list ids, text for people (no control, bidi or invisible characters, no leading
  dash), domains (ASCII labels, a dot, not an IP), addresses and networks (not `0.0.0.0`, nothing wider than /16 or /32),
  ports, durations, sizes, image references (never a path), `https://` list addresses (a domain, a plain path, no
  credentials). At most 32 words of 256 bytes. A flag takes its value as the next word: `--flag=value` is on no list
  and is refused, a value that begins with `-` is a flag and is refused. `--root`, `--answers`, `--allow-unsafe`,
  `--ignore-memory`, `--from-file` and short flags are on no list. `setup`, `uninstall`, `self-update`, `lockdown`,
  `domain`, `cert`, `ssh`, `doctor`, `app remove|shell|env|follow`, `backup restore|targets add`, `update policy` and
  everything else not listed are refused. `update apply|rollback` always name a component and never `firstboot`.
- **Two lists.** The panel's has 57 entries. The MCP server's has 23 and is a subset (a unit test checks it): no
  `--reveal`, no standard input, no compose file, no `vpn qr|level`, `app hide|expose`, block lists and rules, `ports open|close`,
  `check --fix`, `update rollback`, `backup test`, `alert`, `profile`, `mcp revoke`, `undo`, `ban remove`, `trust add|remove`.
  `ban add` stays on the MCP list in a narrower form: one address (no range), `--for` always given, at most 24 hours.
- **Running.** `firstboot --json --plain <words>` as root, no shell, environment cleared except `PATH` and `LANG=C`,
  started in `/run/firstboot` (a folder with nothing but the socket in it, so that a relative word such as `etc/passwd`
  can never name a Compose file: `app deploy <source>` takes a file when one exists), standard input only where the
  entry takes it (the pasted Compose file, 256 KiB of text), its own process group. Time limits: 60 s, and 900 s for
  `app deploy|update|rollback`, `backup now|test` and `update apply|rollback`; at the limit the group gets `SIGKILL`
  and the client exits `124`. Standard output is cut at 1 MiB at a whole line (the rest is read and thrown away, so the
  command never blocks), standard error at 64 KiB.
- **Limits.** Four commands at once (more answer `{"busy"}`, client exit `75`, so the panel shows "try again"), one
  running change per command group (`app`, `vpn`, `block`, `trust`, ...), 16 connections. A client that disconnects does
  not stop a running change: a deploy cut in half is worse than a deploy nobody waits for.
- **Audit.** `/var/log/firstboot/helper.log`, `0600`, one JSON line per request, refused ones and strangers included:
  `time`, `identity` (`panel`, `mcp`, `uid:1000`), `uid`, `argv`, `outcome` (`ok failed refused busy timeout error`),
  `exit`, `duration_ms`, `reason`. Secrets are cut from `argv`: the value after a flag whose name holds `secret`,
  `password`, `token`, `key`, `auth`... (also `--flag=value`), and any word that looks like a credential (`fbmcp_`, `ghp_`,
  JWTs, PEM, 32 or more token characters, a URL with a password). Words are cut at 120 characters, 40 words at most.
  Rotated once at 8 MiB.
- **If the helper is down** the client does not pretend. A command that only reads (`status`, `ports`, `app list`, ...)
  runs here, as the calling user, which is what the panel did before the helper existed; anything that changes the
  machine answers `{"kind":"helper_unavailable","message":"helper unavailable: ..."}` and exit `127`. The panel turns that
  into a 503, the MCP server into a failed call.
- **Step 14** installs it: the binary and the link `firstboot-helper-run` (the release archive ships `firstboot-helper`
  next to `firstboot`), the group `firstboot-helper` with the two users in it, `firstboot-helper.service`, and starts it
  **before** the panel and the MCP server. Both units are `After=` and `Wants=` the helper, not `Requires=`: a stopped
  helper must not stop the panel (reads keep working). They restart when the group membership changed (a running process
  does not see a new group). `verify` runs `status` as `firstboot-panel` through the socket.
- **Unit hardening.** `NoNewPrivileges`, `ProtectHome=read-only`, `PrivateTmp`, `ProtectClock`, `ProtectKernelLogs`,
  `ProtectHostname`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `SystemCallArchitectures=native`,
  `TasksMax=256`. No `ProtectSystem`, no capability limit: `firstboot` writes `/etc`, `/srv`, `/usr/local` and talks to
  `nft`, `wg`, `docker` and `systemctl`. `systemd-analyze security` says 7.9 EXPOSED for it (1.0 OK for the panel). That is
  the honest score of a root process; the protection is the list.

## What was proven (sandbox, debug binaries)

Run in `fbh-ubuntu-24` with `firstboot setup --only 14` (nginx installed by hand, the VPN-only snippet and `10.44.0.1`
on `lo` faked; the owner created with `.sandbox/panel-owner.py`):

- Step 14 installs and starts the three units in order; a second `setup --only 14` finds everything in place. The socket is
  `srw-rw---- root firstboot-helper`, the folder `drwxr-x---`; both users are in the group; the daemon uses 3.7 MB and one thread.
- `runuser -u firstboot-panel -- firstboot-helper-run status` returns the real `status` (the helper ran it as root: it read
  `state.json`, which the user cannot); `ports` works through `firstboot-helper run -- --json --plain ports`.
- Refused with exit 4 and nothing run: `setup`, `status --root /x`; the same request from uid 0 and from a user that is in
  the group but is not an identity (`ubuntu`, added to the group for the test); a user outside the group cannot even
  connect (the client says "helper unavailable", exit 127).
- As `firstboot-mcp`: `vpn add Phone --reveal` and `ports open ...` refused (4), `status` works. `trust add`, a `ban add` of a
  range, and a `ban add` without `--for` or with more than 24 hours are refused (4).
- `trust add 192.0.2.7 --for 30d` as the panel user wrote `/etc/firstboot/exceptions.json` (root, as the CLI does).
  CrowdSec is not installed in this sandbox, so the command ends with the warning and exit 1; the file is what changed.
  `cscli allowlists` was **not** checked.
- The audit log shows each of these as one line with the right identity, exit code and outcome; `--s3-secret SUPERSECRET123 --password=hunter2`
  appear as `<redacted>` and the log holds neither value (file `0600`).
- The real panel (`firstboot-server`, `--firstboot-bin /usr/local/bin/firstboot-helper-run`): signed in with the TOTP code, `PUT
  /api/system/alerts/quiet` answered 200 and `/etc/firstboot/alerts.json` (root, `0600`) now says `22:30-06:45`; `POST
  /api/security/trusted` wrote the exception (the panel answered 502 because the CLI exits 1 without CrowdSec).
- Helper stopped: the same panel still lists the trusted addresses (200, read here) and a change answers 503 "helper
  unavailable ... reading still works"; the file did not change. Started again: back to normal.

Unit tests cover the list (accepted and refused words, injection attempts, lookalike Unicode, size limits, the MCP list being
a strict subset), identity mapping, time and output limits and the environment (with a fake `firstboot` script), and the
redaction. An integration test runs the daemon on a temporary socket as the current user with a fake `firstboot` and the real
client: relay of lines and exit codes, refusal, a stranger, the two identities, standard input, the limit of four, one
change per group, the timeouts, the output cut, garbled requests, and the helper down.

## Findings

1. **A refusal must read the request first.** The daemon answered a stranger without reading; closing a Unix socket with
   unread input resets the connection and the answer was lost (the client saw "stopped answering"). It now reads the
   request (bounded, 10 s) and judges afterwards, and the client treats a failed write as "read the answer anyway".
2. **`ETXTBSY` in tests.** A fake `firstboot` written while another test forks can be "text file busy" for an instant; the
   executor retries for a second. It cannot happen with the installed binary (installed by rename).
3. **The panel and the CLI do not agree on every option.** The list contains what the panel sends (`app deploy --template`,
   `--expose`, `--image`, `app logs --lines`, `vpn add --group --owner`, `block lists ...`, `block log --limit ...`) as
   well as what the CLI documents (`app logs --tail`, `app deploy <source>`, `block allow --remove`). The CLI refuses some
   of the panel's words with exit 2 (clap). That is older than the helper; the helper does not widen anything for it.
4. **The panel's 120 s timeout is shorter than the helper's 900 s.** A long deploy started from the panel answers "failed" after
   120 s while the helper finishes it (by design). The panel should poll instead of waiting; not done.
5. **A warning is exit 1.** `trust add` without CrowdSec changes the exceptions file and exits 1, which the panel shows as
   a failed change (502) after it happened. Same for any command that adds a warning to a success.
6. **Another process was formatting the repository while this was written**; the diff of `server.rs` therefore also holds
   `rustfmt` changes of the step file.

## Not done

- No fuzzing of the request parser (the plan asks for `cargo-fuzz`); the allowlist has table tests only.
- No graceful drain: `systemctl restart firstboot-helper` kills a running command (`KillMode` default).
- The audit log is not append-only at the file-system level (`chattr +a`), only `0600` root.
- Not run: a deploy through the helper (the sandbox has no container engine installed, to spare the shared disk), CrowdSec
  allowlists, the MCP server's own tools through its socket (only the MCP identity's requests), a release build, the whole
  journey with the helper, Debian or Ubuntu 22.04.
- `cargo clippy --workspace` and the tests of `firstboot-cli` were not run to the end: the disk of the shared machine was full
  more than once.
