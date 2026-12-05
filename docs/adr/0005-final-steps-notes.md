# 0005: notes from running steps 14 to 20 for real

Status: findings, 5 December 2026. Run in the Docker sandbox (Ubuntu 24.04, systemd as PID 1, sandbox mode on, a `phone`
network namespace on the WireGuard tunnel). Anything marked "not proven" needs a real domain, a real SMTP relay, a real
ntfy topic or a KVM VM. The code is in `crates/firstboot-steps/src/final_steps/` (one module per step) and the answers keys
are listed at the top of `final_steps.rs`.

## What was proven

- **14 Panel and MCP.** `firstboot-panel.service` and `firstboot-mcp.service` run as `firstboot-panel` and `firstboot-mcp`
  (system users, own groups), on `/run/firstboot-panel/panel.sock` and `/run/firstboot-mcp/mcp.sock`, no TCP listener
  (`ss` shows none). `systemd-analyze security`: panel 1.0 OK, MCP 1.3 OK, allowlist job 1.3 OK. The panel answers on
  `http://10.44.0.1/` from the phone namespace (UI, `/api/session`), and a source outside the VPN gets 403 from nginx
  (`curl --interface <eth0 address> http://10.44.0.1/`); the public address with the VPN `Host` gets the connection closed.
  The step prints the setup token once (a root-only copy stays in `/var/lib/firstboot/panel-setup-token`), ends in exit
  code 3 until the panel's `state.json` has an owner, and finishes once the owner was created through the API with a
  computed TOTP code (`.sandbox/panel-owner.py`). After that both token files are gone and `users.json` for the MCP
  server exists. The local MCP mode works over the VPN: a static token (`firstboot mcp grant`) gets `200` on `/mcp`, a wrong
  one `401`, a revoked one `401` within a second.
- **Kill and resume.** The container was killed (`docker restart -t 0`) while step 14 was `running`; the services came
  back at boot and the resumed `firstboot setup` finished. Also proven: the owner lost (`state.json` removed, panel
  running): a second `setup` prints a new token, restarts the panel, and the new owner can sign up. A failed re-apply
  (a broken nginx snippet) puts the vhost back as it was and leaves the panel answering.
- **15 Skipped items.** Lists, from the answers and the files of earlier steps only, so the second run writes the same
  `skipped.json`. Never blocks.
- **16 Backups.** Two targets at once: a local folder and SFTP to `ubuntu@127.0.0.1` (SFTP first stops with exit code 3 and
  shows the public key; after the key was installed the rerun finished). `restic check` passes on both, one snapshot each,
  `firstboot backup targets` and `firstboot backup test` see them (same files as the CLI: `backup.json`, `vault/backup.pass`,
  `backup_ed25519`, `backup_known_hosts`, `backup-status.json`). The key is printed once. The prune script ran
  (`forget --prune`, exit 0). Timers: nightly, monthly restore test, weekly retention; `OnFailure=` calls
  `firstboot alert send --critical`. Not proven: an R2 bucket, an rclone remote, restoring on a fresh VPS.
- **17 Alerts.** `alerts.json` (0600) in the CLI's format, `firstboot alert status` reads it. Random topic made once and
  kept, quiet hours, the 15-minute flush timer, the Monday summary script (`sh -n` clean, not sent: it would post to
  ntfy.sh), the heartbeat service (curl got the address from the root-only `heartbeat.env` through its stdin; it failed on
  the DNS name `.invalid`, as it should). Not proven: a delivered notification, msmtp against a real relay.
- **18 Audit.** `audit-baseline.json` (0600) holds the first score (100/100 in the sandbox), the checks and a Markdown report; a
  second run keeps it.
- **19 SSH through the VPN only.** With `ssh_vpn_only=true`: it found a fresh handshake from `phone`, called
  `firstboot ssh vpn-only`, closed public SSH (an outside source timed out on port 22) and ended in exit code 3 with the dead-man's
  timer armed. `sudo firstboot ssh vpn-only --confirm` from `ssh ubuntu@10.44.0.1` in the phone namespace made it permanent; the next
  `setup` finished; `--off` reopened it. Without the answer the step is skipped with a note.
- **20 Summary.** Receipt and `/root/firstboot-recovery.md` (0600). No secret in the sheet (the backup key and the topic
  were searched for), and none in the journal, `/var/log/firstboot` or `state.json`.
- **Idempotence.** A second full `firstboot setup` changes nothing: SHA-256, mode and owner of every file under `/etc`,
  `/var/lib/firstboot*`, `/usr/local/{bin,lib/firstboot}` are the same (the lock file excluded; `state.json` too; CrowdSec's
  and the certificate directories are excluded because they change by themselves).
- **A verified domain, simulated.** With a fake `domain.json` and two self-signed certificates: `nginx -t` accepts the HTTPS
  vhost of `panel.<domain>` on the VPN address and the public `mcp.<domain>` vhost; the registry starts `disabled`, `/mcp`
  answers 403 (the address list starts closed), the other routes 503, everything else 404, TLS 1.2 gets 426, the panel's HTTPS
  name answers on the VPN and is refused from outside, the allowlist timer runs. Not proven: getting the two certificates
  from a CA (`acme::issue` is called as step 13 calls it, but no CA was reachable), the daily fetch of the vendors' list.

## Findings that change the plan

1. **The CLI and step 09 keep two device registries.** `firstboot vpn` and `firstboot ssh vpn-only` read
   `/etc/firstboot/vpn/peers.json`; step 09 writes `/etc/firstboot/devices/devices.json` and its `wg0.conf` has no
   `# BEGIN firstboot peers` markers. So `firstboot vpn list` does not show the first device, and `ssh vpn-only` refused ("no
   registered device shook hands") although the phone had. Step 19 lends the step-09 devices to the CLI for that one call and puts the
   file back (copying them for good would make a later `vpn add` append the phone a second time, without its preshared key).
   The real fix is one registry; it needs a decision in step 09 or in the CLI.
2. **The panel has no way to run privileged commands.** `firstboot-server` calls `firstboot --json --plain ...` as
   `firstboot-panel`; `vpn add`, `backup now`, `app deploy` need root. The plan's `firstboot-helper` (root, a Unix socket, a closed
   list of actions) does not exist yet, so only what an unprivileged user can read works. The unit leaves `CapabilityBoundingSet`
   empty and `RestrictAddressFamilies=AF_UNIX AF_NETLINK`, as 6.3 asks; the helper must come before the panel is useful for changes.
   The same holds for `firstboot-mcp`, which runs `firstboot` as its own user.
3. **`firstboot-mcp` reads a different users file than the panel writes.** `users.json` has `username`, `password_hash` and
   `totp_secret`; the panel's `state.json` has `name`, `pw_hash` and `totp_secret`. `firstboot mcp sync-users` (new, hidden) converts it;
   a systemd path unit on `state.json` runs it, so a new user or a password change reaches the MCP server within seconds.
   Making `users.rs` accept the panel's field names would remove the copy.
4. **`/var/lib/firstboot` is `0700` root**, so neither service can keep its files there (the MCP README says
   `/var/lib/firstboot/mcp`). They use `StateDirectory=` (`/var/lib/firstboot-panel`, `/var/lib/firstboot-mcp`). `firstboot-mcp`'s
   own commands (`disable`, `status`) default to the old path: pass `--state-dir /var/lib/firstboot-mcp` (the CLI does). Step 16
   adds both folders to the `paths` of `backup.json`.
5. **`clients.json` is `0600` root** (a test of the CLI asserts it), so the MCP user cannot read it. The server is started with
   `--config-dir /etc/firstboot/mcp/run` and the CLI (`mcp.rs`) publishes a `0640 root:firstboot-mcp` copy there after every change
   (a setgid folder). Without that folder (no MCP server) nothing is copied.
6. **nginx applies the protocol list of the default server of a port during the handshake.** `ssl_protocols TLSv1.3` in the
   `mcp.<domain>` server block did not stop a TLS 1.2 client (step 12's default server allows 1.2). The vhost also answers
   `426` to any request that did not come over 1.3 (`if ($ssl_protocol != TLSv1.3)`). A real "1.3 only" needs its own address or
   `listen ... default_server` settings for that port.
7. **A `listen 10.44.0.1:80` next to a wildcard `listen 80` is not a second socket.** nginx serves it from the wildcard socket and
   picks the server by destination address, so `ss` does not show the VPN address (the audit that "the listener is bound only to
   the VPN address" must look at nginx's configuration, not at `ss`). The `default_server` on that address is a catch-all that answers
   `444` to any `Host` that is not the VPN address or the panel's name (DNS rebinding never reaches the panel); the panel server
   block itself is not the default. Step 12's admin placeholder (`server_name _`) is therefore never shown; its file stays as it is.
8. **rust-embed in a debug build reads the UI from the build machine's disk.** A debug `firstboot-server` pushed to another machine
   answers `404 not found` on `/` (the API works). Install the release binary.
9. **The panel prints its own setup token to the journal** when it makes one. The step makes the token first (64 hex digits, in a file the
   panel then reads), so nothing is printed to the journal; the panel is restarted every time the step runs without an owner, because
   it reads that file only at start.
10. **`firstboot recover` does not exist** (only `undo`, `lockdown`, `ssh vpn-only --off`). The receipt and the sheet name those.
11. **Sockets and groups.** Each service has its own runtime folder (`/run/firstboot-panel`, `/run/firstboot-mcp`): a shared
    `RuntimeDirectory` is re-owned by whichever service starts last, which would cut the other's socket. `www-data` joins both
    groups; the step restarts nginx once when that changed (workers pick up groups when they are spawned).
12. **systemd quoting.** In `ExecStart=` `$$` is a literal `$` and `%%` a literal `%`; the heartbeat service builds curl's config
    from `$URL` that way, so the address is in a `0600` environment file, not in the unit or the process list.
13. The container's address changed after the kill and restart (172.17.0.3 to .2): tests that use it must read it again.

## Left for the others

- A single device registry (finding 1) and the helper (finding 2).
- `firstboot status`/`check` should name the two services and the new timers; the audit should look at the panel vhost.
- Blocky should answer `panel.<domain>` with the VPN address (4.4); until it does, the HTTPS name of the panel does not resolve to
  the VPN on the devices and plain `http://10.44.0.1/` is the working address.
- The vendor address list (`firstboot-mcp allowlist --fetch --nginx`) only knows OpenAI's feed and Anthropic's built-in ranges;
  another client needs `mcp_allow_any=true` or an `--extra` range.
- Answers read by these steps: `owner_wait_seconds`, `mcp_remote`, `mcp_public`, `mcp_allow_any`, `backup_target`,
  `backup_s3_key_id`, `backup_s3_secret`, `ntfy`, `ntfy_topic`, `ntfy_server`, `alert_email`, `smtp_host`, `smtp_port`, `smtp_user`,
  `smtp_password`, `smtp_from`, `smtp_tls`, `alert_quiet`, `heartbeat_url`, `ssh_vpn_only`, `ssh_vpn_wait_seconds`,
  `recovery_include_secrets`.
