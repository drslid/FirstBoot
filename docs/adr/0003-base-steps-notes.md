# 0003: notes from running steps 00 to 08 for real

Status: findings, 5 December 2026. Run in the Docker sandbox (Ubuntu 24.04, Ubuntu 22.04, Debian 12, systemd as PID 1,
sandbox mode on). Anything marked "not proven" needs a KVM VM.

## What the sandbox proved

- Steps 00 to 08 run in order, a second run changes nothing (file hashes, `nft list ruleset`, packages and the CrowdSec
  allowlist are identical), and a run killed in the middle resumes: during step 04 (the boot unit of the dead-man's
  switch put the SSH settings back, key login kept working), and during the CrowdSec install (dpkg half configured).
- SSH after step 04: key login works, password login and root login are refused, `AllowUsers` holds only the admin user.
- `nft list ruleset` shows `table inet firstboot` (policy drop), and CrowdSec's `table ip crowdsec` hooks at
  `priority filter - 10`, so a ban is applied before FirstBoot's own table runs.
- Sandbox mode wrote no `kernel.*` or `vm.*` setting, no zram, no time service.
- Not proven: kernel settings, zram, earlyoom, chrony, hostname and time zone, the dead-man's switch on a real network
  cut, and the memory budget of a 1 GB machine (the container sees the host's RAM).

## Findings that change the plan

1. **CrowdSec's first community list is not immediate.** `cscli capi status` works without any account (4.3.2, point 2),
   but the first pull is scheduled "interval: 1h58m41s once, then 2h" in the engine's log, so `cscli decisions list -a`
   is empty right after the install. The step checks that the central API answers and says the list arrives within
   about two hours.
2. **`cscli metrics` needs the Prometheus endpoint.** With `prometheus.enabled: false` (4.3.6) it answers "prometheus is
   not enabled". `firstboot doctor` and the panel must read the local API (`decisions`, `alerts`, `allowlists`) instead.
3. **`MemoryMax=128M` kills CrowdSec 1.8.2 at start** (status 9/KILL, then the 60 s restart succeeds). Measured idle:
   engine 146 to 170 MB PSS (the GeoLite2 City and ASN databases are 75 MB of it; removing the `geoip-enrich` parser only
   saves about 20 MB and taints the `linux` collection), bouncer about 23 MB. With the tuning of 4.3.6, `lite` measured
   154 to 191 MB for both. The step uses `MemoryHigh` 192 M and `MemoryMax` 256 M on `lite`, and refuses (asks for a
   bigger VPS) above 230 MB. These numbers are provisional, they belong to the 1 GB measurement.
4. **The bouncer registers itself only if the engine's API answers when its package installs.** Installing both packages
   in one `apt-get` is a race, and a killed install left `api_key: <API_KEY>` and a bouncer that cannot log in. The step
   installs the engine, waits for the local API, installs the bouncer, and registers it itself when the placeholder is
   still there (the key goes to a `0600` file and is never printed).
5. **`meta l4proto ipv6-icmp` does not parse on Ubuntu 22.04's nft 1.0.2** (no `/etc/protocols` in the image). Use
   `icmp type` and `icmpv6 type`, which carry their own protocol dependency.
6. **OpenSSH syntax**: `MACs -hmac-sha1,hmac-sha1-etm@openssh.com`: only the first item has the dash, the rest of the
   comma list is removed with it. `KexAlgorithms ^…` prepends. `ssh -Q kex` on 24.04 (9.6) offers only
   `sntrup761x25519-sha512@openssh.com`; the `mlkem768x25519-sha256` name appears from OpenSSH 9.9.
7. **`sshd_config.d` is read first-match-wins**, so `00-firstboot.conf` beats the cloud image's files; the step checks the
   `Include` line exists and checks `sshd -T -C user=…` (the effective values), not the file.
8. **A second login is detected from the journal** (`Accepted publickey for <admin>` after the reload), so the
   "second connection" of the plan needs no extra tool. Unattended runs set the answer `ssh_confirm` to `unattended`.
9. **The unattended-upgrades origin list must be cleared first** (`#clear Unattended-Upgrade::Allowed-Origins;`), then
   re-declared with the security pockets only (Ubuntu: `Allowed-Origins`, Debian: `Origins-Pattern`); `apt-config dump`
   shows the effective list.
10. **cloud-init is not disabled by step 02**: it is not resident (no memory saving) and some providers re-render the
    network configuration at each boot.
11. **The user's address is a ban exemption only.** An early `accept` for it in FirstBoot's table would be an access rule,
    and CrowdSec's bouncer hooks before that table anyway, so exceptions are honoured by CrowdSec's allowlist; the firewall
    only accepts the VPN subnet early, and only from `wg0`.

## Answers keys read by steps 00 to 08 (in `answers.extra`)

`hostname`, `timezone`, `no_slim` (`true` is `--no-slim`, also `FIRSTBOOT_NO_SLIM=1`), `ssh_allow_users`,
`ssh_confirm` (`unattended`), `confirm_wait_secs`, `unguarded_session`, `firewall_web`, `firewall_http3`,
`wireguard_port`, `vpn_subnet`, `user_addr_expiry` (`none`, `30d`, `until_vpn`).

## Not done

The nicer shell (zsh and Starship) of step 03, transparent hugepages, learning mode of 4.3.4, and the fallback for a
CrowdSec older than 1.6.8 (no `cscli allowlists`).
