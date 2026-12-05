# Try FirstBoot on your computer

You do not need a server to try FirstBoot. The test sandbox starts a throwaway Ubuntu "VPS" in Docker, with systemd as PID 1, and runs the real installer in it. Nothing is published on a public address: SSH listens on `127.0.0.1` only.

You need Docker and a Rust toolchain (`rustup`).

```bash
git clone https://github.com/drslid/FirstBoot.git && cd FirstBoot
cargo build -p firstboot-cli
scripts/sandbox up ubuntu-24        # starts the fake VPS, SSH on 127.0.0.1:2222
scripts/sandbox install ubuntu-24   # runs `firstboot setup` inside it
scripts/sandbox ssh ubuntu-24       # opens a shell in it
scripts/sandbox reset ubuntu-24     # starts again from a blank server
scripts/sandbox down ubuntu-24
```

Targets: `ubuntu-24`, `ubuntu-22`, `debian-12`, `alpine`.

## What to expect

- **Ubuntu and Debian** run systemd for real. A privileged container shares your computer's kernel, so FirstBoot detects it (`FIRSTBOOT_SANDBOX=1`) and **reports** kernel settings instead of writing them. Your machine is never changed.
- **Alpine** has no systemd. It checks that the installer refuses cleanly: `FirstBoot needs systemd`, exit code 4.
- On a Docker host that remaps user namespaces, the sandbox adds `--userns=host` and fixes file owners at start. This is automatic.

## What the sandbox cannot prove

Kernel hardening, reboot behaviour, memory limits and the real public exposure need a real VM. See `docs/adr/` for what was measured and on which machine.
