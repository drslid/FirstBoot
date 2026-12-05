---
title: "Contributing"
description: "How to develop, test and release FirstBoot: the workspace, the checks, the Docker sandbox, the end-to-end test, the release process and the rules every change follows."
---

FirstBoot is alpha. Keep changes small, tested and in the spirit of the project: **plain words for the user, memory is a requirement, nothing public that does not need to be**. The repository is [github.com/drslid/FirstBoot](https://github.com/drslid/FirstBoot), under the Apache License 2.0. Read the [code of conduct](https://github.com/drslid/FirstBoot/blob/main/CODE_OF_CONDUCT.md) first. Report a vulnerability privately: see [Security model](/FirstBoot/reference/security/#reporting-a-vulnerability).

## The workflow

1. Branch from `main`.
2. Make the smallest coherent change, with a test that fails without it.
3. Run the checks below.
4. Open a pull request that says what changed, the risk and how you verified it.

## The workspace

| Path | What it is |
|---|---|
| `crates/firstboot-core` | The step runner, the state file, the boot-line output, the context |
| `crates/firstboot-steps` | The steps of the journey, 00 to 20, one module each |
| `crates/firstboot-acme` | Certificates for nginx, with `instant-acme` |
| `crates/firstboot-cli` | The `firstboot` command |
| `crates/firstboot-server` | The private panel (axum) |
| `crates/firstboot-mcp` | The MCP server and its OAuth endpoints |
| `crates/firstboot-helper` | The root helper |
| `web/` | The panel's interface (Svelte, Tailwind), embedded in the panel binary at build time |
| `catalog/` | The GitHub Actions workflow that deploys to a FirstBoot server |
| `tests/sandbox/`, `scripts/sandbox` | The Docker sandbox |
| `tests/e2e/` | The end-to-end test |
| `docs/` | The design records (ADRs), the panel notes, assets |
| `website/` | This site (Astro Starlight) |

You need a Rust toolchain (the workspace needs Rust 1.80 or later, and CI uses stable), Docker for the sandbox, and Node 22 with pnpm for `web/` and `website/`.

## Develop and check

```bash
cargo build
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
shellcheck -x install.sh scripts/sandbox tests/sandbox/entrypoint.sh tests/e2e/journey.sh tests/e2e/phone.sh
```

These are the same commands as the `rust` and `shell` jobs of CI. For the panel's interface:

```bash
pnpm --dir web install --frozen-lockfile
pnpm --dir web check     # svelte-check
pnpm --dir web build     # checks the strings catalogue and enforces the 150 KB budget
```

The panel's server embeds `web/dist`, so build the interface first when you build `firstboot-server` for real. `firstboot-server --demo --listen 127.0.0.1:8480` serves the panel with made-up data and no root. See `docs/panel.md` in the repository.

## The documentation site

```bash
pnpm --dir website install --frozen-lockfile
pnpm --dir website dev
pnpm --dir website build
```

The page [Command line](/FirstBoot/reference/cli/) is generated from the program's own help text and committed. CI regenerates nothing. After you change a command, an option or a help text, rebuild the binary and run:

```bash
cargo build -p firstboot-cli
FIRSTBOOT_BIN="$PWD/target/debug/firstboot" pnpm --dir website cli-reference
```

Commit the changed `website/src/content/docs/reference/cli.mdx`. The `pages.yml` workflow publishes the site when `website/` changes on `main`. Write in plain English, short paragraphs, active voice, and prefer tables and code blocks.

## Try your change on a throwaway server

The sandbox starts an Ubuntu, Debian or Alpine container with systemd as PID 1 and runs the real installer in it. Nothing is published on a public address.

```bash
cargo build -p firstboot-cli
scripts/sandbox up ubuntu-24        # SSH on 127.0.0.1:2222
scripts/sandbox install ubuntu-24   # pushes the binary, runs `firstboot setup` with FIRSTBOOT_SANDBOX=1
scripts/sandbox ssh ubuntu-24       # a shell in it
scripts/sandbox exec ubuntu-24 <command>
scripts/sandbox kill-step ubuntu-24 # kills the container, to test that a step resumes
scripts/sandbox reset ubuntu-24     # a blank server again
scripts/sandbox down ubuntu-24
```

Targets are `ubuntu-24`, `ubuntu-22`, `debian-12` and `alpine`. Two environment variables help when several people share a machine: `FB_SANDBOX_PREFIX` (the container name prefix) and `FB_SANDBOX_PORT_BASE` (the first SSH port). `FIRSTBOOT_BIN` names the binary that `push` and `install` copy in. Container engines need a real filesystem under `/var/lib/{docker,containerd,kiri}`, so the sandbox mounts volumes there.

A privileged container shares your kernel. In sandbox mode FirstBoot reports kernel and `vm.*` settings, zram and the time service and never writes them. The sandbox cannot prove kernel hardening, reboots, memory limits or real exposure: those need a KVM VM. See [Try it on your computer](/FirstBoot/getting-started/try-it/).

## The end-to-end test

```bash
tests/e2e/journey.sh              # ubuntu-24, up to step 12
tests/e2e/journey.sh ubuntu-24 14 # up to another step
```

It needs Docker, the Pebble images (pulled on first use) and a built `firstboot`. It starts a blank server, a local ACME test server and a "phone" in a network namespace that connects to WireGuard. It then runs the installer for real, runs it a second time and requires that no file changed, and deploys `uptime-kuma` on an HTTPS name whose certificate Pebble issued. Everything it creates is named `fbe2e-*` and removed at the end. Set `KEEP=1` to keep the containers for inspection. It is not in CI, so run it when you change a step, the proxy, certificates or WireGuard.

## Rules

- Every step is idempotent: a second run changes nothing, and a kill in the middle resumes.
- Every dangerous step has an automatic undo.
- Every host path goes through the context (`ctx.path`), so tests run on a temporary root.
- No secret in the repository, in logs or in a diagnostic bundle.
- Interface messages are English and live in the translation catalogue, never inline.
- Downloads are verified against a pinned checksum.
- Memory claims need a measurement and the machine it was taken on.

Beyond those, from the design: no `unsafe` code outside reviewed modules (the helper forbids it), no `unwrap` on external input, inputs bounded everywhere, no telemetry, and a shell script must pass `shellcheck`.

## Where to add things

**A step.** Implement `firstboot_core::Step` (`id`, `title`, `risk`, `check`, `apply`, `verify`, `rollback`) in a module of `firstboot-steps`, and add it to the `steps()` list of its group. Write files with `ctx.write_file` and run commands with `ctx.run`, test it on a temporary root with `Ctx::new`, and test that a second `apply` changes nothing. Run it in the sandbox, including a kill in the middle. See [Architecture](/FirstBoot/reference/architecture/#the-step-contract).

**A command.** Add a module under `crates/firstboot-cli/src/cmd/`, reach the machine through the `Sys` trait so that unit tests can fake it, and print records with the `Cx` helpers. Document the records in `crates/firstboot-cli/README-api.md`. If the panel or the MCP server need the command, add it to the right list in `crates/firstboot-helper/src/allow.rs` with a test, and keep the MCP list a subset of the panel's. Then regenerate the CLI reference.

**An MCP tool.** Add a row to `crates/firstboot-mcp/src/tools.rs` (scope, hints, approval, arguments, command), allow its command in `src/backend.rs` and in the helper's MCP list, and add tests, including a hostile-input case. Dangerous tools need an approval. Never pass `--reveal`.

**A measurement.** Add an ADR in `docs/adr/` with the question, the method, the machine, the result, the decision and what the machine cannot prove.

## Releases

A release is a tag.

1. Update `version` in `[workspace.package]` of `Cargo.toml` and the newest entry of `CHANGELOG.md`. FirstBoot shows that entry when an update is available.
2. Check that CI is green on `main`.
3. Tag and push: `git tag v0.1.0 && git push origin v0.1.0`.
4. The `release.yml` workflow builds the interface and the four binaries (`firstboot`, `firstboot-server`, `firstboot-mcp`, `firstboot-helper`) for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` with `cargo build --release --locked`, packs each target into `firstboot-<target>.tar.gz`, and writes `SHA256SUMS` for the archives and `install.sh`.
5. It attests the build provenance of everything in `dist/`, and publishes a GitHub release with generated notes.
6. `install.sh` downloads from the release (`FIRSTBOOT_VERSION=0.1.0 sh install.sh` pins one), checks the archive against `SHA256SUMS`, and installs the binaries in `/usr/local/bin`.

The release profile is built for size: `opt-level = "z"`, link-time optimisation, one codegen unit, `panic = "abort"` and stripped symbols.
