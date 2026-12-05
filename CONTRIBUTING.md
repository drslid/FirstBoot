# Contributing

FirstBoot is alpha. Keep changes small, tested and in the spirit of the project: **plain words for the user, memory is a requirement, nothing public that does not need to be**.

## Workflow

1. Branch from `main`.
2. Make the smallest coherent change, with a test that fails without it.
3. Run the checks below.
4. Open a pull request that says what changed, the risk and how you verified it.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
shellcheck -x install.sh scripts/sandbox tests/sandbox/entrypoint.sh tests/e2e/journey.sh tests/e2e/phone.sh
```

## Try your change on a throwaway server

```bash
cargo build -p firstboot-cli
scripts/sandbox up ubuntu-24
scripts/sandbox install ubuntu-24
```

See [Try it on your computer](https://drslid.github.io/FirstBoot/getting-started/try-it/).

## Rules

- Every step is idempotent: a second run changes nothing, and a kill in the middle resumes.
- Every dangerous step has an automatic undo.
- Every host path goes through the context (`ctx.path`), so tests run on a temporary root.
- No secret in the repository, in logs or in a diagnostic bundle.
- Interface messages are English and live in the translation catalogue, never inline.
- Downloads are verified against a pinned checksum.
- Memory claims need a measurement and the machine it was taken on.
