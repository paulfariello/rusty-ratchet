# 0013. The crates.io package leaves the libsignal oracle tests out

- Status: proposed
- Date: 2026-12-16

## Context

This crate is to be published on crates.io. Its oracle tests compare it with libsignal, `spqr`, `zkgroup`, `poksho` and
`zkcredential`, all AGPL and only on git. Cargo drops dev-dependencies without a version when it
packages a crate, so the published manifest names none of them, but the test files that use them
(`src/interop/`, `src/spqr/tests.rs`, `src/zkgroup/oracle.rs` and its helper `test_util.rs`) and
the golden fixtures they read (`src/fixtures/`) would still be shipped.

## Decision

- `Cargo.toml` excludes those files, the ADRs, the agent
  instructions, the pre-commit configuration and `rust-toolchain.toml`. They are `#[cfg(test)]`
  modules, so the library builds without them; `cargo package` checks it does, with default and
  with all features.
- The package keeps the inline unit tests of the modules it ships, but its tests are not meant to
  run from the `.crate`: they are run from the repository, where the oracles are available.
- The remaining registry dev-dependencies (`futures`, `uuid`, `rand` 0.7 and 0.9, used by the
  oracle tests) stay in the published manifest; they never reach a dependent's build.
- Publish metadata: description, keywords and the `cryptography` category; no
  `rust-version` is declared until an MSRV is chosen and checked in CI.
- Yanked `futures-util` and `pin-project-lite` were updated in `Cargo.lock`, which the package
  ships.

## Consequences

- `cargo publish --dry-run` passes.
- Whoever adds a test-only file that uses an oracle must add it to `exclude`, or `cargo package
  --list` will show it.
- The crate name `signal-crypto` looked free on crates.io (only `signal-crypto-syft` is close);
  the owner must claim it at first publish.
  ADR 0016 renamed the crate `rusty-ratchet` before any publish.
