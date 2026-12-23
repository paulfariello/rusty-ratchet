# 0016. The crate is renamed rusty-ratchet and warns it is unreviewed

- Status: accepted
- Date: 2026-12-23

## Context

The crate is about to be published on crates.io. `signal-crypto` reads as an official Signal
crate, and libsignal already has an internal crate of that name. The owner asked for the name
`rusty-ratchet` and for a clear warning: the crate uses well-known primitives and is checked
against libsignal, but no cryptographer has reviewed it as a whole. It exists only because a crate
depending on libsignal, which lives in Signal's repository, is impractical to publish.

## Decision

- Package `rusty-ratchet`, library `rusty_ratchet`, version kept at 0.1.0 (never published).
- The warning sits at the top of `README.md`, in the crate-level docs (docs.rs) and, shortened,
  in the `description`.
- ADRs keep the old name where they describe the past.
- `repository` in `Cargo.toml` is `https://github.com/paulfariello/rusty-ratchet`, the public URL
  the owner picked (`git@git.paulfariello.fr:rusty-ratchet.git` is SSH-only); the first publish
  needs it.

## Consequences

- The oracle libsignal's internal `signal-crypto` crate no longer shares our package name.
