# 0003. A recent libsignal release as a second test oracle

- Status: proposed
- Date: 2026-12-16

## Context

The existing oracle is libsignal v0.20, which the v3 session code was verified against. Most
primitives needed to talk to current Signal clients (ACI-based safety numbers, PQXDH, SPQR, message
v4, sealed sender v2) either do not exist in v0.20 or have changed since. Upgrading the v0.20 oracle
would lose the cross checks that pin the OMEMO 0.3 behaviour.

## Decision

- Keep `libsignal-protocol` at v0.20 for the existing interop suite.
- Add `libsignal-protocol-recent` (same crate, renamed, git tag `v0.109.3`) as a second
  dev-dependency, used by oracle tests of primitives Signal clients use today. Still never a
  runtime dependency.
- Resolving both forced `curve25519-dalek` 5.0 -> 5.1 and `displaydoc` 0.2.4 -> 0.2.7 in
  `Cargo.lock`; the `Cargo.toml` requirements are unchanged.

## Consequences

- One libsignal tag to bump when a newer wire format must be checked; tests that need the old
  behaviour keep using v0.20.
- Longer first build of the test suite (libcrux, spqr and their dependencies).
- Parallel branches adding primitives should reuse this dependency rather than add another tag;
  the integrator deduplicates if two branches add it.
