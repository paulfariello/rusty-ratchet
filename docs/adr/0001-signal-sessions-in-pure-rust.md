# 0001. The crate implements Signal sessions in pure Rust, with libsignal as a test oracle only

- Status: accepted
- Date: 2026-12-16

## Context

Signal session cryptography (identity keys, X3DH, the Double Ratchet and the v3 wire messages,
which OMEMO 0.3 also uses) is needed in a crate that can be published on crates.io. libsignal,
Signal's implementation, is AGPL and only available from git, so it cannot be a dependency.

## Decision

- The crate implements the protocol itself, written from the public specifications, and keeps
  libsignal's names and wire and record formats so records and messages cross implementations.
- The crate is its own Cargo workspace (empty `[workspace]`), edition 2021, MPL-2.0.
- The libsignal v0.20 oracle is a dev-dependency (with `rand` 0.7 as `rand07` for its RNG), and
  `Cargo.lock` pins the versions the oracle tests were written against.
- Heavier parts of the protocol go behind cargo features: `zkgroup`, `sealed-sender` and
  `sender-keys` are declared empty until implemented.

## Consequences

- Every primitive must pass a libsignal oracle test; the v0.20 oracle pins the v3 behaviour.
- Callers that leave the features off do not compile those parts.
