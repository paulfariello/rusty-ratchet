# 0005. Sender keys behind their own store trait, with libsignal's record semantics

- Status: proposed
- Date: 2026-12-16

## Context

Signal clients need group messaging (sender keys: `SenderKeyDistributionMessage`,
`SenderKeyMessage`, records, group encrypt and decrypt). They belong in this crate behind the
`sender-keys` feature, which v3-only callers do not enable. The store model requires a synchronous
store called inside a caller-owned transaction. Two oracles are available: libsignal v0.20 and
v0.109.3 (ADR 0003). Their sender key code is the same: wire schemas, version checks, KDF labels,
limits and record rules did not change.

## Decision

- A separate `SenderKeyStore` trait (`store_sender_key`, `load_sender_key`, and a provided
  `load_sender_key_or_default`), compiled only with the feature. `CryptoStore` is unchanged, so
  existing stores implement nothing new. Same contract as `CryptoStore`: synchronous, runs inside
  the caller's transaction, never commits.
- `DistributionId` is a newtype over the 16 UUID bytes instead of a `uuid` dependency.
- Wire and storage formats and behaviour follow libsignal: version byte `0x33`, 64 byte XEdDSA
  signature over the version byte and protobuf, 31-bit random chain ids, `WhisperGroup` HKDF,
  at most 5 chains per record (newest first), 2000 kept skipped keys, 25000 maximum forward jump.
  A distribution for a chain already known with the same signing key keeps its progress, so a
  replayed distribution cannot reopen consumed iterations. A chain id reused with another signing
  key replaces the old chain.
- `group_decrypt` takes a parsed `SenderKeyMessage`, like `message_decrypt` takes a parsed
  message.
- Deliberate differences from libsignal:
  - Only the skipped keys that survive eviction are derived on a forward jump (same stored result).
  - A distribution whose signing key has small order or is not canonically encoded is rejected.
  - Creating a distribution with an empty stored record makes a new chain instead of failing.
  - An undecodable stored record is replaced when a distribution is processed, like
    `load_session_or_default`; decrypt still fails on it.
  - Errors reuse existing variants: an old iteration is `DuplicateMessage`, a too far one
    `TooFarAhead`. A missing record or chain was `SessionNotFound`; ADR 0012 made it
    `NoSenderKeyState`.
  - Chain seeds, signing private keys and skipped key seeds are wiped when a state is dropped
    (since ADR 0027 by the prost structs that hold them, with the decoded distribution message).

## Consequences

- A caller's store implements `SenderKeyStore` next to `CryptoStore` on the same
  transaction.
- Every interop scenario in `src/interop/sender_keys/` runs against both oracles; randomised
  deliveries must leave byte-identical records in all three implementations. The recent oracle
  needs `rand` 0.9 as a dev-dependency for its RNG.
- `pre-commit` now checks, lints and tests with `--all-features` too, so feature-gated code cannot
  rot unnoticed.
