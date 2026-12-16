# 0009. Group send endorsements: wire-compatible values, our own API

- Status: proposed
- Date: 2026-12-16

## Context

Multi-recipient (sealed sender v2) sends to a group carry a `Group-Send-Token` header: a
`GroupSendFullToken` built from the `GroupSendEndorsementsResponse` the group server returns
with the group state. ADR 0008 makes zkgroup native and byte-compatible with libsignal, and
leaves the API to us. libsignal's endorsement API panics on several misuses (empty batch,
mismatched key expiration), keeps compressed and decompressed copies of every endorsement, and
leaves the "per-member endorsements, combined token for a recipient set" bookkeeping to its
bridge layer.

## Decision

- `zkcredential::endorsements` implements the 3HashSDHI endorsement scheme with libsignal's
  labels, poksho statement, proof weights, member sort order and token hash. Root key pairs
  serialize as the scalar alone, as in libsignal.
- One `Endorsement`/`GroupSendEndorsement` type (decompressed point); serialization compresses.
  `EndorsementResponse` keeps the received points compressed until `receive`, like libsignal.
- Misuse is an error, not a panic: issuing or receiving an empty batch, and verifying a token
  with a key derived for another expiration (`Error::Usage`), mirror libsignal's asserts.
- `Timestamp` (seconds, `u64` little-endian on the wire) lives in `zkgroup::timestamp` with
  libsignal's `default_expiration` and the client-side expiration bounds (day-aligned, at least
  two hours and at most seven days away). Other credential kinds with expirations reuse it.
- `GroupSendEndorsementsResponse::receive` returns `GroupSendEndorsements`, keyed by service ID,
  whose `combined_for(recipients)`/`full_token_for(recipients, group)` build the token for any
  subset of members. Unknown or duplicated recipients are `Error::Usage`, so a caller bug never
  produces a token the server would reject. `GroupSendEndorsements::new` rebuilds it from
  stored per-member endorsements.
- Server-side pieces are included (`EndorsementRootKeyPair`, `GroupSendDerivedKeyPair`,
  `issue`, `GroupSendFullToken::verify`) so a fake Signal server can issue and check
  endorsements before `ServerSecretParams` exists; `EndorsementRootKeyPair` has libsignal's
  `EndorsementServerRootKeyPair` layout.

## Consequences

- Responses, endorsements and tokens interoperate byte for byte with libsignal; the oracle tests
  in `src/zkgroup/oracle.rs` compare issuance, reception, tokens, expiration checks and
  cross-verification against libsignal v0.109.3.
- A future `ServerSecretParams` embeds an `EndorsementRootKeyPair` rather than redefining it.
- The `Group-Send-Token` header value is base64 of `GroupSendFullToken::serialize()`; encoding it
  stays with the caller, since this crate has no base64 dependency.
