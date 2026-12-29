# 0008. zkgroup is implemented natively, byte-compatible with libsignal

- Status: proposed
- Date: 2026-12-16

## Context

zkgroup belongs in signal-crypto behind the `zkgroup` feature. libsignal's
zkgroup (with poksho and zkcredential) is AGPL and unpublished, so it can only be an oracle.
Signal clients and servers exchange zkgroup values as libsignal's bincode-over-serde bytes, so
every type must reproduce that layout exactly.

## Decision

- `src/zkgroup/` follows libsignal's layering, written from the protocol rather than from
  libsignal's code: `sho` (ShoSha256,
  ShoHmacSha256), `poksho` (statements, proofs, Schnorr signatures), `zkcredential/`
  (attributes, credentials, issuance, presentation), then the zkgroup values (`uid_encryption`,
  `profile_key_*`, `group_params`, `server_params`). Follow-up credential kinds add modules
  beside them (see `docs/zkgroup.md`).
- No serde or bincode: `wire.rs` writes the same bytes by hand (fixed-width little-endian
  integers, `u64` length prefixes, compressed points, canonical scalars, a leading reserved or
  version byte, trailing bytes rejected). Types expose `serialize`/`deserialize`.
- `curve25519-dalek` moves to 5.1 for its upstream `lizard` feature (UID encoding and Elligator
  inversion); `aes-gcm-siv` 0.12 is an optional dependency of the feature; `subtle` enables
  `const-generics` for constant-time array selection.
- `Aci`, `Pni` and `ServiceId` live at the crate root, outside the feature, with libsignal's
  binary encodings, because sealed sender and callers need them too.
- Signal's production and staging `ServerPublicParams` (public values shipped in Signal-Android
  and Signal-Desktop) are embedded and exposed as `ServerPublicParams::production()` and
  `::staging()`.
- Server-side pieces are included only where they are cheap and make test servers possible:
  credential key generation, issuance, presentation verification. The generic and backup server
  params are not implemented yet; `ServerSecretParams` and the legacy credential proofs came
  later (ADR 0010).
- Method names drop libsignal's `get_` prefixes (`public_params()`, `commitment(aci)`,
  `version(aci)`); wire formats and domain-separation labels are unchanged.
- Only the protocol is shared with libsignal: wire layouts, labels, and the order and names of
  poksho statement equations (they feed the proof transcript). The zkcredential layer has its own
  API and internals (`IssuanceStatement`, `PresentationProver`/`PresentationVerifier` over one
  shared `Layout`, `InDomain` tagged values). A first version tracked libsignal's private helper
  types too closely for an MPL-2.0 crate; a review measured it and it was rewritten. Token-level
  similarity to libsignal v0.109.3 (comments and tests removed) is now about 0.3 to 0.45 per
  zkcredential file, the longest shared runs being protocol constants (statement equations,
  labels).
- Secret material is wiped on drop, never printed by `Debug`, and `Clone` but not `Copy`, so
  no implicit copy escapes the wipe: `GroupMasterKey`, the blob key, `ProfileKey`, encryption and
  credential private keys, the profile key attribute `ProfileKeyStruct`, the nonce `j3` of
  `CommitmentWithSecretNonce` (with the public commitment it gives the profile key away), the
  credential MACs `Credential` and `LegacyCredential` (bearer secrets, so the credentials and
  issuance responses holding them too), the request context, poksho's `ScalarArgs` and nonces,
  and the chaining value of every SHO. The `zkgroup` feature enables `hmac/zeroize` and
  `sha2/zeroize`, so the HMAC and SHA-256 states that absorbed secrets are wiped as well
  (ADR 0023). Master keys, profile keys and private keys compare in constant time.
- That guarantee covers the value's own storage when it is dropped. It does not cover the
  `Scalar` and point copies that arithmetic leaves in temporaries and on the stack (both types
  are `Copy`), entries a `HashMap` leaves behind when it grows, bytes a caller takes out with
  `serialize`, or memory the allocator or the OS copied before the drop.
- The oracle is libsignal `v0.109.3` (`zkgroup`, `zkcredential`, `poksho`, `libsignal-core`) as
  git dev-dependencies, next to the existing v0.20 `libsignal-protocol` oracle. Tests compare
  bytes with published libsignal vectors and with randomised oracle runs.

## Consequences

- The dev-dependency build pulls a recent libsignal (including its own internal `signal-crypto`
  crate, which cargo keeps apart because it comes from a different source). Normal and
  default-feature builds are unaffected.
- A libsignal format change (a new version byte, a new credential kind) needs a matching change
  here; bumping the oracle tag surfaces it.
- A test double of the Signal server needs `ServerSecretParams` to issue auth credentials
  and endorsements; ADR 0010 adds it (`endorsement_root_key_pair()` feeds ADR 0009).
