# 0018. Public keys must be canonically encoded, and every base key canonical

- Status: proposed
- Date: 2026-12-29

## Context

X25519 ignores bit 255 of a public key, reduces u modulo p = 2^255 - 19, and with a clamped
scalar annihilates any 8-torsion component. A key therefore has several encodings that give the
same DH outputs. libsignal accepts all of them everywhere and requires a canonical key (reduced
and torsion-free) only for the base key of a PQXDH PreKeyMessage, after its duplicate check.

The outer fields of a PreKeyMessage, its base key included, are not covered by the MAC, and a
responder recognises a replay by comparing base key bytes with its sessions. A v3 PreKeyMessage
replayed with its base key plus a torsion point, or with bit 255 set, derives the same keys,
passes the MAC, misses the existing session and is decrypted again into a new session that
archives the real one. With a one-time pre key the replay fails once the key is consumed; without
one it works every time. libsignal v0.20 behaves the same. A bundle whose identity key has bit 255
set is also accepted, which changes the safety number and makes the session unestablishable.

Every honest key is canonical: X25519 and XEdDSA implementations, libsignal's included, output
reduced multiples of the base point.

## Decision

- `PublicKey::deserialize` and `PublicKey::from_djb_bytes` refuse an encoding with bit 255 set or
  u >= p (`Error::InvalidKey("non canonical public key")`), in addition to the small-order and
  off-curve points they already refused. This covers every key on the wire and in records:
  identities, signed and one-time pre keys, base and ratchet keys, sealed sender ephemeral,
  sender and server keys, sender key signing keys. `PublicKey`'s equality is then the points'.
- Torsion is not checked at parse time (it costs a scalar multiplication per key); the base key
  of every PreKeyMessage, v3 and v4, must pass `is_canonical()` before the duplicate check.
- `SessionRecord::has_session_state` decodes the given and the stored base keys and compares the
  keys; an undecodable one matches nothing.
- Oracle tests show that libsignal (v0.20 and v0.109.3) generates only keys this crate accepts and
  calls every refused encoding non-canonical, and that v0.109.3 refuses the same v4 base keys.
  A probe in `interop/hostile.rs` shows that v0.20 decrypts the re-encoded v3 replays and this
  crate refuses them.

## Consequences

- Stricter than libsignal: a peer or server sending a non-canonical key gets an error where
  libsignal would accept it. No honest client produces one.
- A stored record holding such a key, possible only if it was accepted before this change, fails
  where the key is read; such a session could not have worked with its peer, or was a replay.
- The public API is unchanged; the behaviour change is a patch release.
