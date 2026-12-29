# 0019. Unacknowledged sessions: creation time and opt-in 30-day expiry

- Status: proposed
- Date: 2026-12-29

## Context

A session started from a bundle keeps a pending pre key until the peer answers: every message
is a pre key message naming the one time, signed and Kyber pre keys it used. libsignal records
when the session was created (`PendingPreKey.timestamp`, seconds) and refuses to encrypt on a
session left unanswered for more than 30 days (`MAX_UNACKNOWLEDGED_SESSION_AGE`): its pre key
messages likely name signed pre keys the peer has since rotated out, so they would never
decrypt. ADR 0007 left this out because it needs a clock.

This crate dropped the timestamp, so libsignal reading one of its records saw a session created
at the epoch and refused to send on it.

`process_prekey_bundle`, `process_pq_prekey_bundle` and the `message_encrypt*` functions are
public with fixed parameter lists; adding a clock parameter to them breaks every caller.

## Decision

- The pending pre key keeps the id's presence (`optional`, as libsignal) and the creation time.
  A record without the field (libsignal v0.20, this crate's 0.1.0) still reads as "no one time
  pre key". The upgrade is safe, the downgrade is not: 0.1.0 and libsignal v0.20 read a kept
  id 0 as "none" again.
- New functions take the clock as a `SystemTime` parameter, as libsignal's do:
  `process_prekey_bundle_at`, `process_pq_prekey_bundle_at` (the creation time) and
  `message_encrypt_at` (all of `message_encrypt_with_local_address`'s parameters plus `now`).
  `message_encrypt_at` fails with `SessionNotFound`, leaving the record untouched, when the
  session is unacknowledged and `now` is more than 30 days after its creation; at exactly 30
  days it still encrypts, as libsignal.
- The existing initiators stamp the system clock (`SystemTime::now()`), as libsignal's callers
  do, so records keep their meaning for libsignal. The existing encrypt functions never expire a
  session: their behaviour is unchanged.
- A session recorded without a creation time counts as created at the epoch, so
  `message_encrypt_at` expires it if still unacknowledged, as libsignal does with the same
  record. The caller recovers by starting a new session from a fresh bundle, as for any
  expired session.
- Not chosen: a clock in `CryptoStore` (a provided method would not break stores, but time is
  not storage and a forgotten override would silently disable the expiry), and an options
  struct (another public type to keep extensible). A clock parameter is what libsignal callers
  already pass.

## Consequences

- No public signature changes and no new trait method: a 0.1.x release. Callers opt into the
  expiry by moving to the `_at` functions, which also makes the creation time deterministic
  in tests.
- Records shared with libsignal keep the creation time and a one time pre key id 0; libsignal
  no longer treats a session this crate started as expired.
- The crate reads the system clock in exactly two places, `process_prekey_bundle` and
  `process_pq_prekey_bundle` (`std::time`); targets without a clock (wasm32-unknown-unknown)
  cannot run them and use the `_at` initiators instead. Nothing else reads it.
- Sealed sender sends (`sealed_sender_encrypt*`) go through `message_encrypt_with_local_address`
  and never expire a session. A caller who wants the expiry encrypts with `message_encrypt_at`
  and seals the result through the usmc path (`sealed_sender_encrypt_from_usmc`).
