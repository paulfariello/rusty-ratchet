# 0011. SPQR is written natively, required on every v4 session and checked byte for byte

- Status: proposed
- Date: 2026-12-16

## Context

SPQR belongs in this crate, and ADR 0006 left it out: since v0.92 libsignal
creates every session with the Sparse Post-Quantum Ratchet (the "triple ratchet") and refuses peers
without it, so current Signal clients cannot talk to a v4 session lacking it. libsignal v0.109.3
(the ADR 0003 oracle) pins Signal's `spqr` crate at tag v1.7.0. Both are AGPL and not on crates.io,
so neither can be a runtime dependency.

## Decision

- `src/spqr/` implements SPQR v1 (the ML-KEM Braid over incremental ML-KEM-768, its GF(2^16)
  erasure code, authenticator and symmetric chain, version negotiation) from Signal's published
  specifications, on `libcrux-ml-kem` (features `mlkem768` and `incremental`, the code libsignal
  uses). Wire messages and the serialized state are byte compatible with `spqr` v1.7.0.
- Only v4 (PQXDH) sessions use it. PQXDH's 32 extra HKDF bytes are the SPQR authentication key;
  the initiator is direction A to B. The state lives in `SessionStructure.pq_ratchet_state`
  (field 15), every message carries the SPQR message in `pq_ratchet` (field 5, covered by the MAC)
  and the message keys are HKDF(salt = SPQR key, ikm = message key seed), as in libsignal. v3
  sessions, their records and their messages are unchanged.
- In v4 sessions a skipped message keeps its 32 byte seed (`MessageKey.seed`, field 5) instead of
  its keys, because its keys also need the SPQR key that only the message brings; libsignal stores
  them the same way.
- SPQR runs before the MAC check, as in libsignal, but read only: the new SPQR state is stored
  only once the message authenticated and decrypted. A duplicate or too-far-ahead message is still
  refused by the Double Ratchet first.
- **SPQR is required** (`min_version` V1), as libsignal requires it. A peer without SPQR cannot
  negotiate it away: its messages are refused and ours fail its MAC. Negotiation down to V0 is
  implemented (libsignal's state format has it) and tested at the SPQR level, but no session uses
  it. v4 sessions created before this change have an empty state and keep running without SPQR.
- Chain parameters are libsignal's defaults (25 000 jump, 2 000 out of order keys) for every
  session. libsignal lifts the jump limit for sessions with the account's own other devices; we
  keep it, as the Double Ratchet here keeps its own 25 000 limit too and an unbounded jump is an
  unauthenticated CPU cost. A stored state with a larger limit is refused, so a self-session record
  written by libsignal cannot be carried over.
- Stored states are validated more strictly than libsignal does (decoder lengths per state, key
  lengths, epoch count, held points); the encapsulation state's error terms must be in range, in
  either byte order, as libsignal also requires (cryspen/libcrux#1275).
- `message_encrypt_with_policy` keeps its signature and draws SPQR's randomness (ML-KEM keys and
  encapsulations while sending) from the thread RNG; `message_encrypt_with_rng` takes a caller
  CSPRNG. v3 sessions never draw any.
- Tests: `src/spqr/tests.rs` feeds identical states, messages and random bytes to our
  implementation and to `spqr` v1.7.0 (a new dev-dependency, the tag libsignal pins, already in the
  lockfile through it) and requires identical states, messages and keys through lossy, reordered
  conversations, negotiation, hostile messages and corrupt states. `src/interop/pq.rs` runs every
  session scenario against libsignal v0.109.3 with full SPQR in all four pairings, plus several
  epochs through loss and reordering, session records moving between the implementations with
  skipped seeds and SPQR state in them, and a peer without SPQR (libsignal with its SPQR state
  stripped, the ADR 0006 harness).

## Consequences

- Callers can open and accept sessions with current Signal clients, as far as the oracle
  shows; no test runs against the real service.
- The ADR 0006 consequence "production Signal clients will refuse our sessions" no longer holds.
- Still not done: the self-session chain parameters above.

## Addendum: the `addresses` field

- `message_encrypt_with_local_address` and `message_decrypt_with_local_address` take this
  device's address as an `Option`; the existing calls pass `None`, so their signatures and
  behaviour are unchanged.
- With it, a v4 *pre key* message carries `addresses` (`SignalMessage` field 6, covered by the
  MAC): sender then recipient, each as its fixed width service id (kind byte and UUID) and one
  device byte, 36 bytes, as libsignal v0.109.3 writes it. libsignal binds them only while the
  session is unacknowledged, so later messages carry none, and neither do we. Nothing is bound
  when either name is not a service id string (a hyphenated UUID, `PNI:` prefixed for a PNI),
  when the device id does not fit a byte, or on v3 sessions.
- On decrypt, once the MAC verified, a v4 message carrying `addresses` must name the remote
  address and ours, or the session attempt fails like a bad MAC (the caller sees
  `NoMatchingSession` when no other session decrypts it). A message without them is accepted,
  as libsignal does; so is any message when the caller passes no local address.
- `src/interop/addresses.rs` checks the bytes against libsignal's own service id encoding, that
  libsignal refuses our messages bound to another sender device or recipient, and that we refuse
  its messages bound to another recipient device, account or kind.
- Rejected: `spqr` or libsignal as a runtime dependency (AGPL, not on crates.io); allowing V0
  negotiation (no current client lacks SPQR, and it would let an active attacker strip the
  post-quantum ratchet).

## Addendum: three archived sessions

- A session record keeps at most 3 archived sessions, as libsignal v0.109.3 does
  (`MAX_ARCHIVED_SESSIONS`), instead of libsignal v0.20's 40. Every archived session is tried for
  each incoming message before its MAC can be checked, up to 25 000 chain steps each (and as many
  SPQR steps on v4 sessions), so the cap bounds the unauthenticated work a forged message costs at
  4 sessions instead of 41. Since ADR 0020 an archived session takes at most 2 000 Double Ratchet
  and 2 001 SPQR steps; only the current one keeps 25 000.
- A record holding more (from libsignal v0.20 or an earlier version of this crate) keeps its
  3 newest archived sessions as soon as it is loaded. libsignal v0.109.3 keeps them all until it
  next archives a session; trimming at load bounds the cost from the first message on. A late
  message on one of the dropped sessions no longer decrypts, as with any lost message (current
  clients send a retry request).
- `src/interop/pq.rs` checks in all four pairings with libsignal v0.109.3 that after five sessions
  with the same peer the record holds 3 archived sessions, a late message on the oldest one is
  refused and one on the third newest decrypts. `src/interop/hostile.rs` checks that a forged
  message against a record holding 40 is tried against 4 sessions only, and which 3 are kept.
- v3-only callers talking to libsignal v0.20 get the same cap: a peer restarting its session more
  than three times while messages are in flight loses the late ones on the oldest sessions.
- A replayed v3 PreKey message without a one-time pre key is recognised by its base key only while
  its session is still in the record: replayed more than 3 sessions later, it is taken as a new
  session. libsignal v0.109.3 has the same exposure; on v4 the Kyber path refuses it: a one-time
  Kyber pre key is gone, and the store refuses a last resort one for a base key it already served
  (`mark_kyber_pre_key_used`).
- Each archived session tried also walks its chains less far than the current one (ADR 0020).
