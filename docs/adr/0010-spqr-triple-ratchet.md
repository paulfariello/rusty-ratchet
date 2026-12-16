# 0010. SPQR is written natively, required on every v4 session and checked byte for byte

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
- `message_encrypt_with_policy` takes a CSPRNG (SPQR samples ML-KEM keys and encapsulations while
  sending). `message_encrypt` keeps its signature and uses the thread RNG, which v3 never draws on.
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
- `message_encrypt_with_policy` callers must pass a CSPRNG (only this crate's tests did).
- Still not done: binding and checking the `addresses` field (needs the local address in the
  encrypt and decrypt calls); the self-session chain parameters above.
- Rejected: `spqr` or libsignal as a runtime dependency (AGPL, not on crates.io); allowing V0
  negotiation (no current client lacks SPQR, and it would let an active attacker strip the
  post-quantum ratchet).
