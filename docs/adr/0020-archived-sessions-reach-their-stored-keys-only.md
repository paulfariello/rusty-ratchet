# 0020. Archived sessions move no further ahead than the skipped keys they keep

- Status: proposed
- Date: 2026-12-29

## Context

Each incoming message is tried against the current session, then every archived session (at most
3, ADR 0011 addendum), until one verifies its MAC. Neither ratchet counter is authenticated, and
the MAC key cannot be derived without walking both chains to the message's counters: up to
25 000 HMACs on the Double Ratchet chain, plus two X25519 agreements when the ratchet key is new
to the session, and on v4 sessions up to 25 000 SPQR chain steps (an HKDF extract and expand
each). libsignal v0.109.3 gives every session it tries that same reach (`MAX_FORWARD_JUMPS`, SPQR
`max_jump`), so a forged message can cost 4 × (25 000 HMACs + 25 000 HKDF steps).

Skipping an archived session only when the message's ratchet key is new to it would not bound
that: ratchet keys travel in clear, so the server and the contact itself can name a chain an
archived session knows and still ask it for 25 000 steps.

## Decision

- An archived session may move a receiving chain only as far as the keys it keeps for the
  messages skipped: at most 2 000 counters ahead on the Double Ratchet chain (`MAX_MESSAGE_KEYS`),
  whether the chain is known or starts with the message, and at most `max_ooo_keys` (2 000) skipped
  SPQR keys, a jump of 2 001, on v4 sessions. Beyond that the session is skipped before any chain
  step, and before the ratchet step's agreements on a new chain, like a bad MAC: the next one is
  tried, and the caller sees `NoMatchingSession` when none decrypts.
- The current session keeps libsignal's reach (25 000 on both ratchets).
- A forged message now costs at most 25 000 HMACs and 25 000 SPQR steps on the current session,
  and 2 000 HMACs and 2 001 SPQR steps on each archived one: about 62 000 derivations instead of
  200 000 for a v4 record with 3 archived sessions, plus on each session tried up to two X25519
  agreements and the SPQR braid's processing (erasure decoding and at most one ML-KEM-768
  operation). `src/interop/hostile.rs` and `pq_hostile.rs`
  count them with a test-only counter.

## Consequences

- A genuine late message on an archived session still decrypts when it is at most 2 000 counters
  ahead of the chain (and 2 001 SPQR counters ahead of its epoch on v4): a stored key, a known
  chain or the first messages of a new chain. `src/interop/mod.rs` (libsignal v0.20, v3) and
  `src/interop/pq.rs` (libsignal v0.109.3, v4) check it in all four pairings, at the limit.
- One further ahead is refused where libsignal accepts it. It needs more than 2 000 messages of
  the peer on a session we have replaced to be lost or still in flight; the keys of the oldest of
  them would be evicted anyway, and current clients answer a message they cannot decrypt with a
  retry request. The promoted session is current again and regains the full reach.
- On v4 the SPQR counter runs across Double Ratchet chains within an epoch, so on an archived
  session the messages lost on an earlier chain count against the 2 001 too.
- Records and the wire format are unchanged; so is the public API.
- Rejected: skipping only on a new ratchet key with a large counter (bypassed as above); a
  smaller fixed limit (no principled value, and it would refuse late messages whose keys the
  session would keep); dropping archived sessions altogether (simultaneous session starts and
  in-flight messages rely on them, and libsignal keeps them).
