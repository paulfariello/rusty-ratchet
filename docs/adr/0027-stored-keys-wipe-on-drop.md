# 0027. Stored keys wipe themselves on drop

- Status: proposed
- Date: 2026-12-29

## Context

Keys derived while a message is processed live in `Zeroizing` buffers, but the records that
keep them between messages did not: the prost structs behind `SessionRecord`, the key records
and the identity key pair held the root key, chain keys, skipped message keys, ratchet private
keys, the SPQR state (chain keys, skipped keys, ML-KEM decapsulation key and encapsulation
state, authenticator keys) and pre key, signed pre key, Kyber and identity private keys as plain
`Vec<u8>`. `SessionRecord` kept its archived sessions as whole encoded states, and each load,
clone, step and store left copies in freed memory. Sender key states already wiped their own
secrets (ADR 0005), but not the decoded distribution message or the buffer that serializing a
record grew. Sealed sender v2 returned its unwrapped message key by value before the caller put
it in `Zeroizing`. libsignal wipes none of this either; nothing here is reachable remotely, it
leaks through core dumps, swap and reused memory.

## Decision

- The prost structs that hold secrets implement `Zeroize` for their secret fields, a `Drop` that
  calls it and `ZeroizeOnDrop`: `SessionStructure`, `Chain`, `ChainKey`, `MessageKey`,
  `RecordStructure` (its archived sessions), `PreKeyRecordStructure`,
  `SignedPreKeyRecordStructure` (also Kyber pre key records), `IdentityKeyPairStructure`, the
  sender key `SenderChainKey`, `SenderMessageKey`, `SenderSigningKey` and
  `SenderKeyDistributionMessageStructure`, and the SPQR `VersionNegotiation`, `Chain`,
  `EpochDirection`, `Authenticator` and `Unchunked`. Public keys, signatures, ids and counters are
  kept. The SPQR polynomial encoder and decoder hold chunks of the header, encapsulation key and
  ciphertexts, which are sent in clear, and are not wiped.
- Why a `Drop` on the prost structs rather than on the public wrappers or `Zeroizing` fields:
  prost only accepts `Vec<u8>` or `Bytes` for a `bytes` field, so `Zeroizing<Vec<u8>>` fields
  are not possible; a `Drop` on `SessionRecord` or `SessionState` alone would miss every
  temporary struct decoded, built for encoding or replaced inside the crate (a record decoded to
  be rebuilt, an archived session tried and dropped, a chain key overwritten). On the prost
  structs, every copy wipes itself, whoever owns it. A `Drop` type cannot be moved out of, so the
  crate takes fields with `std::mem::take` or `Option::take` and builds these structs from
  `Default` instead of struct update syntax.
- A wipe frees the buffer after clearing it, so the struct's own drop after an explicit
  `zeroize` clears nothing twice and nested structs are cleared once.
- `SessionRecord` keeps its archived sessions as `Zeroizing<Vec<u8>>`; a session pushed out of
  the record, trimmed when loaded or removed by `promote_old_session` is wiped. The SPQR functions
  return the new state as `Zeroizing<Vec<u8>>`, so a state computed for a message whose MAC then
  fails is wiped; replacing the root key or the SPQR state wipes the old value first.
- `SessionRecord`, `SenderKeyRecord` and `SessionState` implement `ZeroizeOnDrop`. The wipe of
  sender key states moves from a `Drop` on `SenderKeyState` to the prost structs it owns, same
  fields. `SenderKeyRecord::serialize` allocates its output at the final size, like prost's
  `encode_to_vec`, so growth leaves no copy behind.
- Sealed sender v2's `wrap_message_key` (crate-private) returns `Zeroizing<[u8; 32]>` and builds
  its result in it (the sender copies out the wrapped key, which is sent in clear); the sender
  key distribution message is built from a borrowed chain key.
- Tests: unit tests check that `zeroize` clears every secret field and keeps the rest, static
  assertions check `ZeroizeOnDrop`, and the record serializers are checked to allocate once.
  As in ADR 0023, observing memory after a drop would need unsafe code, so the drop itself is
  guaranteed by construction (`Drop` calls `zeroize`), not observed.
- Wire and record formats are unchanged; every libsignal oracle test, including the byte
  comparisons of records and SPQR states, passes unchanged.

## What is still not wiped

- What the caller holds: the output of `serialize()` on `SessionRecord`, `PreKeyRecord`,
  `SignedPreKeyRecord`, `KyberPreKeyRecord`, `IdentityKeyPair` and `SenderKeyRecord`, of
  `PrivateKey::serialize`, and the bytes passed to `deserialize`. Returning `Zeroizing` there
  would change public signatures (a breaking change) and would not reach the caller's store
  anyway.
- Decoding: prost replaces a `bytes` field that occurs twice in an encoding by clearing and
  refilling it, and if the second value is longer the buffer holding the first is reallocated
  without a wipe. Neither libsignal nor this crate writes a field twice. Repeated message fields
  (chains, message keys) grow by reallocation too, but that moves only their pointers and
  lengths; the key bytes stay in their own buffers, which are wiped.
- Stack and registers: fixed-size keys are copied by value when read from a record into
  `Zeroizing` and when passed to `Zeroizing::new`; the compiler may leave such copies and
  spilled registers on the stack.
- Dependencies: the internal states of HMAC, HKDF, SHA-256 and the AES key schedules (the
  default features do not turn on these crates' `zeroize` features; `zkgroup` and
  `message-backup` turn on some, ADR 0015, 0023), and temporaries of curve25519-dalek and
  libcrux-ml-kem.
- Decrypted plaintext, returned to the caller as a plain `Vec<u8>`.
- The allocator and the OS: memory paged out to swap, written to a core dump or a hibernation
  image before the wipe.

## Cost

A wipe writes each secret byte once more before its buffer is freed. Loading, storing and
dropping a session record wipes it about twice: the loaded copy and the one built for encoding.
Measured once on a release build (a throwaway benchmark, not kept):

| Record: a session and 3 archived copies, each with 6 chains and a 4 KB SPQR state | One wipe | Load, store and drop, wipes included |
|---|---|---|
| no skipped keys (18 KB) | 2.8 µs | 9.2 µs |
| 100 skipped keys per chain (234 KB) | 50 µs | 310 µs |
| 2,000 skipped keys per chain, the cap (4.4 MB) | 1.1 ms | 7.1 ms |

A few microseconds per message for a usual record, less than one X25519 agreement; at the cap,
about 2 ms of a path that decoding and encoding already make cost 5 ms. Not optimised further.

## Semver

No public signature changes. `SessionRecord`, `SenderKeyRecord` and `SessionState` gain
`ZeroizeOnDrop`, an addition. `SessionRecord` and `SessionState` gain a drop that wipes, through
private fields, which no caller can move out of. This fits a 0.1.x release; it does not add to
the release decision of ADR 0022 and 0023.

## Consequences

- Dropping a session record costs a wipe of its keys (see Cost).
- Crate code cannot destructure these prost structs or use struct update syntax on them; the
  compiler refuses it (E0509), so a later change cannot silently skip the wipe that way.
