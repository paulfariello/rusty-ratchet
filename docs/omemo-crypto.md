# Signal v3 sessions

## Problem

The Signal session protocol (X3DH, Double Ratchet, XEdDSA and the v3 wire messages, which
OMEMO 0.3 uses) is only available from `libsignal-protocol`, a git dependency
(`signalapp/libsignal`, tag `v0.20.0`) licensed AGPL-3.0-only. A crate that depends on it cannot
be published on crates.io, and its license does not fit an MPL-2.0 crate. This crate therefore
implements the protocol itself, written from the public specifications, never by copying
libsignal source.

## Scope

The subset of `libsignal_protocol` that a v3 session needs:

| Flow | Types and functions |
| --- | --- |
| Device provisioning | `IdentityKeyPair::generate/serialize/try_from`, `KeyPair::generate`, `PrivateKey::calculate_signature` (XEdDSA), `PreKeyRecord`, `SignedPreKeyRecord`, `PreKeyId`, `SignedPreKeyId` |
| Bundle publication | `SignedPreKeyRecord::public_key/signature`, `PublicKey::serialize`, `IdentityKeyPair::public_key` |
| Bundle consumption (outgoing session) | `PublicKey::deserialize`, `IdentityKey::decode`, `PreKeyBundle::new`, `process_prekey_bundle` (X3DH initiator, verifies the signed prekey signature) |
| Encrypt | `message_encrypt`, `CiphertextMessage::{SignalMessage, PreKeySignalMessage}`, `ProtocolAddress` |
| Decrypt | `SignalMessage::try_from`, `PreKeySignalMessage::try_from`, `message_decrypt` (X3DH responder, prekey consumption, double ratchet) |
| Fingerprints | `PublicKey::serialize` |
| Persistence | identity, session, pre key and signed pre key stores, `SessionRecord::serialize/deserialize`, `PreKeyRecord::serialize/deserialize`, `SignedPreKeyRecord::serialize/deserialize`, `IdentityKey::decode/serialize` |

Out of scope for v3 sessions: sender keys / group cipher, sealed sender, the fingerprints module,
Kyber/PQ and `SessionRecord` inspection helpers.

## Wire and storage formats to preserve

Interop with libsignal and with OMEMO 0.3 peers requires:

- Keys: 32 byte Curve25519; serialized as 33 bytes with a leading `0x05`.
  Identity public key in the bundle is the 33 byte form (Curve25519 Montgomery
  point, not Ed25519).
- Signature over the 33 byte serialized signed prekey: XEdDSA (Curve25519 key
  used with Ed25519-style signature), 64 bytes. The signer stores the sign
  bit of its Edwards public key in the top bit of the last signature byte;
  verification converts the Montgomery point to the Edwards point with that
  sign bit and clears the bit before reading `s`.
- Message version byte `0x33` (current 3, minimum 3) as first byte of
  Signal's `SignalMessage` and `PreKeySignalMessage` (`RatchetMessage` and
  `PreKeyMessage` here).
- `SignalMessage` = `0x33 || protobuf{ratchet_key=1, counter=2,
  previous_counter=3, ciphertext=4} || mac[0..8]`, where
  `mac = HMAC-SHA256(mac_key, sender_identity(33) || receiver_identity(33) ||
  version||protobuf)`.
- `PreKeySignalMessage` = `0x33 || protobuf{pre_key_id=1, base_key=2,
  identity_key=3, message=4, registration_id=5, signed_pre_key_id=6}`.
- Ciphertext: AES-256-CBC with PKCS#7. Key, mac key and IV (32+32+16) come from
  `HKDF-SHA256(salt=none, ikm=HMAC-SHA256(chain_key, 0x01), info="WhisperMessageKeys")`.
  Chain advance: `HMAC-SHA256(chain_key, 0x02)`.
- Root ratchet: `HKDF-SHA256(salt=root_key, ikm=DH, info="WhisperRatchet")` ->
  64 bytes, new root key then chain key.
- X3DH (initiator): `0xFF*32 || DH(IKa,SPKb) || DH(EKa,IKb) || DH(EKa,SPKb) ||
  DH(EKa,OPKb)`, `HKDF-SHA256(salt=none, info="WhisperText")` -> root key,
  chain key. Initiator then performs a first sending ratchet step against the
  responder's signed prekey.
- Limits: 2000 skipped message keys per chain, 5 receiver chains, 3 archived
  sessions (libsignal v0.20 kept 40, current libsignal keeps 3), 25000 maximum
  forward jump.
- Persisted records are libsignal v0.20 protobufs from `storage.proto`:
  `RecordStructure` (sessions), `PreKeyRecordStructure`,
  `SignedPreKeyRecordStructure`, `IdentityKeyPairStructure`; identity keys are
  the raw 33 byte encoding. Records written by libsignal must keep working, so
  the crate serializes to exactly those protobufs. A frozen fixture
  (`src/fixtures/libsignal_v0_20.txt`) pins this.

## Design

The implementation stays wire compatible with Signal's without depending on libsignal, which
appears only as a dev-dependency interop oracle.

It keeps the libsignal names for the subset above, but drops libsignal's shapes where nothing
needs them: one synchronous store trait instead of four async ones, and plain record structs.

```
src/
  curve.rs      PublicKey, PrivateKey, KeyPair, DH, XEdDSA sign/verify
  identity.rs   IdentityKey, IdentityKeyPair
  address.rs    ProtocolAddress, DeviceId
  proto.rs      prost structs (hand written, no protoc) for storage + wire
  message.rs    RatchetMessage, PreKeyMessage (serialize, parse, mac)
  ratchet.rs    HKDF/HMAC chain and root key derivation, X3DH
  state.rs      SessionRecord, SessionState, key records
  session.rs    process_prekey_bundle
  cipher.rs     message_encrypt, message_decrypt
  store.rs      CryptoStore (identity, session, pre key and signed pre key persistence)
```

Crates, all current releases: `curve25519-dalek 5` (Montgomery arithmetic needed
for XEdDSA and X25519), `sha2 0.11`, `hmac 0.13`,
`hkdf 0.13`, `aes 0.9` + `cbc 0.2`, `prost 0.14`, `subtle 2.6`,
`zeroize 1.9`, `rand 0.10`. libsignal (dev-only oracle) still pulls the old
generations (`dalek 3`, `rand 0.7`, ...); they exist only in the dev graph, and
tests reach its RNG through `rand07 = { package = "rand" }`.

## Test strategy

1. Characterization: libsignal's own wire layout, key serialization and ratchet semantics are
   pinned first, then checked against this implementation (`src/interop/wire.rs`).
2. Interop with libsignal as dev-dependency oracle, both directions: initiator
   and responder roles, prekey and plain messages, multi-round ratchet,
   out-of-order inside a chain, late message after a ratchet step, replay,
   tamper, bundle signature forgery, record serialization crossing
   implementations (a session written by one is continued by the other).
3. Golden fixture: libsignal-written session record continues in the new code.
4. Property-style randomized conversations (random direction and delivery
   order) against the oracle.
5. Known-answer vectors for HKDF/HMAC/XEdDSA taken from the published specs.

## Security risks of hand-rolled crypto

- Constant-time: MAC comparison via `subtle`; scalar and DH from dalek only.
- Zeroization is partial. Derived root, chain and message keys, DH outputs and
  XEdDSA scalars are held in `Zeroizing` buffers and wiped on drop. Persisted
  session keys (root, chain and skipped message keys, ratchet private keys,
  and the SPQR state with its chain keys, skipped keys and ML-KEM
  decapsulation state) live in prost structs that wipe them on drop, archived
  sessions included (ADR 0027). Serialization outputs, stack copies, hash and
  AES states and some curve25519-dalek temporaries are not wiped.
- Skipped message keys: bounded (2000/chain, 25000 jump) to avoid DoS; a key
  is removed on use (replay rejected); failed MAC must not advance or mutate
  persisted state. Before the MAC verifies, a forward jump costs one HMAC per
  skipped counter and derives only the target counter's message keys; the
  skipped keys (at most the last 2000) are derived only after it verifies.
- Session state mutation atomicity: verify read only, commit only after MAC
  and padding verify; the remote identity is saved only after that too.
- XEdDSA: the nonce must be derived from the private key and a 64 byte random
  per XEdDSA spec; verification must reject small-order and non-canonical
  points. This is the most delicate piece.
- No unsafe, no custom primitives; only composition of audited crates.
- No independent audit is available. libsignal and its Java/C ancestors have
  had formal review; ours would not.

## Alternatives

| Option | Publishable | Effort | Risk |
| --- | --- | --- | --- |
| Depend on libsignal from git, ship via git only | no (crates.io) | none | AGPL conflict remains |
| Vendored fork published as e.g. `libsignal-protocol-syft` | yes | low | third-party maintenance, same AGPL conflict, stale (rand 0.7, old dalek) |
| Own implementation (this document) | yes | high | unaudited crypto, but oracle-tested |

## Verification

About 1.8k lines of production code in 11 modules plus the `interop` test module (1.3k lines of
tests). `libsignal-protocol` is a dev-dependency only: it is the oracle for `src/interop/`.

- 32 interop tests (8 scenarios: handshake, prekey bursts, out-of-order prekey
  messages, 60 round shuffled conversations with delayed messages, late
  message across a ratchet step, replay, tamper, forged and bit-flipped bundle
  signature), each run for the four initiator/responder pairings of
  this crate and libsignal.
- 10 wire-layout tests (key and identity pair encodings,
  message version byte, MAC length, ratchet stepping, stored registration ids,
  consumed one time pre key) and 3 skipped-key limit tests.
- 12 migration scenarios: a conversation started with one implementation is
  snapshotted (identity, prekeys, session records) and continued by the other,
  for both roles and before the first message.
- Hostile-input tests in `src/interop/hostile.rs`: forged ratchet key
  and forged counter leave state untouched; a rejected 25000 forward jump
  derives one set of message keys and an accepted 4000 jump derives only the
  2000 retained ones (counted by a test-only work counter, not timing); a
  PreKeyMessage with a bad MAC leaves no identity, session or pre key trace;
  replay against an archived session; the chain steps a forged message costs
  on archived sessions, and how many of them an oversized record keeps;
  undecodable current and archived session records; untrusted identity in
  a PreKeyMessage, a bundle and on encrypt.
- Session, prekey, signed prekey and identity records written by libsignal
  v0.20 re-serialize byte for byte, and a frozen libsignal session decrypts.
- XEdDSA signatures verify in both directions over 50 random keys and
  messages; X25519 agreement and public key derivation match.
- A deliberate mutation of one HKDF info string is caught by the interop
  suite (24 failures), so the oracle tests are sensitive.

## Differences from libsignal

- The store is one synchronous `CryptoStore` trait taking one `&mut` store
  instead of four async traits plus a `Direction` that nothing read. Its
  provided `save_identity_if_trusted` and
  `get_identity_key_pair_and_registration_id` can be overridden by a store
  that wants to read its row once per message or session start.
- Records and bundles are plain structs with public fields, and the bundle
  carries no registration id: a session started from a bundle stores a remote
  registration id of 0, as libsignal does when given 0, and
  `interop/wire.rs` pins that.
- DH outputs that are all zero are rejected (libsignal accepts them).
- Public keys of small order, off the curve (on the twist) or not canonically
  encoded (bit 255 set, or u >= 2^255 - 19) are rejected at parse time, and
  signatures require a canonical `s`; libsignal does none of this (ADR 0018).
- A one time pre key id of 0 round-trips in a persisted pending session, as
  in current libsignal (ADR 0019).
- A forward jump is authenticated before its skipped message keys are
  derived, and only the 2000 that are kept get derived; libsignal derives and
  stores every skipped key first. Stored order (newest first) and eviction
  (oldest dropped) are unchanged. Like libsignal, every archived session (up
  to 3, as in current libsignal) is still tried for each message, but an
  archived session walks no further than the 2000 skipped keys it keeps
  (ADR 0020; libsignal walks it as far as the current one). A forged message
  costs up to 25000 HMACs on the current session and 2000 on each archived one,
  two X25519 agreements per session on a new ratchet key, and on v4 sessions
  SPQR chain steps too, an HKDF extract and expand each: up to 25000 on the
  current session and 2001 on each archived one, plus the SPQR braid's
  processing of the message (erasure decoding and at most one ML-KEM-768
  operation) on each session tried.
- A record holding more than 3 archived sessions (written by libsignal v0.20
  or an earlier version of this crate) keeps its 3 newest ones when it is
  loaded; current libsignal keeps them all until it next archives a session.
- For a PreKeyMessage, the identity saved is the remote identity of the
  session that decrypted it (the one the MAC covers), and only once it
  decrypted; libsignal saves the identity field of the message before
  decrypting. For a new session both are the same key.
- The base key of every PreKeyMessage, v3 included, must be canonical (reduced
  and in the prime order subgroup), checked before the duplicate check;
  libsignal checks it only for PQXDH messages. Without it a v3 PreKeyMessage
  replayed with its base key plus a torsion point derives the same keys,
  passes the MAC and starts a duplicate session (ADR 0018).
- An undecodable session record is replaced by a session from an incoming
  PreKeyMessage or a new bundle instead of failing them forever, and
  undecodable archived sessions are skipped; both are logged at warn.

## Not done

- No independent review or audit of the crypto code, no coverage-guided
  fuzzing campaign (a stable no-panic target per public parser runs with the
  tests, ADR 0025), no constant-time verification beyond using `subtle` for MAC and key comparisons.
  Variable-time Edwards verification is on public data only.
- `previous_counter` is written but not used to pre-skip keys; late messages
  from an old chain rely on the five retained receiver chains, like libsignal.
- Interop was tested against libsignal only, not against OMEMO 0.3 clients on a
  live server. libsignal is wire compatible with them, so this is expected to
  hold, but a manual check against at least one of them is still advisable.
- A focused review of `curve.rs`, `cipher.rs` and `ratchet.rs` is the first
  thing an external reviewer should look at.
