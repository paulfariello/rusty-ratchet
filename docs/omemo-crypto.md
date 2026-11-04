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
- Limits: 2000 skipped message keys per chain, 5 receiver chains, 40 archived
  sessions, 25000 maximum forward jump.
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
  session keys (root, chain and skipped message keys, ratchet private keys)
  live as plain `Vec<u8>` inside the prost `SessionStructure` and are copied
  when records are decoded, serialized and archived; serialization outputs and
  some curve25519-dalek temporaries are not wiped either.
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
