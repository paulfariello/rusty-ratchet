# rusty-ratchet

Signal protocol cryptography in pure Rust, without a dependency on libsignal, so that it can be
published on crates.io. Formerly named `signal-crypto`.

> **Warning: probably not for production use.** rusty-ratchet builds on well-known cryptographic
> primitives and is checked against libsignal as a test oracle, but the crate as a whole has not
> been reviewed by a cryptographer. It exists only because publishing a crate that depends on
> Signal's official implementation (libsignal) is impractical.

Implemented today:

- Curve25519 identity keys and XEdDSA signatures
- X3DH session establishment from a pre-key bundle
- PQXDH session establishment with signed Kyber-1024 pre keys (one time and last resort), and the
  `kem` module (round 3 Kyber-1024 as Signal uses it, and ML-KEM-1024)
- Double Ratchet with bounded skipped message keys, and SPQR (the post-quantum "triple ratchet"
  current Signal clients require) on every v4 session
- Signal message v3 and v4 (`SignalMessage` and `PreKeySignalMessage`), chosen per caller by a
  `ProtocolPolicy`: `V3Only` (v3-only callers, the plain `message_encrypt`/`message_decrypt`) or
  `PqRequired` (the `*_with_policy` calls, ADR 0007); the `*_with_local_address` calls also
  bind and check the `addresses` field of v4 pre key messages (ADR 0011); `message_encrypt_at`
  takes a clock and refuses, as libsignal does, a session the peer left unanswered for more
  than 30 days; the `process_*_at` initiators take the creation time it counts from (ADR 0019)
- Retry requests: `DecryptionErrorMessage` and `PlaintextContent` (ADR 0012)
- Safety numbers: numeric fingerprints (60-digit display and scannable protobuf), ACI based as
  current Signal clients compute them
- A `CryptoStore` trait for identity, session and pre-key persistence (see "Stores and errors")
- Sealed sender (feature `sealed-sender`): server and sender certificates validated against
  caller-configured trust roots (validation returns a `ValidatedSenderCertificate` exposing the
  sender; reading it from an unvalidated certificate is deprecated), v1 envelopes, v2
  multi-recipient messages (encrypt, fan-out parsing, single-recipient decrypt), and session
  conveniences under a `ProtocolPolicy` (ADR 0004, 0021)
- Sender keys (feature `sender-keys`): distribution messages, signed group messages, records and a
  `SenderKeyStore` trait
- `zkgroup` feature (`docs/zkgroup.md`): SHO and poksho proofs, zkcredential issuance and
  presentation, group params from a master key, ACI/PNI and profile key encryption, profile key
  commitments, versions and access keys, group blob encryption, auth and expiring profile key
  credentials, group send endorsements, and Signal's production and staging `ServerPublicParams`
- Message backups (feature `message-backup`): the backup id and message backup keys of a link
  and sync archive

Heavy optional parts sit behind the `zkgroup`, `sealed-sender`, `sender-keys` and `message-backup`
cargo features.

## Stores and errors

Every fallible call returns `rusty_ratchet::Result`, whose `Error` callers can match on (for
instance `Error::is_missing_session`). A `CryptoStore` or `SenderKeyStore` implementation reports
its own failures with `Error::store(err)`, which accepts any `std::error::Error + Send + Sync`, a
`String` or a `&str` and keeps it as the error's `source()`. A crate `Error` passed to it comes back
unchanged, so an undecodable record raised under the store is still recognised. Callers using
anyhow downcast to `rusty_ratchet::Error` first (ADR 0002).

## Security

The warning above stands: what follows is what the code does and its tests check, not the result
of an audit.

Stricter than libsignal:

- Public keys: small-order points, points on the twist and non-canonical encodings (bit 255 set,
  or u ≥ 2^255 − 19) are refused when parsed, and the base key of every pre key message, v3
  included, must also be free of torsion, so a re-encoded replay cannot start a duplicate session
  (ADR 0018). XEdDSA signatures need a canonical `s`; all-zero agreements are refused.
- Unauthenticated work: a session record keeps at most 3 archived sessions, as current libsignal,
  and trims records written by older versions when they are loaded (ADR 0011). An archived
  session walks at most 2,000 counters ahead (2,001 SPQR steps) before its MAC is checked, the
  current one 25,000 as in libsignal: a forged v4 message still costs up to about 62,000 hash
  derivations plus, per session tried, up to two X25519 agreements and the SPQR braid's
  processing (erasure decoding and at most one ML-KEM-768 operation); a late message more than
  2,000 ahead on an archived session is refused (ADR 0020). Double Ratchet skipped keys are
  derived only after the MAC verified; SPQR, as in libsignal, derives and buffers up to 2,000
  skipped keys in a candidate state before it, stored only once the MAC verified (ADR 0011).
- Sealed sender: the `*_with_policy` calls follow a `ProtocolPolicy` and bind v4 addresses.
  Validation returns a `ValidatedSenderCertificate` that exposes the sender; reading the sender of
  an unvalidated certificate, and `validate`, are deprecated (0.1.1, to be removed in 0.2.0).
  `sealed_sender_decrypt` and `sealed_sender_decrypt_with_policy` refuse the device's own
  envelopes with `SealedSenderSelfSend`; on the usmc path the caller checks
  `LocalAddress::is_sender` (ADR 0021). A certificate's sender must be an ACI and is read in
  lowercase; one naming two senders or two signers is refused; `Debug` prints no plaintext,
  group id or sender account (ADR 0024).
- `SessionState` setters are crate-private and `promote_old_session` refuses a bad index
  (ADR 0022).
- Stored keys: session records (root, chain, message and ratchet private keys, archived
  sessions and the SPQR state), sender key records and the decoded pre key, signed pre key,
  Kyber pre key and identity key pair records wipe their secrets on drop, as does sealed sender
  v2's message key (ADR 0005, 0027).
- zkgroup: the secret types ADR 0008 lists (master, profile and private keys, credential MACs,
  proof witnesses and nonces, SHO state) are wiped on drop, not `Copy`, and have a redacted or
  no `Debug` (ADR 0008, 0023); a presentation with two different unverified keys for one domain,
  and a group send token for no recipients, are `Error::Usage` (ADR 0017).

Kept as in libsignal, or weaker, which a caller must know:

- The registration id of a pre key message (`PreKeyMessage::registration_id()`) is outside its
  MAC and stored with the session: a server can choose it. Use it only to address the server,
  never to identify a device (ADR 0026).
- A v3 pre key message that used no one-time pre key is decrypted again, into a new session,
  once its session has left the record (deleted, or more than 3 sessions later). That session
  becomes current, so 4 such replays push the real session out of the record and replies go on
  sessions the peer may have deleted, until a retry or a reset. Keeping one-time pre keys stocked
  helps only against an honest server: the server hands out bundles, so it can omit the one-time
  pre key and replay the resulting message later. A replay needs the signed pre key it names, so
  deleting retired signed pre keys bounds the window. v4 refuses the replay only if the store's
  `mark_kyber_pre_key_used` deletes a one-time Kyber pre key and refuses a repeated last resort
  triple, as its contract requires (ADR 0007, 0011, 0026).
- `DuplicateMessage` is decided before this session's MAC (the key is gone) and stops the search
  of archived sessions; it does not show that the peer sent anything (ADR 0026).
- Unacknowledged sessions: libsignal refuses to encrypt on a session the peer left unanswered for
  more than 30 days; here only `message_encrypt_at` does, while `message_encrypt*`,
  `*_with_local_address` and `sealed_sender_encrypt*` never expire a session (ADR 0019).
- The `addresses` binding of v4 pre key messages applies only when the caller passes its own
  address (`*_with_local_address`, `message_encrypt_at`, the sealed sender `*_with_policy`
  calls); the other calls bind and check nothing, and a message without it is accepted
  (ADR 0011). Sealed sender does not compare the certificate's key with the session's
  identity (ADR 0021).
- Not wiped: what `serialize()` returns (records, the identity key pair, `PrivateKey`) and the
  bytes given to `deserialize`, which the caller wipes; the earlier value of a field an encoding
  repeats; stack copies of fixed-size keys; the internal states of HMAC, HKDF, SHA-256 and AES
  in the default build; curve25519-dalek, libcrux-ml-kem and zkgroup arithmetic temporaries;
  decrypted plaintext, returned as a plain `Vec<u8>`; and whatever the OS swapped or dumped
  before the wipe (ADR 0008, 0027).
- Message backups: plaintext before the last chunk is released before the second MAC pass ends,
  so any error means discarding everything read (ADR 0015); `seal` needs a fresh random IV per
  archive (ADR 0022).

## Testing

```sh
cargo test
cargo test --all-features
```

Every primitive is checked against libsignal used only as a dev-dependency oracle: v0.20 for the
OMEMO session core (randomised cross conversations in both directions, golden wire fixtures and
hostile inputs), a recent release for newer primitives and formats Signal changed since (safety
numbers, sealed sender v2, PQXDH and v4 messages; ADR 0003 and 0006), and v0.109.3 for zkgroup
(published test vectors and randomised byte comparisons; ADR 0008).

`docs/omemo-crypto.md` records how the implementation was written and verified.

The oracle tests and their fixtures depend on libsignal from git, which a published crate cannot,
so they are left out of the package (ADR 0013): run the tests from the repository.

### Fuzzing

Every public parser has a no-panic target in `tests/parsers/harness.rs` (ADR 0025). Like the
oracle tests, they run from the repository: `tests/` and `fuzz/` are not packaged. `cargo test`
runs each one for a small fixed budget: its seeds, then mutations of them and random inputs. Raise
the budget for a longer campaign:

```sh
RR_FUZZ_SCALE=50 cargo test --release --all-features --test parsers
RR_FUZZ_SECONDS=60 cargo test --release --all-features --test parsers zk_
RR_FUZZ_SEED=7 cargo test --all-features --test parsers   # other inputs
```

Each target has its own default number of mutated inputs (200 to 10,000, by its speed and
value); `RR_FUZZ_SCALE` multiplies them, `RR_FUZZ_SECONDS` sets the time per target instead,
and `RR_FUZZ_SEED` picks other inputs than the fixed default. A panic prints the target, the seed and the input.

With a nightly toolchain and `cargo install cargo-fuzz`, the same targets run under libFuzzer
from `fuzz/`, starting from the seeds:

```sh
RR_FUZZ_CORPUS=$PWD/fuzz/corpus cargo test --all-features --test parsers write_seed_corpus
cd fuzz && cargo +nightly fuzz run session_record corpus/session_record
```

## Publishing

Check the package before publishing:

```sh
cargo package --list
cargo publish --dry-run
```

The list must hold no `src/interop/`, `src/fixtures/`, `src/spqr/tests.rs`,
`src/zkgroup/oracle.rs`, `tests/` or `fuzz/`, and the packaged `Cargo.toml` no libsignal dependency.

## License

MPL-2.0, see `LICENSE`. The implementation is written from the public specifications; no libsignal
code is copied.
