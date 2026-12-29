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
  caller-configured trust roots (the sender is read only from the `ValidatedSenderCertificate`
  validation returns), v1 envelopes, v2 multi-recipient messages (encrypt, fan-out parsing,
  single-recipient decrypt), and session conveniences under a `ProtocolPolicy` (ADR 0004, 0021)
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

## Publishing

Check the package before publishing:

```sh
cargo package --list
cargo publish --dry-run
```

The list must hold no `src/interop/`, `src/fixtures/`, `src/spqr/tests.rs` or
`src/zkgroup/oracle.rs`, and the packaged `Cargo.toml` no libsignal dependency.

## License

MPL-2.0, see `LICENSE`. The implementation is written from the public specifications; no libsignal
code is copied.
