# signal-crypto

Signal protocol cryptography in pure Rust, without a dependency on libsignal, so that it can be
published on crates.io.

Implemented today:

- Curve25519 identity keys and XEdDSA signatures
- X3DH session establishment from a pre-key bundle
- PQXDH session establishment with signed Kyber-1024 pre keys (one time and last resort), and the
  `kem` module (round 3 Kyber-1024 as Signal uses it, and ML-KEM-1024)
- Double Ratchet with bounded skipped message keys
- Signal message v3 and v4 (`SignalMessage` and `PreKeySignalMessage`), chosen per caller by a
  `ProtocolPolicy`: `V3Only` (v3-only callers, the plain `message_encrypt`/`message_decrypt`) or
  `PqRequired` (the `*_with_policy` calls, ADR 0007)
- Safety numbers: numeric fingerprints (60-digit display and scannable protobuf), ACI based as
  current Signal clients compute them
- A `CryptoStore` trait for identity, session and pre-key persistence
- Sealed sender (feature `sealed-sender`): server and sender certificates validated against
  caller-configured trust roots, v1 envelopes, v2 multi-recipient messages (encrypt, fan-out
  parsing, single-recipient decrypt)
- Sender keys (feature `sender-keys`): distribution messages, signed group messages, records and a
  `SenderKeyStore` trait
- `zkgroup` feature (`docs/zkgroup.md`): SHO and poksho proofs, zkcredential issuance and
  presentation, group params from a master key, ACI/PNI and profile key encryption, profile key
  commitments, versions and access keys, group blob encryption, and Signal's production and
  staging `ServerPublicParams`

Planned (see `docs/adr/`): SPQR (current Signal clients require it, ADR 0006) and the remaining
zkgroup credentials (auth credentials, group send endorsements, profile key credentials; ADR 0008).
Heavy optional parts sit behind the `zkgroup`, `sealed-sender` and `sender-keys` cargo features.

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

## License

MPL-2.0, see `LICENSE`. The implementation is written from the public specifications; no libsignal
code is copied.
