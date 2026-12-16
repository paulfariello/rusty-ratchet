# signal-crypto

Signal protocol cryptography in pure Rust, without a dependency on libsignal, so that it can be
published on crates.io.

Implemented today:

- Curve25519 identity keys and XEdDSA signatures
- X3DH session establishment from a pre-key bundle
- Double Ratchet with bounded skipped message keys
- Signal message v3 (`SignalMessage` and `PreKeySignalMessage`)
- Safety numbers: numeric fingerprints (60-digit display and scannable protobuf), ACI based as
  current Signal clients compute them
- A `CryptoStore` trait for identity, session and pre-key persistence
- Sealed sender (feature `sealed-sender`): server and sender certificates validated against
  caller-configured trust roots, v1 envelopes, v2 multi-recipient messages (encrypt, fan-out
  parsing, single-recipient decrypt)
- Sender keys (feature `sender-keys`): distribution messages, signed group messages, records and a
  `SenderKeyStore` trait

Planned (see `docs/adr/`): PQXDH and SPQR, message v4 and zkgroup. Heavy optional parts sit behind
the `zkgroup`, `sealed-sender` and `sender-keys` cargo features.

## Testing

```sh
cargo test
cargo test --all-features
```

Every primitive is checked against libsignal used only as a dev-dependency oracle: v0.20 for the
OMEMO session core (randomised cross conversations in both directions, golden wire fixtures and
hostile inputs), a recent release for newer primitives and formats Signal changed since (safety
numbers, sealed sender v2, ADR 0003).

`docs/omemo-crypto.md` records how the implementation was written and verified.

## License

MPL-2.0, see `LICENSE`. The implementation is written from the public specifications; no libsignal
code is copied.
