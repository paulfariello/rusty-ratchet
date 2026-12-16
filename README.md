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

Planned (see `docs/adr/`): PQXDH and SPQR, message v4, sender keys, sealed sender v1/v2 and
zkgroup. Heavy optional parts sit behind the `zkgroup`, `sealed-sender` and
`sender-keys` cargo features (declared, empty for now).

## Testing

```sh
cargo test
```

Every primitive is checked against libsignal used only as a dev-dependency oracle: v0.20 for the
OMEMO session core, a recent release for newer primitives (ADR 0003). Randomised cross
conversations in both directions, golden wire fixtures and hostile inputs.

`docs/omemo-crypto.md` records how the implementation was written and verified.

## License

MPL-2.0, see `LICENSE`. The implementation is written from the public specifications; no libsignal
code is copied.
