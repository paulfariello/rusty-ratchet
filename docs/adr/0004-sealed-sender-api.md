# 0004. Sealed sender: caller-configured trust, store-free envelopes, a recent libsignal oracle

- Status: proposed
- Date: 2026-12-16

## Context

Sealed sender v1 and v2, with certificate validation, belong in this crate behind the
`sealed-sender` feature. libsignal hardcodes Signal's server certificates and revoked key ids, reads
recipient identities from an async identity store, and reads v2 registration ids from session
records. Our `CryptoStore` has no identity lookup, and sessions we initiate store a remote
registration id of 0 (v3 bundles carry none). libsignal v0.20, our existing oracle, uses an older v2
key derivation (`Sealed Sender v2: r`) that Signal no longer sends, and recent libsignal only builds
PQXDH (v4) sessions, which this crate does not have yet.

## Decision

- **Trust is configuration.** `TrustRoots` holds the trust root keys, the server certificates a
  sender certificate may reference by id, and revoked server key ids. Nothing Signal-specific is
  built in; a caller talking to Signal configures its production values. All roots are checked so
  timing does not reveal which one signed. A certificate is valid up to and including its expiration
  millisecond. Times are `u64` epoch milliseconds passed by the caller.
- **Envelopes are pure functions.** `sealed_sender_encrypt_from_usmc`,
  `sealed_sender_decrypt_to_usmc` and `sealed_sender_multi_recipient_encrypt` take identity keys
  explicitly and touch no store. v2 recipients are passed as `MultiRecipient { service_id,
  identity_key, devices: [(device_id, registration_id)] }`, because the caller (from bundles or
  the server's stale-device answers) knows registration ids better than our sessions do.
- **Session conveniences use the store inside the caller's transaction** (the `CryptoStore`
  contract): `sealed_sender_encrypt` encrypts on the session then seals with v1, taking the
  recipient identity from the session record; `sealed_sender_decrypt` opens the envelope, validates
  the certificate, refuses this device's own envelopes, then decrypts the session message. A
  rejected envelope never reaches the store. Sender key and plaintext contents are left to the
  caller (`sealed_sender_decrypt_to_usmc` plus `SenderCertificate::validate`, since ADR 0021
  `validated`, whose result exposes the sender; reading it unvalidated is deprecated. ADR 0021
  also adds policy variants of both conveniences).
- **Wire choices follow current Signal clients.** v2 is sent in the ServiceId format (`0x23`); the
  UUID format (`0x22`) is still parsed. Received v2 messages are `0x22`. Major version 0 is
  accepted as v1, as Signal clients do. `SealedSenderV2SentMessage` parses and fans out sent
  messages, for a fake Signal server in tests.
- **Two oracles.** The recent libsignal oracle of ADR 0003 (`libsignal-protocol-recent`, tag
  `v0.109.3`) checks certificates, v1 and v2 envelopes, the fan-out parser and ServiceId encoding.
  The full flow (sealed session messages) is checked against libsignal v0.20 over v3 sessions. The
  recent oracle's own `signal-crypto` crate shares our package name, which Cargo accepts.

## Consequences

- A caller talking to Signal must ship its trust root and known server certificates in its
  configuration.
- Full-flow interop with recent libsignal waits for v4 sessions (PQXDH); once they exist, add a
  recent-oracle full-flow test and, if bundles then carry registration ids, a store-based v2 helper.
  ADR 0021 added the full-flow tests over v4 sessions; the v2 helper is still not done.
- Two libsignal versions compile in tests, which costs build time only.
