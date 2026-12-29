# 0021. Sealed sender: a protocol policy, and a sender readable only once validated

- Status: proposed
- Date: 2026-12-29

## Context

ADR 0004's session conveniences, `sealed_sender_encrypt` and `sealed_sender_decrypt`, call the
v3 `message_encrypt` and `message_decrypt`: on a v4 store, the only kind current Signal clients
talk to, they fail with `PolicyViolation`. A caller handling sender key or plaintext contents
uses `sealed_sender_decrypt_to_usmc`, whose `SenderCertificate` offers the sender's uuid, phone
number, device and identity key before anything vouched for them; that caller must remember to
call `validate`, to refuse its own envelopes (the server echoes a device's sealed messages back
to it) and only then to trust the sender. libsignal leaves the same traps open.

The crate is published as 0.1.0. Changing these signatures, or the return type of `validate`,
breaks callers; deprecation does not, and still warns every caller of the old path.

## Decision

- `sealed_sender_encrypt_with_policy` and `sealed_sender_decrypt_with_policy` take a
  `ProtocolPolicy`, as `message_*_with_policy` do (ADR 0007). They bind and check the
  `addresses` of v4 pre key messages as libsignal's sealed sender does: the sender's address is
  the one in its certificate, the recipient's the caller's `LocalAddress`. The decrypt variant
  returns `SealedSenderDecrypted`: the `ValidatedSenderCertificate`, the content hint and group
  id, and the session's `Decrypted` (with the consumed Kyber pre key id). The existing
  `sealed_sender_encrypt` and `sealed_sender_decrypt` keep their signatures and mean `V3Only`.
- `SenderCertificate::validated(trust_roots, now)` returns a `ValidatedSenderCertificate`, which
  only validation constructs and which alone exposes `sender_uuid`, `sender_e164`,
  `sender_device_id` and `key`. On `SenderCertificate` those four getters and `validate` are
  deprecated (since 0.1.1). `signer`, `expiration` and `serialized` stay: they say nothing about
  the sender, and a caller needs `signer` to tell an unconfigured server certificate from a bad
  one before validating.
- `LocalAddress::is_sender(&ValidatedSenderCertificate)` is libsignal's own-message check: the
  same account by uuid or, when both are known, by phone number, and the same device.
- The envelope code still compares the envelope's sender key with the certificate's before
  validation, as libsignal does, through a crate-private accessor.

## Consequences

- 0.1.x compatible: a release is 0.1.1. Callers of the deprecated items get warnings (errors
  under `-D warnings`) until they move to `validated`; 0.2.0 removes the deprecated getters and
  `validate`.
- `SenderCertificate`'s derived `Debug` still prints the unvalidated sender fields; it goes with
  the deprecated getters in 0.2.0.
- Full sealed sender flows over v4 sessions are now checked against recent libsignal in v1 and
  v2 envelopes, and v3 messages in envelopes recent libsignal seals, which closes ADR 0004's
  pending recent-oracle full-flow test.
- A caller that wants more than libsignal checks, such as comparing the certificate's key with
  the session's identity, does it with the `ValidatedSenderCertificate`.
