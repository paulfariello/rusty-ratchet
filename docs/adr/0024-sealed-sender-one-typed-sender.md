# 0024. Sealed sender: one typed sender per certificate, and Debug that names nobody

- Status: proposed
- Date: 2026-12-29

## Context

A sender certificate names its sender as a uuid string or as 16 bytes, and its signer as an
embedded server certificate or as a key id; both pairs are protobuf oneofs. libsignal keeps
the string as sent, so `9D06…` and `9d06…` (or the bytes form of either) are different session
addresses for one account, and a caller that compares strings in its self-send check can miss
its own envelope. prost keeps the last member of a oneof, so a certificate naming two senders or
two signers is read one way by libsignal and this crate, and possibly another way by a client
using another protobuf library: the server signed one certificate that two readers attribute
differently. Signal's server writes one lowercase uuid string and one signer.

The certificate, `LocalAddress`, `SealedSenderDecryptionResult` and `SealedSenderDecrypted` hold
the sender as strings; the crate is published as 0.1.0, so changing those field and parameter
types breaks callers. Their derived `Debug` print the plaintext, the group id and the sender,
unvalidated in the certificate's case (ADR 0021).

This crate has two `ServiceId` types: `rusty_ratchet::ServiceId` (an enum of `Aci` and `Pni`)
and `sealed_sender::ServiceId` (v2 recipients). Merging them breaks the public API.

## Decision

- A certificate's sender is parsed into an `Aci` when deserialized: a hyphenated uuid string in
  either case, or 16 bytes. Anything else, including a `PNI:` service id, is
  `InvalidCertificate("bad sender uuid")`; libsignal accepts any string. The string getters
  return the lowercase form, whatever the wire form, so one account has one address.
- A certificate with more than one sender uuid (either form, or one form twice) or more than one
  signer is `InvalidCertificate`, counted on the encoded certificate before prost merges it.
  libsignal takes the last; the oracle tests show both behaviours.
- Typed API, additive (0.1.1): `SenderCertificate::issue` takes an `Aci` and writes a lowercase
  uuid string; `ValidatedSenderCertificate::sender_aci`; `LocalAddress::new(Aci, e164, device)`
  and `LocalAddress::aci`. `SenderCertificate::new` (now `InvalidArgument` for a sender that is
  not an ACI) and the `LocalAddress::uuid` field are deprecated. `LocalAddress` compares and
  addresses by ACI, so a `uuid` written in upper case still recognises the device's own
  envelopes and binds the same v4 address.
- The typed sender is the crate-level `Aci`: a sender certificate only ever names an ACI, and
  `Aci` converts into `rusty_ratchet::ServiceId`. `sealed_sender::ServiceId` is left as is.
- `Debug` of `SenderCertificate`, `ValidatedSenderCertificate`, `UnidentifiedSenderMessageContent`,
  `SealedSenderDecryptionResult`, `SealedSenderDecrypted` and `Decrypted` prints no plaintext,
  payload or group id (only their length) and no sender account, phone number or identity key;
  the device id, content hint, expiration, signer and pre key ids stay. A caller that logs a
  sender reads it from `ValidatedSenderCertificate` explicitly.

## Consequences

- 0.1.x compatible: no signature or field type changes; callers of `SenderCertificate::new` or
  of `LocalAddress { uuid, .. }` get deprecation warnings. 0.2.0 can make `LocalAddress`'s
  account an `Aci`, drop the string constructor and merge the two `ServiceId` types.
- A certificate with a non-uuid sender, or with repeated oneof members, no longer parses. Signal's
  server issues neither.
- `SealedSenderDecryptionResult::sender_uuid` is now always lowercase; a caller comparing it with
  an upper case string must normalise its own.
