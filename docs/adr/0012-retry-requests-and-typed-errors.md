# 0012. Retry requests follow libsignal's wire format, and decryption failures are typed

- Status: proposed
- Date: 2026-12-16

## Context

A Signal client must recover from messages it cannot decrypt, as Signal clients do: acknowledge
the envelope and send the sender a retry request, a `DecryptionErrorMessage` carried unencrypted
in a `PlaintextContent` (envelope type 8, or sealed sender content type 8). The sender then resends
and, for a pairwise failure, may reset the session; for a group failure, it hands out its sender
key again. To choose, the client must recognise "no session or invalid ratchet" and "no sender key
for this distribution" without matching error text, and `Error` was not public (ADR 0002).

## Decision

- `DecryptionErrorMessage::for_original(bytes, type, timestamp, sender_device)` writes libsignal's
  schema (`ratchet_key` 1, `timestamp` 2, `device_id` 3). The ratchet key comes from the parsed
  `SignalMessage`, or the inner message of a `PreKeySignalMessage`; a sender key message carries
  none and is not parsed, like libsignal; plaintext content is refused. An unparsable original
  gives no retry request: the caller reports the failure without one.
- `PlaintextContent` is the `0xC0` marker, a `Content` holding only field 8, and the `0x80` padding
  boundary. Parsing checks the marker only; `decryption_error_message()` unpads and reads field 8.
- `CiphertextMessageType` numbers the original's type like envelopes; its `SenderKey` variant, and
  everything else about sender keys, needs the `sender-keys` feature.
- `Error` is exported and `#[non_exhaustive]`. New variants: `NoMatchingSession(address)` when
  sessions exist but none authenticates the message (it was `InvalidMessage`), and
  `NoSenderKeyState { sender, distribution_id }` for a missing sender key record or chain (it was
  `SessionNotFound`, superseding that point of ADR 0005). `is_missing_session()` covers
  `SessionNotFound` and `NoMatchingSession`; `missing_sender_key()` returns the distribution.
- Deliberate differences from libsignal:
  - A received ratchet key with trailing bytes, of small order or not canonically encoded
    (ADR 0018) is refused, as everywhere in this crate; libsignal accepts all three.
  - `decryption_error_message()` accepts zero padding after the boundary byte, as clients unpad
    any content; libsignal's test helper wants the boundary byte last.
  - Timestamps are plain milliseconds (`u64`) and device ids `DeviceId`, with no range check:
    the device id is the original sender's and a missing one reads as 0, like libsignal.
  - Duplicate messages, untrusted identities, unknown pre keys and malformed input stay distinct
    variants; deciding which of them deserve a retry request is the caller's policy.

## Consequences

- `src/interop/retry.rs` checks v3 and v4 messages from real conversations in both directions,
  messages binding service id addresses, group originals, truncations and bit flips against
  libsignal v0.109.3: identical bytes, identical ratchet keys, each reads the other's output.
- A default-feature build gains public exports only; it does not match on errors.
- Callers that matched `SessionNotFound` for sender keys must match `NoSenderKeyState`.
