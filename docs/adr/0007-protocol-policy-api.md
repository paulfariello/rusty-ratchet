# 0007. Protocol version is a caller policy; the v3 API stays as it was

- Status: proposed
- Date: 2026-12-16

## Context

The protocol version is a per-session property governed by a caller policy: an OMEMO 0.3 caller
stays on v3 and is never upgraded, a caller talking to current Signal clients requires PQXDH. A
v3-only caller constructs `PreKeyBundle` with a struct literal and implements `CryptoStore`, so
any new required field or method breaks it.

## Decision

- `ProtocolPolicy::{V3Only, PqRequired}` is passed to `message_encrypt_with_policy` and
  `message_decrypt_with_policy` and checked against the session and every message (outer and inner
  version): a v4 message under `V3Only`, a v3 one (including a stripped PQXDH message relabelled
  v3) under `PqRequired`, and encrypting on a session of the other version all fail with
  `PolicyViolation`, leaving no state.
- The existing `process_prekey_bundle`, `message_encrypt` and `message_decrypt` keep their
  signatures and mean `V3Only`. PQXDH sessions start from `process_pq_prekey_bundle` with a separate
  `PqPreKeyBundle`, which also carries the remote registration id (stored, as libsignal does).
  `message_decrypt_with_policy` returns `Decrypted` with the consumed one time and Kyber pre key ids.
- `CryptoStore` gains `get_kyber_pre_key`, `save_kyber_pre_key(record, KyberPreKeyKind)` and
  `mark_kyber_pre_key_used(id, signed_pre_key_id, base_key)`, provided with defaults that fail, so
  v3-only stores need no change. `mark_kyber_pre_key_used` is called after the message
  authenticated and before the session is stored: a one time key is deleted, a last resort key is
  kept and the store must refuse a repeated `(kyber id, signed pre key id, base key)`, which stops a
  replayed pre key message once its session is gone. The kind is given at save time because
  libsignal's record format has no room for it.

## Consequences

- v3-only callers compile and pass unchanged; their behaviour is the `V3Only` policy.
- The policy is not persisted: the caller passes the same one every time. A PQXDH caller that
  somehow holds a v3 session can neither send nor receive on it.
- Not done yet: libsignal's 30-day expiry of unacknowledged sessions (needs a timestamp in the
  pending pre key and a clock in `message_encrypt_with_policy`). Done since in ADR 0019.
