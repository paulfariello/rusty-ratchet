# 0017. zkgroup: refuse two builder misuses that libsignal lets through

- Status: proposed
- Date: 2026-12-29

## Context

ADR 0008 and 0009 turn libsignal's builder asserts into `Error::Usage`. Two misuses pass
libsignal without an assert, and so passed this crate too:

- A presentation that encrypts two attributes of one domain with different key pairs, both
  added without a verified key. The layout compares only public keys, which unverified entries
  do not carry, so the second attribute was silently encrypted with the first key: the proof
  stays consistent and the verifier rejects the caller's ciphertext with `Error::Verification`,
  far from the cause.
- A group send token for no recipients. The combined endorsement of nobody is the identity
  point, whose token is a public constant, so `GroupSendFullToken::verify(&[], ...)` accepts a
  token anyone can compute.

## Decision

- `PresentationProver` compares the key secrets (in constant time) when one domain is added
  twice, and a mismatch is `Error::Usage` from `prove`, like a mismatch of verified keys.
- `GroupSendFullToken::verify` and `GroupSendEndorsements::combined_for` (hence
  `full_token_for`) return `Error::Usage` for an empty recipient list.
- `GroupSendEndorsement::combine` stays infallible: it returns `Self`, and making it fallible
  breaks the public API; `remove` can reach the identity anyway, so refusing there would not
  close anything. The recipient-set entry points and the server's `verify` carry the check.

## Consequences

- Behaviour departs from libsignal on these inputs only; bytes are unchanged. The oracle tests
  show libsignal accepting both and this crate refusing.
- No public signature changes: a 0.1.x release.
- A server built on `verify` no longer accepts the empty-set token.
