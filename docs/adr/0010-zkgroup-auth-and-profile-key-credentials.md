# 0010. zkgroup auth and expiring profile key credentials, with server secret params

- Status: proposed
- Date: 2026-12-16

## Context

A Signal client must authenticate to Signal's groups server (auth credential with PNI, fetched daily
from `/v1/certificate/auth/group`) and add itself to groups when accepting an invitation or
joining by link (expiring profile key credential, fetched with the profile). ADR 0008 left
`ServerSecretParams` and the legacy (pre-zkcredential) credential proofs out, but libsignal's
published vectors for these credentials are all produced from
`ServerSecretParams::generate(TEST_ARRAY_32)`, and a fake Signal server needs to issue
and verify both credentials.

## Decision

- `ServerSecretParams` is implemented in full and byte-compatible with libsignal (2721 bytes),
  including the keys of the retired credential kinds and the endorsement root key (serialized as
  its scalar), because they are part of the layout and of the derivation order. It exposes
  `generate`, `public_params`, `sign`, the issuing methods and the presentation verifiers.
- Client methods live where libsignal puts them (`ServerPublicParams` for the profile key
  credential, the response and credential types for the auth credential), without the `get_`
  prefixes, and take group params by reference.
- Only the current formats are accepted: auth credentials, responses and presentations with
  version byte 3 (zkcredential), and expiring profile key credential presentations in format 4
  (version byte 3). Older formats fail to deserialize instead of being parsed and then refused
  as libsignal does; nothing in a new client produces or needs them.
- Credentials issued to accounts without a PNI (`issue_auth_credential_without_pni`,
  `receive_without_pni`) are supported as in libsignal v0.109.3: the stand-in PNI is a
  name-based (v5) UUID, so the `zkgroup` feature gains an optional `sha1` dependency.
- Client-side checks follow libsignal: auth credential redemption times must be day-aligned;
  profile key credential expirations must be day-aligned and one to seven days ahead.
  Server-side checks too: auth presentations are accepted from one day before to two days after
  the redemption day, profile key presentations until (excluding) their expiration.

## Consequences

- Tests reproduce libsignal's integration vectors natively, and the oracle compares every
  message of both flows (request, response, credential, presentation) and cross-verifies.
- A fake Signal server can hold real `ServerSecretParams`; group send endorsements still need
  `zkcredential::endorsements` on top of the endorsement root key.
- A client that kept a credential in an older format would have to fetch a new one; credentials
  are short-lived (a day, a week), so nothing is lost.
