# zkgroup

Signal's zero-knowledge group machinery, behind the `zkgroup` feature, byte-compatible with
libsignal (see ADR 0008). Group state on the server holds only ciphertexts of member service IDs
and profile keys; members prove membership with credentials the server issued without learning
who they are.

## Layers

| Module | What it is | libsignal counterpart |
|---|---|---|
| `sho` | Stateful hash objects over SHA-256 and HMAC-SHA256; `ShoExt` turns output into points and scalars | `poksho::{shosha256, shohmacsha256}`, `zkgroup::common::sho` |
| `poksho` | Proofs of knowledge of discrete-log representations, Schnorr signatures | `poksho` |
| `wire` (private) | bincode 1 layout by hand, `wire_struct!`, `public_bytes!` | `zkgroup::common::serialization` |
| `zkcredential::attributes` | `EncryptionDomain`, attribute traits (`ClearAttribute`, `HiddenAttribute`, `RevealedPoint`), two-point encryption (`DomainKeyPair`, `DomainPublicKey`, `Ciphertext`) | `zkcredential::attributes` |
| `zkcredential::credentials` | System params, `CredentialKeyPair<Mode>`, `CredentialPublicKey`, `Credential` | `zkcredential::credentials` |
| `zkcredential::issuance` | Non-blind issuance (`IssuanceStatement`: `issue`, `receive`) | `zkcredential::issuance` |
| `zkcredential::presentation` | Presentation proofs (`PresentationProver`, `PresentationVerifier`) | `zkcredential::presentation` |
| `zkcredential::endorsements` | 3HashSDHI endorsements: root and derived keys, batch issuance with one proof, combine/remove, tokens | `zkcredential::endorsements` |
| `timestamp` | `Timestamp` (epoch seconds), default expiration and client-side expiration bounds | `zkgroup::common::simple_types::Timestamp`, `zkgroup::api::endorsement_expiration` |
| `uid_encryption` | ACI/PNI encryption domain (Lizard-encoded UUID) | `zkgroup::crypto::{uid_struct, uid_encryption}` |
| `profile_key_encryption`, `profile_key_commitment`, `profile_key` | Profile key encryption, commitment, version, access key | `zkgroup::crypto::profile_key_*`, `zkgroup::api::profiles` |
| `group_params` | Master key → secret/public params, `UuidCiphertext`, `ProfileKeyCiphertext`, blob encryption | `zkgroup::api::groups` |
| `timestamp` | `Timestamp`, seconds since the epoch, day alignment | `zkgroup::common::simple_types::Timestamp` |
| `legacy_credentials` | Pre-zkcredential system params and credential key pairs (one `I` per key) | `zkgroup::crypto::credentials` |
| `server_params` | `ServerPublicParams` (production and staging embedded), `ServerSecretParams` (generation, notary signatures) | `zkgroup::api::server_params` |
| `group_send_endorsement` | Group send endorsements and the `Group-Send-Token` (ADR 0009) | `zkgroup::api::groups::group_send_endorsement` |

## Adding a credential kind

Keep the wire layout, every domain-separation label and the order and names of poksho
statement equations byte-identical to libsignal: those are the protocol. Everything else (types,
helpers, control flow) is ours; read libsignal's source to learn the protocol, never transliterate
it. Builder misuse (unsupported attribute counts, one key ID bound to two keys) returns
`Error::Usage` instead of panicking.

- **Auth credential with PNI (zkc)**: a zkcredential credential issued by
  `ServerPublicParams::generic_credential_public_key()` (legacy mode) over the ACI and PNI
  `UidStruct`s and the redemption time as a public attribute. Receive = `IssuanceStatement::receive`;
  present = `PresentationProver` with both UIDs encrypted under the group's `uid_enc_key_pair`. Add `src/zkgroup/auth_credential.rs`, plus the server side (issue, verify)
  for the fake server once `ServerSecretParams` exists.
- **Expiring profile key credential** (needed to accept invitations and join by link): the
  pre-zkcredential construction (`zkgroup::crypto::{credentials, proofs,
  profile_key_credential_request}`), keyed by
  `ServerPublicParams::expiring_profile_key_credentials_public_key()`.

## Group send endorsements

The group server returns a `GroupSendEndorsementsResponse` with the group state. A member checks
it against every member (itself included) and the server's `endorsement_public_key()`, then
builds the `Group-Send-Token` header (base64 of the serialized full token) for a multi-recipient
send:

```rust
let endorsements = response.receive(&members, now, &group_secret_params,
    ServerPublicParams::production().endorsement_public_key())?;
let token = endorsements.full_token_for(&recipients, &group_secret_params)?;
let header = base64(token.serialize());
```

`receive` rejects expirations that are not day-aligned or not between two hours and seven days
away. Store the per-member endorsements and the expiration (`GroupSendEndorsements::new` rebuilds
them) and fetch new ones before `expiration()`. The server side (`EndorsementRootKeyPair`,
`GroupSendDerivedKeyPair::for_expiration`, `issue`, `GroupSendFullToken::verify`) is there for
test servers.

## Testing

- Unit tests re-express libsignal's published vectors (poksho SHO and proof vectors, system
  parameter bytes, UID and profile key ciphertexts, profile key versions, access keys, the group
  identifier, blob ciphertexts, the server signature) and parse Signal's real params.
- Endorsements are compared with libsignal for root and derived keys, issued responses, received
  endorsements, tokens of single, combined and reduced endorsements, default expirations and the
  expiration bounds, plus cross-verification both ways.
- `src/zkgroup/oracle.rs` runs randomised comparisons against libsignal v0.109.3 (`zkgroup`,
  `zkcredential`, `poksho`): identical bytes for the same inputs, and cross-verification.
  Credential flows cover fixed and random shapes: one to three encrypted attributes in the real
  UID and profile key domains and a test domain, verified and unverified keys, revealed
  attributes, empty and non-empty messages, both compatibility modes.

```sh
cargo test --features zkgroup
```
