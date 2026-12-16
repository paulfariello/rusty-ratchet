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
| `zkcredential::attributes` | `Domain`, two-point attribute encryption (`KeyPair`, `PublicKey`, `Ciphertext`) | `zkcredential::attributes` |
| `zkcredential::credentials` | System params, `CredentialKeyPair<Mode>`, `CredentialPublicKey`, `Credential` | `zkcredential::credentials` |
| `zkcredential::issuance` | Non-blind issuance proofs | `zkcredential::issuance` |
| `zkcredential::presentation` | Presentation proofs (prover and verifier) | `zkcredential::presentation` |
| `uid_encryption` | ACI/PNI encryption domain (Lizard-encoded UUID) | `zkgroup::crypto::{uid_struct, uid_encryption}` |
| `profile_key_encryption`, `profile_key_commitment`, `profile_key` | Profile key encryption, commitment, version, access key | `zkgroup::crypto::profile_key_*`, `zkgroup::api::profiles` |
| `group_params` | Master key → secret/public params, `UuidCiphertext`, `ProfileKeyCiphertext`, blob encryption | `zkgroup::api::groups` |
| `server_params` | `ServerPublicParams` (production and staging embedded), notary signatures | `zkgroup::api::server_params` |

## Adding a credential kind

Keep the wire layout and every domain-separation label byte-identical to libsignal; read its
source for both, never copy it.

- **Auth credential with PNI (zkc)**: a zkcredential credential issued by
  `ServerPublicParams::generic_credential_public_key()` (legacy mode) over the ACI and PNI
  `UidStruct`s and the redemption time as a public attribute. Receive = `IssuanceProofBuilder::
  verify`; present = `PresentationProofBuilder` with both UIDs encrypted under the group's
  `uid_enc_key_pair`. Add `src/zkgroup/auth_credential.rs`, plus the server side (issue, verify)
  for the fake server once `ServerSecretParams` exists.
- **Group send endorsements**: needs `zkcredential::endorsements` (not written yet) and
  `ServerPublicParams::endorsement_public_key()`; the endorsed attribute is the member's
  `UuidCiphertext`. Add `src/zkgroup/zkcredential/endorsements.rs` and
  `src/zkgroup/group_send_endorsement.rs`.
- **Expiring profile key credential** (needed to accept invitations and join by link): the
  pre-zkcredential construction (`zkgroup::crypto::{credentials, proofs,
  profile_key_credential_request}`), keyed by
  `ServerPublicParams::expiring_profile_key_credentials_public_key()`.

## Testing

- Unit tests re-express libsignal's published vectors (poksho SHO and proof vectors, system
  parameter bytes, UID and profile key ciphertexts, profile key versions, access keys, the group
  identifier, blob ciphertexts, the server signature) and parse Signal's real params.
- `src/zkgroup/oracle.rs` runs randomised comparisons against libsignal v0.109.3 (`zkgroup`,
  `zkcredential`, `poksho`): identical bytes for the same inputs, and cross-verification.

```sh
cargo test --features zkgroup
```
