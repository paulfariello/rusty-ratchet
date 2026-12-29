//! zkgroup: Signal's zero-knowledge group credentials, byte-compatible with libsignal.

pub mod auth_credential;
mod error;
pub mod group_params;
pub mod group_send_endorsement;
pub mod legacy_credentials;
pub mod poksho;
pub mod profile_key;
pub mod profile_key_commitment;
pub mod profile_key_credential;
pub mod profile_key_encryption;
pub mod server_params;
pub mod sho;
pub mod timestamp;
pub mod uid_encryption;
mod wire;
pub mod zkcredential;

pub use auth_credential::{
    AuthCredentialPresentation, AuthCredentialWithPni, AuthCredentialWithPniResponse,
};
pub use error::{Error, Result};
pub use group_params::{
    GroupIdentifier, GroupMasterKey, GroupPublicParams, GroupSecretParams, ProfileKeyCiphertext,
    UuidCiphertext,
};
pub use group_send_endorsement::{
    EndorsementRootKeyPair, GroupSendDerivedKeyPair, GroupSendEndorsement, GroupSendEndorsements,
    GroupSendEndorsementsResponse, GroupSendFullToken, GroupSendToken,
};
pub use profile_key::{ProfileKey, ProfileKeyCommitment, ProfileKeyVersion};
pub use profile_key_credential::{
    ExpiringProfileKeyCredential, ExpiringProfileKeyCredentialPresentation,
    ExpiringProfileKeyCredentialResponse, ProfileKeyCredentialRequest,
    ProfileKeyCredentialRequestContext,
};
pub use server_params::{ServerPublicParams, ServerSecretParams};
pub use timestamp::{Timestamp, SECONDS_PER_DAY};

#[cfg(test)]
mod oracle;
#[cfg(test)]
mod test_util;

// Secret-bearing values must not be duplicated implicitly: each copy would escape the zeroizing
// `Drop`. Stable rustdoc does not check the error code of a `compile_fail` test, so the first,
// `no_run`, test names the same types: a moved or renamed type fails it instead of passing the
// others for the wrong reason.
/// ```no_run
/// fn clone<T: Clone + std::fmt::Debug>() {}
/// clone::<rusty_ratchet::zkgroup::profile_key_encryption::ProfileKeyStruct>();
/// clone::<rusty_ratchet::zkgroup::profile_key_commitment::CommitmentWithSecretNonce>();
/// clone::<rusty_ratchet::zkgroup::zkcredential::credentials::Credential>();
/// clone::<rusty_ratchet::zkgroup::legacy_credentials::LegacyCredential>();
/// clone::<rusty_ratchet::zkgroup::AuthCredentialWithPni>();
/// clone::<rusty_ratchet::zkgroup::ExpiringProfileKeyCredential>();
/// clone::<rusty_ratchet::zkgroup::poksho::ScalarArgs>();
/// ```
/// ```compile_fail,E0277
/// fn copy<T: Copy>() {}
/// copy::<rusty_ratchet::zkgroup::profile_key_encryption::ProfileKeyStruct>();
/// ```
/// ```compile_fail,E0277
/// fn copy<T: Copy>() {}
/// copy::<rusty_ratchet::zkgroup::profile_key_commitment::CommitmentWithSecretNonce>();
/// ```
/// ```compile_fail,E0277
/// fn copy<T: Copy>() {}
/// copy::<rusty_ratchet::zkgroup::zkcredential::credentials::Credential>();
/// ```
/// ```compile_fail,E0277
/// fn copy<T: Copy>() {}
/// copy::<rusty_ratchet::zkgroup::legacy_credentials::LegacyCredential>();
/// ```
/// ```compile_fail,E0277
/// fn copy<T: Copy>() {}
/// copy::<rusty_ratchet::zkgroup::AuthCredentialWithPni>();
/// ```
/// ```compile_fail,E0277
/// fn copy<T: Copy>() {}
/// copy::<rusty_ratchet::zkgroup::ExpiringProfileKeyCredential>();
/// ```
/// ```compile_fail,E0277
/// fn copy<T: Copy>() {}
/// copy::<rusty_ratchet::zkgroup::poksho::ScalarArgs>();
/// ```
#[cfg(doctest)]
struct ZkgroupSecretsAreNotCopy;
