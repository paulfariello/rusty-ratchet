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
