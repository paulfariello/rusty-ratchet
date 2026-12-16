//! zkgroup: Signal's zero-knowledge group credentials, byte-compatible with libsignal.

mod error;
pub mod group_params;
pub mod poksho;
pub mod profile_key;
pub mod profile_key_commitment;
pub mod profile_key_encryption;
pub mod server_params;
pub mod sho;
pub mod uid_encryption;
mod wire;
pub mod zkcredential;

pub use error::{Error, Result};
pub use group_params::{
    GroupIdentifier, GroupMasterKey, GroupPublicParams, GroupSecretParams, ProfileKeyCiphertext,
    UuidCiphertext,
};
pub use profile_key::{ProfileKey, ProfileKeyCommitment, ProfileKeyVersion};
pub use server_params::ServerPublicParams;

#[cfg(test)]
mod oracle;
#[cfg(test)]
mod test_util;
