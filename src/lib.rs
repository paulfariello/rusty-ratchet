//! Signal protocol cryptography: identity keys, X3DH and PQXDH, Double Ratchet and SPQR,
//! Signal v3 and v4 messages, retry requests and safety numbers, plus sealed sender and sender
//! keys behind the `sealed-sender` and `sender-keys` features, and message backup keys and
//! archives behind `message-backup`.
//!
//! **Probably not for production use.** This crate builds on well-known cryptographic primitives
//! and is checked against libsignal as a test oracle, but the crate as a whole has not been
//! reviewed by a cryptographer. It exists only because publishing a crate that depends on
//! Signal's official implementation (libsignal) is impractical.

mod address;
mod cipher;
mod curve;
mod decryption_error;
mod error;
mod fingerprint;
mod identity;
pub mod kem;
mod message;
#[cfg(feature = "message-backup")]
mod message_backup;
mod policy;
mod proto;
mod ratchet;
#[cfg(feature = "sealed-sender")]
pub mod sealed_sender;
#[cfg(feature = "sender-keys")]
mod sender_keys;
mod service_id;
mod session;
mod spqr;
mod state;
mod store;
#[cfg(feature = "zkgroup")]
pub mod zkgroup;

pub use address::{DeviceId, KyberPreKeyId, PreKeyId, ProtocolAddress, SignedPreKeyId};
pub use cipher::{
    message_decrypt, message_decrypt_with_local_address, message_decrypt_with_policy,
    message_encrypt, message_encrypt_at, message_encrypt_with_local_address,
    message_encrypt_with_policy, message_encrypt_with_rng, Decrypted,
};
pub use curve::{KeyPair, PrivateKey, PublicKey};
pub use decryption_error::{CiphertextMessageType, DecryptionErrorMessage, PlaintextContent};
pub use error::{BoxError, Error, Result};
pub use fingerprint::{
    DisplayableFingerprint, Fingerprint, ScannableFingerprint, SAFETY_NUMBER_ITERATIONS,
    SAFETY_NUMBER_VERSION,
};
pub use identity::{IdentityKey, IdentityKeyPair};
pub use message::CiphertextMessage;
#[cfg(feature = "message-backup")]
pub use message_backup::{
    authenticate, seal, ArchiveError, Authenticated, BackupId, BackupKey, Decryptor,
    MessageBackupKey,
};
pub use policy::ProtocolPolicy;
pub use service_id::{Aci, Pni, ServiceId};
pub use session::{
    process_pq_prekey_bundle, process_pq_prekey_bundle_at, process_prekey_bundle,
    process_prekey_bundle_at,
};
pub use state::{
    KyberPreKeyKind, KyberPreKeyRecord, PqPreKeyBundle, PreKeyBundle, PreKeyRecord, SessionRecord,
    SignedPreKeyRecord,
};
pub use store::CryptoStore;

#[cfg(feature = "sender-keys")]
pub use sender_keys::{
    create_sender_key_distribution_message, group_decrypt, group_encrypt,
    process_sender_key_distribution_message, DistributionId, SenderKeyDistributionMessage,
    SenderKeyMessage, SenderKeyRecord, SenderKeyStore,
};

#[cfg(test)]
mod interop;
