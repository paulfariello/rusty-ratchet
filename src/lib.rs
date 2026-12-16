//! Signal protocol cryptography: identity keys, X3DH, Double Ratchet, Signal v3 messages and
//! safety numbers, plus sealed sender and sender keys behind the `sealed-sender` and `sender-keys`
//! features.

mod address;
mod cipher;
mod curve;
mod error;
mod fingerprint;
mod identity;
pub mod kem;
mod message;
mod proto;
mod ratchet;
#[cfg(feature = "sealed-sender")]
pub mod sealed_sender;
#[cfg(feature = "sender-keys")]
mod sender_keys;
mod session;
mod state;
mod store;

pub use address::{DeviceId, PreKeyId, ProtocolAddress, SignedPreKeyId};
pub use cipher::{message_decrypt, message_encrypt};
pub use curve::{KeyPair, PrivateKey, PublicKey};
pub use error::Result;
pub use fingerprint::{
    DisplayableFingerprint, Fingerprint, ScannableFingerprint, SAFETY_NUMBER_ITERATIONS,
    SAFETY_NUMBER_VERSION,
};
pub use identity::{IdentityKey, IdentityKeyPair};
pub use message::CiphertextMessage;
pub use session::process_prekey_bundle;
pub use state::{PreKeyBundle, PreKeyRecord, SessionRecord, SignedPreKeyRecord};
pub use store::CryptoStore;

#[cfg(feature = "sender-keys")]
pub use sender_keys::{
    create_sender_key_distribution_message, group_decrypt, group_encrypt,
    process_sender_key_distribution_message, DistributionId, SenderKeyDistributionMessage,
    SenderKeyMessage, SenderKeyRecord, SenderKeyStore,
};

#[cfg(test)]
mod interop;
