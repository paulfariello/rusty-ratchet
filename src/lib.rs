//! Signal protocol cryptography: identity keys, X3DH, Double Ratchet, Signal v3 messages and safety numbers.

mod address;
mod cipher;
mod curve;
mod error;
mod fingerprint;
mod identity;
mod message;
mod proto;
mod ratchet;
mod session;
mod state;
mod store;

pub use address::{DeviceId, PreKeyId, ProtocolAddress, SignedPreKeyId};
pub use cipher::{message_decrypt, message_encrypt};
pub use curve::{KeyPair, PublicKey};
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

#[cfg(test)]
mod interop;
