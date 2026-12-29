//! Sealed sender: envelopes that hide the sender from the service, which only
//! routes them. The sender proves who they are to the recipient with a
//! certificate issued by the service.

mod certificate;
mod content;
mod proto;
mod service_id;
mod v1;
mod v2;

use rand::{CryptoRng, Rng};

pub use certificate::{
    SenderCertificate, SenderCertificateSigner, ServerCertificate, TrustRoots,
    ValidatedSenderCertificate,
};
pub use content::{ContentHint, ContentType, UnidentifiedSenderMessageContent};
pub use service_id::{ServiceId, ServiceIdKind};
pub use v1::sealed_sender_encrypt_from_usmc;
pub use v2::{
    sealed_sender_multi_recipient_encrypt, MultiRecipient, SealedSenderV2SentMessage,
    SentMessageRecipient,
};

use crate::address::{DeviceId, PreKeyId, ProtocolAddress};
use crate::cipher::{
    message_decrypt_with_local_address, message_encrypt_with_local_address, Decrypted,
};
use crate::error::{Error, Result};
use crate::identity::IdentityKeyPair;
use crate::message::CiphertextMessage;
use crate::policy::ProtocolPolicy;
use crate::store::CryptoStore;

const V1_MAJOR: u8 = 1;
const V2_MAJOR: u8 = 2;

/// Opens the envelope only: the sender certificate is parsed but not validated, and its
/// sender can be read only from [`SenderCertificate::validated`].
/// Accepts v1 and v2 (as delivered to one recipient).
pub fn sealed_sender_decrypt_to_usmc(
    ciphertext: &[u8],
    our_identity: &IdentityKeyPair,
) -> Result<UnidentifiedSenderMessageContent> {
    let (&version, body) = ciphertext
        .split_first()
        .ok_or(Error::InvalidSealedSender("empty message"))?;
    match version >> 4 {
        // Major version 0 predates the version byte convention and is still accepted by Signal clients.
        0 | V1_MAJOR => v1::decrypt(body, our_identity),
        V2_MAJOR => v2::decrypt(body, our_identity),
        major => Err(Error::UnknownSealedSenderVersion(major)),
    }
}

/// Encrypts `plaintext` on the existing v3 session with `destination`, then seals it with v1:
/// [`sealed_sender_encrypt_with_policy`] with [`ProtocolPolicy::V3Only`].
pub fn sealed_sender_encrypt<S: CryptoStore, R: CryptoRng + Rng>(
    destination: &ProtocolAddress,
    sender_certificate: &SenderCertificate,
    plaintext: &[u8],
    content_hint: ContentHint,
    group_id: Option<Vec<u8>>,
    store: &mut S,
    csprng: &mut R,
) -> Result<Vec<u8>> {
    sealed_sender_encrypt_with_policy(
        destination,
        sender_certificate,
        plaintext,
        content_hint,
        group_id,
        ProtocolPolicy::V3Only,
        store,
        csprng,
    )
}

/// Encrypts `plaintext` on the existing session with `destination` under `policy`, then seals
/// it with v1. A v4 pre key message binds the certificate's address as sender, as libsignal does.
#[allow(clippy::too_many_arguments)]
pub fn sealed_sender_encrypt_with_policy<S: CryptoStore, R: CryptoRng + Rng>(
    destination: &ProtocolAddress,
    sender_certificate: &SenderCertificate,
    plaintext: &[u8],
    content_hint: ContentHint,
    group_id: Option<Vec<u8>>,
    policy: ProtocolPolicy,
    store: &mut S,
    csprng: &mut R,
) -> Result<Vec<u8>> {
    let message = message_encrypt_with_local_address(
        plaintext,
        destination,
        Some(&sender_certificate.own_address()),
        store,
        policy,
        csprng,
    )?;
    let their_identity = store
        .load_session(destination)?
        .as_ref()
        .and_then(|record| record.session_state())
        .ok_or_else(|| Error::SessionNotFound(destination.to_string()))?
        .remote_identity_key()?;
    let content_type = if message.is_prekey() {
        ContentType::PreKeyMessage
    } else {
        ContentType::Message
    };
    let content = UnidentifiedSenderMessageContent::new(
        content_type,
        sender_certificate.clone(),
        message.serialized().to_vec(),
        content_hint,
        group_id,
    );
    let our_identity = store.get_identity_key_pair()?;
    sealed_sender_encrypt_from_usmc(&their_identity, &content, &our_identity, csprng)
}

/// The receiving account and device, to refuse envelopes this device sent itself.
#[derive(Clone, Debug)]
pub struct LocalAddress {
    pub uuid: String,
    pub e164: Option<String>,
    pub device_id: DeviceId,
}

impl LocalAddress {
    /// Whether this very device sent the envelope: the same account, by uuid or by phone
    /// number as libsignal checks, and the same device. The server echoes a device's own
    /// sealed messages back to it; they must not be decrypted as coming from a peer.
    pub fn is_sender(&self, sender: &ValidatedSenderCertificate) -> bool {
        let same_account = sender.sender_uuid() == self.uuid
            || matches!((sender.sender_e164(), &self.e164), (Some(a), Some(b)) if a == b);
        same_account && sender.sender_device_id() == self.device_id
    }

    fn address(&self) -> ProtocolAddress {
        ProtocolAddress::new(self.uuid.clone(), self.device_id)
    }
}

#[derive(Debug)]
pub struct SealedSenderDecryptionResult {
    pub sender_uuid: String,
    pub sender_e164: Option<String>,
    pub sender_device_id: DeviceId,
    pub content_hint: ContentHint,
    pub group_id: Option<Vec<u8>>,
    pub plaintext: Vec<u8>,
    /// The one time pre key consumed, so the caller can replenish its published keys.
    pub used_pre_key: Option<PreKeyId>,
}

/// What [`sealed_sender_decrypt_with_policy`] opened: the validated sender and the session
/// message's plaintext with the pre keys it consumed.
#[derive(Debug)]
#[non_exhaustive]
pub struct SealedSenderDecrypted {
    pub sender: ValidatedSenderCertificate,
    pub content_hint: ContentHint,
    pub group_id: Option<Vec<u8>>,
    pub decrypted: Decrypted,
}

/// [`sealed_sender_decrypt_with_policy`] with [`ProtocolPolicy::V3Only`].
pub fn sealed_sender_decrypt<S: CryptoStore, R: CryptoRng + Rng>(
    ciphertext: &[u8],
    trust_roots: &TrustRoots,
    now_millis: u64,
    local: &LocalAddress,
    store: &mut S,
    csprng: &mut R,
) -> Result<SealedSenderDecryptionResult> {
    let opened = sealed_sender_decrypt_with_policy(
        ciphertext,
        trust_roots,
        now_millis,
        local,
        ProtocolPolicy::V3Only,
        store,
        csprng,
    )?;
    Ok(SealedSenderDecryptionResult {
        sender_uuid: opened.sender.sender_uuid().to_string(),
        sender_e164: opened.sender.sender_e164().map(str::to_string),
        sender_device_id: opened.sender.sender_device_id(),
        content_hint: opened.content_hint,
        group_id: opened.group_id,
        plaintext: opened.decrypted.plaintext,
        used_pre_key: opened.decrypted.pre_key_id,
    })
}

/// Opens the envelope, validates the sender certificate at `now_millis`, refuses envelopes
/// this device sent itself, then decrypts the session message inside through `store` under
/// `policy`, checking that a v4 pre key message names this device as recipient. Sender key
/// and plaintext contents are refused: use [`sealed_sender_decrypt_to_usmc`] and
/// [`SenderCertificate::validated`] for those.
pub fn sealed_sender_decrypt_with_policy<S: CryptoStore, R: CryptoRng + Rng>(
    ciphertext: &[u8],
    trust_roots: &TrustRoots,
    now_millis: u64,
    local: &LocalAddress,
    policy: ProtocolPolicy,
    store: &mut S,
    csprng: &mut R,
) -> Result<SealedSenderDecrypted> {
    let our_identity = store.get_identity_key_pair()?;
    let content = sealed_sender_decrypt_to_usmc(ciphertext, &our_identity)?;
    let sender = content.sender().validated(trust_roots, now_millis)?;
    if local.is_sender(&sender) {
        return Err(Error::SealedSenderSelfSend);
    }

    let message = match content.content_type() {
        ContentType::PreKeyMessage => CiphertextMessage::parse(true, content.contents())?,
        ContentType::Message => CiphertextMessage::parse(false, content.contents())?,
        ContentType::SenderKeyMessage | ContentType::PlaintextContent => {
            return Err(Error::InvalidMessage(
                "sealed content is not a session message",
            ))
        }
    };
    let remote = ProtocolAddress::new(sender.sender_uuid().to_string(), sender.sender_device_id());
    let decrypted = message_decrypt_with_local_address(
        &message,
        &remote,
        Some(&local.address()),
        store,
        policy,
        csprng,
    )?;

    Ok(SealedSenderDecrypted {
        content_hint: content.content_hint(),
        group_id: content.group_id().map(<[u8]>::to_vec),
        sender,
        decrypted,
    })
}

#[cfg(test)]
pub(crate) mod tests_support {
    use prost::Message;
    use rand::rng;

    use super::proto;
    use crate::curve::{PrivateKey, PublicKey};

    /// Signs certificate data `SenderCertificate::new` never produces: uuid bytes and a
    /// server certificate referenced by id.
    pub(crate) fn sign_sender_certificate(
        server_key: &PrivateKey,
        uuid_bytes: Option<Vec<u8>>,
        e164: Option<String>,
        key: PublicKey,
        device: u32,
        expiration: u64,
        server_certificate_id: u32,
    ) -> Vec<u8> {
        let certificate = proto::SenderCertificateData {
            sender_e164: e164,
            sender_uuid: uuid_bytes.map(proto::SenderUuid::UuidBytes),
            sender_device: Some(device),
            expires: Some(expiration),
            identity_key: Some(key.serialize().to_vec()),
            signer: Some(proto::Signer::Id(server_certificate_id)),
        }
        .encode_to_vec();
        let signature = server_key
            .calculate_signature(&certificate, &mut rng())
            .to_vec();
        proto::SenderCertificate {
            certificate: Some(certificate),
            signature: Some(signature),
        }
        .encode_to_vec()
    }
}
