use std::convert::TryFrom;

use hmac::{Hmac, KeyInit, Mac};
use prost::Message;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use super::address::{KyberPreKeyId, PreKeyId, ProtocolAddress, SignedPreKeyId};
use super::curve::PublicKey;
use super::error::{Error, Result};
use super::identity::IdentityKey;
use super::proto;
use super::service_id::ServiceId;

pub const PRE_KYBER_VERSION: u8 = 3;
pub const KYBER_VERSION: u8 = 4;
const MAC_LEN: usize = 8;

/// The low nibble is the writer's current version: v3 sessions keep 0x33 as
/// OMEMO 0.3 peers write it, v4 sessions write 0x44 as libsignal does.
fn version_byte(version: u8) -> u8 {
    (version << 4) | version
}

fn check_version(byte: u8) -> Result<u8> {
    let version = byte >> 4;
    if version == PRE_KYBER_VERSION || version == KYBER_VERSION {
        Ok(version)
    } else {
        Err(Error::InvalidMessage("unsupported message version"))
    }
}

fn mac(mac_key: &[u8], sender: &IdentityKey, receiver: &IdentityKey, body: &[u8]) -> [u8; MAC_LEN] {
    let mut hmac = Hmac::<Sha256>::new_from_slice(mac_key).expect("HMAC accepts any key length");
    hmac.update(&sender.serialize());
    hmac.update(&receiver.serialize());
    hmac.update(body);
    let full = hmac.finalize().into_bytes();
    let mut truncated = [0u8; MAC_LEN];
    truncated.copy_from_slice(&full[..MAC_LEN]);
    truncated
}

/// What a v4 message binds into its MAC: sender then recipient, each as its fixed width
/// service id and a one byte device id. `None` unless both ends are Signal accounts.
pub(crate) fn encode_addresses(
    sender: &ProtocolAddress,
    recipient: &ProtocolAddress,
) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(2 * 18);
    for address in [sender, recipient] {
        let service_id = ServiceId::parse_service_id_string(address.name())?;
        let device = u8::try_from(u32::from(address.device_id())).ok()?;
        bytes.extend_from_slice(&service_id.fixed_width_binary());
        bytes.push(device);
    }
    Some(bytes)
}

#[derive(Clone, Debug)]
pub struct RatchetMessage {
    message_version: u8,
    sender_ratchet_key: PublicKey,
    counter: u32,
    body: Box<[u8]>,
    pq_ratchet: Box<[u8]>,
    addresses: Option<Box<[u8]>>,
    serialized: Box<[u8]>,
}

impl RatchetMessage {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        message_version: u8,
        mac_key: &[u8],
        sender_ratchet_key: PublicKey,
        counter: u32,
        previous_counter: u32,
        body: &[u8],
        sender_identity_key: &IdentityKey,
        receiver_identity_key: &IdentityKey,
        pq_ratchet: &[u8],
        addresses: Option<&[u8]>,
    ) -> Self {
        let structure = proto::RatchetMessageStructure {
            ratchet_key: Some(sender_ratchet_key.serialize().to_vec()),
            counter: Some(counter),
            previous_counter: Some(previous_counter),
            ciphertext: Some(body.to_vec()),
            pq_ratchet: (!pq_ratchet.is_empty()).then(|| pq_ratchet.to_vec()),
            addresses: addresses.map(<[u8]>::to_vec),
        };
        let mut serialized = Vec::with_capacity(1 + structure.encoded_len() + MAC_LEN);
        serialized.push(version_byte(message_version));
        structure
            .encode(&mut serialized)
            .expect("Vec grows as needed");
        let tag = mac(
            mac_key,
            sender_identity_key,
            receiver_identity_key,
            &serialized,
        );
        serialized.extend_from_slice(&tag);
        Self {
            message_version,
            sender_ratchet_key,
            counter,
            body: body.into(),
            pq_ratchet: pq_ratchet.into(),
            addresses: addresses.map(Into::into),
            serialized: serialized.into_boxed_slice(),
        }
    }

    pub fn message_version(&self) -> u8 {
        self.message_version
    }

    pub fn sender_ratchet_key(&self) -> &PublicKey {
        &self.sender_ratchet_key
    }

    pub fn counter(&self) -> u32 {
        self.counter
    }
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Empty when the sender has no SPQR state.
    pub fn pq_ratchet(&self) -> &[u8] {
        &self.pq_ratchet
    }

    /// The sender and recipient the sender bound, see [`encode_addresses`].
    pub fn addresses(&self) -> Option<&[u8]> {
        self.addresses.as_deref()
    }

    pub fn serialized(&self) -> &[u8] {
        &self.serialized
    }

    pub fn verify_mac(
        &self,
        sender_identity_key: &IdentityKey,
        receiver_identity_key: &IdentityKey,
        mac_key: &[u8],
    ) -> bool {
        let (body, received) = self.serialized.split_at(self.serialized.len() - MAC_LEN);
        let expected = mac(mac_key, sender_identity_key, receiver_identity_key, body);
        expected.ct_eq(received).into()
    }
}

impl TryFrom<&[u8]> for RatchetMessage {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        if bytes.len() <= 1 + MAC_LEN {
            return Err(Error::InvalidMessage("message too short"));
        }
        let message_version = check_version(bytes[0])?;
        let structure = proto::RatchetMessageStructure::decode(&bytes[1..bytes.len() - MAC_LEN])
            .map_err(|_| Error::InvalidMessage("bad protobuf"))?;
        let sender_ratchet_key = structure
            .ratchet_key
            .as_deref()
            .ok_or(Error::InvalidMessage("missing ratchet key"))
            .and_then(PublicKey::deserialize)?;
        Ok(Self {
            message_version,
            sender_ratchet_key,
            counter: structure
                .counter
                .ok_or(Error::InvalidMessage("missing counter"))?,
            body: structure
                .ciphertext
                .ok_or(Error::InvalidMessage("missing ciphertext"))?
                .into(),
            pq_ratchet: structure.pq_ratchet.unwrap_or_default().into(),
            addresses: structure.addresses.map(Into::into),
            serialized: bytes.into(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct PreKeyMessage {
    message_version: u8,
    registration_id: u32,
    pre_key_id: Option<PreKeyId>,
    signed_pre_key_id: SignedPreKeyId,
    kyber: Option<KyberPayload>,
    base_key: PublicKey,
    identity_key: IdentityKey,
    message: RatchetMessage,
    serialized: Box<[u8]>,
}

/// The Kyber pre key a v4 session was started with and the (type prefixed) ciphertext for it.
#[derive(Clone, Debug)]
pub struct KyberPayload {
    pub pre_key_id: KyberPreKeyId,
    pub ciphertext: Box<[u8]>,
}

impl PreKeyMessage {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        message_version: u8,
        registration_id: u32,
        pre_key_id: Option<PreKeyId>,
        signed_pre_key_id: SignedPreKeyId,
        kyber: Option<KyberPayload>,
        base_key: PublicKey,
        identity_key: IdentityKey,
        message: RatchetMessage,
    ) -> Self {
        let structure = proto::PreKeyMessageStructure {
            registration_id: Some(registration_id),
            pre_key_id: pre_key_id.map(u32::from),
            signed_pre_key_id: Some(signed_pre_key_id.into()),
            kyber_pre_key_id: kyber.as_ref().map(|kyber| kyber.pre_key_id.into()),
            kyber_ciphertext: kyber.as_ref().map(|kyber| kyber.ciphertext.to_vec()),
            base_key: Some(base_key.serialize().to_vec()),
            identity_key: Some(identity_key.serialize().to_vec()),
            message: Some(message.serialized().to_vec()),
        };
        let mut serialized = Vec::with_capacity(1 + structure.encoded_len());
        serialized.push(version_byte(message_version));
        structure
            .encode(&mut serialized)
            .expect("Vec grows as needed");
        Self {
            message_version,
            registration_id,
            pre_key_id,
            signed_pre_key_id,
            kyber,
            base_key,
            identity_key,
            message,
            serialized: serialized.into_boxed_slice(),
        }
    }

    pub fn message_version(&self) -> u8 {
        self.message_version
    }

    pub fn registration_id(&self) -> u32 {
        self.registration_id
    }

    pub fn pre_key_id(&self) -> Option<PreKeyId> {
        self.pre_key_id
    }

    pub fn signed_pre_key_id(&self) -> SignedPreKeyId {
        self.signed_pre_key_id
    }

    pub fn kyber(&self) -> Option<&KyberPayload> {
        self.kyber.as_ref()
    }

    pub fn base_key(&self) -> &PublicKey {
        &self.base_key
    }

    pub fn identity_key(&self) -> &IdentityKey {
        &self.identity_key
    }

    pub fn message(&self) -> &RatchetMessage {
        &self.message
    }

    pub fn serialized(&self) -> &[u8] {
        &self.serialized
    }
}

impl TryFrom<&[u8]> for PreKeyMessage {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        let first = *bytes
            .first()
            .ok_or(Error::InvalidMessage("empty message"))?;
        let message_version = check_version(first)?;
        let structure = proto::PreKeyMessageStructure::decode(&bytes[1..])
            .map_err(|_| Error::InvalidMessage("bad protobuf"))?;
        let missing = |what| Error::InvalidMessage(what);
        let kyber = match (
            message_version,
            structure.kyber_pre_key_id,
            structure.kyber_ciphertext,
        ) {
            (KYBER_VERSION, Some(id), Some(ciphertext)) => Some(KyberPayload {
                pre_key_id: id.into(),
                ciphertext: ciphertext.into(),
            }),
            (KYBER_VERSION, _, _) => return Err(missing("missing kyber pre key")),
            (_, None, None) => None,
            _ => return Err(Error::InvalidMessage("kyber pre key in a v3 message")),
        };
        Ok(Self {
            message_version,
            registration_id: structure.registration_id.unwrap_or(0),
            pre_key_id: structure.pre_key_id.map(PreKeyId::from),
            signed_pre_key_id: structure
                .signed_pre_key_id
                .map(SignedPreKeyId::from)
                .ok_or_else(|| missing("missing signed pre key id"))?,
            kyber,
            base_key: PublicKey::deserialize(
                structure
                    .base_key
                    .as_deref()
                    .ok_or_else(|| missing("missing base key"))?,
            )?,
            identity_key: IdentityKey::decode(
                structure
                    .identity_key
                    .as_deref()
                    .ok_or_else(|| missing("missing identity key"))?,
            )?,
            message: RatchetMessage::try_from(
                structure
                    .message
                    .as_deref()
                    .ok_or_else(|| missing("missing inner message"))?,
            )?,
            serialized: bytes.into(),
        })
    }
}

#[derive(Clone, Debug)]
pub enum CiphertextMessage {
    RatchetMessage(RatchetMessage),
    PreKeyMessage(PreKeyMessage),
}

impl CiphertextMessage {
    pub fn parse(prekey: bool, bytes: &[u8]) -> Result<Self> {
        Ok(if prekey {
            Self::PreKeyMessage(PreKeyMessage::try_from(bytes)?)
        } else {
            Self::RatchetMessage(RatchetMessage::try_from(bytes)?)
        })
    }

    pub fn is_prekey(&self) -> bool {
        matches!(self, Self::PreKeyMessage(_))
    }

    pub fn serialized(&self) -> &[u8] {
        match self {
            Self::RatchetMessage(message) => message.serialized(),
            Self::PreKeyMessage(message) => message.serialized(),
        }
    }
}
