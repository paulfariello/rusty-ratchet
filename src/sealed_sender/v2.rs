//! Sealed sender v2: one AES-256-GCM-SIV ciphertext shared by every recipient, each
//! recipient getting the message key wrapped with an ElGamal-style ECDH (Barbosa's
//! randomness reuse construction), plus a tag binding it to the sender's identity.

use std::collections::HashMap;

use aes_gcm_siv::aead::{Aead, KeyInit};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use hkdf::Hkdf;
use rand::{CryptoRng, Rng};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::content::UnidentifiedSenderMessageContent;
use super::service_id::{ServiceId, FIXED_WIDTH_LEN};
use crate::address::DeviceId;
use crate::curve::{KeyPair, PrivateKey, PublicKey};
use crate::error::{Error, Result};
use crate::identity::{IdentityKey, IdentityKeyPair};

/// Recipients receive this version whatever the sent format was: the received layout never changed.
pub(super) const RECEIVED_VERSION_BYTE: u8 = 0x22;
const SENT_UUID_VERSION_BYTE: u8 = 0x22;
const SENT_SERVICE_ID_VERSION_BYTE: u8 = 0x23;

const LABEL_R: &[u8] = b"Sealed Sender v2: r (2023-08)";
const LABEL_K: &[u8] = b"Sealed Sender v2: K";
const LABEL_DH: &[u8] = b"Sealed Sender v2: DH";
const LABEL_DH_S: &[u8] = b"Sealed Sender v2: DH-sender";

const MESSAGE_KEY_LEN: usize = 32;
const AUTH_TAG_LEN: usize = 16;
const PUBLIC_KEY_LEN: usize = 32;
const C_AND_AT_LEN: usize = MESSAGE_KEY_LEN + AUTH_TAG_LEN;
const MAX_DEVICE_ID: u32 = 127;
const REGISTRATION_ID_MASK: u16 = 0x3FFF;
const HAS_MORE_DEVICES: u16 = 0x8000;

struct DerivedKeys {
    ephemeral: KeyPair,
    cipher_key: Zeroizing<[u8; 32]>,
}

fn derive_keys(m: &[u8; MESSAGE_KEY_LEN]) -> DerivedKeys {
    let kdf = Hkdf::<Sha256>::new(None, m);
    let mut r = Zeroizing::new([0u8; 32]);
    kdf.expand(LABEL_R, &mut *r)
        .expect("32 bytes is a valid HKDF output length");
    let mut cipher_key = Zeroizing::new([0u8; 32]);
    kdf.expand(LABEL_K, &mut *cipher_key)
        .expect("32 bytes is a valid HKDF output length");
    let private_key = PrivateKey::deserialize(&*r).expect("32 bytes");
    DerivedKeys {
        ephemeral: KeyPair::new(private_key.public_key(), private_key),
        cipher_key,
    }
}

/// `C = KDF(DH(E, R) || E || R) xor M`; the same call unwraps on the recipient side.
fn wrap_message_key(
    our_private: &PrivateKey,
    ephemeral_public: &PublicKey,
    recipient_public: &PublicKey,
    agreement_with: &PublicKey,
    input: &[u8; MESSAGE_KEY_LEN],
) -> Result<Zeroizing<[u8; MESSAGE_KEY_LEN]>> {
    let shared = our_private.calculate_agreement(agreement_with)?;
    let ikm = Zeroizing::new(
        [
            &shared[..],
            &ephemeral_public.serialize(),
            &recipient_public.serialize(),
        ]
        .concat(),
    );
    let mut out = Zeroizing::new([0u8; MESSAGE_KEY_LEN]);
    Hkdf::<Sha256>::new(None, &ikm)
        .expand(LABEL_DH, &mut *out)
        .expect("32 bytes is a valid HKDF output length");
    out.iter_mut().zip(input).for_each(|(o, i)| *o ^= i);
    Ok(out)
}

/// `AT = KDF(DH(S, R) || E || C || S || R)`.
fn authentication_tag(
    our_private: &PrivateKey,
    agreement_with: &PublicKey,
    sender: &IdentityKey,
    recipient: &IdentityKey,
    ephemeral_public: &PublicKey,
    wrapped_key: &[u8; MESSAGE_KEY_LEN],
) -> Result<[u8; AUTH_TAG_LEN]> {
    let shared = our_private.calculate_agreement(agreement_with)?;
    let ikm = Zeroizing::new(
        [
            &shared[..],
            &ephemeral_public.serialize(),
            wrapped_key,
            &sender.serialize(),
            &recipient.serialize(),
        ]
        .concat(),
    );
    let mut out = [0u8; AUTH_TAG_LEN];
    Hkdf::<Sha256>::new(None, &ikm)
        .expand(LABEL_DH_S, &mut out)
        .expect("16 bytes is a valid HKDF output length");
    Ok(out)
}

/// One recipient account and the devices the message is addressed to, with the
/// registration id each device published (the server rejects stale ones).
#[derive(Clone, Debug)]
pub struct MultiRecipient {
    pub service_id: ServiceId,
    pub identity_key: IdentityKey,
    pub devices: Vec<(DeviceId, u16)>,
}

/// Builds the body sent to Signal's multi-recipient endpoint, in the ServiceId format.
/// `excluded` lists accounts the server must know were left out on purpose (e.g. group
/// members without a session yet).
pub fn sealed_sender_multi_recipient_encrypt<R: CryptoRng + Rng>(
    recipients: &[MultiRecipient],
    excluded: &[ServiceId],
    content: &UnidentifiedSenderMessageContent,
    our_identity: &IdentityKeyPair,
    csprng: &mut R,
) -> Result<Vec<u8>> {
    let mut m = Zeroizing::new([0u8; MESSAGE_KEY_LEN]);
    csprng.fill_bytes(&mut *m);
    let keys = derive_keys(&m);
    let e = &keys.ephemeral;

    let ciphertext = Aes256GcmSiv::new(&(*keys.cipher_key).into())
        .encrypt(&Nonce::default(), content.serialized())
        .expect("AES-GCM-SIV encryption of an in-memory buffer cannot fail");

    let mut out = vec![SENT_SERVICE_ID_VERSION_BYTE];
    encode_varint(recipients.len() + excluded.len(), &mut out);
    for recipient in recipients {
        if recipient.devices.is_empty() {
            return Err(Error::InvalidArgument("recipient without devices"));
        }
        out.extend_from_slice(&recipient.service_id.fixed_width_binary());
        let last = recipient.devices.len() - 1;
        for (index, &(device_id, registration_id)) in recipient.devices.iter().enumerate() {
            let device_id = u32::from(device_id);
            if !(1..=MAX_DEVICE_ID).contains(&device_id) {
                return Err(Error::InvalidArgument("device id out of range"));
            }
            if registration_id & !REGISTRATION_ID_MASK != 0 {
                return Err(Error::InvalidArgument("registration id out of range"));
            }
            let flags = if index < last { HAS_MORE_DEVICES } else { 0 };
            out.push(device_id as u8);
            out.extend_from_slice(&(registration_id | flags).to_be_bytes());
        }
        let recipient_key = recipient.identity_key.public_key();
        let c = *wrap_message_key(
            &e.private_key,
            &e.public_key,
            recipient_key,
            recipient_key,
            &m,
        )?;
        let at = authentication_tag(
            our_identity.private_key(),
            recipient_key,
            our_identity.identity_key(),
            &recipient.identity_key,
            &e.public_key,
            &c,
        )?;
        out.extend_from_slice(&c);
        out.extend_from_slice(&at);
    }
    for service_id in excluded {
        out.extend_from_slice(&service_id.fixed_width_binary());
        out.push(0);
    }
    out.extend_from_slice(e.public_key.djb_bytes());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub(super) fn decrypt(
    body: &[u8],
    our_identity: &IdentityKeyPair,
) -> Result<UnidentifiedSenderMessageContent> {
    let malformed = Error::InvalidSealedSender;
    if body.len() < C_AND_AT_LEN + PUBLIC_KEY_LEN {
        return Err(malformed("truncated v2 message"));
    }
    let (c, rest) = body.split_at(MESSAGE_KEY_LEN);
    let (at, rest) = rest.split_at(AUTH_TAG_LEN);
    let (e_pub, ciphertext) = rest.split_at(PUBLIC_KEY_LEN);
    let c: &[u8; MESSAGE_KEY_LEN] = c.try_into().expect("split at length");
    let ephemeral_public = PublicKey::from_djb_bytes(e_pub.try_into().expect("split at length"))?;

    let m = wrap_message_key(
        our_identity.private_key(),
        &ephemeral_public,
        our_identity.public_key(),
        &ephemeral_public,
        c,
    )?;
    let keys = derive_keys(&m);
    if !bool::from(
        keys.ephemeral
            .public_key
            .djb_bytes()
            .ct_eq(ephemeral_public.djb_bytes()),
    ) {
        return Err(malformed("derived ephemeral key does not match"));
    }
    let plaintext = Aes256GcmSiv::new(&(*keys.cipher_key).into())
        .decrypt(&Nonce::default(), ciphertext)
        .map_err(|_| malformed("bad v2 ciphertext"))?;
    let content = UnidentifiedSenderMessageContent::deserialize(&plaintext)?;

    let sender = IdentityKey::new(*content.sender().unvalidated_key());
    let expected = authentication_tag(
        our_identity.private_key(),
        sender.public_key(),
        &sender,
        our_identity.identity_key(),
        &ephemeral_public,
        c,
    )?;
    if !bool::from(expected.ct_eq(at)) {
        return Err(malformed(
            "sender certificate key does not match authentication tag",
        ));
    }
    Ok(content)
}

/// One account in a multi-recipient message. Excluded accounts have no devices.
#[derive(Clone, Debug)]
pub struct SentMessageRecipient<'a> {
    pub devices: Vec<(DeviceId, u16)>,
    c_and_at: &'a [u8],
}

/// A parsed multi-recipient body, as the server sees it: enough to fan it out.
#[derive(Clone, Debug)]
pub struct SealedSenderV2SentMessage<'a> {
    pub version: u8,
    recipients: Vec<(ServiceId, SentMessageRecipient<'a>)>,
    shared: &'a [u8],
}

impl<'a> SealedSenderV2SentMessage<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let malformed = Error::InvalidSealedSender;
        let (&version, mut rest) = data.split_first().ok_or(malformed("empty message"))?;
        if version != SENT_UUID_VERSION_BYTE && version != SENT_SERVICE_ID_VERSION_BYTE {
            return Err(Error::UnknownSealedSenderVersion(version));
        }
        let count = decode_varint(&mut rest)?;

        let mut recipients: Vec<(ServiceId, SentMessageRecipient<'a>)> = Vec::new();
        let mut index_of: HashMap<ServiceId, usize> = HashMap::new();
        for _ in 0..count {
            let service_id = if version == SENT_UUID_VERSION_BYTE {
                ServiceId::aci(*take::<16>(&mut rest)?)
            } else {
                ServiceId::from_fixed_width_binary(take::<FIXED_WIDTH_LEN>(&mut rest)?)
                    .ok_or(malformed("unknown service id kind"))?
            };
            let mut devices = Vec::new();
            loop {
                let device_id = take::<1>(&mut rest)?[0];
                if device_id == 0 {
                    if !devices.is_empty() {
                        return Err(malformed("excluded marker after devices"));
                    }
                    break;
                }
                if u32::from(device_id) > MAX_DEVICE_ID {
                    return Err(malformed("device id out of range"));
                }
                let raw = u16::from_be_bytes(*take::<2>(&mut rest)?);
                devices.push((
                    DeviceId::from(u32::from(device_id)),
                    raw & REGISTRATION_ID_MASK,
                ));
                if raw & HAS_MORE_DEVICES == 0 {
                    break;
                }
            }
            let c_and_at: &[u8] = if devices.is_empty() {
                &[]
            } else {
                take::<C_AND_AT_LEN>(&mut rest)?
            };
            match index_of.get(&service_id) {
                Some(&index) => {
                    let existing = &mut recipients[index].1;
                    if existing.devices.is_empty() || devices.is_empty() {
                        return Err(malformed("recipient redundantly encoded as excluded"));
                    }
                    existing.devices.extend(devices);
                }
                None => {
                    index_of.insert(service_id, recipients.len());
                    recipients.push((service_id, SentMessageRecipient { devices, c_and_at }));
                }
            }
        }
        if rest.len() < PUBLIC_KEY_LEN {
            return Err(malformed("truncated shared part"));
        }
        Ok(Self {
            version,
            recipients,
            shared: rest,
        })
    }

    /// In order of first appearance in the message.
    pub fn recipients(&self) -> impl Iterator<Item = (&ServiceId, &SentMessageRecipient<'a>)> {
        self.recipients
            .iter()
            .map(|(id, recipient)| (id, recipient))
    }

    /// What the server delivers to each of the recipient's devices; `None` for excluded accounts.
    pub fn received_message(&self, recipient: &SentMessageRecipient<'a>) -> Option<Vec<u8>> {
        if recipient.c_and_at.is_empty() {
            return None;
        }
        Some([&[RECEIVED_VERSION_BYTE], recipient.c_and_at, self.shared].concat())
    }
}

fn take<'a, const N: usize>(buf: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    let (head, tail) = buf
        .split_first_chunk::<N>()
        .ok_or(Error::InvalidSealedSender("truncated recipient list"))?;
    *buf = tail;
    Ok(head)
}

fn encode_varint(mut value: usize, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Unsigned protobuf varint limited to 32 bits.
fn decode_varint(buf: &mut &[u8]) -> Result<u32> {
    let mut value: u64 = 0;
    for shift in (0..35).step_by(7) {
        let byte = take::<1>(buf)?[0];
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return u32::try_from(value)
                .map_err(|_| Error::InvalidSealedSender("recipient count too large"));
        }
    }
    Err(Error::InvalidSealedSender("recipient count too large"))
}

#[cfg(test)]
mod tests {
    use rand::rng;
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn the_unwrapped_message_key_is_held_in_a_wiped_buffer() {
        let sender = KeyPair::generate(&mut rng());
        let recipient = KeyPair::generate(&mut rng());
        let m = [9u8; MESSAGE_KEY_LEN];

        let c = *wrap_message_key(
            &sender.private_key,
            &sender.public_key,
            &recipient.public_key,
            &recipient.public_key,
            &m,
        )
        .unwrap();
        let unwrapped: Zeroizing<[u8; MESSAGE_KEY_LEN]> = wrap_message_key(
            &recipient.private_key,
            &sender.public_key,
            &recipient.public_key,
            &sender.public_key,
            &c,
        )
        .unwrap();

        assert_eq!(*unwrapped, m);
    }
}
