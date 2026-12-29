//! Sealed sender v1: one ephemeral ECDH hides the sender's identity key, a second
//! static ECDH with that key protects the content (signal.org/blog/sealed-sender).

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use prost::Message;
use rand::{CryptoRng, Rng};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::content::UnidentifiedSenderMessageContent;
use super::proto;
use crate::curve::{KeyPair, PublicKey};
use crate::error::{Error, Result};
use crate::identity::{IdentityKey, IdentityKeyPair};

pub(super) const VERSION_BYTE: u8 = 0x11;
const SALT_PREFIX: &[u8] = b"UnidentifiedDelivery";
const MAC_LEN: usize = 10;
const KEY_LEN: usize = 32;

struct Keys {
    chain_key: Zeroizing<[u8; KEY_LEN]>,
    cipher_key: Zeroizing<[u8; KEY_LEN]>,
    mac_key: Zeroizing<[u8; KEY_LEN]>,
}

fn derive(salt: &[u8], shared_secret: &[u8]) -> Keys {
    let mut okm = Zeroizing::new([0u8; 3 * KEY_LEN]);
    Hkdf::<Sha256>::new(Some(salt), shared_secret)
        .expand(&[], &mut *okm)
        .expect("96 bytes is a valid HKDF-SHA256 output length");
    let part = |index: usize| {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&okm[index * KEY_LEN..(index + 1) * KEY_LEN]);
        key
    };
    Keys {
        chain_key: part(0),
        cipher_key: part(1),
        mac_key: part(2),
    }
}

/// The salt always lists the recipient's identity first, then the ephemeral key.
fn ephemeral_keys(
    ephemeral: &crate::curve::PrivateKey,
    ephemeral_public: &PublicKey,
    recipient_public: &PublicKey,
    agreement_with: &PublicKey,
) -> Result<Keys> {
    let salt = [
        SALT_PREFIX,
        &recipient_public.serialize(),
        &ephemeral_public.serialize(),
    ]
    .concat();
    let shared = ephemeral.calculate_agreement(agreement_with)?;
    Ok(derive(&salt, &*shared))
}

/// Only the cipher and MAC keys are used; the first 32 bytes mirror the ephemeral layer.
fn static_keys(
    our_private: &crate::curve::PrivateKey,
    their_public: &PublicKey,
    chain_key: &[u8; KEY_LEN],
    encrypted_static: &[u8],
) -> Result<Keys> {
    let salt = [&chain_key[..], encrypted_static].concat();
    let shared = our_private.calculate_agreement(their_public)?;
    Ok(derive(&salt, &*shared))
}

fn ctr_hmac_encrypt(plaintext: &[u8], keys: &Keys) -> Vec<u8> {
    let mut ciphertext = plaintext.to_vec();
    ctr::Ctr32BE::<Aes256>::new(&(*keys.cipher_key).into(), &[0u8; 16].into())
        .apply_keystream(&mut ciphertext);
    let tag = hmac(&keys.mac_key, &ciphertext);
    ciphertext.extend_from_slice(&tag[..MAC_LEN]);
    ciphertext
}

fn ctr_hmac_decrypt(data: &[u8], keys: &Keys, what: &'static str) -> Result<Vec<u8>> {
    if data.len() < MAC_LEN {
        return Err(Error::InvalidSealedSender(what));
    }
    let (ciphertext, tag) = data.split_at(data.len() - MAC_LEN);
    if !bool::from(hmac(&keys.mac_key, ciphertext)[..MAC_LEN].ct_eq(tag)) {
        return Err(Error::InvalidSealedSender(what));
    }
    let mut plaintext = ciphertext.to_vec();
    ctr::Ctr32BE::<Aes256>::new(&(*keys.cipher_key).into(), &[0u8; 16].into())
        .apply_keystream(&mut plaintext);
    Ok(plaintext)
}

fn hmac(key: &[u8; KEY_LEN], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Seals `content` for one recipient identity. No session or store is involved.
pub fn sealed_sender_encrypt_from_usmc<R: CryptoRng + Rng>(
    their_identity: &IdentityKey,
    content: &UnidentifiedSenderMessageContent,
    our_identity: &IdentityKeyPair,
    csprng: &mut R,
) -> Result<Vec<u8>> {
    let recipient = their_identity.public_key();
    let ephemeral = KeyPair::generate(csprng);
    let eph = ephemeral_keys(
        &ephemeral.private_key,
        &ephemeral.public_key,
        recipient,
        recipient,
    )?;
    let encrypted_static = ctr_hmac_encrypt(&our_identity.public_key().serialize(), &eph);
    let stat = static_keys(
        our_identity.private_key(),
        recipient,
        &eph.chain_key,
        &encrypted_static,
    )?;
    let encrypted_message = ctr_hmac_encrypt(content.serialized(), &stat);

    let mut out = vec![VERSION_BYTE];
    proto::UnidentifiedSenderMessage {
        ephemeral_public: Some(ephemeral.public_key.serialize().to_vec()),
        encrypted_static: Some(encrypted_static),
        encrypted_message: Some(encrypted_message),
    }
    .encode(&mut out)
    .expect("Vec grows as needed");
    Ok(out)
}

pub(super) fn decrypt(
    body: &[u8],
    our_identity: &IdentityKeyPair,
) -> Result<UnidentifiedSenderMessageContent> {
    let malformed = Error::InvalidSealedSender;
    let message =
        proto::UnidentifiedSenderMessage::decode(body).map_err(|_| malformed("bad v1 encoding"))?;
    let ephemeral_public = PublicKey::deserialize(
        message
            .ephemeral_public
            .as_deref()
            .ok_or(malformed("missing ephemeral key"))?,
    )?;
    let encrypted_static = message
        .encrypted_static
        .ok_or(malformed("missing encrypted static key"))?;
    let encrypted_message = message
        .encrypted_message
        .ok_or(malformed("missing encrypted message"))?;

    let eph = ephemeral_keys(
        our_identity.private_key(),
        &ephemeral_public,
        our_identity.public_key(),
        &ephemeral_public,
    )?;
    let static_key_bytes = ctr_hmac_decrypt(&encrypted_static, &eph, "bad static key MAC")?;
    let sender_key = PublicKey::deserialize(&static_key_bytes)?;
    let stat = static_keys(
        our_identity.private_key(),
        &sender_key,
        &eph.chain_key,
        &encrypted_static,
    )?;
    let plaintext = ctr_hmac_decrypt(&encrypted_message, &stat, "bad message MAC")?;
    let content = UnidentifiedSenderMessageContent::deserialize(&plaintext)?;
    if !bool::from(
        static_key_bytes
            .as_slice()
            .ct_eq(&content.sender().unvalidated_key().serialize()),
    ) {
        return Err(malformed(
            "sender certificate key does not match message key",
        ));
    }
    Ok(content)
}
