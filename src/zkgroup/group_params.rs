//! Group keys derived from the group master key: the group identifier, the blob key and the
//! keys that encrypt member service IDs and profile keys.

use aes_gcm_siv::aead::Aead;
use aes_gcm_siv::{Aes256GcmSiv, KeyInit};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::error::{Error, Result};
use super::profile_key::ProfileKey;
use super::profile_key_encryption::{self, ProfileKeyEncryptionDomain, ProfileKeyStruct};
use super::sho::{sho, ShoExt};
use super::uid_encryption::{self, UidEncryptionDomain, UidStruct};
use super::wire::{public_bytes, wire_struct, Reserved};
use crate::{Aci, ServiceId};

pub const GROUP_MASTER_KEY_LEN: usize = 32;
pub const GROUP_IDENTIFIER_LEN: usize = 32;
const AES_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const PADDING_LENGTH_LEN: usize = 4;

pub type GroupIdentifier = [u8; GROUP_IDENTIFIER_LEN];

#[derive(Clone)]
pub struct GroupMasterKey {
    bytes: [u8; GROUP_MASTER_KEY_LEN],
}

impl Drop for GroupMasterKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl PartialEq for GroupMasterKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(&other.bytes).into()
    }
}

impl Eq for GroupMasterKey {}

wire_struct!(GroupMasterKey { bytes });

impl std::fmt::Debug for GroupMasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GroupMasterKey(..)")
    }
}

impl GroupMasterKey {
    pub fn new(bytes: [u8; GROUP_MASTER_KEY_LEN]) -> Self {
        Self { bytes }
    }

    pub fn bytes(&self) -> [u8; GROUP_MASTER_KEY_LEN] {
        self.bytes
    }
}

#[derive(Clone)]
pub struct GroupSecretParams {
    reserved: Reserved,
    master_key: GroupMasterKey,
    group_id: GroupIdentifier,
    blob_key: [u8; AES_KEY_LEN],
    pub(crate) uid_enc_key_pair: uid_encryption::KeyPair,
    pub(crate) profile_key_enc_key_pair: profile_key_encryption::KeyPair,
}

wire_struct!(GroupSecretParams {
    reserved,
    master_key,
    group_id,
    blob_key,
    uid_enc_key_pair,
    profile_key_enc_key_pair
});
public_bytes!(GroupSecretParams);

impl Drop for GroupSecretParams {
    fn drop(&mut self) {
        self.blob_key.zeroize();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupPublicParams {
    reserved: Reserved,
    group_id: GroupIdentifier,
    pub(crate) uid_enc_public_key: uid_encryption::PublicKey,
    pub(crate) profile_key_enc_public_key: profile_key_encryption::PublicKey,
}

wire_struct!(GroupPublicParams {
    reserved,
    group_id,
    uid_enc_public_key,
    profile_key_enc_public_key
});
public_bytes!(GroupPublicParams);

/// A member's service ID as stored in the group state on the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UuidCiphertext {
    reserved: Reserved,
    pub(crate) ciphertext: uid_encryption::Ciphertext,
}

wire_struct!(UuidCiphertext {
    reserved,
    ciphertext
});
public_bytes!(UuidCiphertext);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileKeyCiphertext {
    reserved: Reserved,
    pub(crate) ciphertext: profile_key_encryption::Ciphertext,
}

wire_struct!(ProfileKeyCiphertext {
    reserved,
    ciphertext
});
public_bytes!(ProfileKeyCiphertext);

impl GroupSecretParams {
    /// A fresh group: the master key is derived from `randomness`.
    pub fn generate(randomness: [u8; 32]) -> Self {
        let master_key = GroupMasterKey::new(
            sho(
                b"Signal_ZKGroup_20200424_Random_GroupSecretParams_Generate",
                &randomness,
            )
            .squeeze_array(),
        );
        Self::derive_from_master_key(master_key)
    }

    pub fn derive_from_master_key(master_key: GroupMasterKey) -> Self {
        let mut sho = sho(
            b"Signal_ZKGroup_20200424_GroupMasterKey_GroupSecretParams_DeriveFromMasterKey",
            &master_key.bytes,
        );
        let group_id = sho.squeeze_array();
        let blob_key = sho.squeeze_array();
        let uid_enc_key_pair = uid_encryption::KeyPair::derive(&mut sho);
        let profile_key_enc_key_pair = profile_key_encryption::KeyPair::derive(&mut sho);
        Self {
            reserved: Reserved::default(),
            master_key,
            group_id,
            blob_key,
            uid_enc_key_pair,
            profile_key_enc_key_pair,
        }
    }

    pub fn master_key(&self) -> GroupMasterKey {
        self.master_key.clone()
    }

    pub fn group_identifier(&self) -> GroupIdentifier {
        self.group_id
    }

    pub fn public_params(&self) -> GroupPublicParams {
        GroupPublicParams {
            reserved: Reserved::default(),
            group_id: self.group_id,
            uid_enc_public_key: self.uid_enc_key_pair.public_key(),
            profile_key_enc_public_key: self.profile_key_enc_key_pair.public_key(),
        }
    }

    pub fn encrypt_service_id(&self, service_id: ServiceId) -> UuidCiphertext {
        UuidCiphertext::new(
            self.uid_enc_key_pair
                .encrypt(&UidStruct::from_service_id(service_id)),
        )
    }

    pub fn decrypt_service_id(&self, ciphertext: UuidCiphertext) -> Result<ServiceId> {
        UidEncryptionDomain::decrypt(&self.uid_enc_key_pair, &ciphertext.ciphertext)
    }

    pub fn encrypt_profile_key(
        &self,
        profile_key: &ProfileKey,
        owner: Aci,
    ) -> ProfileKeyCiphertext {
        let attribute = ProfileKeyStruct::new(profile_key.bytes, owner.uuid_bytes());
        ProfileKeyCiphertext::new(self.profile_key_enc_key_pair.encrypt(&attribute))
    }

    pub fn decrypt_profile_key(
        &self,
        ciphertext: ProfileKeyCiphertext,
        owner: Aci,
    ) -> Result<ProfileKey> {
        ProfileKeyEncryptionDomain::decrypt(
            &self.profile_key_enc_key_pair,
            &ciphertext.ciphertext,
            owner.uuid_bytes(),
        )
        .map(ProfileKey::create)
    }

    /// `AES-256-GCM-SIV(blob_key, nonce, plaintext) || nonce || 0x00`, the trailing byte being
    /// reserved for a future format.
    pub fn encrypt_blob(&self, randomness: [u8; 32], plaintext: &[u8]) -> Vec<u8> {
        let nonce: [u8; NONCE_LEN] = sho(
            b"Signal_ZKGroup_20200424_Random_GroupSecretParams_EncryptBlob",
            &randomness,
        )
        .squeeze_array();
        let mut out = Aes256GcmSiv::new(&self.blob_key.into())
            .encrypt(&nonce.into(), plaintext)
            .expect("AES-GCM-SIV encrypts any blob that fits in memory");
        out.extend_from_slice(&nonce);
        out.push(0);
        out
    }

    /// Prefixes the plaintext with the padding length (u32, big-endian) and appends that many
    /// zero bytes, hiding the true length of group attributes.
    pub fn encrypt_blob_with_padding(
        &self,
        randomness: [u8; 32],
        plaintext: &[u8],
        padding_len: u32,
    ) -> Vec<u8> {
        let mut padded =
            Vec::with_capacity(PADDING_LENGTH_LEN + plaintext.len() + padding_len as usize);
        padded.extend_from_slice(&padding_len.to_be_bytes());
        padded.extend_from_slice(plaintext);
        padded.resize(padded.len() + padding_len as usize, 0);
        self.encrypt_blob(randomness, &padded)
    }

    pub fn decrypt_blob(&self, blob: &[u8]) -> Result<Vec<u8>> {
        // The reserved byte is ignored on input, as libsignal does.
        let (_, rest) = blob.split_last().ok_or(Error::Verification)?;
        let (ciphertext, nonce) = rest
            .split_last_chunk::<NONCE_LEN>()
            .ok_or(Error::Verification)?;
        if ciphertext.len() < TAG_LEN {
            return Err(Error::Verification);
        }
        Aes256GcmSiv::new(&self.blob_key.into())
            .decrypt(nonce.into(), ciphertext)
            .map_err(|_| Error::Verification)
    }

    pub fn decrypt_blob_with_padding(&self, blob: &[u8]) -> Result<Vec<u8>> {
        let mut plaintext = self.decrypt_blob(blob)?;
        let (padding_len, body) = plaintext
            .split_first_chunk::<PADDING_LENGTH_LEN>()
            .ok_or(Error::Verification)?;
        let padding_len =
            usize::try_from(u32::from_be_bytes(*padding_len)).map_err(|_| Error::Verification)?;
        if body.len() < padding_len {
            return Err(Error::Verification);
        }
        plaintext.truncate(plaintext.len() - padding_len);
        plaintext.drain(..PADDING_LENGTH_LEN);
        Ok(plaintext)
    }
}

impl UuidCiphertext {
    pub(crate) fn new(ciphertext: uid_encryption::Ciphertext) -> Self {
        Self {
            reserved: Reserved::default(),
            ciphertext,
        }
    }
}

impl ProfileKeyCiphertext {
    pub(crate) fn new(ciphertext: profile_key_encryption::Ciphertext) -> Self {
        Self {
            reserved: Reserved::default(),
            ciphertext,
        }
    }
}

impl GroupPublicParams {
    pub fn group_identifier(&self) -> GroupIdentifier {
        self.group_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkgroup::test_util::{test_array_16, test_array_32, tohex, unhex};
    use crate::Pni;

    fn group() -> GroupSecretParams {
        GroupSecretParams::derive_from_master_key(GroupMasterKey::new(test_array_32(100)))
    }

    #[test]
    fn group_identifier_matches_libsignal_vector() {
        assert_eq!(
            tohex(&group().public_params().group_identifier()),
            // base64 "hOJWcwVI+LoJBpsiPszBM/WZ+YJ+3HCE+JIeSnDNnkw="
            "84e256730548f8ba09069b223eccc133f599f9827edc7084f8921e4a70cd9e4c"
        );
    }

    #[test]
    fn serialized_lengths_match_libsignal() {
        let group = group();
        assert_eq!(group.serialize().len(), 289);
        assert_eq!(group.public_params().serialize().len(), 97);
        let parsed = GroupSecretParams::deserialize(&group.serialize()).unwrap();
        assert_eq!(parsed.public_params(), group.public_params());
        assert!(GroupSecretParams::deserialize(&[0x81; 289]).is_err());
        assert!(GroupSecretParams::deserialize(&[0x81; 5]).is_err());
    }

    #[test]
    fn blob_encryption_matches_libsignal_vectors() {
        let group = group();
        let plaintext = unhex("0102030405060708111213141516171819");
        let blob = group.encrypt_blob_with_padding(test_array_32(200), &plaintext, 0);
        assert_eq!(
            tohex(&blob),
            "dd4d032ca9bb75a4a78541b90cb4e95743f3b0dabfc7e11101b098e34f6cf651\
             3940a04c1f20a302692afdc7087f10196000"
        );
        assert_eq!(
            group.decrypt_blob_with_padding(&blob),
            Ok(plaintext.clone())
        );

        let padded_with_257 = unhex(
            "5cb5b7bff06e85d929f3511fd194e638cf32a47663868bc8e64d98fb1bbe435e\
             bd21c763ce2d42e85a1b2c169f12f9818ddadcf4b491398b7c5d46a224e15827\
             49f5e2a4a2294caaaaab843a1b7cf6426fd543d09ff32a4ba5f319ca4442b4da\
             34b3e2b5b4f8a52fdc4b484ea86b33db3ebb758dbd9614178f0e4e1f9b2b914f\
             1e786936b62ed2b58b7ae3cb3e7ae0835b9516959837406662b85eac740cef83\
             b60b5aaeaaab95643c2bef8ce87358fabff9d690052beb9e52d0c947e7c986b2\
             f3ce3b7161cec72c08e2c4ade3debe3792d736c0457bc352afb8b6caa48a5b92\
             c1ec05ba808ba8f94c6572ebbf29818912344987573de419dbcc7f1ea0e4b2dd\
             4077b76b381819747ac332e46fa23abfc3338e2f4b081a8a53cba0988eef1167\
             64d944f1ce3f20a302692afdc7087f10196000",
        );
        assert_eq!(
            group.decrypt_blob_with_padding(&padded_with_257),
            Ok(plaintext)
        );
    }

    #[test]
    fn padded_blob_matches_libsignal_vectors() {
        let group = GroupSecretParams::generate([0; 32]);
        let cases = [
            (0, "3798afe9c65ffb35a63b2c048b16f19dd50ee9acc33cc925667a9abad4d4c6f86675fa8e32243e0831203700"),
            (8, "880a70e071b33f81e1219842c8514f34901abb734c191292ac325455d898da000484080099c620f86675fa8e32243e0831203700"),
        ];
        for (padding, hex) in cases {
            let blob = group.encrypt_blob_with_padding([0; 32], b"secret team", padding);
            assert_eq!(tohex(&blob), hex);
            assert_eq!(
                group.decrypt_blob_with_padding(&blob),
                Ok(b"secret team".to_vec())
            );
        }
    }

    #[test]
    fn rejects_tampered_short_and_overpadded_blobs() {
        let group = group();
        let mut blob = group.encrypt_blob([1; 32], b"title");
        assert!(group.decrypt_blob(&blob[..NONCE_LEN + TAG_LEN]).is_err());
        assert!(group.decrypt_blob(&[]).is_err());
        blob[0] ^= 1;
        assert!(group.decrypt_blob(&blob).is_err());

        let mut overpadded = 100u32.to_be_bytes().to_vec();
        overpadded.extend_from_slice(b"short");
        let blob = group.encrypt_blob([1; 32], &overpadded);
        assert!(group.decrypt_blob_with_padding(&blob).is_err());
        let blob = group.encrypt_blob([1; 32], &[0, 0, 0]);
        assert!(group.decrypt_blob_with_padding(&blob).is_err());
    }

    #[test]
    fn service_ids_and_profile_keys_round_trip() {
        let group = group();
        let aci = Aci::from_uuid_bytes(test_array_16(0));
        for service_id in [
            ServiceId::from(aci),
            Pni::from_uuid_bytes(test_array_16(100)).into(),
        ] {
            let ciphertext = group.encrypt_service_id(service_id);
            let parsed = UuidCiphertext::deserialize(&ciphertext.serialize()).unwrap();
            assert_eq!(ciphertext.serialize().len(), 65);
            assert_eq!(group.decrypt_service_id(parsed), Ok(service_id));
        }
        let profile_key = ProfileKey::create(test_array_32(100));
        let ciphertext = group.encrypt_profile_key(&profile_key, aci);
        assert_eq!(ciphertext.serialize().len(), 65);
        let parsed = ProfileKeyCiphertext::deserialize(&ciphertext.serialize()).unwrap();
        assert_eq!(group.decrypt_profile_key(parsed, aci), Ok(profile_key));
    }
}
