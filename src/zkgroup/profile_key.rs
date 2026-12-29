//! A user's profile key and the values derived from it for the server and for groups.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::error::{Error, Result};
use super::profile_key_commitment::{Commitment, CommitmentWithSecretNonce};
use super::profile_key_encryption::{key_and_uuid, ProfileKeyStruct, PROFILE_KEY_LEN};
use super::sho::{sho, ShoExt};
use super::wire::{public_bytes, wire_struct, Reserved};
use crate::Aci;

pub const ACCESS_KEY_LEN: usize = 16;
pub const PROFILE_KEY_VERSION_LEN: usize = 32;

#[derive(Clone)]
pub struct ProfileKey {
    pub bytes: [u8; PROFILE_KEY_LEN],
}

impl Drop for ProfileKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl PartialEq for ProfileKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(&other.bytes).into()
    }
}

impl Eq for ProfileKey {}

impl std::fmt::Debug for ProfileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProfileKey(..)")
    }
}

/// Published on the account so the server can check credential requests against it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileKeyCommitment {
    reserved: Reserved,
    pub(crate) commitment: Commitment,
}

wire_struct!(ProfileKeyCommitment {
    reserved,
    commitment
});

public_bytes!(ProfileKeyCommitment);

/// Names the profile version encrypted under this key; sent to the server as lowercase hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileKeyVersion {
    pub bytes: [u8; PROFILE_KEY_VERSION_LEN],
}

impl ProfileKeyVersion {
    pub fn hex(&self) -> String {
        self.bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Exactly 64 hex digits of either case, as libsignal parses them. `u8::from_str_radix`
    /// would also take a sign, so one version would have several encodings.
    pub fn from_hex(hex: &str) -> Result<Self> {
        let invalid = Error::Deserialization("ProfileKeyVersion");
        let digit = |c: u8| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(invalid),
        };
        if hex.len() != 2 * PROFILE_KEY_VERSION_LEN {
            return Err(invalid);
        }
        let (pairs, _) = hex.as_bytes().as_chunks::<2>();
        let mut bytes = [0; PROFILE_KEY_VERSION_LEN];
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = (digit(*high)? << 4) | digit(*low)?;
        }
        Ok(Self { bytes })
    }
}

impl ProfileKey {
    pub fn generate(randomness: [u8; 32]) -> Self {
        Self {
            bytes: sho(
                b"Signal_ZKGroup_20200424_Random_ProfileKey_Generate",
                &randomness,
            )
            .squeeze_array(),
        }
    }

    pub fn create(bytes: [u8; PROFILE_KEY_LEN]) -> Self {
        Self { bytes }
    }

    pub fn commitment(&self, owner: Aci) -> ProfileKeyCommitment {
        let uuid = owner.uuid_bytes();
        let profile_key = ProfileKeyStruct::new(self.bytes, uuid);
        ProfileKeyCommitment {
            reserved: Reserved::default(),
            commitment: CommitmentWithSecretNonce::new(&profile_key, uuid).commitment,
        }
    }

    pub fn version(&self, owner: Aci) -> ProfileKeyVersion {
        ProfileKeyVersion {
            bytes: sho(
                b"Signal_ZKGroup_20200424_ProfileKeyAndUid_ProfileKey_GetProfileKeyVersion",
                &key_and_uuid(self.bytes, owner.uuid_bytes()),
            )
            .squeeze_array(),
        }
    }

    /// The unidentified-access key: AES-256 of the block `0..0 02` under the profile key.
    pub fn derive_access_key(&self) -> [u8; ACCESS_KEY_LEN] {
        let cipher = aes::Aes256Enc::new(&self.bytes.into());
        let mut block = [0u8; ACCESS_KEY_LEN];
        block[ACCESS_KEY_LEN - 1] = 2;
        let mut block = block.into();
        cipher.encrypt_block(&mut block);
        block.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkgroup::test_util::unhex_array;

    #[test]
    fn version_matches_libsignal_vectors() {
        let cases = [
            (
                [0xa; 16],
                [1; 32],
                "540169ba2813a4d92326faec4a07de372db4319ab3bb812827019fc8a771a38f",
            ),
            (
                [0xb; 16],
                [2; 32],
                "4a471108a53e1b278f43be5a8d18c6b5f26cd038ebec80c2cf3058059f3e8950",
            ),
        ];
        for (uuid, key, hex) in cases {
            let version = ProfileKey::create(key).version(Aci::from_uuid_bytes(uuid));
            assert_eq!(version.hex(), hex);
            assert_eq!(ProfileKeyVersion::from_hex(hex), Ok(version));
        }
        assert!(ProfileKeyVersion::from_hex(&"zz".repeat(32)).is_err());
        assert!(ProfileKeyVersion::from_hex("00").is_err());
    }

    #[test]
    fn version_hex_is_exactly_sixty_four_digits_of_either_case() {
        let lower = "540169ba2813a4d92326faec4a07de372db4319ab3bb812827019fc8a771a38f";
        let version = ProfileKeyVersion::from_hex(lower).unwrap();
        assert_eq!(
            ProfileKeyVersion::from_hex(&lower.to_ascii_uppercase()),
            Ok(version)
        );
        let mixed = format!("{}{}", &lower[..32], lower[32..].to_ascii_uppercase());
        assert_eq!(ProfileKeyVersion::from_hex(&mixed), Ok(version));
        for hostile in [
            "+f".repeat(32),
            "-0".repeat(32),
            " f".repeat(32),
            format!("+{}", &lower[1..]),
            format!("{}g", &lower[..63]),
            format!("0x{}", &lower[2..]),
            lower[..62].to_string(),
            format!("{lower}00"),
            String::new(),
        ] {
            assert!(
                ProfileKeyVersion::from_hex(&hostile).is_err(),
                "{hostile:?}"
            );
        }
    }

    #[test]
    fn access_key_matches_libsignal_vectors() {
        let cases = [
            (
                "b95042a2c2d9e5b3bb09300ee408a172facd96e91b504e043a5a023dc4cff359",
                "24fb96d4a5e333e9d4451205b9e2faed",
            ),
            (
                "26197b17e5a2c36d8c9518c35358f123c476000db6da7565c0d41f6674462c4d",
                "e895c30cf780757d22f7a179708b14a1",
            ),
            (
                "0202020202020202020202020202020202020202020202020202020202020202",
                "5a723acee52c5ea02b92a3a360c09595",
            ),
        ];
        for (key, access_key) in cases {
            assert_eq!(
                ProfileKey::create(unhex_array(key)).derive_access_key(),
                unhex_array::<16>(access_key)
            );
        }
    }

    #[test]
    fn commitment_is_deterministic_and_round_trips() {
        let key = ProfileKey::create([3; 32]);
        let owner = Aci::from_uuid_bytes([4; 16]);
        let commitment = key.commitment(owner);
        assert_eq!(commitment, key.commitment(owner));
        let bytes = commitment.serialize();
        assert_eq!(bytes.len(), 97);
        assert_eq!(ProfileKeyCommitment::deserialize(&bytes), Ok(commitment));
    }
}
