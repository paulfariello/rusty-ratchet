//! Verifiable encryption of a profile key, bound to its owner's ACI.

use std::sync::LazyLock;

use curve25519_dalek::ristretto::RistrettoPoint;
use subtle::{ConditionallySelectable, ConstantTimeEq, CtOption};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::error::{Error, Result};
use super::sho::{sho, ShoApi, ShoExt, ShoHmacSha256};
use super::zkcredential::attributes::{self, EncryptionDomain, HiddenAttribute};

pub const PROFILE_KEY_LEN: usize = 32;

/// `M3` binds the key to the owner's UUID; `M4` single-Elligator-encodes the key (minus three
/// bits) so decryption can invert it.
#[allow(non_snake_case)]
#[derive(Clone)]
pub struct ProfileKeyStruct {
    pub(crate) bytes: [u8; PROFILE_KEY_LEN],
    pub(crate) M3: RistrettoPoint,
    pub(crate) M4: RistrettoPoint,
}

impl Zeroize for ProfileKeyStruct {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
        self.M3.zeroize();
        self.M4.zeroize();
    }
}

impl Drop for ProfileKeyStruct {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ProfileKeyStruct {}

impl PartialEq for ProfileKeyStruct {
    fn eq(&self, other: &Self) -> bool {
        (self.bytes.ct_eq(&other.bytes) & self.M3.ct_eq(&other.M3) & self.M4.ct_eq(&other.M4))
            .into()
    }
}

impl Eq for ProfileKeyStruct {}

impl std::fmt::Debug for ProfileKeyStruct {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileKeyStruct").finish_non_exhaustive()
    }
}

impl ProfileKeyStruct {
    pub fn new(bytes: [u8; PROFILE_KEY_LEN], uuid: [u8; 16]) -> Self {
        let mut encoded = bytes;
        encoded[0] &= 254;
        encoded[31] &= 63;
        Self {
            bytes,
            M3: calc_m3(bytes, uuid),
            M4: RistrettoPoint::map_to_curve(encoded),
        }
    }
}

pub(crate) fn key_and_uuid(bytes: [u8; PROFILE_KEY_LEN], uuid: [u8; 16]) -> [u8; 48] {
    let mut combined = [0u8; 48];
    combined[..PROFILE_KEY_LEN].copy_from_slice(&bytes);
    combined[PROFILE_KEY_LEN..].copy_from_slice(&uuid);
    combined
}

fn calc_m3(bytes: [u8; PROFILE_KEY_LEN], uuid: [u8; 16]) -> RistrettoPoint {
    let mut seed =
        ShoHmacSha256::new(b"Signal_ZKGroup_20200424_ProfileKeyAndUid_ProfileKey_CalcM3");
    seed.absorb_and_ratchet(&key_and_uuid(bytes, uuid));
    seed.get_point_single_elligator()
}

impl HiddenAttribute for ProfileKeyStruct {
    fn to_points(&self) -> [RistrettoPoint; 2] {
        [self.M3, self.M4]
    }
}

pub struct ProfileKeyEncryptionDomain;

static GENERATORS: LazyLock<[RistrettoPoint; 2]> = LazyLock::new(|| {
    let mut s = sho(
        b"Signal_ZKGroup_20200424_Constant_ProfileKeyEncryption_SystemParams_Generate",
        b"",
    );
    [s.get_point(), s.get_point()]
});

impl EncryptionDomain for ProfileKeyEncryptionDomain {
    type Plaintext = ProfileKeyStruct;
    const ID: &'static str = "Signal_ZKGroup_20231011_ProfileKeyEncryption";
    fn generators() -> [RistrettoPoint; 2] {
        *GENERATORS
    }
}

pub type KeyPair = attributes::DomainKeyPair<ProfileKeyEncryptionDomain>;
pub type PublicKey = attributes::DomainPublicKey<ProfileKeyEncryptionDomain>;
pub type Ciphertext = attributes::Ciphertext<ProfileKeyEncryptionDomain>;

impl ProfileKeyEncryptionDomain {
    pub fn decrypt(
        key_pair: &KeyPair,
        ciphertext: &Ciphertext,
        uuid: [u8; 16],
    ) -> Result<[u8; PROFILE_KEY_LEN]> {
        let m4 = key_pair.recover_second_point(ciphertext)?;
        let target_m3 = key_pair.recover_first_point(ciphertext);
        let inverses = m4.map_to_curve_inverse();
        let positive: &[CtOption<[u8; 32]>; 8] = inverses.first_chunk().expect("sixteen inverses");
        decrypt_from_candidates(uuid, target_m3, positive)
    }
}

/// Each Elligator preimage lost three bits at encoding time; exactly one completion of exactly
/// one preimage must reproduce `M3`, checked without branching on secret data.
fn decrypt_from_candidates(
    uuid: [u8; 16],
    target_m3: RistrettoPoint,
    candidates: &[CtOption<[u8; 32]>; 8],
) -> Result<[u8; PROFILE_KEY_LEN]> {
    let mut found = [0u8; PROFILE_KEY_LEN];
    let mut matches = 0u8;
    for candidate in candidates {
        let valid = candidate.is_some();
        let preimage = candidate.unwrap_or([0; 32]);
        for lost_bits in 0u8..8 {
            let mut key = preimage;
            key[0] |= (lost_bits >> 2) & 1;
            key[31] |= ((lost_bits >> 1) & 1) << 7;
            key[31] |= (lost_bits & 1) << 6;
            let hit = valid & calc_m3(key, uuid).ct_eq(&target_m3);
            matches += hit.unwrap_u8();
            found.conditional_assign(&key, hit);
        }
    }
    if matches == 1 {
        Ok(found)
    } else {
        Err(Error::Verification)
    }
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::traits::Identity;
    use subtle::Choice;

    use super::*;
    use crate::zkgroup::test_util::{test_array_16, test_array_32, unhex};
    use crate::zkgroup::wire::{deserialize, serialize};

    #[test]
    fn generators_match_libsignal_hardcoded_params() {
        let mut bytes = serialize(&GENERATORS[0]);
        bytes.extend(serialize(&GENERATORS[1]));
        assert_eq!(
            bytes,
            unhex(
                "f6baa317ce1839c93d617e0cd837d19da9c8a4c520bf7c51b1e6c2cb2a049c61\
                 2e0175894c8730b203ab3bd98ecb2d81abacb65f8a6124f49771d14a9852120c"
            )
        );
    }

    fn key_pair() -> KeyPair {
        KeyPair::derive(&mut sho(
            b"Test_Profile_Key_Encryption",
            &test_array_32(100),
        ))
    }

    #[test]
    fn encryption_matches_libsignal_vector() {
        let key_pair = key_pair();
        let uuid = test_array_16(100);
        let profile_key = ProfileKeyStruct::new(test_array_32(100), uuid);
        let bytes = serialize(&key_pair.encrypt(&profile_key));
        assert_eq!(
            bytes,
            unhex(
                "5618cb4c7d721e012b22f077ef1264f6b143bb597a1d665a70aa84245f246d20\
                 badb97474a56f4b5361aeca9d118b7004e140971990aab2af2432d3f8f7d213a"
            )
        );
        let parsed: Ciphertext = deserialize(&bytes, "ciphertext").unwrap();
        assert_eq!(
            ProfileKeyEncryptionDomain::decrypt(&key_pair, &parsed, uuid),
            Ok(test_array_32(100))
        );
    }

    #[test]
    fn decrypts_keys_with_every_lost_bit_pattern() {
        let key_pair = key_pair();
        let mut s = sho(b"Test_Repeated_ProfileKeyEnc/Dec", b"seed");
        let mut keys: Vec<[u8; 32]> = (0..100).map(|_| s.squeeze_array()).collect();
        keys.extend([0, 1, 2, 3].map(test_array_32));
        keys.push(test_array_32(200));
        for (i, key) in keys.into_iter().enumerate() {
            let uuid = [i as u8; 16];
            let ciphertext = key_pair.encrypt(&ProfileKeyStruct::new(key, uuid));
            assert_eq!(
                ProfileKeyEncryptionDomain::decrypt(&key_pair, &ciphertext, uuid),
                Ok(key)
            );
        }
    }

    #[test]
    fn debug_prints_no_key_material() {
        let key = ProfileKeyStruct::new(test_array_32(100), test_array_16(100));
        assert_eq!(format!("{key:?}"), "ProfileKeyStruct { .. }");
    }

    #[test]
    fn zeroize_wipes_the_key_and_its_points() {
        let mut key = ProfileKeyStruct::new(test_array_32(100), test_array_16(100));
        key.zeroize();
        assert_eq!(key.bytes, [0; PROFILE_KEY_LEN]);
        assert_eq!(key.M3, RistrettoPoint::identity());
        assert_eq!(key.M4, RistrettoPoint::identity());
        crate::zkgroup::test_util::assert_zeroize_on_drop::<ProfileKeyStruct>();
    }

    #[test]
    fn rejects_the_wrong_owner() {
        let key_pair = key_pair();
        let ciphertext = key_pair.encrypt(&ProfileKeyStruct::new([5; 32], [1; 16]));
        assert_eq!(
            ProfileKeyEncryptionDomain::decrypt(&key_pair, &ciphertext, [2; 16]),
            Err(Error::Verification)
        );
    }

    fn candidates(values: [Option<[u8; 32]>; 8]) -> [CtOption<[u8; 32]>; 8] {
        values.map(|v| CtOption::new(v.unwrap_or([0; 32]), Choice::from(v.is_some() as u8)))
    }

    #[test]
    fn candidate_edge_cases_match_libsignal() {
        let uuid = test_array_16(0);
        let target = calc_m3([0; 32], uuid);
        let z = Some([0u8; 32]);
        let n = |b: u8| Some([b; 32]);
        let cases: [([Option<[u8; 32]>; 8], bool); 10] = [
            ([None; 8], false),
            ([z, n(1), n(2), n(3), n(4), n(5), n(6), n(7)], true),
            ([n(0xff), n(1), n(2), n(3), n(4), n(5), n(6), n(7)], false),
            ([z, None, None, None, None, None, None, None], true),
            ([None, None, None, z, None, None, None, None], true),
            ([z, None, n(2), n(3), n(4), n(5), n(6), n(7)], true),
            ([None, n(1), n(2), n(3), n(4), n(5), n(6), n(7)], false),
            ([None, n(1), n(2), None, n(4), n(5), n(6), None], false),
            ([None, z, None, z, None, None, None, None], false),
            ([n(1), z, n(1), z, n(1), n(1), n(1), n(1)], false),
        ];
        for (values, ok) in cases {
            let result = decrypt_from_candidates(uuid, target, &candidates(values));
            assert_eq!(result.is_ok(), ok, "{values:?}");
            if ok {
                assert_eq!(result, Ok([0; 32]));
            }
        }
    }
}
