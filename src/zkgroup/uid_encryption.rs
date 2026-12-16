//! Verifiable encryption of a service ID (ACI or PNI) under a group's key.

use std::sync::LazyLock;

use curve25519_dalek::ristretto::RistrettoPoint;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::{ConditionallySelectable, ConstantTimeEq};

use super::error::{Error, Result};
use super::sho::{sho, ShoApi, ShoExt, ShoHmacSha256};
use super::wire::wire_struct;
use super::zkcredential::attributes::{self, EncryptionDomain, HiddenAttribute};
use crate::{Aci, Pni, ServiceId};

/// `M1` binds the full service ID (so ACIs and PNIs differ); `M2` Lizard-encodes the UUID so
/// decryption can recover it.
#[allow(non_snake_case)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UidStruct {
    pub(crate) uuid_bytes: [u8; 16],
    pub(crate) M1: RistrettoPoint,
    pub(crate) M2: RistrettoPoint,
}

wire_struct!(UidStruct { uuid_bytes, M1, M2 });

/// Namespace of the stand-in PNIs (a v7 UUID minted for the purpose by Signal).
const FALSE_PNI_NAMESPACE: [u8; 16] = [
    0x01, 0x9f, 0xaa, 0x2b, 0x7b, 0xcb, 0x70, 0xc2, 0xac, 0x7f, 0xcd, 0x77, 0x04, 0x14, 0x68, 0x9a,
];

/// RFC 9562 name-based UUID (version 5, SHA-1) over the concatenation of both name parts.
pub(crate) fn v5_uuid(namespace: &[u8], first: &[u8], second: &[u8]) -> [u8; 16] {
    let hash = Sha1::new()
        .chain_update(namespace)
        .chain_update(first)
        .chain_update(second)
        .finalize();
    let mut uuid: [u8; 16] = hash[..16].try_into().expect("SHA-1 is 20 bytes");
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    uuid
}

impl UidStruct {
    /// Stands in for the PNI of an account that has none, so credentials keep one shape. The
    /// salt is hashed first so it reaches SHA-1 only indirectly.
    pub fn for_false_pni_derived_from_aci(aci: Aci, salt: &[u8]) -> Self {
        let hashed_salt = Sha256::digest(salt);
        let false_pni = Pni::from_uuid_bytes(v5_uuid(
            &FALSE_PNI_NAMESPACE,
            &hashed_salt,
            &aci.uuid_bytes(),
        ));
        Self {
            // Never read back; zeros mark that it holds no real UUID.
            uuid_bytes: [0; 16],
            ..Self::from_service_id(false_pni.into())
        }
    }

    pub fn from_service_id(service_id: ServiceId) -> Self {
        let uuid_bytes = service_id.uuid_bytes();
        Self {
            uuid_bytes,
            M1: Self::calc_m1(service_id),
            M2: RistrettoPoint::lizard_encode::<Sha256>(&uuid_bytes),
        }
    }

    pub(crate) fn calc_m1(service_id: ServiceId) -> RistrettoPoint {
        let mut seed = ShoHmacSha256::new(b"Signal_ZKGroup_20200424_UID_CalcM1");
        seed.absorb_and_ratchet(&service_id.binary());
        seed.get_point()
    }
}

impl HiddenAttribute for UidStruct {
    fn to_points(&self) -> [RistrettoPoint; 2] {
        [self.M1, self.M2]
    }
}

pub struct UidEncryptionDomain;

static GENERATORS: LazyLock<[RistrettoPoint; 2]> = LazyLock::new(|| {
    let mut s = sho(
        b"Signal_ZKGroup_20200424_Constant_UidEncryption_SystemParams_Generate",
        b"",
    );
    [s.get_point(), s.get_point()]
});

impl EncryptionDomain for UidEncryptionDomain {
    type Plaintext = UidStruct;
    const ID: &'static str = "Signal_ZKGroup_20230419_UidEncryption";
    fn generators() -> [RistrettoPoint; 2] {
        *GENERATORS
    }
}

pub type KeyPair = attributes::DomainKeyPair<UidEncryptionDomain>;
pub type PublicKey = attributes::DomainPublicKey<UidEncryptionDomain>;
pub type Ciphertext = attributes::Ciphertext<UidEncryptionDomain>;

impl UidEncryptionDomain {
    pub fn decrypt(key_pair: &KeyPair, ciphertext: &Ciphertext) -> Result<ServiceId> {
        let m2 = key_pair.recover_second_point(ciphertext)?;
        let uuid = m2.lizard_decode::<Sha256>().ok_or(Error::Verification)?;
        let candidates = [
            ServiceId::from(Aci::from_uuid_bytes(uuid)),
            ServiceId::from(Pni::from_uuid_bytes(uuid)),
        ];
        let m1 = key_pair.recover_first_point(ciphertext);
        let mut index = u8::MAX;
        for (i, candidate) in candidates.iter().enumerate() {
            index.conditional_assign(&(i as u8), m1.ct_eq(&UidStruct::calc_m1(*candidate)));
        }
        candidates
            .get(usize::from(index))
            .copied()
            .ok_or(Error::Verification)
    }
}

#[cfg(test)]
mod tests {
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
                "a6324c368df734691147981348b6e7eb42c3307e711b6c7eccd3032d45693f5a\
                 048013525b76124bf2640c5e9369c76efbe80aba2a24aa5d8e18a98eba14f837"
            )
        );
    }

    #[test]
    fn aci_encryption_matches_libsignal_vector() {
        let key_pair = KeyPair::derive(&mut sho(b"Test_Uid_Encryption", &test_array_32(0)));
        let key_pair_bytes = serialize(&key_pair);
        assert!(deserialize::<KeyPair>(&key_pair_bytes[..95], "key pair").is_err());
        assert_eq!(
            deserialize::<KeyPair>(&key_pair_bytes, "key pair"),
            Ok(key_pair.clone())
        );

        let aci = ServiceId::from(Aci::from_uuid_bytes(test_array_16(0)));
        let ciphertext = key_pair.encrypt(&UidStruct::from_service_id(aci));
        let bytes = serialize(&ciphertext);
        assert_eq!(
            bytes,
            unhex(
                "f89ee7705a66036b908db884211b773ac543ee35c4a3086220fc3e1e35b4234c\
                 fa1d2eea2cc2f4b4c42cff39a9dceb57293b5f8770ca60f9e9b74447bfd3bd3d"
            )
        );
        let parsed: Ciphertext = deserialize(&bytes, "ciphertext").unwrap();
        assert_eq!(UidEncryptionDomain::decrypt(&key_pair, &parsed), Ok(aci));
    }

    #[test]
    fn pni_decrypts_as_a_pni() {
        let key_pair = KeyPair::derive(&mut sho(b"Test_Pni_Encryption", &[]));
        let pni = ServiceId::from(Pni::from_uuid_bytes(test_array_16(0)));
        let ciphertext = key_pair.encrypt(&UidStruct::from_service_id(pni));
        assert_eq!(
            UidEncryptionDomain::decrypt(&key_pair, &ciphertext),
            Ok(pni)
        );
    }

    #[test]
    fn rejects_ciphertexts_from_another_key() {
        let key_pair = KeyPair::derive(&mut sho(b"one", &[]));
        let other = KeyPair::derive(&mut sho(b"two", &[]));
        let aci = ServiceId::from(Aci::from_uuid_bytes([9; 16]));
        let ciphertext = other.encrypt(&UidStruct::from_service_id(aci));
        assert_eq!(
            UidEncryptionDomain::decrypt(&key_pair, &ciphertext),
            Err(Error::Verification)
        );
    }

    #[test]
    fn false_pni_uses_an_rfc_9562_v5_uuid() {
        let dns_namespace = unhex("6ba7b8109dad11d180b400c04fd430c8");
        let expected = unhex("2ed6657de927568b95e12665a8aea6a2");
        assert_eq!(
            v5_uuid(&dns_namespace, b"www.example.com", b"").to_vec(),
            expected
        );
        assert_eq!(
            v5_uuid(&dns_namespace, b"www.", b"example.com").to_vec(),
            expected
        );
    }
}
