//! Key encapsulation for PQXDH. Keys and ciphertexts travel with a one byte
//! type prefix, as in libsignal.

use std::fmt;

use rand::{CryptoRng, Rng};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::error::{Error, Result};

pub type SharedSecret = Zeroizing<[u8; 32]>;

/// `Kyber1024` is the NIST round 3 Kyber that Signal clients deploy; `MlKem1024`
/// is FIPS 203, which libsignal only offers behind a feature so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyType {
    Kyber1024,
    MlKem1024,
}

const PUBLIC_KEY_LEN: usize = 1568;
const SECRET_KEY_LEN: usize = 3168;
const CIPHERTEXT_LEN: usize = 1568;

impl KeyType {
    fn value(self) -> u8 {
        match self {
            Self::Kyber1024 => 0x08,
            Self::MlKem1024 => 0x0A,
        }
    }

    fn from_value(value: u8) -> Result<Self> {
        match value {
            0x08 => Ok(Self::Kyber1024),
            0x0A => Ok(Self::MlKem1024),
            _ => Err(Error::InvalidKey("unknown KEM key type")),
        }
    }
}

fn split_typed<'a>(bytes: &'a [u8], len: usize, what: &'static str) -> Result<(KeyType, &'a [u8])> {
    let (&type_byte, data) = bytes
        .split_first()
        .ok_or(Error::InvalidKey("empty KEM key"))?;
    let key_type = KeyType::from_value(type_byte)?;
    if data.len() != len {
        return Err(Error::InvalidKey(what));
    }
    Ok((key_type, data))
}

fn typed(key_type: KeyType, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + data.len());
    out.push(key_type.value());
    out.extend_from_slice(data);
    out
}

#[derive(Clone)]
pub struct PublicKey {
    key_type: KeyType,
    data: Box<[u8]>,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "kem::PublicKey({:?})", self.key_type)
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.key_type == other.key_type && bool::from(self.data.ct_eq(&other.data))
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let (key_type, data) = split_typed(bytes, PUBLIC_KEY_LEN, "bad KEM public key length")?;
        Ok(Self {
            key_type,
            data: data.into(),
        })
    }

    pub fn serialize(&self) -> Box<[u8]> {
        typed(self.key_type, &self.data).into_boxed_slice()
    }

    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// Returns the shared secret and the serialized (type prefixed) ciphertext.
    pub fn encapsulate<R: CryptoRng + Rng>(
        &self,
        csprng: &mut R,
    ) -> Result<(SharedSecret, Box<[u8]>)> {
        use libcrux_ml_kem::mlkem1024::{self, MlKem1024PublicKey};

        let key = MlKem1024PublicKey::try_from(&*self.data)
            .map_err(|_| Error::InvalidKey("bad KEM public key length"))?;
        // FIPS 203 modulus check; round 3 Kyber shares the encoding, and libsignal checks both.
        if !mlkem1024::validate_public_key(&key) {
            return Err(Error::InvalidKey("KEM public key not reduced"));
        }
        let mut randomness = Zeroizing::new([0u8; 32]);
        csprng.fill_bytes(&mut *randomness);
        let (ciphertext, shared) = match self.key_type {
            KeyType::Kyber1024 => libcrux_ml_kem::kyber1024::encapsulate(&key, *randomness),
            KeyType::MlKem1024 => mlkem1024::encapsulate(&key, *randomness),
        };
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(shared.as_ref());
        Ok((
            secret,
            typed(self.key_type, ciphertext.as_ref()).into_boxed_slice(),
        ))
    }
}

#[derive(Clone)]
pub struct SecretKey {
    key_type: KeyType,
    data: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "kem::SecretKey({:?})", self.key_type)
    }
}

impl SecretKey {
    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let (key_type, data) = split_typed(bytes, SECRET_KEY_LEN, "bad KEM secret key length")?;
        Ok(Self {
            key_type,
            data: Zeroizing::new(data.to_vec()),
        })
    }

    pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(typed(self.key_type, &self.data))
    }

    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// Takes the serialized (type prefixed) ciphertext. A well formed but forged
    /// ciphertext yields an unrelated secret (implicit rejection), caught by the MAC later.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret> {
        use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024PrivateKey};

        let (ciphertext_type, raw) =
            split_typed(ciphertext, CIPHERTEXT_LEN, "bad KEM ciphertext length")
                .map_err(|_| Error::InvalidMessage("bad KEM ciphertext"))?;
        if ciphertext_type != self.key_type {
            return Err(Error::InvalidMessage("KEM ciphertext type mismatch"));
        }
        let key = MlKem1024PrivateKey::try_from(&**self.data)
            .map_err(|_| Error::InvalidKey("bad KEM secret key length"))?;
        let ciphertext = MlKem1024Ciphertext::try_from(raw)
            .map_err(|_| Error::InvalidMessage("bad KEM ciphertext length"))?;
        let shared = match self.key_type {
            KeyType::Kyber1024 => libcrux_ml_kem::kyber1024::decapsulate(&key, &ciphertext),
            KeyType::MlKem1024 => mlkem1024::decapsulate(&key, &ciphertext),
        };
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(shared.as_ref());
        Ok(secret)
    }
}

#[derive(Clone, Debug)]
pub struct KeyPair {
    pub public_key: PublicKey,
    pub secret_key: SecretKey,
}

impl KeyPair {
    pub fn generate<R: CryptoRng + Rng>(key_type: KeyType, csprng: &mut R) -> Self {
        let mut randomness = Zeroizing::new([0u8; 64]);
        csprng.fill_bytes(&mut *randomness);
        let pair = match key_type {
            KeyType::Kyber1024 => libcrux_ml_kem::kyber1024::generate_key_pair(*randomness),
            KeyType::MlKem1024 => libcrux_ml_kem::mlkem1024::generate_key_pair(*randomness),
        };
        Self {
            public_key: PublicKey {
                key_type,
                data: pair.pk().as_slice().into(),
            },
            secret_key: SecretKey {
                key_type,
                data: Zeroizing::new(pair.sk().to_vec()),
            },
        }
    }

    pub fn from_public_and_secret(public_key: &[u8], secret_key: &[u8]) -> Result<Self> {
        let public_key = PublicKey::deserialize(public_key)?;
        let secret_key = SecretKey::deserialize(secret_key)?;
        if public_key.key_type != secret_key.key_type {
            return Err(Error::InvalidKey("KEM key pair type mismatch"));
        }
        Ok(Self {
            public_key,
            secret_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use rand::rng;

    use super::*;

    const TYPES: [KeyType; 2] = [KeyType::Kyber1024, KeyType::MlKem1024];

    #[test]
    fn keys_and_ciphertexts_carry_the_type_prefix() {
        for (key_type, prefix) in [(KeyType::Kyber1024, 0x08), (KeyType::MlKem1024, 0x0A)] {
            let pair = KeyPair::generate(key_type, &mut rng());
            let public = pair.public_key.serialize();
            let secret = pair.secret_key.serialize();
            assert_eq!((public[0], public.len()), (prefix, 1 + 1568));
            assert_eq!((secret[0], secret.len()), (prefix, 1 + 3168));
            let (_, ciphertext) = pair.public_key.encapsulate(&mut rng()).unwrap();
            assert_eq!((ciphertext[0], ciphertext.len()), (prefix, 1 + 1568));
        }
    }

    #[test]
    fn decapsulation_recovers_the_encapsulated_secret() {
        for key_type in TYPES {
            let pair = KeyPair::generate(key_type, &mut rng());
            let (sent, ciphertext) = pair.public_key.encapsulate(&mut rng()).unwrap();
            let received = pair.secret_key.decapsulate(&ciphertext).unwrap();
            assert_eq!(*sent, *received);
        }
    }

    #[test]
    fn serialization_round_trips() {
        for key_type in TYPES {
            let pair = KeyPair::generate(key_type, &mut rng());
            let restored = KeyPair::from_public_and_secret(
                &pair.public_key.serialize(),
                &pair.secret_key.serialize(),
            )
            .unwrap();
            assert_eq!(restored.public_key, pair.public_key);
            assert_eq!(
                *restored.secret_key.serialize(),
                *pair.secret_key.serialize()
            );
        }
    }

    #[test]
    fn kyber_and_ml_kem_derive_different_secrets_from_the_same_keys() {
        let pair = KeyPair::generate(KeyType::Kyber1024, &mut rng());
        let (sent, ciphertext) = pair.public_key.encapsulate(&mut rng()).unwrap();
        let mut as_ml_kem = ciphertext.to_vec();
        as_ml_kem[0] = 0x0A;
        let mut secret = pair.secret_key.serialize().to_vec();
        secret[0] = 0x0A;
        let ml_kem_secret = SecretKey::deserialize(&secret).unwrap();
        assert_ne!(*ml_kem_secret.decapsulate(&as_ml_kem).unwrap(), *sent);
    }

    #[test]
    fn rejects_malformed_keys() {
        let public = KeyPair::generate(KeyType::Kyber1024, &mut rng())
            .public_key
            .serialize();
        assert!(PublicKey::deserialize(&[]).is_err());
        assert!(PublicKey::deserialize(&public[..public.len() - 1]).is_err());
        let mut unknown_type = public.to_vec();
        unknown_type[0] = 0x07;
        assert!(PublicKey::deserialize(&unknown_type).is_err());
        let mut curve_type = public.to_vec();
        curve_type[0] = 0x05;
        assert!(PublicKey::deserialize(&curve_type).is_err());
        assert!(SecretKey::deserialize(&public).is_err());
    }

    #[test]
    fn mismatched_key_pair_types_are_rejected() {
        let kyber = KeyPair::generate(KeyType::Kyber1024, &mut rng());
        let ml_kem = KeyPair::generate(KeyType::MlKem1024, &mut rng());
        assert!(KeyPair::from_public_and_secret(
            &kyber.public_key.serialize(),
            &ml_kem.secret_key.serialize()
        )
        .is_err());
    }

    #[test]
    fn unreduced_public_key_is_refused_for_encapsulation() {
        let mut bytes = KeyPair::generate(KeyType::Kyber1024, &mut rng())
            .public_key
            .serialize()
            .to_vec();
        // The first 12 bit coefficient becomes 0xFFF, above q = 3329.
        bytes[1] = 0xFF;
        bytes[2] |= 0x0F;
        let key = PublicKey::deserialize(&bytes).unwrap();
        assert!(key.encapsulate(&mut rng()).is_err());
    }

    #[test]
    fn hostile_ciphertexts_are_rejected_or_implicitly_rejected() {
        let pair = KeyPair::generate(KeyType::Kyber1024, &mut rng());
        let (sent, ciphertext) = pair.public_key.encapsulate(&mut rng()).unwrap();
        assert!(pair.secret_key.decapsulate(&[]).is_err());
        assert!(pair
            .secret_key
            .decapsulate(&ciphertext[..ciphertext.len() - 1])
            .is_err());
        let mut wrong_type = ciphertext.to_vec();
        wrong_type[0] = 0x0A;
        assert!(pair.secret_key.decapsulate(&wrong_type).is_err());
        let mut flipped = ciphertext.to_vec();
        flipped[100] ^= 1;
        assert_ne!(*pair.secret_key.decapsulate(&flipped).unwrap(), *sent);
    }
}
