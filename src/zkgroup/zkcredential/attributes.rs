//! Attributes carried by credentials, and the verifiable two-point encryption that hides them
//! from the server (`E_A1 = a1*M1`, `E_A2 = a2*E_A1 + M2`).

use std::marker::PhantomData;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use subtle::{Choice, ConstantTimeEq};

use crate::zkgroup::error::{Error, Result};
use crate::zkgroup::sho::{ShoApi, ShoExt, ShoHmacSha256};
use crate::zkgroup::wire::{Reader, Wire};

/// An attribute the server sees in clear; it is hashed into one point of the credential.
pub trait PublicAttribute {
    fn hash_into(&self, sho: &mut dyn ShoApi);
}

impl PublicAttribute for [u8] {
    fn hash_into(&self, sho: &mut dyn ShoApi) {
        sho.absorb_and_ratchet(self)
    }
}

impl<const N: usize> PublicAttribute for [u8; N] {
    fn hash_into(&self, sho: &mut dyn ShoApi) {
        self.as_slice().hash_into(sho)
    }
}

impl PublicAttribute for u32 {
    fn hash_into(&self, sho: &mut dyn ShoApi) {
        self.to_be_bytes().hash_into(sho)
    }
}

impl PublicAttribute for u64 {
    fn hash_into(&self, sho: &mut dyn ShoApi) {
        self.to_be_bytes().hash_into(sho)
    }
}

/// An attribute represented by two points, so it can be verifiably encrypted.
pub trait Attribute {
    fn as_points(&self) -> [RistrettoPoint; 2];
}

impl Attribute for [RistrettoPoint; 2] {
    fn as_points(&self) -> [RistrettoPoint; 2] {
        *self
    }
}

/// An attribute revealed to the verifier as a single point.
pub trait RevealedAttribute {
    fn as_point(&self) -> RistrettoPoint;
}

impl RevealedAttribute for RistrettoPoint {
    fn as_point(&self) -> RistrettoPoint {
        *self
    }
}

/// Separates the encryption keys of different attribute kinds.
pub trait Domain {
    type Attribute: Attribute;
    const ID: &'static str;
    fn generators() -> [RistrettoPoint; 2];
}

/// Generators for domains that have no legacy hardcoded ones.
pub fn derive_default_generator_points<D: Domain>() -> [RistrettoPoint; 2] {
    let mut sho = ShoHmacSha256::new(b"Signal_ZKCredential_Domain_20231011");
    sho.absorb_and_ratchet(D::ID.as_bytes());
    [sho.get_point(), sho.get_point()]
}

#[allow(non_snake_case)]
pub struct PublicKey<D> {
    pub A: RistrettoPoint,
    domain: PhantomData<fn(D) -> D>,
}

pub struct KeyPair<D> {
    pub a1: Scalar,
    pub a2: Scalar,
    pub public_key: PublicKey<D>,
}

#[allow(non_snake_case)]
pub struct Ciphertext<D> {
    pub E_A1: RistrettoPoint,
    pub E_A2: RistrettoPoint,
    domain: PhantomData<fn(D) -> D>,
}

impl<D> Clone for PublicKey<D> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<D> Copy for PublicKey<D> {}
impl<D> Clone for KeyPair<D> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<D> Copy for KeyPair<D> {}
impl<D> Clone for Ciphertext<D> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<D> Copy for Ciphertext<D> {}

impl<D> ConstantTimeEq for PublicKey<D> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.A.ct_eq(&other.A)
    }
}
impl<D> ConstantTimeEq for KeyPair<D> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.a1.ct_eq(&other.a1) & self.a2.ct_eq(&other.a2)
    }
}
impl<D> ConstantTimeEq for Ciphertext<D> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.E_A1.ct_eq(&other.E_A1) & self.E_A2.ct_eq(&other.E_A2)
    }
}

macro_rules! ct_partial_eq {
    ($($ty:ident),+) => {$(
        impl<D> PartialEq for $ty<D> {
            fn eq(&self, other: &Self) -> bool {
                self.ct_eq(other).into()
            }
        }
        impl<D> Eq for $ty<D> {}
        impl<D> std::fmt::Debug for $ty<D> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(stringify!($ty))
            }
        }
    )+};
}
ct_partial_eq!(PublicKey, KeyPair, Ciphertext);

impl<D> PublicKey<D> {
    #[allow(non_snake_case)]
    pub fn from_point(A: RistrettoPoint) -> Self {
        Self {
            A,
            domain: PhantomData,
        }
    }
}

impl<D> Ciphertext<D> {
    #[allow(non_snake_case)]
    pub fn from_points(E_A1: RistrettoPoint, E_A2: RistrettoPoint) -> Self {
        Self {
            E_A1,
            E_A2,
            domain: PhantomData,
        }
    }
}

impl<D> Attribute for Ciphertext<D> {
    fn as_points(&self) -> [RistrettoPoint; 2] {
        [self.E_A1, self.E_A2]
    }
}

impl<D: Domain> KeyPair<D> {
    pub fn derive_from(sho: &mut dyn ShoApi) -> Self {
        let a1 = sho.get_scalar();
        let a2 = sho.get_scalar();
        Self::from_scalars(a1, a2)
    }

    fn from_scalars(a1: Scalar, a2: Scalar) -> Self {
        let [g_a1, g_a2] = D::generators();
        Self {
            a1,
            a2,
            public_key: PublicKey::from_point(a1 * g_a1 + a2 * g_a2),
        }
    }

    /// The key whose encryption undoes `other`'s first-point blinding; used to re-key attributes
    /// between domains.
    pub fn inverse_of<D2: Domain>(other: &KeyPair<D2>) -> Self {
        assert_ne!(D::ID, D2::ID, "an inverse key needs its own domain");
        Self::from_scalars(other.a1.invert(), -(other.a1 * other.a2))
    }

    pub fn encrypt(&self, attribute: &D::Attribute) -> Ciphertext<D> {
        self.encrypt_arbitrary_attribute(attribute)
    }

    pub fn encrypt_arbitrary_attribute<D2>(&self, attribute: &dyn Attribute) -> Ciphertext<D2> {
        let [m1, m2] = attribute.as_points();
        let e_a1 = self.a1 * m1;
        Ciphertext::from_points(e_a1, self.a2 * e_a1 + m2)
    }

    pub fn decrypt_to_second_point(&self, ciphertext: &Ciphertext<D>) -> Result<RistrettoPoint> {
        // A basepoint first half can only come from a forged ciphertext; libsignal rejects it.
        if ciphertext.E_A1 == RISTRETTO_BASEPOINT_POINT {
            return Err(Error::Verification);
        }
        Ok(ciphertext.E_A2 - self.a2 * ciphertext.E_A1)
    }
}

impl<D> Wire for PublicKey<D> {
    fn write(&self, out: &mut Vec<u8>) {
        self.A.write(out);
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        Some(Self::from_point(Wire::read(reader)?))
    }
}

impl<D> Wire for KeyPair<D> {
    fn write(&self, out: &mut Vec<u8>) {
        self.a1.write(out);
        self.a2.write(out);
        self.public_key.write(out);
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            a1: Wire::read(reader)?,
            a2: Wire::read(reader)?,
            public_key: Wire::read(reader)?,
        })
    }
}

impl<D> Wire for Ciphertext<D> {
    fn write(&self, out: &mut Vec<u8>) {
        self.E_A1.write(out);
        self.E_A2.write(out);
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        Some(Self::from_points(Wire::read(reader)?, Wire::read(reader)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkgroup::sho::sho;

    struct Example;
    impl Domain for Example {
        type Attribute = [RistrettoPoint; 2];
        const ID: &'static str = "TestDomain";
        fn generators() -> [RistrettoPoint; 2] {
            derive_default_generator_points::<Self>()
        }
    }

    struct Inverse;
    impl Domain for Inverse {
        type Attribute = Ciphertext<Example>;
        const ID: &'static str = "TestDomainInverse";
        fn generators() -> [RistrettoPoint; 2] {
            derive_default_generator_points::<Self>()
        }
    }

    fn attribute() -> [RistrettoPoint; 2] {
        let mut s = sho(b"attribute", b"");
        [s.get_point(), s.get_point()]
    }

    #[test]
    fn decryption_recovers_the_second_point() {
        let key = KeyPair::<Example>::derive_from(&mut sho(b"key", b""));
        let ciphertext = key.encrypt(&attribute());
        assert_eq!(key.decrypt_to_second_point(&ciphertext), Ok(attribute()[1]));
    }

    #[test]
    fn rejects_basepoint_ciphertexts() {
        let key = KeyPair::<Example>::derive_from(&mut sho(b"key", b""));
        let forged = Ciphertext::from_points(RISTRETTO_BASEPOINT_POINT, attribute()[1]);
        assert_eq!(
            key.decrypt_to_second_point(&forged),
            Err(Error::Verification)
        );
    }

    #[test]
    fn inverse_key_undoes_the_first_point_blinding() {
        let key = KeyPair::<Example>::derive_from(&mut sho(b"key", b""));
        let inverse = KeyPair::<Inverse>::inverse_of(&key);
        let ciphertext = key.encrypt(&attribute());
        let rekeyed = inverse.encrypt(&ciphertext);
        assert_eq!(rekeyed.E_A1, attribute()[0]);
    }
}
