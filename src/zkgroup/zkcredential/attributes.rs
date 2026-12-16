//! Credential attributes and the verifiable two-point encryption that hides them from the
//! server: a key `(a1, a2)` maps the plaintext points `(M1, M2)` to `(a1*M1, a2*a1*M1 + M2)`.

use std::marker::PhantomData;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use crate::zkgroup::error::{Error, Result};
use crate::zkgroup::sho::{ShoApi, ShoExt, ShoHmacSha256};
use crate::zkgroup::wire::{Reader, Wire};

/// A value the server sees in clear; all of them are folded into slot zero of the credential.
pub trait ClearAttribute {
    fn absorb_into(&self, sho: &mut dyn ShoApi);
}

impl ClearAttribute for [u8] {
    fn absorb_into(&self, sho: &mut dyn ShoApi) {
        sho.absorb_and_ratchet(self)
    }
}

impl<const N: usize> ClearAttribute for [u8; N] {
    fn absorb_into(&self, sho: &mut dyn ShoApi) {
        sho.absorb_and_ratchet(self)
    }
}

impl ClearAttribute for u32 {
    fn absorb_into(&self, sho: &mut dyn ShoApi) {
        sho.absorb_and_ratchet(&self.to_be_bytes())
    }
}

impl ClearAttribute for u64 {
    fn absorb_into(&self, sho: &mut dyn ShoApi) {
        sho.absorb_and_ratchet(&self.to_be_bytes())
    }
}

/// A value carried as two points, so that it can be verifiably encrypted.
pub trait HiddenAttribute {
    fn to_points(&self) -> [RistrettoPoint; 2];
}

impl HiddenAttribute for [RistrettoPoint; 2] {
    fn to_points(&self) -> [RistrettoPoint; 2] {
        *self
    }
}

/// A value the verifier recomputes on its own and checks as a single point.
pub trait RevealedPoint {
    fn to_point(&self) -> RistrettoPoint;
}

impl RevealedPoint for RistrettoPoint {
    fn to_point(&self) -> RistrettoPoint {
        *self
    }
}

/// Keeps keys and ciphertexts of different attribute kinds apart, both in the type system and in
/// the proofs (the ID names the key's scalars in poksho statements).
pub trait EncryptionDomain {
    type Plaintext: HiddenAttribute;
    const ID: &'static str;
    fn generators() -> [RistrettoPoint; 2];
}

/// Generators of a domain that has no legacy hardcoded pair.
pub fn default_generators<D: EncryptionDomain>() -> [RistrettoPoint; 2] {
    let mut sho = ShoHmacSha256::new(b"Signal_ZKCredential_Domain_20231011");
    sho.absorb_and_ratchet(D::ID.as_bytes());
    let first = sho.get_point();
    [first, sho.get_point()]
}

/// A public value tagged with the domain it belongs to.
pub struct InDomain<T, D> {
    value: T,
    domain: PhantomData<fn() -> D>,
}

/// The point `A = a1*G_a1 + a2*G_a2`.
pub type DomainPublicKey<D> = InDomain<RistrettoPoint, D>;
/// The pair `(E_A1, E_A2)`.
pub type Ciphertext<D> = InDomain<[RistrettoPoint; 2], D>;

impl<T, D> InDomain<T, D> {
    pub fn new(value: T) -> Self {
        Self {
            value,
            domain: PhantomData,
        }
    }

    pub fn get(&self) -> &T {
        &self.value
    }
}

impl<T: Copy, D> Clone for InDomain<T, D> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: Copy, D> Copy for InDomain<T, D> {}

impl<T: PartialEq, D> PartialEq for InDomain<T, D> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T: Eq, D> Eq for InDomain<T, D> {}

impl<T: std::fmt::Debug, D> std::fmt::Debug for InDomain<T, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.value.fmt(f)
    }
}

impl<T: Wire, D> Wire for InDomain<T, D> {
    fn write(&self, out: &mut Vec<u8>) {
        self.value.write(out)
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        T::read(reader).map(Self::new)
    }
}

impl<D> HiddenAttribute for Ciphertext<D> {
    fn to_points(&self) -> [RistrettoPoint; 2] {
        self.value
    }
}

/// The secret `(a1, a2)` of a domain, serialized with its public key appended.
pub struct DomainKeyPair<D> {
    secret: [Scalar; 2],
    public: DomainPublicKey<D>,
}

impl<D> Clone for DomainKeyPair<D> {
    fn clone(&self) -> Self {
        Self {
            secret: self.secret,
            public: self.public,
        }
    }
}

impl<D> Drop for DomainKeyPair<D> {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl<D> PartialEq for DomainKeyPair<D> {
    fn eq(&self, other: &Self) -> bool {
        self.secret[..].ct_eq(&other.secret[..]).into()
    }
}

impl<D> Eq for DomainKeyPair<D> {}

impl<D> std::fmt::Debug for DomainKeyPair<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainKeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl<D: EncryptionDomain> DomainKeyPair<D> {
    pub fn derive(sho: &mut dyn ShoApi) -> Self {
        let a1 = sho.get_scalar();
        let a2 = sho.get_scalar();
        Self::from_secret([a1, a2])
    }

    fn from_secret(secret: [Scalar; 2]) -> Self {
        let [g1, g2] = D::generators();
        let public = DomainPublicKey::new(secret[0] * g1 + secret[1] * g2);
        Self { secret, public }
    }

    /// A key of this domain whose encryption strips `other`'s blinding of the first point, so an
    /// attribute encrypted under `other` can be re-keyed into this domain.
    pub fn rekeying<D2: EncryptionDomain>(other: &DomainKeyPair<D2>) -> Result<Self> {
        if D::ID == D2::ID {
            return Err(Error::Usage("a re-keying key needs a domain of its own"));
        }
        let [a1, a2] = other.secret;
        Ok(Self::from_secret([a1.invert(), -(a1 * a2)]))
    }

    pub fn encrypt(&self, plaintext: &D::Plaintext) -> Ciphertext<D> {
        self.encrypt_points(plaintext)
    }

    /// Encrypts any point pair, tagging the result with the caller's chosen domain.
    pub fn encrypt_points<D2>(&self, plaintext: &dyn HiddenAttribute) -> Ciphertext<D2> {
        Ciphertext::new(encrypt_pair(self.secret, plaintext.to_points()))
    }

    pub fn recover_second_point(&self, ciphertext: &Ciphertext<D>) -> Result<RistrettoPoint> {
        let [e1, e2] = ciphertext.value;
        // Encrypting a valid attribute never yields the basepoint; libsignal rejects it too.
        if e1 == RISTRETTO_BASEPOINT_POINT {
            return Err(Error::Verification);
        }
        Ok(e2 - self.secret[1] * e1)
    }

    pub fn recover_first_point(&self, ciphertext: &Ciphertext<D>) -> RistrettoPoint {
        self.secret[0].invert() * ciphertext.value[0]
    }
}

impl<D> DomainKeyPair<D> {
    pub fn public_key(&self) -> DomainPublicKey<D> {
        self.public
    }

    pub(crate) fn secret(&self) -> [Scalar; 2] {
        self.secret
    }
}

pub(crate) fn encrypt_pair(
    [a1, a2]: [Scalar; 2],
    [m1, m2]: [RistrettoPoint; 2],
) -> [RistrettoPoint; 2] {
    let e1 = a1 * m1;
    [e1, a2 * e1 + m2]
}

impl<D> Wire for DomainKeyPair<D> {
    fn write(&self, out: &mut Vec<u8>) {
        self.secret.write(out);
        self.public.write(out);
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let secret = <[Scalar; 2]>::read(reader)?;
        let public = DomainPublicKey::read(reader)?;
        Some(Self { secret, public })
    }
}

impl<D> ConstantTimeEq for DomainKeyPair<D> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.secret[..].ct_eq(&other.secret[..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkgroup::sho::sho;

    struct Example;
    impl EncryptionDomain for Example {
        type Plaintext = [RistrettoPoint; 2];
        const ID: &'static str = "TestDomain";
        fn generators() -> [RistrettoPoint; 2] {
            default_generators::<Self>()
        }
    }

    struct Rekeyed;
    impl EncryptionDomain for Rekeyed {
        type Plaintext = Ciphertext<Example>;
        const ID: &'static str = "TestDomainInverse";
        fn generators() -> [RistrettoPoint; 2] {
            default_generators::<Self>()
        }
    }

    fn plaintext() -> [RistrettoPoint; 2] {
        let mut s = sho(b"attribute", b"");
        [s.get_point(), s.get_point()]
    }

    fn key() -> DomainKeyPair<Example> {
        DomainKeyPair::derive(&mut sho(b"key", b""))
    }

    #[test]
    fn decryption_recovers_both_points() {
        let ciphertext = key().encrypt(&plaintext());
        assert_eq!(key().recover_second_point(&ciphertext), Ok(plaintext()[1]));
        assert_eq!(key().recover_first_point(&ciphertext), plaintext()[0]);
    }

    #[test]
    fn rejects_basepoint_ciphertexts() {
        let forged = Ciphertext::new([RISTRETTO_BASEPOINT_POINT, plaintext()[1]]);
        assert_eq!(
            key().recover_second_point(&forged),
            Err(Error::Verification)
        );
    }

    #[test]
    fn rekeying_key_strips_the_first_point_blinding() {
        let rekeying = DomainKeyPair::<Rekeyed>::rekeying(&key()).unwrap();
        let rekeyed = rekeying.encrypt(&key().encrypt(&plaintext()));
        assert_eq!(rekeyed.get()[0], plaintext()[0]);
    }

    #[test]
    fn rekeying_within_one_domain_is_refused() {
        assert!(DomainKeyPair::<Example>::rekeying(&key()).is_err());
    }

    #[test]
    fn key_pairs_round_trip_and_compare_by_secret() {
        let bytes = crate::zkgroup::wire::serialize(&key());
        let parsed: DomainKeyPair<Example> =
            crate::zkgroup::wire::deserialize(&bytes, "key pair").unwrap();
        assert_eq!(parsed, key());
        assert_eq!(parsed.public_key(), key().public_key());
    }
}
