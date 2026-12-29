//! Keyed-verification anonymous credentials (Chase–Meiklejohn–Zaverucha MAC_GGM), as
//! zkcredential instantiates them: one public-attribute slot plus up to three two-point
//! attributes.

use std::marker::PhantomData;
use std::sync::LazyLock;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::MultiscalarMul;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::zkgroup::sho::{ShoApi, ShoExt, ShoHmacSha256, ShoSha256};
use crate::zkgroup::wire::{wire_struct, Reader, Wire};

pub const RANDOMNESS_LEN: usize = 32;
/// One aggregate public-attribute slot and three two-point attributes.
pub const NUM_SUPPORTED_ATTRS: usize = 7;

/// How the public-attribute slot's coefficient is chosen. zkgroup's ServerSecretParams use
/// [`LegacyMode`]; newer credential kinds use [`StandardMode`].
pub trait CompatibilityMode: sealed::Sealed {
    const LEGACY: bool;
}

pub enum StandardMode {}
pub enum LegacyMode {}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::StandardMode {}
    impl Sealed for super::LegacyMode {}
}

impl CompatibilityMode for StandardMode {
    const LEGACY: bool = false;
}

impl CompatibilityMode for LegacyMode {
    const LEGACY: bool = true;
}

#[allow(non_snake_case)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemParams {
    pub G_w: RistrettoPoint,
    pub G_wprime: RistrettoPoint,
    pub G_x0: RistrettoPoint,
    pub G_x1: RistrettoPoint,
    pub G_V: RistrettoPoint,
    pub G_z: RistrettoPoint,
    pub G_y: [RistrettoPoint; NUM_SUPPORTED_ATTRS],
}

wire_struct!(SystemParams {
    G_w,
    G_wprime,
    G_x0,
    G_x1,
    G_V,
    G_z,
    G_y
});

static SYSTEM_PARAMS: LazyLock<SystemParams> = LazyLock::new(SystemParams::generate);

impl SystemParams {
    fn generate() -> Self {
        let mut sho = ShoSha256::new(b"Signal_ZKCredential_ConstantSystemParams_generate_20230410");
        Self {
            G_w: sho.get_point(),
            G_wprime: sho.get_point(),
            G_x0: sho.get_point(),
            G_x1: sho.get_point(),
            G_V: sho.get_point(),
            G_z: sho.get_point(),
            G_y: std::array::from_fn(|_| sho.get_point()),
        }
    }

    pub fn get() -> &'static Self {
        &SYSTEM_PARAMS
    }
}

#[allow(non_snake_case)]
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    pub t: Scalar,
    pub U: RistrettoPoint,
    pub V: RistrettoPoint,
}

wire_struct!(Credential { t, U, V });

impl Zeroize for Credential {
    fn zeroize(&mut self) {
        self.t.zeroize();
        self.U.zeroize();
        self.V.zeroize();
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Credential {}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential").finish_non_exhaustive()
    }
}

#[allow(non_snake_case)]
#[derive(Clone)]
pub struct CredentialPrivateKey {
    pub w: Scalar,
    pub wprime: Scalar,
    pub W: RistrettoPoint,
    pub x0: Scalar,
    pub x1: Scalar,
    pub y: [Scalar; NUM_SUPPORTED_ATTRS],
}

wire_struct!(CredentialPrivateKey {
    w,
    wprime,
    W,
    x0,
    x1,
    y
});

impl Drop for CredentialPrivateKey {
    fn drop(&mut self) {
        self.w.zeroize();
        self.wprime.zeroize();
        self.x0.zeroize();
        self.x1.zeroize();
        self.y.zeroize();
    }
}

impl CredentialPrivateKey {
    fn generate(randomness: [u8; RANDOMNESS_LEN]) -> Self {
        let mut sho =
            ShoHmacSha256::new(b"Signal_ZKCredential_CredentialPrivateKey_generate_20230410");
        sho.absorb_and_ratchet(&randomness);
        let w = sho.get_scalar();
        let wprime = sho.get_scalar();
        let x0 = sho.get_scalar();
        let x1 = sho.get_scalar();
        let y = std::array::from_fn(|_| sho.get_scalar());
        Self {
            w,
            wprime,
            W: w * SystemParams::get().G_w,
            x0,
            x1,
            y,
        }
    }

    /// In standard mode the slot-zero coefficient depends on the attribute count, so a credential
    /// issued for N attributes cannot be presented as one with fewer. Callers keep
    /// `total_attr_count` within `2..=NUM_SUPPORTED_ATTRS`.
    pub(crate) fn y0(&self, legacy: bool, total_attr_count: usize) -> Scalar {
        if legacy || total_attr_count == 2 {
            return self.y[0];
        }
        let mut sho = ShoHmacSha256::new(b"Signal_ZKCredential_SlotZeroBlinding_20260805");
        sho.absorb_and_ratchet(self.y[0].as_bytes());
        sho.absorb_and_ratchet(&(total_attr_count as u64).to_be_bytes());
        sho.get_scalar()
    }

    /// The coefficient of each attribute point, slot zero included.
    pub(crate) fn coefficients(&self, legacy: bool, total_attr_count: usize) -> Vec<Scalar> {
        let mut coefficients = self.y[..total_attr_count].to_vec();
        coefficients[0] = self.y0(legacy, total_attr_count);
        coefficients
    }

    /// The MAC over `points` (slot zero first), with its nonces drawn from `sho`. Callers keep
    /// the point count within `2..=NUM_SUPPORTED_ATTRS`.
    #[allow(non_snake_case)]
    pub(crate) fn mac(
        &self,
        points: &[RistrettoPoint],
        legacy: bool,
        sho: &mut dyn ShoApi,
    ) -> Credential {
        let t = sho.get_scalar();
        let U = sho.get_point();
        let coefficients = self.coefficients(legacy, points.len());
        let V = self.W
            + (self.x0 + self.x1 * t) * U
            + RistrettoPoint::multiscalar_mul(&coefficients, points);
        Credential { t, U, V }
    }

    fn public_key(&self, legacy: bool) -> CredentialPublicKey {
        let system = SystemParams::get();
        let c_w = self.W + self.wprime * system.G_wprime;
        let mut partial = system.G_V - self.x0 * system.G_x0 - self.x1 * system.G_x1;
        let i = std::array::from_fn(|k| {
            let attrs = k + 2;
            partial -= self.y[k + 1] * system.G_y[k + 1];
            partial - self.y0(legacy, attrs) * system.G_y[0]
        });
        CredentialPublicKey { C_W: c_w, I: i }
    }
}

/// The issuer's public key, with one `I` point per supported attribute count.
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialPublicKey {
    pub C_W: RistrettoPoint,
    I: [RistrettoPoint; NUM_SUPPORTED_ATTRS - 1],
}

wire_struct!(CredentialPublicKey { C_W, I });

impl CredentialPublicKey {
    /// The key for credentials over `attribute_points` points, slot zero included.
    pub fn key_for(&self, attribute_points: usize) -> Option<RistrettoPoint> {
        self.I.get(attribute_points.checked_sub(2)?).copied()
    }
}

/// Serialized as the private key alone, like libsignal; the public key is recomputed.
pub struct CredentialKeyPair<M> {
    private_key: CredentialPrivateKey,
    public_key: CredentialPublicKey,
    mode: PhantomData<M>,
}

impl<M> Clone for CredentialKeyPair<M> {
    fn clone(&self) -> Self {
        Self {
            private_key: self.private_key.clone(),
            public_key: self.public_key.clone(),
            mode: PhantomData,
        }
    }
}

impl<M: CompatibilityMode> CredentialKeyPair<M> {
    pub fn generate(randomness: [u8; RANDOMNESS_LEN]) -> Self {
        Self::from_private_key(CredentialPrivateKey::generate(randomness))
    }

    fn from_private_key(private_key: CredentialPrivateKey) -> Self {
        Self {
            public_key: private_key.public_key(M::LEGACY),
            private_key,
            mode: PhantomData,
        }
    }

    pub fn is_legacy(&self) -> bool {
        M::LEGACY
    }
}

impl<M> CredentialKeyPair<M> {
    pub fn private_key(&self) -> &CredentialPrivateKey {
        &self.private_key
    }

    pub fn public_key(&self) -> &CredentialPublicKey {
        &self.public_key
    }
}

impl<M: CompatibilityMode> Wire for CredentialKeyPair<M> {
    fn write(&self, out: &mut Vec<u8>) {
        self.private_key.write(out);
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        Some(Self::from_private_key(Wire::read(reader)?))
    }
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
    use curve25519_dalek::traits::Identity;

    use super::*;
    use crate::zkgroup::test_util::{assert_zeroize_on_drop, unhex};

    fn mac() -> Credential {
        Credential {
            t: Scalar::from(7u8),
            U: Scalar::from(11u8) * RISTRETTO_BASEPOINT_POINT,
            V: Scalar::from(13u8) * RISTRETTO_BASEPOINT_POINT,
        }
    }

    #[test]
    fn debug_prints_no_mac() {
        assert_eq!(format!("{:?}", mac()), "Credential { .. }");
    }

    #[test]
    fn zeroize_wipes_the_mac() {
        let mut mac = mac();
        mac.zeroize();
        assert_eq!(mac.t, Scalar::ZERO);
        assert_eq!(mac.U, RistrettoPoint::identity());
        assert_eq!(mac.V, RistrettoPoint::identity());
        assert_zeroize_on_drop::<Credential>();
    }
    use crate::zkgroup::wire::{deserialize, serialize};

    #[test]
    fn system_params_match_zkcredential_hardcoded_bytes() {
        assert_eq!(
            serialize(SystemParams::get()),
            unhex(
                "589c8718e8263a53a78932b6212a46e7fd52de3ad157b5bb277dba494cfd3471\
                 d4cc5f90685952917b33366efcce0512a1f8d70f974758266cb04fc424346d37\
                 b20f49cb2a081c94b1771fd8c172ae21785c61ea2c7e31947ce351e7b5ff0702\
                 8c5329beb87b317ffcd981e440819d91136c988d6d9fbea4a87e55ed24a5993a\
                 a02f688ab1d3bd19056f94c8a44b8faddfa3c9c79c95ad44311a7bf00e5e862e\
                 c2c399f0d689dfb8c2dc0d7caba32afcf58cf0d85f78195a0b5ab732f5655954\
                 92cfd982321d1f9be4b21fe6a0214306023d6a05d0d23f67ddc1c0400e5e0a5e\
                 92d17595131b7a095e740b884b8c9bb0226a39cfd027c769c4f4677c51f21b24\
                 da81fb2bd1356a9d0650f6a63fcc90d93bd74a954ba6f75f0e9fca47a6d21734\
                 bce7b28f06b76ef2c44d20a07026534e586eb8e1038874a93e44de362ce7bc08\
                 44bffc88e390c62519e281aa6fd53ff9ddd1d9ba303cf70004278ea2ae66ce05\
                 a2749d29eba56f3efe99e42902825c473dfc3c154c3762d2e76bd103f629d250\
                 b2d9d5c243a4cf8f3be21a84f153f44e2733a105cf780a20f03d84fe1ebbeb0e"
            )
        );
    }

    #[test]
    fn key_pair_round_trips_through_its_private_key() {
        let key_pair = CredentialKeyPair::<StandardMode>::generate([0x42; RANDOMNESS_LEN]);
        let bytes = serialize(&key_pair);
        let parsed: CredentialKeyPair<StandardMode> = deserialize(&bytes, "key pair").unwrap();
        assert_eq!(parsed.public_key(), key_pair.public_key());
    }

    #[test]
    fn modes_only_differ_beyond_two_attributes() {
        let legacy = CredentialKeyPair::<LegacyMode>::generate([7; RANDOMNESS_LEN]);
        let standard = CredentialKeyPair::<StandardMode>::generate([7; RANDOMNESS_LEN]);
        assert_eq!(
            legacy.public_key().key_for(2),
            standard.public_key().key_for(2)
        );
        assert_ne!(
            legacy.public_key().key_for(3),
            standard.public_key().key_for(3)
        );
        assert_eq!(standard.public_key().key_for(1), None);
        assert_eq!(standard.public_key().key_for(NUM_SUPPORTED_ATTRS + 1), None);
    }
}
