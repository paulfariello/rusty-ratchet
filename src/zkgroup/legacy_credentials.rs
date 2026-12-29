//! zkgroup's original keyed-verification credentials, from before zkcredential: one generator
//! per attribute and a single `I` per key. The expiring profile key credential still uses them,
//! and the server params keep the retired kinds' keys for their byte layout.

use std::sync::LazyLock;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::sho::{sho, ShoApi, ShoExt};
use super::wire::{wire_struct, Reader, Wire};

pub const NUM_SUPPORTED_ATTRS: usize = 6;

#[allow(non_snake_case)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemParams {
    pub G_w: RistrettoPoint,
    pub G_wprime: RistrettoPoint,
    pub G_x0: RistrettoPoint,
    pub G_x1: RistrettoPoint,
    /// `G_y1` to `G_y6`.
    pub G_y: [RistrettoPoint; NUM_SUPPORTED_ATTRS],
    /// `G_m1` to `G_m5`.
    pub G_m: [RistrettoPoint; 5],
    pub G_V: RistrettoPoint,
    pub G_z: RistrettoPoint,
}

wire_struct!(SystemParams {
    G_w,
    G_wprime,
    G_x0,
    G_x1,
    G_y,
    G_m,
    G_V,
    G_z
});

static SYSTEM_PARAMS: LazyLock<SystemParams> = LazyLock::new(SystemParams::generate);

impl SystemParams {
    #[allow(non_snake_case)]
    fn generate() -> Self {
        let mut s = sho(
            b"Signal_ZKGroup_20200424_Constant_Credentials_SystemParams_Generate",
            b"",
        );
        let mut next = || s.get_point();
        let (G_w, G_wprime, G_x0, G_x1) = (next(), next(), next(), next());
        let first_ys = [next(), next(), next(), next()];
        let first_ms = [next(), next(), next(), next()];
        let (G_V, G_z) = (next(), next());
        // Generators added later were appended to the derivation, never inserted.
        let [y5, y6, m5] = [next(), next(), next()];
        let [y1, y2, y3, y4] = first_ys;
        let [m1, m2, m3, m4] = first_ms;
        SystemParams {
            G_w,
            G_wprime,
            G_x0,
            G_x1,
            G_y: [y1, y2, y3, y4, y5, y6],
            G_m: [m1, m2, m3, m4, m5],
            G_V,
            G_z,
        }
    }

    pub fn get() -> &'static Self {
        &SYSTEM_PARAMS
    }
}

/// Public key of a legacy credential kind.
#[allow(non_snake_case)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyCredentialPublicKey {
    pub C_W: RistrettoPoint,
    pub I: RistrettoPoint,
}

wire_struct!(LegacyCredentialPublicKey { C_W, I });

/// A MAC over a credential's attributes.
#[allow(non_snake_case)]
#[derive(Clone, PartialEq, Eq)]
pub struct LegacyCredential {
    pub t: Scalar,
    pub U: RistrettoPoint,
    pub V: RistrettoPoint,
}

wire_struct!(LegacyCredential { t, U, V });

impl Zeroize for LegacyCredential {
    fn zeroize(&mut self) {
        self.t.zeroize();
        self.U.zeroize();
        self.V.zeroize();
    }
}

impl Drop for LegacyCredential {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for LegacyCredential {}

impl std::fmt::Debug for LegacyCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LegacyCredential").finish_non_exhaustive()
    }
}

/// `N` coefficients are stored; only the first `attrs` given at generation enter `I`, which
/// lets the retired kinds keep their historical sizes.
#[allow(non_snake_case)]
#[derive(Clone)]
pub struct LegacyCredentialKeyPair<const N: usize> {
    pub(crate) w: Scalar,
    pub(crate) wprime: Scalar,
    pub(crate) W: RistrettoPoint,
    pub(crate) x0: Scalar,
    pub(crate) x1: Scalar,
    /// `y1` to `yN`.
    pub(crate) y: [Scalar; N],
    pub(crate) public: LegacyCredentialPublicKey,
}

impl<const N: usize> Drop for LegacyCredentialKeyPair<N> {
    fn drop(&mut self) {
        self.w.zeroize();
        self.wprime.zeroize();
        self.x0.zeroize();
        self.x1.zeroize();
        self.y.zeroize();
    }
}

#[allow(non_snake_case)]
impl<const N: usize> LegacyCredentialKeyPair<N> {
    pub(crate) fn generate(sho: &mut dyn ShoApi, attrs: usize) -> Self {
        assert!(
            attrs <= N && N <= NUM_SUPPORTED_ATTRS,
            "legacy key pairs are only built with fixed, supported sizes"
        );
        let system = SystemParams::get();
        let w = sho.get_scalar();
        let W = w * system.G_w;
        let wprime = sho.get_scalar();
        let x0 = sho.get_scalar();
        let x1 = sho.get_scalar();
        let y: [Scalar; N] = std::array::from_fn(|_| sho.get_scalar());
        let C_W = W + wprime * system.G_wprime;
        let I = y.iter().zip(&system.G_y).take(attrs).fold(
            system.G_V - x0 * system.G_x0 - x1 * system.G_x1,
            |i, (y, g)| i - y * g,
        );
        Self {
            w,
            wprime,
            W,
            x0,
            x1,
            y,
            public: LegacyCredentialPublicKey { C_W, I },
        }
    }

    pub fn public_key(&self) -> LegacyCredentialPublicKey {
        self.public
    }

    /// The unblinded MAC `W + (x0 + x1*t)*U + Σ y_i*M_i`, with `t` and `U` drawn from `sho`.
    #[allow(non_snake_case)]
    pub(crate) fn mac(&self, points: &[RistrettoPoint], sho: &mut dyn ShoApi) -> LegacyCredential {
        let t = sho.get_scalar();
        let U = sho.get_point();
        let V = self
            .y
            .iter()
            .zip(points)
            .fold(self.W + (self.x0 + self.x1 * t) * U, |v, (y, m)| v + y * m);
        LegacyCredential { t, U, V }
    }
}

impl<const N: usize> Wire for LegacyCredentialKeyPair<N> {
    fn write(&self, out: &mut Vec<u8>) {
        self.w.write(out);
        self.wprime.write(out);
        self.W.write(out);
        self.x0.write(out);
        self.x1.write(out);
        self.y.write(out);
        self.public.write(out);
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            w: Wire::read(reader)?,
            wprime: Wire::read(reader)?,
            W: Wire::read(reader)?,
            x0: Wire::read(reader)?,
            x1: Wire::read(reader)?,
            y: Wire::read(reader)?,
            public: Wire::read(reader)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
    use curve25519_dalek::traits::Identity;

    use super::*;
    use crate::zkgroup::test_util::{assert_zeroize_on_drop, unhex};

    fn mac() -> LegacyCredential {
        LegacyCredential {
            t: Scalar::from(7u8),
            U: Scalar::from(11u8) * RISTRETTO_BASEPOINT_POINT,
            V: Scalar::from(13u8) * RISTRETTO_BASEPOINT_POINT,
        }
    }

    #[test]
    fn debug_prints_no_mac() {
        assert_eq!(format!("{:?}", mac()), "LegacyCredential { .. }");
    }

    #[test]
    fn zeroize_wipes_the_mac() {
        let mut mac = mac();
        mac.zeroize();
        assert_eq!(mac.t, Scalar::ZERO);
        assert_eq!(mac.U, RistrettoPoint::identity());
        assert_eq!(mac.V, RistrettoPoint::identity());
        assert_zeroize_on_drop::<LegacyCredential>();
    }
    use crate::zkgroup::wire::{deserialize, serialize};

    #[test]
    fn system_params_match_libsignal_hardcoded_bytes() {
        assert_eq!(
            serialize(SystemParams::get()),
            unhex(
                "9ae7c8e5ed779b114ae7708aa2f794670adda324987b659913122c35505b105e\
                 6ca31025d2d76be7fd34944f98f7fa0e37babb2c8b98bbbdbd3dd1bf130cca2c\
                 8a9a3bdfaaa2b6b322d46b93eca7b0d51c86a3c839e11466358258a6c10c577f\
                 c2bffd34cd99164c9a6cd29fab55d91ff9269322ec3458603cc96a0d47f70405\
                 8288f62ee0acedb8aa23242121d98965a9bb2991250c11758095ece0fd2b3328\
                 5286fe1fcb056103b6081744b975f550d08521568dd3d8618f25c140375a0f40\
                 24c3aa23bdfffb27fbd982208d3ecd1fd3bcb7ac0c3a14b109804fc748d7fa45\
                 6cffb4934f980b6e09a248a60f44a6150ae6c13d7e3c06261d7e4eed37f39f60\
                 b04dd9d607fd357012274d3c63dbb38e7378599c9e97dfbb28842694891d5f0d\
                 dc729919b798b4131503408cc57a9c532f4427632c88f54cea53861a5bc44c61\
                 cc6037dc31c2e8d4474fb519587a448693182ad9d6d86b535957858f547b9340\
                 127da75f8074caee944ac36c0ac662d38c9b3ccce03a093fcd9644047398b86b\
                 6e83372ff14fb8bb0dea65531252ac70d58a4a0810d682a0e709c9227b30ef6c\
                 8e17c5915d527221bb00da8175cd6489aa8aa492a500f9abee5690b9dfca8855\
                 dc0bd02a7f277add240f639ac16801e81574afb4683edff63b9a01e93dbd867a\
                 04b616c706c80c756c11a3016bbfb60977f4648b5f2395a4b428b7211940813e\
                 3afde2b87aa9c2c37bf716e2578f95656df12c2fb6f5d0631f6f71e2c3193f6d"
            )
        );
    }

    #[test]
    fn key_pairs_round_trip_and_only_count_their_attributes() {
        let mut s = sho(b"legacy key pair", b"");
        let full = LegacyCredentialKeyPair::<4>::generate(&mut s.clone(), 4);
        let partial = LegacyCredentialKeyPair::<4>::generate(&mut s, 3);
        assert_eq!(full.public_key().C_W, partial.public_key().C_W);
        assert_ne!(full.public_key().I, partial.public_key().I);
        let bytes = serialize(&full);
        assert_eq!(bytes.len(), 352);
        let parsed: LegacyCredentialKeyPair<4> = deserialize(&bytes, "key pair").unwrap();
        assert_eq!(serialize(&parsed), bytes);
    }
}
