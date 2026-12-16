//! Non-blind issuance: the server MACs attributes it knows and proves it used its published key.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::traits::Identity;

use super::attributes::{Attribute, PublicAttribute};
use super::credentials::{
    CompatibilityMode, Credential, CredentialKeyPair, CredentialPrivateKey, CredentialPublicKey,
    SystemParams, NUM_SUPPORTED_ATTRS, RANDOMNESS_LEN,
};
use crate::zkgroup::error::{Error, Result};
use crate::zkgroup::poksho::{PointArgs, ScalarArgs, Statement};
use crate::zkgroup::sho::{ShoApi, ShoExt, ShoHmacSha256};
use crate::zkgroup::wire::wire_struct;

const Y: [&str; NUM_SUPPORTED_ATTRS] = ["y0", "y1", "y2", "y3", "y4", "y5", "y6"];
const G_Y: [&str; NUM_SUPPORTED_ATTRS] = ["G_y0", "G_y1", "G_y2", "G_y3", "G_y4", "G_y5", "G_y6"];
const M: [&str; NUM_SUPPORTED_ATTRS] = ["M0", "M1", "M2", "M3", "M4", "M5", "M6"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuanceProof {
    credential: Credential,
    poksho_proof: Vec<u8>,
}

wire_struct!(IssuanceProof {
    credential,
    poksho_proof
});

/// Collects the attributes in the order both sides agree on, then issues or verifies.
pub struct IssuanceProofBuilder<'a> {
    public_attrs: ShoHmacSha256,
    attr_points: Vec<RistrettoPoint>,
    authenticated_message: &'a [u8],
}

impl<'a> IssuanceProofBuilder<'a> {
    pub fn new(label: &[u8]) -> Self {
        Self::with_authenticated_message(label, &[])
    }

    pub fn with_authenticated_message(label: &[u8], message: &'a [u8]) -> Self {
        Self {
            public_attrs: ShoHmacSha256::new(label),
            attr_points: vec![RistrettoPoint::identity()],
            authenticated_message: message,
        }
    }

    pub fn add_public_attribute(mut self, attribute: &dyn PublicAttribute) -> Self {
        attribute.hash_into(&mut self.public_attrs);
        self.public_attrs.ratchet();
        self
    }

    pub fn add_attribute(mut self, attribute: &dyn Attribute) -> Self {
        self.attr_points.extend(attribute.as_points());
        assert!(
            self.attr_points.len() <= NUM_SUPPORTED_ATTRS,
            "at most three two-point attributes"
        );
        self
    }

    fn statement(&self) -> Statement {
        let n = self.attr_points.len();
        let mut st = Statement::new();
        st.add("C_W", &[("w", "G_w"), ("wprime", "G_wprime")]);
        let g_v_minus_i: Vec<_> = [("x0", "G_x0"), ("x1", "G_x1")]
            .into_iter()
            .chain(Y.into_iter().zip(G_Y))
            .take(2 + n)
            .collect();
        st.add("G_V-I", &g_v_minus_i);
        let v: Vec<_> = [("w", "G_w"), ("x0", "U"), ("x1", "tU")]
            .into_iter()
            .chain(Y.into_iter().zip(M))
            .take(3 + n)
            .collect();
        st.add("V", &v);
        st
    }

    /// Slot zero holds the hash of every public attribute.
    fn finalize_public_attrs(&mut self) {
        self.attr_points[0] = self.public_attrs.get_point();
    }

    fn scalar_args(&self, private_key: &CredentialPrivateKey, legacy: bool) -> ScalarArgs {
        let n = self.attr_points.len();
        let mut args = ScalarArgs::new();
        args.add("w", private_key.w);
        args.add("wprime", private_key.wprime);
        args.add("x0", private_key.x0);
        args.add("x1", private_key.x1);
        args.add("y0", private_key.y0(legacy, n));
        for (name, y) in Y.iter().zip(&private_key.y).take(n).skip(1) {
            args.add(*name, *y);
        }
        args
    }

    fn point_args(&self, key: &CredentialPublicKey, credential: &Credential) -> PointArgs {
        let system = SystemParams::get();
        let n = self.attr_points.len();
        let mut args = PointArgs::new();
        args.add("C_W", key.C_W);
        args.add("G_w", system.G_w);
        args.add("G_wprime", system.G_wprime);
        args.add("G_V-I", system.G_V - key.I(n));
        args.add("G_x0", system.G_x0);
        args.add("G_x1", system.G_x1);
        for (name, g) in G_Y.iter().zip(&system.G_y).take(n) {
            args.add(*name, *g);
        }
        args.add("V", credential.V);
        args.add("U", credential.U);
        args.add("tU", credential.t * credential.U);
        for (name, m) in M.iter().zip(&self.attr_points) {
            args.add(*name, *m);
        }
        args
    }

    pub fn issue<Mode: CompatibilityMode>(
        mut self,
        key_pair: &CredentialKeyPair<Mode>,
        randomness: [u8; RANDOMNESS_LEN],
    ) -> IssuanceProof {
        self.finalize_public_attrs();
        let mut sho = ShoHmacSha256::new(b"Signal_ZKCredential_Issuance_20230410");
        sho.absorb_and_ratchet(&randomness);
        let n = self.attr_points.len();
        let credential =
            key_pair
                .private_key()
                .credential_core(&self.attr_points, n, Mode::LEGACY, &mut sho);
        let poksho_proof = self
            .statement()
            .prove(
                &self.scalar_args(key_pair.private_key(), Mode::LEGACY),
                &self.point_args(key_pair.public_key(), &credential),
                self.authenticated_message,
                &sho.squeeze_array(),
            )
            .expect("an honestly issued credential proves");
        IssuanceProof {
            credential,
            poksho_proof,
        }
    }

    pub fn verify(
        mut self,
        public_key: &CredentialPublicKey,
        proof: IssuanceProof,
    ) -> Result<Credential> {
        self.finalize_public_attrs();
        self.statement()
            .verify_proof(
                &proof.poksho_proof,
                &self.point_args(public_key, &proof.credential),
                self.authenticated_message,
            )
            .map_err(|_| Error::Verification)?;
        Ok(proof.credential)
    }
}

#[cfg(test)]
mod tests {
    use super::super::credentials::{LegacyMode, StandardMode};
    use super::*;
    use crate::zkgroup::sho::sho;
    use crate::zkgroup::wire::{deserialize, serialize};

    fn points(label: &[u8]) -> [RistrettoPoint; 2] {
        let mut s = sho(label, b"");
        [s.get_point(), s.get_point()]
    }

    fn builder(message: &[u8]) -> IssuanceProofBuilder<'_> {
        IssuanceProofBuilder::with_authenticated_message(b"test", message)
            .add_public_attribute(&42u64)
            .add_attribute(&points(b"first"))
            .add_attribute(&points(b"second"))
    }

    fn round_trip<Mode: CompatibilityMode>() {
        let key_pair = CredentialKeyPair::<Mode>::generate([1; RANDOMNESS_LEN]);
        let proof = builder(b"msg").issue(&key_pair, [2; RANDOMNESS_LEN]);
        let proof: IssuanceProof = deserialize(&serialize(&proof), "proof").unwrap();
        assert!(builder(b"msg")
            .verify(key_pair.public_key(), proof.clone())
            .is_ok());
        assert_eq!(
            builder(b"other").verify(key_pair.public_key(), proof.clone()),
            Err(Error::Verification)
        );
        let other_key = CredentialKeyPair::<Mode>::generate([3; RANDOMNESS_LEN]);
        assert_eq!(
            builder(b"msg").verify(other_key.public_key(), proof),
            Err(Error::Verification)
        );
    }

    #[test]
    fn issued_credentials_verify_only_with_matching_inputs() {
        round_trip::<StandardMode>();
        round_trip::<LegacyMode>();
    }
}
