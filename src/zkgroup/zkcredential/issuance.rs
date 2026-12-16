//! Non-blind issuance: the server MACs attributes it knows in full and proves it used the key it
//! published, so the receiver can later present the credential unlinkably.

use curve25519_dalek::ristretto::RistrettoPoint;

use super::attributes::{ClearAttribute, HiddenAttribute};
use super::credentials::{
    CompatibilityMode, Credential, CredentialKeyPair, CredentialPrivateKey, CredentialPublicKey,
    SystemParams, NUM_SUPPORTED_ATTRS, RANDOMNESS_LEN,
};
use crate::zkgroup::error::{Error, Result};
use crate::zkgroup::poksho::{Name, PointArgs, ScalarArgs, Statement};
use crate::zkgroup::sho::{ShoApi, ShoExt, ShoHmacSha256};
use crate::zkgroup::wire::wire_struct;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuanceProof {
    credential: Credential,
    poksho_proof: Vec<u8>,
}

wire_struct!(IssuanceProof {
    credential,
    poksho_proof
});

/// The attributes the issuer and the receiver agree on, added in the same order on both sides.
pub struct IssuanceStatement<'a> {
    clear: ShoHmacSha256,
    hidden: Vec<RistrettoPoint>,
    message: &'a [u8],
}

impl<'a> IssuanceStatement<'a> {
    /// The label names the credential kind; `message` is bound into the proof.
    pub fn new(label: &[u8], message: &'a [u8]) -> Self {
        Self {
            clear: ShoHmacSha256::new(label),
            hidden: Vec::new(),
            message,
        }
    }

    pub fn clear(mut self, attribute: &dyn ClearAttribute) -> Self {
        attribute.absorb_into(&mut self.clear);
        self.clear.ratchet();
        self
    }

    pub fn hidden(mut self, attribute: &dyn HiddenAttribute) -> Self {
        self.hidden.extend(attribute.to_points());
        self
    }

    pub fn issue<M: CompatibilityMode>(
        self,
        key_pair: &CredentialKeyPair<M>,
        randomness: [u8; RANDOMNESS_LEN],
    ) -> Result<IssuanceProof> {
        let message = self.message;
        let points = self.into_points()?;
        let mut sho = ShoHmacSha256::new(b"Signal_ZKCredential_Issuance_20230410");
        sho.absorb_and_ratchet(&randomness);
        let credential = key_pair.private_key().mac(&points, M::LEGACY, &mut sho);
        let poksho_proof = statement(points.len())
            .prove(
                &secrets(key_pair.private_key(), M::LEGACY, points.len()),
                &publics(key_pair.public_key(), &credential, &points)?,
                message,
                &sho.squeeze_array(),
            )
            .map_err(|_| Error::Verification)?;
        Ok(IssuanceProof {
            credential,
            poksho_proof,
        })
    }

    /// Checks that `proof` MACs exactly these attributes under `public_key`.
    pub fn receive(
        self,
        public_key: &CredentialPublicKey,
        proof: IssuanceProof,
    ) -> Result<Credential> {
        let message = self.message;
        let points = self.into_points()?;
        statement(points.len())
            .verify_proof(
                &proof.poksho_proof,
                &publics(public_key, &proof.credential, &points)?,
                message,
            )
            .map_err(|_| Error::Verification)?;
        Ok(proof.credential)
    }

    /// Slot zero stands for every clear attribute at once.
    fn into_points(mut self) -> Result<Vec<RistrettoPoint>> {
        let count = self.hidden.len() + 1;
        if !(2..=NUM_SUPPORTED_ATTRS).contains(&count) {
            return Err(Error::Usage(
                "issuance needs one to three hidden attributes",
            ));
        }
        let mut points = Vec::with_capacity(count);
        points.push(self.clear.get_point());
        points.append(&mut self.hidden);
        Ok(points)
    }
}

fn name(prefix: &str, index: usize) -> Name {
    format!("{prefix}{index}").into()
}

/// `C_W = w*G_w + w'*G_w'`, `G_V - I = x0*G_x0 + x1*G_x1 + Σ y_i*G_y_i`,
/// `V = w*G_w + x0*U + x1*tU + Σ y_i*M_i`; the order and names are part of the proof.
fn statement(count: usize) -> Statement {
    let mut st = Statement::new();
    st.add("C_W", &[("w", "G_w"), ("wprime", "G_wprime")]);
    let ys = || (0..count).map(|i| name("y", i));
    st.add_owned(
        "G_V-I",
        [("x0", "G_x0"), ("x1", "G_x1")]
            .map(|(s, p)| (Name::from(s), Name::from(p)))
            .into_iter()
            .chain(ys().zip((0..count).map(|i| name("G_y", i)))),
    );
    st.add_owned(
        "V",
        [("w", "G_w"), ("x0", "U"), ("x1", "tU")]
            .map(|(s, p)| (Name::from(s), Name::from(p)))
            .into_iter()
            .chain(ys().zip((0..count).map(|i| name("M", i)))),
    );
    st
}

fn secrets(key: &CredentialPrivateKey, legacy: bool, count: usize) -> ScalarArgs {
    let mut args = ScalarArgs::new();
    for (label, value) in [
        ("w", key.w),
        ("wprime", key.wprime),
        ("x0", key.x0),
        ("x1", key.x1),
    ] {
        args.add(label, value);
    }
    for (i, y) in key.coefficients(legacy, count).into_iter().enumerate() {
        args.add(name("y", i), y);
    }
    args
}

fn publics(
    key: &CredentialPublicKey,
    credential: &Credential,
    points: &[RistrettoPoint],
) -> Result<PointArgs> {
    let system = SystemParams::get();
    let i = key
        .key_for(points.len())
        .ok_or(Error::Usage("unsupported attribute count"))?;
    let mut args = PointArgs::new();
    for (label, value) in [
        ("C_W", key.C_W),
        ("G_w", system.G_w),
        ("G_wprime", system.G_wprime),
        ("G_V-I", system.G_V - i),
        ("G_x0", system.G_x0),
        ("G_x1", system.G_x1),
        ("V", credential.V),
        ("U", credential.U),
        ("tU", credential.t * credential.U),
    ] {
        args.add(label, value);
    }
    for (i, (generator, point)) in system.G_y.iter().zip(points).enumerate() {
        args.add(name("G_y", i), *generator);
        args.add(name("M", i), *point);
    }
    Ok(args)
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

    fn agreed(message: &[u8]) -> IssuanceStatement<'_> {
        IssuanceStatement::new(b"test", message)
            .clear(&42u64)
            .hidden(&points(b"first"))
            .hidden(&points(b"second"))
    }

    fn round_trip<M: CompatibilityMode>() {
        let key_pair = CredentialKeyPair::<M>::generate([1; RANDOMNESS_LEN]);
        let proof = agreed(b"msg")
            .issue(&key_pair, [2; RANDOMNESS_LEN])
            .unwrap();
        let proof: IssuanceProof = deserialize(&serialize(&proof), "proof").unwrap();
        assert!(agreed(b"msg")
            .receive(key_pair.public_key(), proof.clone())
            .is_ok());
        assert_eq!(
            agreed(b"other").receive(key_pair.public_key(), proof.clone()),
            Err(Error::Verification)
        );
        let other_key = CredentialKeyPair::<M>::generate([3; RANDOMNESS_LEN]);
        assert_eq!(
            agreed(b"msg").receive(other_key.public_key(), proof),
            Err(Error::Verification)
        );
    }

    #[test]
    fn issued_credentials_verify_only_with_matching_inputs() {
        round_trip::<StandardMode>();
        round_trip::<LegacyMode>();
    }

    #[test]
    fn unsupported_attribute_counts_are_errors_not_panics() {
        let key_pair = CredentialKeyPair::<StandardMode>::generate([1; RANDOMNESS_LEN]);
        let bare = IssuanceStatement::new(b"test", b"").clear(&1u32);
        assert!(matches!(
            bare.issue(&key_pair, [2; RANDOMNESS_LEN]),
            Err(Error::Usage(_))
        ));
        let crowded = (0..4).fold(IssuanceStatement::new(b"test", b""), |st, i| {
            st.hidden(&points(&[i]))
        });
        assert!(matches!(
            crowded.issue(&key_pair, [2; RANDOMNESS_LEN]),
            Err(Error::Usage(_))
        ));
    }
}
