//! Presentation: the client proves it holds a credential over attributes it reveals only as
//! ciphertexts (or as points the verifier recomputes), without revealing the credential.

use std::borrow::Cow;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;

use super::attributes::{self, Attribute, Domain, PublicAttribute, RevealedAttribute};
use super::credentials::{
    CompatibilityMode, Credential, CredentialKeyPair, CredentialPublicKey, SystemParams,
    NUM_SUPPORTED_ATTRS, RANDOMNESS_LEN,
};
use crate::zkgroup::error::{Error, Result};
use crate::zkgroup::poksho::{Name, PointArgs, ScalarArgs, Statement};
use crate::zkgroup::sho::{ShoApi, ShoExt, ShoHmacSha256};
use crate::zkgroup::wire::wire_struct;

const G_Y: [&str; NUM_SUPPORTED_ATTRS] = ["G_y0", "G_y1", "G_y2", "G_y3", "G_y4", "G_y5", "G_y6"];

#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq)]
struct Commitments {
    C_x0: RistrettoPoint,
    C_x1: RistrettoPoint,
    C_V: RistrettoPoint,
    C_y: Vec<RistrettoPoint>,
}

wire_struct!(Commitments {
    C_x0,
    C_x1,
    C_V,
    C_y
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresentationProof {
    commitments: Commitments,
    poksho_proof: Vec<u8>,
}

wire_struct!(PresentationProof {
    commitments,
    poksho_proof
});

struct AttributeRef {
    key_index: Option<usize>,
    first_point: usize,
    second_point: usize,
}

/// An encryption key's public half, type-erased so attributes of several domains can share a
/// statement.
#[derive(Clone, Copy)]
struct AnyPublicKey {
    id: &'static str,
    generators: fn() -> [RistrettoPoint; 2],
    a: RistrettoPoint,
}

impl PartialEq for AnyPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && (self.generators)() == (other.generators)() && self.a == other.a
    }
}

impl<D: Domain> From<attributes::PublicKey<D>> for AnyPublicKey {
    fn from(key: attributes::PublicKey<D>) -> Self {
        Self {
            id: D::ID,
            generators: D::generators,
            a: key.A,
        }
    }
}

/// A key is "verified" when its public key is part of the statement; otherwise only its ID is,
/// and the verifier must trust the ciphertext's key some other way.
trait KeyRef {
    fn id(&self) -> &'static str;
    fn public_key(&self) -> Option<&AnyPublicKey>;
}

struct VerifierKey {
    id: &'static str,
    public_key: Option<AnyPublicKey>,
}

impl KeyRef for VerifierKey {
    fn id(&self) -> &'static str {
        self.id
    }
    fn public_key(&self) -> Option<&AnyPublicKey> {
        self.public_key.as_ref()
    }
}

struct ProverKey {
    a1: Scalar,
    a2: Scalar,
    key: VerifierKey,
}

impl KeyRef for ProverKey {
    fn id(&self) -> &'static str {
        self.key.id
    }
    fn public_key(&self) -> Option<&AnyPublicKey> {
        self.key.public_key()
    }
}

impl ProverKey {
    fn new<D: Domain>(key_pair: &attributes::KeyPair<D>, verified: bool) -> Self {
        Self {
            a1: key_pair.a1,
            a2: key_pair.a2,
            key: VerifierKey {
                id: D::ID,
                public_key: verified.then(|| key_pair.public_key.into()),
            },
        }
    }
}

struct Core<'a, K: KeyRef> {
    keys: Vec<K>,
    attributes: Vec<AttributeRef>,
    attr_points: Vec<RistrettoPoint>,
    authenticated_message: &'a [u8],
}

fn n(name: String) -> Name {
    Cow::Owned(name)
}

impl<'a, K: KeyRef> Core<'a, K> {
    fn new(message: &'a [u8]) -> Self {
        Self {
            keys: Vec::new(),
            attributes: Vec::new(),
            attr_points: vec![RistrettoPoint::identity()],
            authenticated_message: message,
        }
    }

    fn add_attribute(&mut self, points: &[RistrettoPoint], key: Option<K>) {
        let first_point = self.attr_points.len();
        self.attr_points.extend_from_slice(points);
        assert!(
            self.attr_points.len() <= NUM_SUPPORTED_ATTRS,
            "at most six hidden attribute points"
        );
        let key_index = key.map(
            |key| match self.keys.iter().position(|k| k.id() == key.id()) {
                Some(index) => {
                    assert!(
                        key.public_key() == self.keys[index].public_key(),
                        "key '{}' used inconsistently",
                        key.id()
                    );
                    index
                }
                None => {
                    self.keys.push(key);
                    self.keys.len() - 1
                }
            },
        );
        self.attributes.push(AttributeRef {
            key_index,
            first_point,
            second_point: first_point + points.len() - 1,
        });
    }

    fn statement(&self) -> Statement {
        let mut st = Statement::new();
        st.add("Z", &[("z", "I")]);
        st.add("C_x1", &[("t", "C_x0"), ("z0", "G_x0"), ("z", "G_x1")]);
        for key in &self.keys {
            let id = key.id();
            st.add_owned(
                "0",
                [
                    (n(format!("z1_{id}")), "I".into()),
                    (n(format!("a1_{id}")), "Z".into()),
                ],
            );
            if key.public_key().is_some() {
                st.add_owned(
                    n(format!("A_{id}")),
                    [
                        (n(format!("a1_{id}")), n(format!("G_a1_{id}"))),
                        (n(format!("a2_{id}")), n(format!("G_a2_{id}"))),
                    ],
                );
            }
        }
        for attr in &self.attributes {
            let (first, second) = (attr.first_point, attr.second_point);
            match attr.key_index {
                Some(index) => {
                    let id = self.keys[index].id();
                    st.add_owned(
                        n(format!("E_A{first}")),
                        [
                            (n(format!("a1_{id}")), n(format!("C_y{first}"))),
                            (n(format!("z1_{id}")), n(format!("G_y{first}"))),
                        ],
                    );
                    st.add_owned(
                        n(format!("C_y{second}-E_A{second}")),
                        [
                            ("z".into(), n(format!("G_y{second}"))),
                            (n(format!("a2_{id}")), n(format!("-E_A{first}"))),
                        ],
                    );
                }
                None => st.add_owned(
                    n(format!("C_y{first}")),
                    [("z".into(), n(format!("G_y{first}")))],
                ),
            }
        }
        st.add("C_y0", &[("z", "G_y0")]);
        st
    }

    #[allow(non_snake_case)]
    fn non_attribute_point_args(&self, I: RistrettoPoint, commitments: &Commitments) -> PointArgs {
        let system = SystemParams::get();
        let mut args = PointArgs::new();
        args.add("I", I);
        args.add("C_x0", commitments.C_x0);
        args.add("C_x1", commitments.C_x1);
        args.add("G_x0", system.G_x0);
        args.add("G_x1", system.G_x1);
        if !self.keys.is_empty() {
            args.add("0", RistrettoPoint::identity());
            for key in self.keys.iter().filter_map(|k| k.public_key()) {
                let [g_a1, g_a2] = (key.generators)();
                args.add(format!("G_a1_{}", key.id), g_a1);
                args.add(format!("G_a2_{}", key.id), g_a2);
                args.add(format!("A_{}", key.id), key.a);
            }
        }
        for (name, g) in G_Y.iter().zip(&system.G_y).take(self.attr_points.len()) {
            args.add(*name, *g);
        }
        args.add("C_y0", commitments.C_y[0]);
        args
    }

    /// Standard mode also binds the encryption keys and ciphertexts, which legacy proofs left
    /// to the caller's message.
    fn full_message(&self, extra_points: &[RistrettoPoint], legacy: bool) -> Cow<'_, [u8]> {
        if legacy {
            return Cow::Borrowed(self.authenticated_message);
        }
        let len = u32::try_from(self.authenticated_message.len()).expect("message under 4 GiB");
        let mut out = len.to_be_bytes().to_vec();
        out.extend_from_slice(self.authenticated_message);
        for key in self.keys.iter().filter_map(|k| k.public_key()) {
            out.extend_from_slice(key.a.compress().as_bytes());
        }
        for point in extra_points {
            out.extend_from_slice(point.compress().as_bytes());
        }
        if out == [0; 4] {
            out.clear();
        }
        Cow::Owned(out)
    }
}

pub struct PresentationProofBuilder<'a> {
    core: Core<'a, ProverKey>,
}

impl<'a> PresentationProofBuilder<'a> {
    /// The label names the credential kind; public attributes and the label are only hashed by
    /// the verifier, which recomputes them.
    pub fn new(label: &[u8]) -> Self {
        Self::with_authenticated_message(label, &[])
    }

    pub fn with_authenticated_message(_label: &[u8], message: &'a [u8]) -> Self {
        Self {
            core: Core::new(message),
        }
    }

    pub fn add_attribute<D: Domain>(
        mut self,
        attribute: &dyn Attribute,
        key: &attributes::KeyPair<D>,
    ) -> Self {
        self.core
            .add_attribute(&attribute.as_points(), Some(ProverKey::new(key, true)));
        self
    }

    pub fn add_attribute_without_verified_key<D: Domain>(
        mut self,
        attribute: &dyn Attribute,
        key: &attributes::KeyPair<D>,
    ) -> Self {
        self.core
            .add_attribute(&attribute.as_points(), Some(ProverKey::new(key, false)));
        self
    }

    pub fn add_revealed_attribute(mut self, _attribute: &dyn RevealedAttribute) -> Self {
        self.core.add_attribute(&[RistrettoPoint::identity()], None);
        self
    }

    #[allow(non_snake_case)]
    pub fn present<Mode: CompatibilityMode>(
        self,
        public_key: &CredentialPublicKey,
        credential: &Credential,
        randomness: [u8; RANDOMNESS_LEN],
    ) -> PresentationProof {
        let core = self.core;
        let system = SystemParams::get();
        let mut sho = ShoHmacSha256::new(b"Signal_ZKCredential_Presentation_20230410");
        sho.absorb_and_ratchet(&randomness);
        let z = sho.get_scalar();

        let commitments = Commitments {
            C_x0: z * system.G_x0 + credential.U,
            C_x1: z * system.G_x1 + credential.t * credential.U,
            C_V: z * system.G_V + credential.V,
            C_y: system
                .G_y
                .iter()
                .zip(&core.attr_points)
                .map(|(g, m)| z * g + m)
                .collect(),
        };
        let I = public_key.I(core.attr_points.len());

        let mut scalars = ScalarArgs::new();
        scalars.add("z", z);
        scalars.add("t", credential.t);
        scalars.add("z0", -z * credential.t);
        for key in &core.keys {
            let id = key.id();
            scalars.add(format!("a1_{id}"), key.a1);
            scalars.add(format!("a2_{id}"), key.a2);
            scalars.add(format!("z1_{id}"), -z * key.a1);
        }

        let mut points = core.non_attribute_point_args(I, &commitments);
        points.add("Z", z * I);
        let mut extra = Vec::new();
        for attr in &core.attributes {
            let (first, second) = (attr.first_point, attr.second_point);
            points.add(format!("C_y{first}"), commitments.C_y[first]);
            if let Some(index) = attr.key_index {
                let key = &core.keys[index];
                let e_a1 = key.a1 * core.attr_points[first];
                let e_a2 = key.a2 * e_a1 + core.attr_points[second];
                points.add(format!("E_A{first}"), e_a1);
                points.add(format!("-E_A{first}"), -e_a1);
                points.add(
                    format!("C_y{second}-E_A{second}"),
                    commitments.C_y[second] - e_a2,
                );
                extra.extend([commitments.C_y[second], e_a2]);
            }
        }

        let poksho_proof = core
            .statement()
            .prove(
                &scalars,
                &points,
                &core.full_message(&extra, Mode::LEGACY),
                &sho.squeeze_array(),
            )
            .expect("a valid credential proves");
        PresentationProof {
            commitments,
            poksho_proof,
        }
    }
}

/// The issuer's side, which holds the credential private key (used by test servers here).
pub struct PresentationProofVerifier<'a> {
    core: Core<'a, VerifierKey>,
    public_attrs: ShoHmacSha256,
}

impl<'a> PresentationProofVerifier<'a> {
    pub fn new(label: &[u8]) -> Self {
        Self::with_authenticated_message(label, &[])
    }

    pub fn with_authenticated_message(label: &[u8], message: &'a [u8]) -> Self {
        Self {
            core: Core::new(message),
            public_attrs: ShoHmacSha256::new(label),
        }
    }

    pub fn add_public_attribute(mut self, attribute: &dyn PublicAttribute) -> Self {
        attribute.hash_into(&mut self.public_attrs);
        self.public_attrs.ratchet();
        self
    }

    pub fn add_attribute<D: Domain>(
        mut self,
        attribute: &dyn Attribute,
        key: &attributes::PublicKey<D>,
    ) -> Self {
        self.core.add_attribute(
            &attribute.as_points(),
            Some(VerifierKey {
                id: D::ID,
                public_key: Some((*key).into()),
            }),
        );
        self
    }

    pub fn add_attribute_without_verified_key(
        mut self,
        attribute: &dyn Attribute,
        key_id: &'static str,
    ) -> Self {
        self.core.add_attribute(
            &attribute.as_points(),
            Some(VerifierKey {
                id: key_id,
                public_key: None,
            }),
        );
        self
    }

    pub fn add_revealed_attribute(mut self, attribute: &dyn RevealedAttribute) -> Self {
        self.core.add_attribute(&[attribute.as_point()], None);
        self
    }

    #[allow(non_snake_case)]
    pub fn verify<Mode: CompatibilityMode>(
        mut self,
        key_pair: &CredentialKeyPair<Mode>,
        proof: &PresentationProof,
    ) -> Result<()> {
        self.core.attr_points[0] = self.public_attrs.get_point();
        let core = self.core;
        let c = &proof.commitments;
        if c.C_y.len() != core.attr_points.len() {
            return Err(Error::Verification);
        }
        let private = key_pair.private_key();
        let y0 = private.y0(Mode::LEGACY, c.C_y.len());

        let mut Z = c.C_V - private.W - private.x0 * c.C_x0 - private.x1 * c.C_x1;
        for (i, (y, c_y)) in private.y.iter().zip(&c.C_y).enumerate() {
            Z -= if i == 0 { y0 } else { *y } * c_y;
        }
        Z -= y0 * core.attr_points[0];

        let I = key_pair.public_key().I(core.attr_points.len());
        let mut points = core.non_attribute_point_args(I, c);
        let mut extra = Vec::new();
        for attr in &core.attributes {
            let (first, second) = (attr.first_point, attr.second_point);
            points.add(format!("C_y{first}"), c.C_y[first]);
            if attr.key_index.is_some() {
                points.add(format!("E_A{first}"), core.attr_points[first]);
                points.add(format!("-E_A{first}"), -core.attr_points[first]);
                points.add(
                    format!("C_y{second}-E_A{second}"),
                    c.C_y[second] - core.attr_points[second],
                );
                extra.extend([c.C_y[second], core.attr_points[second]]);
            } else {
                Z -= private.y[first] * core.attr_points[first];
            }
        }
        points.add("Z", Z);

        core.statement()
            .verify_proof(
                &proof.poksho_proof,
                &points,
                &core.full_message(&extra, Mode::LEGACY),
            )
            .map_err(|_| Error::Verification)
    }
}

#[cfg(test)]
mod tests {
    use super::super::attributes::derive_default_generator_points;
    use super::super::credentials::{LegacyMode, StandardMode};
    use super::super::issuance::IssuanceProofBuilder;
    use super::*;
    use crate::zkgroup::sho::sho;

    struct Example;
    impl Domain for Example {
        type Attribute = [RistrettoPoint; 2];
        const ID: &'static str = "ExamplePresentationDomain";
        fn generators() -> [RistrettoPoint; 2] {
            derive_default_generator_points::<Self>()
        }
    }

    fn attribute() -> [RistrettoPoint; 2] {
        let mut s = sho(b"attribute", b"");
        [s.get_point(), s.get_point()]
    }

    fn revealed() -> RistrettoPoint {
        sho(b"revealed", b"").get_point()
    }

    fn flow<Mode: CompatibilityMode>() {
        let server = CredentialKeyPair::<Mode>::generate([1; RANDOMNESS_LEN]);
        let credential = IssuanceProofBuilder::new(b"example")
            .add_public_attribute(&7u64)
            .add_attribute(&attribute())
            .add_attribute(&[revealed(), revealed()])
            .issue(&server, [2; RANDOMNESS_LEN]);
        let credential = IssuanceProofBuilder::new(b"example")
            .add_public_attribute(&7u64)
            .add_attribute(&attribute())
            .add_attribute(&[revealed(), revealed()])
            .verify(server.public_key(), credential)
            .unwrap();

        let key = attributes::KeyPair::<Example>::derive_from(&mut sho(b"key", b""));
        let ciphertext = key.encrypt(&attribute());
        let proof = PresentationProofBuilder::new(b"example")
            .add_attribute(&attribute(), &key)
            .add_revealed_attribute(&revealed())
            .add_revealed_attribute(&revealed())
            .present::<Mode>(server.public_key(), &credential, [3; RANDOMNESS_LEN]);

        let verifier = |public: u64, ciphertext: &attributes::Ciphertext<Example>| {
            PresentationProofVerifier::new(b"example")
                .add_public_attribute(&public)
                .add_attribute(ciphertext, &key.public_key)
                .add_revealed_attribute(&revealed())
                .add_revealed_attribute(&revealed())
                .verify(&server, &proof)
        };
        assert_eq!(verifier(7, &ciphertext), Ok(()));
        assert_eq!(verifier(8, &ciphertext), Err(Error::Verification));
        let other = key.encrypt(&[revealed(), revealed()]);
        assert_eq!(verifier(7, &other), Err(Error::Verification));
    }

    #[test]
    fn presentations_verify_only_against_the_issued_attributes() {
        flow::<StandardMode>();
        flow::<LegacyMode>();
    }
}
