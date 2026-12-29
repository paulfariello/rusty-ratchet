//! Presentation: the holder proves it owns a credential over attributes the verifier only sees
//! encrypted (or recomputes itself), without revealing the credential.
//!
//! The holder blinds the credential with a scalar `z` and sends commitments `C_x0`, `C_x1`,
//! `C_V` and one `C_y` per attribute point. The verifier, who holds the MAC key, folds them into
//! a point `Z` that equals `z*I` exactly when the commitments hide a valid MAC, and the proof
//! shows that `Z`, the commitments and the ciphertexts share the same `z` and encryption keys.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, MultiscalarMul};
use subtle::ConstantTimeEq;

use super::attributes::{
    encrypt_pair, ClearAttribute, DomainKeyPair, DomainPublicKey, EncryptionDomain,
    HiddenAttribute, RevealedPoint,
};
use super::credentials::{
    CompatibilityMode, Credential, CredentialKeyPair, CredentialPublicKey, SystemParams,
    NUM_SUPPORTED_ATTRS, RANDOMNESS_LEN,
};
use crate::zkgroup::error::{Error, Result};
use crate::zkgroup::poksho::{Name, PointArgs, ScalarArgs, Statement};
use crate::zkgroup::sho::{ShoApi, ShoExt, ShoHmacSha256};
use crate::zkgroup::wire::wire_struct;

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

/// The public side of an encryption key, when the proof covers it. Without it the statement only
/// names the key, and the verifier must trust the ciphertext's key by other means.
#[derive(Clone, Copy, PartialEq)]
struct ProvenKey {
    point: RistrettoPoint,
    generators: [RistrettoPoint; 2],
}

impl<D: EncryptionDomain> From<DomainPublicKey<D>> for ProvenKey {
    fn from(key: DomainPublicKey<D>) -> Self {
        Self {
            point: *key.get(),
            generators: D::generators(),
        }
    }
}

struct KeyEntry {
    id: &'static str,
    proven: Option<ProvenKey>,
}

enum Slot {
    Encrypted { key: usize },
    Revealed,
}

/// What the holder and the verifier must describe identically: which attribute points exist,
/// which are encrypted under which key, and the message bound into the proof.
struct Layout<'a> {
    message: &'a [u8],
    keys: Vec<KeyEntry>,
    slots: Vec<Slot>,
    point_count: usize,
    misuse: Option<&'static str>,
}

const DIFFERENT_KEYS: &str = "one key ID used with different keys";

fn indexed(prefix: &str, index: usize) -> Name {
    format!("{prefix}{index}").into()
}

fn keyed(prefix: &str, id: &str) -> Name {
    format!("{prefix}_{id}").into()
}

impl<'a> Layout<'a> {
    fn new(message: &'a [u8]) -> Self {
        Self {
            message,
            keys: Vec::new(),
            slots: Vec::new(),
            point_count: 1,
            misuse: None,
        }
    }

    /// Returns whether the slot was accepted; a rejected one surfaces as an error at the end.
    fn push(&mut self, key: Option<KeyEntry>) -> bool {
        let width = if key.is_some() { 2 } else { 1 };
        if self.point_count + width > NUM_SUPPORTED_ATTRS {
            self.reject("a presentation holds at most six attribute points");
            return false;
        }
        let slot = match key {
            None => Slot::Revealed,
            Some(entry) => match self.keys.iter().position(|k| k.id == entry.id) {
                Some(known) if self.keys[known].proven != entry.proven => {
                    self.reject(DIFFERENT_KEYS);
                    return false;
                }
                Some(known) => Slot::Encrypted { key: known },
                None => {
                    self.keys.push(entry);
                    Slot::Encrypted {
                        key: self.keys.len() - 1,
                    }
                }
            },
        };
        self.slots.push(slot);
        self.point_count += width;
        true
    }

    fn reject(&mut self, why: &'static str) {
        self.misuse = Some(why);
    }

    fn check(&self) -> Result<()> {
        match self.misuse {
            Some(why) => Err(Error::Usage(why)),
            None if self.point_count < 2 => Err(Error::Usage("a presentation needs an attribute")),
            None => Ok(()),
        }
    }

    /// Each slot with the index of its first point; slot zero holds the clear attributes.
    fn placed(&self) -> impl Iterator<Item = (usize, &Slot)> {
        self.slots.iter().scan(1, |next, slot| {
            let index = *next;
            *next += match slot {
                Slot::Encrypted { .. } => 2,
                Slot::Revealed => 1,
            };
            Some((index, slot))
        })
    }

    /// The equations and their order are fixed by the protocol: they feed the proof transcript.
    fn statement(&self) -> Statement {
        let mut st = Statement::new();
        st.add("Z", &[("z", "I")]);
        st.add("C_x1", &[("t", "C_x0"), ("z0", "G_x0"), ("z", "G_x1")]);
        for key in &self.keys {
            st.add_owned(
                "0",
                [
                    (keyed("z1", key.id), "I".into()),
                    (keyed("a1", key.id), "Z".into()),
                ],
            );
            if key.proven.is_some() {
                st.add_owned(
                    keyed("A", key.id),
                    [
                        (keyed("a1", key.id), keyed("G_a1", key.id)),
                        (keyed("a2", key.id), keyed("G_a2", key.id)),
                    ],
                );
            }
        }
        for (index, slot) in self.placed() {
            match slot {
                Slot::Revealed => {
                    st.add_owned(indexed("C_y", index), [("z".into(), indexed("G_y", index))]);
                }
                Slot::Encrypted { key } => {
                    let id = self.keys[*key].id;
                    let next = index + 1;
                    st.add_owned(
                        indexed("E_A", index),
                        [
                            (keyed("a1", id), indexed("C_y", index)),
                            (keyed("z1", id), indexed("G_y", index)),
                        ],
                    );
                    st.add_owned(
                        format!("C_y{next}-E_A{next}"),
                        [
                            ("z".into(), indexed("G_y", next)),
                            (keyed("a2", id), indexed("-E_A", index)),
                        ],
                    );
                }
            }
        }
        st.add("C_y0", &[("z", "G_y0")]);
        st
    }

    /// The statement's points, given the attribute points as the verifier sees them.
    #[allow(non_snake_case)]
    fn public_points(
        &self,
        seen: &[RistrettoPoint],
        commitments: &Commitments,
        I: RistrettoPoint,
        Z: RistrettoPoint,
    ) -> PointArgs {
        let system = SystemParams::get();
        let mut args = PointArgs::new();
        for (label, value) in [
            ("I", I),
            ("Z", Z),
            ("C_x0", commitments.C_x0),
            ("C_x1", commitments.C_x1),
            ("G_x0", system.G_x0),
            ("G_x1", system.G_x1),
            ("C_y0", commitments.C_y[0]),
        ] {
            args.add(label, value);
        }
        if !self.keys.is_empty() {
            args.add("0", RistrettoPoint::identity());
        }
        for key in &self.keys {
            if let Some(proven) = key.proven {
                args.add(keyed("A", key.id), proven.point);
                args.add(keyed("G_a1", key.id), proven.generators[0]);
                args.add(keyed("G_a2", key.id), proven.generators[1]);
            }
        }
        for (i, generator) in system.G_y.iter().take(self.point_count).enumerate() {
            args.add(indexed("G_y", i), *generator);
        }
        for (index, slot) in self.placed() {
            args.add(indexed("C_y", index), commitments.C_y[index]);
            if let Slot::Encrypted { .. } = slot {
                let next = index + 1;
                args.add(indexed("E_A", index), seen[index]);
                args.add(indexed("-E_A", index), -seen[index]);
                args.add(
                    format!("C_y{next}-E_A{next}"),
                    commitments.C_y[next] - seen[next],
                );
            }
        }
        args
    }

    /// Legacy proofs bind only the caller's message; standard ones also bind the proven keys and
    /// the second half of each encrypted attribute, which the statement alone leaves malleable.
    fn bound_message(
        &self,
        seen: &[RistrettoPoint],
        commitments: &Commitments,
        legacy: bool,
    ) -> Result<Vec<u8>> {
        if legacy {
            return Ok(self.message.to_vec());
        }
        let length = u32::try_from(self.message.len())
            .map_err(|_| Error::Usage("presentation message over 4 GiB"))?;
        let mut bound = length.to_be_bytes().to_vec();
        bound.extend_from_slice(self.message);
        let proven = self.keys.iter().filter_map(|key| key.proven);
        bound.extend(proven.flat_map(|key| key.point.compress().to_bytes()));
        for (index, slot) in self.placed() {
            if let Slot::Encrypted { .. } = slot {
                for point in [commitments.C_y[index + 1], seen[index + 1]] {
                    bound.extend_from_slice(point.compress().as_bytes());
                }
            }
        }
        // An empty description is hashed as no message at all, not as a zero length.
        if bound == [0; 4] {
            bound.clear();
        }
        Ok(bound)
    }
}

/// The credential holder's side.
pub struct PresentationProver<'a> {
    layout: Layout<'a>,
    plaintext: Vec<RistrettoPoint>,
    secrets: Vec<(&'static str, [Scalar; 2])>,
}

impl<'a> PresentationProver<'a> {
    /// `message` is bound into the proof; the verifier must use the same one.
    pub fn new(message: &'a [u8]) -> Self {
        Self {
            layout: Layout::new(message),
            plaintext: vec![RistrettoPoint::identity()],
            secrets: Vec::new(),
        }
    }

    pub fn encrypted<D: EncryptionDomain>(
        self,
        attribute: &dyn HiddenAttribute,
        key: &DomainKeyPair<D>,
    ) -> Self {
        self.with_encrypted::<D>(attribute, key, Some(key.public_key().into()))
    }

    pub fn encrypted_with_unverified_key<D: EncryptionDomain>(
        self,
        attribute: &dyn HiddenAttribute,
        key: &DomainKeyPair<D>,
    ) -> Self {
        self.with_encrypted::<D>(attribute, key, None)
    }

    fn with_encrypted<D: EncryptionDomain>(
        mut self,
        attribute: &dyn HiddenAttribute,
        key: &DomainKeyPair<D>,
        proven: Option<ProvenKey>,
    ) -> Self {
        let secret = key.secret();
        let known = self.secrets.iter().find(|(id, _)| *id == D::ID);
        // An unverified key leaves no public point for the layout to compare, so the secrets are.
        if known.is_some_and(|(_, other)| !bool::from(other.ct_eq(&secret))) {
            self.layout.reject(DIFFERENT_KEYS);
            return self;
        }
        if self.layout.push(Some(KeyEntry { id: D::ID, proven })) {
            self.plaintext.extend(attribute.to_points());
            if known.is_none() {
                self.secrets.push((D::ID, secret));
            }
        }
        self
    }

    /// The verifier supplies the value; the holder only reserves its slot.
    pub fn revealed(mut self) -> Self {
        if self.layout.push(None) {
            self.plaintext.push(RistrettoPoint::identity());
        }
        self
    }

    fn secret(&self, id: &str) -> [Scalar; 2] {
        self.secrets
            .iter()
            .find_map(|(known, secret)| (*known == id).then_some(*secret))
            .expect("every layout key has a secret")
    }

    #[allow(non_snake_case)]
    pub fn prove<M: CompatibilityMode>(
        self,
        public_key: &CredentialPublicKey,
        credential: &Credential,
        randomness: [u8; RANDOMNESS_LEN],
    ) -> Result<PresentationProof> {
        self.layout.check()?;
        let I = public_key
            .key_for(self.layout.point_count)
            .ok_or(Error::Usage("unsupported attribute count"))?;
        let system = SystemParams::get();
        let mut sho = ShoHmacSha256::new(b"Signal_ZKCredential_Presentation_20230410");
        sho.absorb_and_ratchet(&randomness);
        let z = sho.get_scalar();

        let commitments = Commitments {
            C_x0: z * system.G_x0 + credential.U,
            C_x1: z * system.G_x1 + credential.t * credential.U,
            C_V: z * system.G_V + credential.V,
            C_y: self
                .plaintext
                .iter()
                .zip(&system.G_y)
                .map(|(m, generator)| m + z * generator)
                .collect(),
        };

        let mut seen = self.plaintext.clone();
        for (index, slot) in self.layout.placed() {
            if let Slot::Encrypted { key } = slot {
                let secret = self.secret(self.layout.keys[*key].id);
                let pair = [self.plaintext[index], self.plaintext[index + 1]];
                seen[index..=index + 1].copy_from_slice(&encrypt_pair(secret, pair));
            }
        }

        let mut scalars = ScalarArgs::new();
        scalars.add("z", z);
        scalars.add("t", credential.t);
        scalars.add("z0", -(z * credential.t));
        for (id, [a1, a2]) in &self.secrets {
            scalars.add(keyed("a1", id), *a1);
            scalars.add(keyed("a2", id), *a2);
            scalars.add(keyed("z1", id), -(z * a1));
        }

        let points = self.layout.public_points(&seen, &commitments, I, z * I);
        let message = self.layout.bound_message(&seen, &commitments, M::LEGACY)?;
        let poksho_proof = self
            .layout
            .statement()
            .prove(&scalars, &points, &message, &sho.squeeze_array())
            .map_err(|_| Error::Verification)?;
        Ok(PresentationProof {
            commitments,
            poksho_proof,
        })
    }
}

/// The issuer's side: verifying needs the credential private key.
pub struct PresentationVerifier<'a> {
    layout: Layout<'a>,
    clear: ShoHmacSha256,
    seen: Vec<RistrettoPoint>,
}

impl<'a> PresentationVerifier<'a> {
    /// `label` names the credential kind, as at issuance.
    pub fn new(label: &[u8], message: &'a [u8]) -> Self {
        Self {
            layout: Layout::new(message),
            clear: ShoHmacSha256::new(label),
            seen: vec![RistrettoPoint::identity()],
        }
    }

    pub fn clear(mut self, attribute: &dyn ClearAttribute) -> Self {
        attribute.absorb_into(&mut self.clear);
        self.clear.ratchet();
        self
    }

    pub fn encrypted<D: EncryptionDomain>(
        self,
        ciphertext: &dyn HiddenAttribute,
        key: &DomainPublicKey<D>,
    ) -> Self {
        self.with_encrypted(ciphertext, D::ID, Some((*key).into()))
    }

    pub fn encrypted_with_unverified_key<D: EncryptionDomain>(
        self,
        ciphertext: &dyn HiddenAttribute,
    ) -> Self {
        self.with_encrypted(ciphertext, D::ID, None)
    }

    fn with_encrypted(
        mut self,
        ciphertext: &dyn HiddenAttribute,
        id: &'static str,
        proven: Option<ProvenKey>,
    ) -> Self {
        if self.layout.push(Some(KeyEntry { id, proven })) {
            self.seen.extend(ciphertext.to_points());
        }
        self
    }

    pub fn revealed(mut self, attribute: &dyn RevealedPoint) -> Self {
        if self.layout.push(None) {
            self.seen.push(attribute.to_point());
        }
        self
    }

    #[allow(non_snake_case)]
    pub fn verify<M: CompatibilityMode>(
        mut self,
        key_pair: &CredentialKeyPair<M>,
        proof: &PresentationProof,
    ) -> Result<()> {
        self.layout.check()?;
        let count = self.layout.point_count;
        let commitments = &proof.commitments;
        if commitments.C_y.len() != count {
            return Err(Error::Verification);
        }
        self.seen[0] = self.clear.get_point();
        let I = key_pair
            .public_key()
            .key_for(count)
            .ok_or(Error::Usage("unsupported attribute count"))?;

        let private = key_pair.private_key();
        let mut known = vec![true; count];
        for (index, slot) in self.layout.placed() {
            if let Slot::Encrypted { .. } = slot {
                known[index] = false;
                known[index + 1] = false;
            }
        }
        // Points the verifier knows in clear were committed as `z*G_y` alone, so they are
        // added back before the MAC key is applied.
        let committed: Vec<RistrettoPoint> = commitments
            .C_y
            .iter()
            .zip(&self.seen)
            .zip(known)
            .map(|((c, m), clear)| if clear { c + m } else { *c })
            .collect();
        let Z = commitments.C_V
            - private.W
            - private.x0 * commitments.C_x0
            - private.x1 * commitments.C_x1
            - RistrettoPoint::multiscalar_mul(private.coefficients(M::LEGACY, count), &committed);

        let points = self.layout.public_points(&self.seen, commitments, I, Z);
        let message = self
            .layout
            .bound_message(&self.seen, commitments, M::LEGACY)?;
        self.layout
            .statement()
            .verify_proof(&proof.poksho_proof, &points, &message)
            .map_err(|_| Error::Verification)
    }
}

#[cfg(test)]
mod tests {
    use super::super::attributes::{default_generators, Ciphertext};
    use super::super::credentials::{LegacyMode, StandardMode};
    use super::super::issuance::IssuanceStatement;
    use super::*;
    use crate::zkgroup::sho::sho;

    struct Example;
    impl EncryptionDomain for Example {
        type Plaintext = [RistrettoPoint; 2];
        const ID: &'static str = "ExamplePresentationDomain";
        fn generators() -> [RistrettoPoint; 2] {
            default_generators::<Self>()
        }
    }

    fn hidden() -> [RistrettoPoint; 2] {
        let mut s = sho(b"attribute", b"");
        [s.get_point(), s.get_point()]
    }

    fn revealed() -> RistrettoPoint {
        sho(b"revealed", b"").get_point()
    }

    fn issued<M: CompatibilityMode>(server: &CredentialKeyPair<M>) -> Credential {
        let agreed = || {
            IssuanceStatement::new(b"example", b"")
                .clear(&7u64)
                .hidden(&hidden())
                .hidden(&[revealed(), revealed()])
        };
        let proof = agreed().issue(server, [2; RANDOMNESS_LEN]).unwrap();
        agreed().receive(server.public_key(), proof).unwrap()
    }

    fn flow<M: CompatibilityMode>() {
        let server = CredentialKeyPair::<M>::generate([1; RANDOMNESS_LEN]);
        let credential = issued(&server);
        let key = DomainKeyPair::<Example>::derive(&mut sho(b"key", b""));
        let proof = PresentationProver::new(b"")
            .encrypted(&hidden(), &key)
            .revealed()
            .revealed()
            .prove::<M>(server.public_key(), &credential, [3; RANDOMNESS_LEN])
            .unwrap();

        let verify = |clear: u64, ciphertext: &Ciphertext<Example>| {
            PresentationVerifier::new(b"example", b"")
                .clear(&clear)
                .encrypted(ciphertext, &key.public_key())
                .revealed(&revealed())
                .revealed(&revealed())
                .verify(&server, &proof)
        };
        assert_eq!(verify(7, &key.encrypt(&hidden())), Ok(()));
        assert_eq!(verify(8, &key.encrypt(&hidden())), Err(Error::Verification));
        let other = key.encrypt(&[revealed(), revealed()]);
        assert_eq!(verify(7, &other), Err(Error::Verification));
    }

    #[test]
    fn presentations_verify_only_against_the_issued_attributes() {
        flow::<StandardMode>();
        flow::<LegacyMode>();
    }

    #[test]
    fn misuse_is_reported_as_an_error() {
        let server = CredentialKeyPair::<StandardMode>::generate([1; RANDOMNESS_LEN]);
        let credential = issued(&server);
        let present = |prover: PresentationProver<'_>| {
            prover.prove::<StandardMode>(server.public_key(), &credential, [3; RANDOMNESS_LEN])
        };
        assert!(matches!(
            present(PresentationProver::new(b"")),
            Err(Error::Usage(_))
        ));
        let key = DomainKeyPair::<Example>::derive(&mut sho(b"key", b""));
        let crowded = (0..4).fold(PresentationProver::new(b""), |p, _| {
            p.encrypted(&hidden(), &key)
        });
        assert!(matches!(present(crowded), Err(Error::Usage(_))));
        let mixed = PresentationProver::new(b"")
            .encrypted(&hidden(), &key)
            .encrypted_with_unverified_key(&hidden(), &key);
        assert!(matches!(present(mixed), Err(Error::Usage(_))));
    }

    #[test]
    fn one_key_id_with_two_unverified_keys_is_refused() {
        let server = CredentialKeyPair::<StandardMode>::generate([1; RANDOMNESS_LEN]);
        let credential = issued(&server);
        let key = DomainKeyPair::<Example>::derive(&mut sho(b"key", b""));
        let other = DomainKeyPair::<Example>::derive(&mut sho(b"other key", b""));
        let present = |second: &DomainKeyPair<Example>| {
            PresentationProver::new(b"")
                .encrypted_with_unverified_key(&hidden(), &key)
                .encrypted_with_unverified_key(&[revealed(), revealed()], second)
                .prove::<StandardMode>(server.public_key(), &credential, [3; RANDOMNESS_LEN])
        };
        assert!(present(&key).is_ok());
        assert!(matches!(present(&other), Err(Error::Usage(_))));
    }

    #[test]
    fn short_commitment_lists_are_rejected() {
        let server = CredentialKeyPair::<StandardMode>::generate([1; RANDOMNESS_LEN]);
        let credential = issued(&server);
        let key = DomainKeyPair::<Example>::derive(&mut sho(b"key", b""));
        let mut proof = PresentationProver::new(b"")
            .encrypted(&hidden(), &key)
            .revealed()
            .revealed()
            .prove::<StandardMode>(server.public_key(), &credential, [3; RANDOMNESS_LEN])
            .unwrap();
        proof.commitments.C_y.pop();
        let result = PresentationVerifier::new(b"example", b"")
            .clear(&7u64)
            .encrypted(&key.encrypt(&hidden()), &key.public_key())
            .revealed(&revealed())
            .revealed(&revealed())
            .verify(&server, &proof);
        assert_eq!(result, Err(Error::Verification));
    }
}
