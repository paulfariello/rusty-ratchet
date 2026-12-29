//! poksho: Schnorr-style proofs of knowledge of discrete-log representations over Ristretto,
//! made non-interactive with a SHO transcript. A statement is a set of equations
//! `P = s1*Q1 + s2*Q2 + ...` with secret scalars and public points; "G" is the basepoint.

use std::borrow::Cow;
use std::collections::HashMap;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::MultiscalarMul;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::sho::{ShoApi, ShoExt, ShoHmacSha256};

const LABEL: &[u8] = b"POKSHO_Ristretto_SHOHMACSHA256";
const MAX_RESPONSES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PokshoError {
    BadArgs,
    VerificationFailure,
    ProofCreationVerificationFailure,
}

pub type Name = Cow<'static, str>;

/// The witnesses of a proof, wiped on drop. Values left behind by the map's reallocations are
/// not; a statement has a handful of scalars and is built in one go.
#[derive(Clone, Default)]
pub struct ScalarArgs(HashMap<Name, Scalar>);

impl Zeroize for ScalarArgs {
    fn zeroize(&mut self) {
        self.0.values_mut().for_each(Zeroize::zeroize);
    }
}

impl Drop for ScalarArgs {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ScalarArgs {}

impl std::fmt::Debug for ScalarArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names: Vec<&str> = self.0.keys().map(AsRef::as_ref).collect();
        names.sort_unstable();
        f.debug_struct("ScalarArgs")
            .field("names", &names)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default)]
pub struct PointArgs(HashMap<Name, RistrettoPoint>);

impl ScalarArgs {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, name: impl Into<Name>, value: Scalar) {
        if let Some(mut replaced) = self.0.insert(name.into(), value) {
            replaced.zeroize();
        }
    }
}

impl PointArgs {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, name: impl Into<Name>, value: RistrettoPoint) {
        self.0.insert(name.into(), value);
    }
}

struct Equation {
    lhs: u8,
    terms: Vec<(u8, u8)>,
}

pub struct Statement {
    equations: Vec<Equation>,
    scalars: Vec<Name>,
    points: Vec<Name>,
}

impl Default for Statement {
    fn default() -> Self {
        Self::new()
    }
}

fn index_of(names: &mut Vec<Name>, name: Name) -> u8 {
    let index = names.iter().position(|n| *n == name).unwrap_or_else(|| {
        names.push(name);
        names.len() - 1
    });
    u8::try_from(index).expect("at most 256 names per statement")
}

impl Statement {
    pub fn new() -> Self {
        Self {
            equations: Vec::new(),
            scalars: Vec::new(),
            points: vec![Cow::Borrowed("G")],
        }
    }

    /// Panics on malformed statements: they are program constants, never peer input.
    pub fn add(&mut self, lhs: impl Into<Name>, terms: &[(&'static str, &'static str)]) {
        self.add_owned(
            lhs,
            terms
                .iter()
                .map(|&(s, p)| (Cow::Borrowed(s), Cow::Borrowed(p))),
        );
    }

    pub fn add_owned(
        &mut self,
        lhs: impl Into<Name>,
        terms: impl IntoIterator<Item = (Name, Name)>,
    ) {
        let lhs = lhs.into();
        assert!(
            !lhs.is_empty() && self.equations.len() < 255,
            "bad equation"
        );
        let lhs = index_of(&mut self.points, lhs);
        let terms: Vec<(u8, u8)> = terms
            .into_iter()
            .map(|(scalar, point)| {
                assert!(!scalar.is_empty() && !point.is_empty(), "empty term name");
                (
                    index_of(&mut self.scalars, scalar),
                    index_of(&mut self.points, point),
                )
            })
            .collect();
        assert!((1..=255).contains(&terms.len()), "bad term count");
        self.equations.push(Equation { lhs, terms });
    }

    fn description(&self) -> Vec<u8> {
        let mut out = vec![self.equations.len() as u8];
        for equation in &self.equations {
            out.push(equation.lhs);
            out.push(equation.terms.len() as u8);
            for &(scalar, point) in &equation.terms {
                out.extend_from_slice(&[scalar, point]);
            }
        }
        out
    }

    fn ordered_scalars(&self, args: &ScalarArgs) -> Result<Vec<Scalar>, PokshoError> {
        if args.0.len() != self.scalars.len() {
            return Err(PokshoError::BadArgs);
        }
        self.scalars
            .iter()
            .map(|name| args.0.get(name).copied().ok_or(PokshoError::BadArgs))
            .collect()
    }

    fn ordered_points(&self, args: &PointArgs) -> Result<Vec<RistrettoPoint>, PokshoError> {
        if args.0.len() != self.points.len() - 1 {
            return Err(PokshoError::BadArgs);
        }
        std::iter::once(Ok(RISTRETTO_BASEPOINT_POINT))
            .chain(
                self.points[1..]
                    .iter()
                    .map(|name| args.0.get(name).copied().ok_or(PokshoError::BadArgs)),
            )
            .collect()
    }

    fn transcript(&self, points: &[RistrettoPoint]) -> ShoHmacSha256 {
        let mut sho = ShoHmacSha256::new(LABEL);
        sho.absorb(&self.description());
        for point in points {
            sho.absorb(point.compress().as_bytes());
        }
        sho.ratchet();
        sho
    }

    /// For each equation, `sum(s_i * Q_i)`, minus `challenge * lhs` when verifying.
    fn commitments(
        &self,
        scalars: &[Scalar],
        points: &[RistrettoPoint],
        challenge: Option<Scalar>,
    ) -> Vec<RistrettoPoint> {
        self.equations
            .iter()
            .map(|equation| {
                let (mut s, mut p): (Vec<Scalar>, Vec<RistrettoPoint>) = equation
                    .terms
                    .iter()
                    .map(|&(si, pi)| (scalars[si as usize], points[pi as usize]))
                    .unzip();
                if let Some(challenge) = challenge {
                    s.push(-challenge);
                    p.push(points[equation.lhs as usize]);
                }
                RistrettoPoint::multiscalar_mul(s, p)
            })
            .collect()
    }

    fn challenge(mut sho: ShoHmacSha256, commitments: &[RistrettoPoint], message: &[u8]) -> Scalar {
        for point in commitments {
            sho.absorb(point.compress().as_bytes());
        }
        sho.absorb_and_ratchet(message);
        sho.get_scalar()
    }

    pub fn prove(
        &self,
        scalar_args: &ScalarArgs,
        point_args: &PointArgs,
        message: &[u8],
        randomness: &[u8; 32],
    ) -> Result<Vec<u8>, PokshoError> {
        let secrets = Zeroizing::new(self.ordered_scalars(scalar_args)?);
        let points = self.ordered_points(point_args)?;
        let transcript = self.transcript(&points);

        // Nonces depend on the secrets and message as well as the caller's randomness, so a
        // weak RNG cannot by itself leak the secrets through nonce reuse.
        let mut nonce_sho = transcript.clone();
        nonce_sho.absorb(randomness);
        for secret in secrets.iter() {
            nonce_sho.absorb(secret.as_bytes());
        }
        nonce_sho.ratchet();
        nonce_sho.absorb_and_ratchet(message);
        let wide_nonces = Zeroizing::new(nonce_sho.squeeze_and_ratchet(secrets.len() * 64));
        let nonces: Zeroizing<Vec<Scalar>> = wide_nonces
            .as_chunks::<64>()
            .0
            .iter()
            .map(Scalar::from_bytes_mod_order_wide)
            .collect::<Vec<_>>()
            .into();

        let commitments = self.commitments(&nonces, &points, None);
        let challenge = Self::challenge(transcript, &commitments, message);
        let mut proof = challenge.to_bytes().to_vec();
        for (nonce, secret) in nonces.iter().zip(secrets.iter()) {
            proof.extend_from_slice((nonce + secret * challenge).as_bytes());
        }

        match self.verify_proof(&proof, point_args, message) {
            Ok(()) => Ok(proof),
            Err(PokshoError::VerificationFailure) => {
                Err(PokshoError::ProofCreationVerificationFailure)
            }
            Err(e) => Err(e),
        }
    }

    pub fn verify_proof(
        &self,
        proof: &[u8],
        point_args: &PointArgs,
        message: &[u8],
    ) -> Result<(), PokshoError> {
        let (challenge, responses) = parse_proof(proof).ok_or(PokshoError::VerificationFailure)?;
        if responses.len() != self.scalars.len() {
            return Err(PokshoError::VerificationFailure);
        }
        let points = self.ordered_points(point_args)?;
        let transcript = self.transcript(&points);
        let commitments = self.commitments(&responses, &points, Some(challenge));
        if Self::challenge(transcript, &commitments, message) == challenge {
            Ok(())
        } else {
            Err(PokshoError::VerificationFailure)
        }
    }
}

fn parse_proof(bytes: &[u8]) -> Option<(Scalar, Vec<Scalar>)> {
    let (chunks, rest) = bytes.as_chunks::<32>();
    if !rest.is_empty() {
        return None;
    }
    let mut scalars = chunks
        .iter()
        .map(|chunk| Option::<Scalar>::from(Scalar::from_canonical_bytes(*chunk)));
    let challenge = scalars.next()??;
    let responses = scalars.collect::<Option<Vec<Scalar>>>()?;
    if responses.is_empty() || responses.len() > MAX_RESPONSES {
        return None;
    }
    Some((challenge, responses))
}

fn signature_statement() -> Statement {
    let mut statement = Statement::new();
    statement.add("public_key", &[("private_key", "G")]);
    statement
}

/// A Schnorr signature: a poksho proof of knowledge of the private key, bound to `message`.
pub fn sign(
    private_key: Scalar,
    public_key: RistrettoPoint,
    message: &[u8],
    randomness: &[u8; 32],
) -> Result<Vec<u8>, PokshoError> {
    let mut scalars = ScalarArgs::new();
    scalars.add("private_key", private_key);
    let mut points = PointArgs::new();
    points.add("public_key", public_key);
    signature_statement().prove(&scalars, &points, message, randomness)
}

pub fn verify_signature(
    signature: &[u8],
    public_key: RistrettoPoint,
    message: &[u8],
) -> Result<(), PokshoError> {
    let mut points = PointArgs::new();
    points.add("public_key", public_key);
    signature_statement().verify_proof(signature, &points, message)
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroize;

    use super::*;
    use crate::zkgroup::test_util::{assert_zeroize_on_drop, unhex};

    fn wide(offset: u8) -> Scalar {
        Scalar::from_bytes_mod_order_wide(&std::array::from_fn(|i| offset + i as u8))
    }

    #[test]
    fn scalar_args_debug_prints_names_only() {
        let mut args = ScalarArgs::new();
        args.add("y", wide(1));
        args.add("x", wide(2));
        let printed = format!("{args:?}");
        assert_eq!(printed, r#"ScalarArgs { names: ["x", "y"], .. }"#);
    }

    #[test]
    fn scalar_args_zeroize_wipes_every_value() {
        let mut args = ScalarArgs::new();
        args.add("x", wide(1));
        args.add("y", wide(2));
        args.add("y", wide(3));
        args.zeroize();
        assert!(args.0.values().all(|value| *value == Scalar::ZERO));
        assert_eq!(args.0.len(), 2);
        assert_zeroize_on_drop::<ScalarArgs>();
    }

    #[test]
    fn statement_description_matches_poksho() {
        let mut s = Statement::new();
        s.add("A", &[("a", "G")]);
        assert_eq!(s.description(), [1, 1, 1, 0, 0]);

        let mut s = Statement::new();
        s.add("A", &[("a", "G")]);
        s.add("B", &[("a", "H")]);
        assert_eq!(s.description(), [2, 1, 1, 0, 0, 2, 1, 0, 3]);

        let mut s = Statement::new();
        s.add("A", &[("a", "G"), ("b", "H")]);
        assert_eq!(s.description(), [1, 1, 2, 0, 0, 1, 2]);
    }

    #[test]
    fn signature_matches_poksho_vector() {
        let private_key = wide(0);
        let public_key = private_key * RISTRETTO_BASEPOINT_POINT;
        let message: Vec<u8> = (0..100).collect();
        let randomness = std::array::from_fn(|i| i as u8);
        let signature = sign(private_key, public_key, &message, &randomness).unwrap();
        assert_eq!(
            signature,
            unhex(
                "a08f6b34a282dd4c7cfc40b918f224a6b631ca5f6480a10b42bd1408602a7e00\
                 8a23a1e32479befb5e26b9f0f4fe0e9e9e9ec9afad269143acb03a22c6364f03"
            )
        );
        verify_signature(&signature, public_key, &message).unwrap();
        assert_eq!(
            verify_signature(&signature, public_key, &message[1..]),
            Err(PokshoError::VerificationFailure)
        );
    }

    #[test]
    fn complex_statement_matches_poksho_vector() {
        let (a, b, c, d) = (wide(10), wide(20), wide(30), wide(40));
        let h = wide(50) * RISTRETTO_BASEPOINT_POINT;
        let i = wide(60) * RISTRETTO_BASEPOINT_POINT;
        let big_a = a * RISTRETTO_BASEPOINT_POINT + b * h + c * i;
        let big_b = c * h + d * i;

        let mut st = Statement::new();
        st.add("A", &[("a", "G"), ("b", "H"), ("c", "I")]);
        st.add("B", &[("c", "H"), ("d", "I")]);
        assert_eq!(
            st.description(),
            [2, 1, 3, 0, 0, 1, 2, 2, 3, 4, 2, 2, 2, 3, 3]
        );

        let mut scalars = ScalarArgs::new();
        for (name, value) in [("a", a), ("b", b), ("c", c), ("d", d)] {
            scalars.add(name, value);
        }
        let mut points = PointArgs::new();
        for (name, value) in [("A", big_a), ("B", big_b), ("H", h), ("I", i)] {
            points.add(name, value);
        }
        let randomness = std::array::from_fn(|i| i as u8);

        let mut extra_scalar = scalars.clone();
        extra_scalar.add("abc", a);
        assert_eq!(
            st.prove(&extra_scalar, &points, &[], &randomness),
            Err(PokshoError::BadArgs)
        );

        let proof = st.prove(&scalars, &points, &[], &randomness).unwrap();
        assert_eq!(
            proof,
            unhex(
                "8efc676c33e6b2d0670ed5461a507f6a4bc9153e261db80fa438f3cd80a5c909\
                 b113cc0d7990ad616d0a2fc4b831d06357a5ee5d36d44b3427c7901061180c0f\
                 b1798c51680fe21b9f98e97955b1597c49314725c1546a369328cf54daae710b\
                 fc4a9911422aa77ed6d7231de3003ba5ae9d9fd0c53ced7ad782e29b04684a07\
                 221a6ef47ce61d817f01117cf59df69ac35b5bb590f1f7b6d029717bc1a62501"
            )
        );
        st.verify_proof(&proof, &points, &[]).unwrap();

        let mut extra_point = points.clone();
        extra_point.add("xyz", big_a);
        assert_eq!(
            st.verify_proof(&proof, &extra_point, &[]),
            Err(PokshoError::BadArgs)
        );
        assert_eq!(
            st.verify_proof(&proof, &points, &randomness),
            Err(PokshoError::VerificationFailure)
        );
        let mut longer = proof.clone();
        longer.push(0);
        assert!(st.verify_proof(&longer, &points, &[]).is_err());
        let mut tampered = proof.clone();
        *tampered.last_mut().unwrap() += 1;
        assert!(st.verify_proof(&tampered, &points, &[]).is_err());
        assert!(st
            .verify_proof(&proof[..proof.len() - 32], &points, &[])
            .is_err());
    }

    #[test]
    fn rejects_proofs_with_too_many_responses() {
        let too_long = vec![0u8; 32 * (MAX_RESPONSES + 2)];
        assert!(parse_proof(&too_long).is_none());
        assert!(parse_proof(&[0u8; 32]).is_none());
    }
}
