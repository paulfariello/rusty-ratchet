//! Endorsements: a lighter alternative to credentials when exactly one attribute point is hidden
//! from the issuer and nothing is hidden from the verifier (3HashSDHI, as in Privacy Pass).
//!
//! The issuer derives a key from public "tag info", multiplies each hidden point by its secret
//! and proves, in one batch, that it used the same secret for all of them. The client strips its
//! blinding from an endorsement (or from a sum of endorsements, which endorses the sum of the
//! points) and hashes the result into a token; the verifier recomputes the token from the
//! revealed points. Hidden points must not be algebraically related, since a client can turn an
//! endorsement of `P` into one of `kP`.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, MultiscalarMul, VartimeMultiscalarMul};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::attributes::DomainKeyPair;
use super::credentials::RANDOMNESS_LEN;
use crate::zkgroup::error::{Error, Result};
use crate::zkgroup::poksho::{PointArgs, ScalarArgs, Statement};
use crate::zkgroup::sho::{ShoApi, ShoExt, ShoHmacSha256};
use crate::zkgroup::wire::{wire_struct, Reader, Wire};

/// Long enough that a token cannot be guessed, short enough to keep requests small.
pub const TOKEN_LEN: usize = 16;

/// The issuer's long-term secret; endorsements are only ever issued with keys derived from it.
pub struct RootKeyPair {
    secret: Scalar,
    public: RootPublicKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootPublicKey(RistrettoPoint);

/// A key for one kind of endorsement. Not a trapdoor: its secret and the tag info give back the
/// root secret.
pub struct DerivedKeyPair {
    secret: Scalar,
    public: DerivedPublicKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerivedPublicKey(RistrettoPoint);

/// Undoes the client's blinding (or attribute encryption) of the endorsed point.
pub struct ClientDecryptionKey {
    blinding_inverse: Scalar,
}

/// Endorsements of a batch of points, in issuance order, and the proof covering all of them.
/// Points stay compressed until `receive`, which rejects invalid encodings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndorsementResponse {
    endorsements: Vec<[u8; 32]>,
    proof: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub struct Endorsement(RistrettoPoint);

impl Drop for RootKeyPair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Drop for DerivedKeyPair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Drop for ClientDecryptionKey {
    fn drop(&mut self) {
        self.blinding_inverse.zeroize();
    }
}

impl Clone for RootKeyPair {
    fn clone(&self) -> Self {
        Self::from_secret(self.secret)
    }
}

impl Clone for DerivedKeyPair {
    fn clone(&self) -> Self {
        Self {
            secret: self.secret,
            public: self.public,
        }
    }
}

impl PartialEq for RootKeyPair {
    fn eq(&self, other: &Self) -> bool {
        self.secret.ct_eq(&other.secret).into()
    }
}

impl PartialEq for DerivedKeyPair {
    fn eq(&self, other: &Self) -> bool {
        self.secret.ct_eq(&other.secret).into()
    }
}

impl std::fmt::Debug for RootKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootKeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for DerivedKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedKeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Endorsement {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for Endorsement {}

impl RootKeyPair {
    pub fn generate(randomness: [u8; RANDOMNESS_LEN]) -> Self {
        let mut sho = ShoHmacSha256::new(
            b"Signal_ZKCredential_Endorsements_ServerRootKeyPair_generate_20240207",
        );
        sho.absorb_and_ratchet(&randomness);
        Self::from_secret(sho.get_scalar())
    }

    fn from_secret(secret: Scalar) -> Self {
        Self {
            secret,
            public: RootPublicKey(secret * RISTRETTO_BASEPOINT_POINT),
        }
    }

    pub fn public_key(&self) -> RootPublicKey {
        self.public
    }

    /// `tag_info` must carry a domain separation label and every public attribute, so an
    /// endorsement of one kind can never pass as another.
    pub fn derive(&self, tag_info: &mut dyn ShoApi) -> DerivedKeyPair {
        let tag = tag_info.get_scalar();
        DerivedKeyPair {
            secret: (self.secret + tag).invert(),
            public: self.public.derive_from_tag(tag),
        }
    }
}

impl RootPublicKey {
    pub fn new(point: RistrettoPoint) -> Self {
        Self(point)
    }

    pub fn derive(&self, tag_info: &mut dyn ShoApi) -> DerivedPublicKey {
        self.derive_from_tag(tag_info.get_scalar())
    }

    fn derive_from_tag(&self, tag: Scalar) -> DerivedPublicKey {
        DerivedPublicKey(self.0 + tag * RISTRETTO_BASEPOINT_POINT)
    }
}

impl DerivedKeyPair {
    pub fn public_key(&self) -> DerivedPublicKey {
        self.public
    }

    /// Recomputes the token for the revealed `point` and compares in constant time.
    pub fn verify(&self, point: &RistrettoPoint, token: &[u8]) -> Result<()> {
        let expected = token_of(self.secret * point);
        if token.ct_eq(&expected).into() {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }
}

impl ClientDecryptionKey {
    pub fn from_blinding_scalar(blinding: Scalar) -> Self {
        Self {
            blinding_inverse: blinding.invert(),
        }
    }

    /// For endorsements issued on the first point of attributes encrypted under `key_pair`.
    pub fn for_first_point<D>(key_pair: &DomainKeyPair<D>) -> Self {
        Self::from_blinding_scalar(key_pair.secret()[0])
    }
}

fn proof_statement() -> Statement {
    let mut statement = Statement::new();
    statement.add("weighted_sum(R)", &[("sk_prime", "weighted_sum(E)")]);
    statement.add("G", &[("sk_prime", "PK_prime")]);
    statement
}

fn proof_points(sum_e: RistrettoPoint, sum_r: RistrettoPoint, key: DerivedPublicKey) -> PointArgs {
    let mut points = PointArgs::new();
    points.add("weighted_sum(E)", sum_e);
    points.add("weighted_sum(R)", sum_r);
    points.add("PK_prime", key.0);
    points
}

/// Weights of a random linear combination that binds the whole batch to one proof (Henry's
/// "RME+" batching: the first weight is one, the others are below 2^127, which keeps 127-bit
/// soundness and halves the multiplication cost).
fn proof_weights(
    key: DerivedPublicKey,
    hidden: &[RistrettoPoint],
    endorsed: &[[u8; 32]],
) -> Vec<Scalar> {
    const WEIGHT_LEN: usize = 16;
    let mut sho = ShoHmacSha256::new(
        b"Signal_ZKCredential_Endorsements_EndorsementResponse_ProofWeights_20240207",
    );
    sho.absorb(key.0.compress().as_bytes());
    // Doubling then compressing is cheaper in batch than compressing and binds the points as well.
    for point in RistrettoPoint::double_and_compress_batch(hidden) {
        sho.absorb(point.as_bytes());
    }
    for point in endorsed {
        sho.absorb(point);
    }
    sho.ratchet();
    sho.squeeze_and_ratchet((hidden.len() - 1) * WEIGHT_LEN)
        .as_chunks::<WEIGHT_LEN>()
        .0
        .iter()
        .map(|chunk| {
            let mut bytes = [0; 32];
            bytes[..WEIGHT_LEN].copy_from_slice(chunk);
            bytes[WEIGHT_LEN - 1] &= 0x7f;
            Scalar::from_bytes_mod_order(bytes)
        })
        .collect()
}

impl EndorsementResponse {
    /// Endorses every point of a non-empty batch; the client receives them in the same order.
    pub fn issue(
        hidden: &[RistrettoPoint],
        key: &DerivedKeyPair,
        randomness: [u8; RANDOMNESS_LEN],
    ) -> Result<Self> {
        let Some((first, rest)) = hidden.split_first() else {
            return Err(Error::Usage("endorsements need at least one point"));
        };
        let endorsements: Vec<[u8; 32]> = hidden
            .iter()
            .map(|point| (key.secret * point).compress().to_bytes())
            .collect();
        let weights = proof_weights(key.public, hidden, &endorsements);
        // Constant time: the hidden points are blinded, but nothing is gained by leaking them.
        let sum_e = first + RistrettoPoint::multiscalar_mul(&weights, rest);
        let sum_r = key.secret * sum_e;
        let mut scalars = ScalarArgs::new();
        scalars.add("sk_prime", key.secret);
        let proof = proof_statement()
            .prove(
                &scalars,
                &proof_points(sum_e, sum_r, key.public),
                b"",
                &randomness,
            )
            .map_err(|_| Error::Usage("endorsement proof did not verify"))?;
        Ok(Self {
            endorsements,
            proof,
        })
    }

    pub fn len(&self) -> usize {
        self.endorsements.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endorsements.is_empty()
    }

    /// Checks the batch proof over the points the issuer saw (blinded or encrypted, in issuance
    /// order) and returns their endorsements in that order.
    pub fn receive(
        &self,
        hidden: &[RistrettoPoint],
        key: &DerivedPublicKey,
    ) -> Result<Vec<Endorsement>> {
        if hidden.is_empty() || hidden.len() != self.endorsements.len() {
            return Err(Error::Verification);
        }
        let endorsed = self
            .endorsements
            .iter()
            .map(|bytes| CompressedRistretto(*bytes).decompress())
            .collect::<Option<Vec<_>>>()
            .ok_or(Error::Verification)?;
        let weights = proof_weights(*key, hidden, &self.endorsements);
        // Variable time is fine: every input here is known to the issuer too.
        let sum_e = hidden[0] + RistrettoPoint::vartime_multiscalar_mul(&weights, &hidden[1..]);
        let sum_r = endorsed[0] + RistrettoPoint::vartime_multiscalar_mul(&weights, &endorsed[1..]);
        proof_statement()
            .verify_proof(&self.proof, &proof_points(sum_e, sum_r, *key), b"")
            .map_err(|_| Error::Verification)?;
        Ok(endorsed.into_iter().map(Endorsement).collect())
    }
}

impl Endorsement {
    /// An endorsement of the sum of the endorsed points; the empty sum is the identity.
    pub fn combine(endorsements: impl IntoIterator<Item = Endorsement>) -> Self {
        Self(endorsements.into_iter().map(|e| e.0).sum())
    }

    pub fn identity() -> Self {
        Self(RistrettoPoint::identity())
    }

    /// The reverse of [`combine`](Self::combine).
    pub fn remove(&self, other: &Endorsement) -> Self {
        Self(self.0 - other.0)
    }

    pub fn to_token(&self, key: &ClientDecryptionKey) -> [u8; TOKEN_LEN] {
        token_of(key.blinding_inverse * self.0)
    }
}

/// Plain SHA-256, no SHO: the endorsement point already carries the domain separation.
fn token_of(unblinded: RistrettoPoint) -> [u8; TOKEN_LEN] {
    let digest = Sha256::digest(unblinded.compress().as_bytes());
    digest[..TOKEN_LEN]
        .try_into()
        .expect("digest is longer than a token")
}

/// Serialized as the secret alone; the public key is recomputed.
impl Wire for RootKeyPair {
    fn write(&self, out: &mut Vec<u8>) {
        self.secret.write(out)
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        Scalar::read(reader).map(Self::from_secret)
    }
}

impl Wire for RootPublicKey {
    fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out)
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        RistrettoPoint::read(reader).map(Self)
    }
}

impl Wire for DerivedPublicKey {
    fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out)
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        RistrettoPoint::read(reader).map(Self)
    }
}

impl Wire for Endorsement {
    fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out)
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        RistrettoPoint::read(reader).map(Self)
    }
}

wire_struct!(DerivedKeyPair { secret, public });
wire_struct!(EndorsementResponse {
    endorsements,
    proof
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkgroup::sho::ShoSha256;
    use crate::zkgroup::wire::{deserialize, serialize};

    struct Flow {
        points: Vec<RistrettoPoint>,
        blinding: Scalar,
        blinded: Vec<RistrettoPoint>,
        root: RootKeyPair,
    }

    fn tag_info() -> ShoHmacSha256 {
        let mut sho = ShoHmacSha256::new(b"ExamplePass");
        sho.absorb_and_ratchet(b"today's date");
        sho
    }

    fn flow(count: usize) -> Flow {
        let mut input = ShoSha256::new(b"test");
        let points: Vec<RistrettoPoint> = (0..count).map(|_| input.get_point()).collect();
        let blinding = input.get_scalar();
        let blinded = points.iter().map(|p| blinding * p).collect();
        Flow {
            points,
            blinding,
            blinded,
            root: RootKeyPair::generate([42; RANDOMNESS_LEN]),
        }
    }

    fn received(flow: &Flow) -> Vec<Endorsement> {
        let response =
            EndorsementResponse::issue(&flow.blinded, &flow.root.derive(&mut tag_info()), [43; 32])
                .unwrap();
        response
            .receive(
                &flow.blinded,
                &flow.root.public_key().derive(&mut tag_info()),
            )
            .unwrap()
    }

    #[test]
    fn tokens_of_single_and_combined_endorsements_verify() {
        let flow = flow(3);
        let endorsements = received(&flow);
        let key = ClientDecryptionKey::from_blinding_scalar(flow.blinding);
        let server_key = flow.root.derive(&mut tag_info());
        for (endorsement, point) in endorsements.iter().zip(&flow.points) {
            server_key
                .verify(point, &endorsement.to_token(&key))
                .unwrap();
        }
        let all = Endorsement::combine(endorsements.clone());
        let sum: RistrettoPoint = flow.points.iter().sum();
        server_key.verify(&sum, &all.to_token(&key)).unwrap();
        let without_first = all.remove(&endorsements[0]);
        server_key
            .verify(&(sum - flow.points[0]), &without_first.to_token(&key))
            .unwrap();
        assert_eq!(
            server_key.verify(&sum, &without_first.to_token(&key)),
            Err(Error::Verification)
        );
    }

    #[test]
    fn tokens_fail_under_other_tag_info() {
        let flow = flow(2);
        let endorsements = received(&flow);
        let key = ClientDecryptionKey::from_blinding_scalar(flow.blinding);
        let other_key = flow.root.derive(&mut ShoHmacSha256::new(b"another pass"));
        assert_eq!(
            other_key.verify(&flow.points[0], &endorsements[0].to_token(&key)),
            Err(Error::Verification)
        );
    }

    #[test]
    fn receive_rejects_wrong_key_points_or_count() {
        let flow = flow(3);
        let response =
            EndorsementResponse::issue(&flow.blinded, &flow.root.derive(&mut tag_info()), [43; 32])
                .unwrap();
        let public = flow.root.public_key().derive(&mut tag_info());
        let other = flow.root.public_key().derive(&mut ShoHmacSha256::new(b"x"));
        assert!(response.receive(&flow.blinded, &other).is_err());
        assert!(response.receive(&flow.blinded[..2], &public).is_err());
        assert!(response.receive(&[], &public).is_err());
        let mut swapped = flow.blinded.clone();
        swapped.swap(0, 1);
        assert!(response.receive(&swapped, &public).is_err());
        assert!(response.receive(&flow.points, &public).is_err());
    }

    #[test]
    fn receive_rejects_altered_endorsements() {
        let flow = flow(2);
        let response =
            EndorsementResponse::issue(&flow.blinded, &flow.root.derive(&mut tag_info()), [43; 32])
                .unwrap();
        let public = flow.root.public_key().derive(&mut tag_info());
        let mut forged = response.clone();
        forged.endorsements[1] = RISTRETTO_BASEPOINT_POINT.compress().to_bytes();
        assert!(forged.receive(&flow.blinded, &public).is_err());
        let mut invalid = response;
        invalid.endorsements[0] = [0xff; 32];
        assert!(invalid.receive(&flow.blinded, &public).is_err());
    }

    #[test]
    fn single_point_batches_work_and_empty_ones_are_refused() {
        let flow = flow(1);
        assert_eq!(received(&flow).len(), 1);
        assert!(
            EndorsementResponse::issue(&[], &flow.root.derive(&mut tag_info()), [0; 32]).is_err()
        );
    }

    #[test]
    fn combining_nothing_gives_the_identity() {
        assert_eq!(Endorsement::combine([]), Endorsement::identity());
    }

    #[test]
    fn keys_and_responses_round_trip() {
        let flow = flow(2);
        let root: RootKeyPair = deserialize(&serialize(&flow.root), "root").unwrap();
        assert_eq!(root.public_key(), flow.root.public_key());
        assert_eq!(serialize(&flow.root).len(), 32);
        let derived = flow.root.derive(&mut tag_info());
        let parsed: DerivedKeyPair = deserialize(&serialize(&derived), "derived").unwrap();
        assert_eq!(parsed.public_key(), derived.public_key());
        let response = EndorsementResponse::issue(&flow.blinded, &derived, [1; 32]).unwrap();
        let bytes = serialize(&response);
        assert_eq!(&bytes[..8], &2u64.to_le_bytes());
        assert_eq!(
            deserialize::<EndorsementResponse>(&bytes, "response"),
            Ok(response)
        );
    }
}
