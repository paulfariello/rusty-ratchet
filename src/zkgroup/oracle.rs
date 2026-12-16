//! Randomised comparisons against libsignal's zkgroup crates (dev-dependency oracle only).

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use rand::{rng, RngExt};

use super::poksho::{PointArgs, ScalarArgs, Statement};
use super::sho::{ShoApi, ShoHmacSha256, ShoSha256};

const ROUNDS: usize = 32;

fn random_bytes(len: usize) -> Vec<u8> {
    let mut rng = rng();
    (0..len).map(|_| rng.random::<u8>()).collect()
}

fn random_scalar() -> Scalar {
    Scalar::from_bytes_mod_order_wide(&rng().random())
}

enum Op {
    Absorb(Vec<u8>),
    Ratchet,
    Squeeze(usize),
}

fn random_ops() -> Vec<Op> {
    let mut rng = rng();
    let mut ops = Vec::new();
    for _ in 0..rng.random_range(1..12) {
        match rng.random_range(0..3) {
            0 => ops.push(Op::Absorb(random_bytes(rng.random_range(0..200)))),
            1 => ops.push(Op::Ratchet),
            _ => {
                ops.push(Op::Ratchet);
                ops.push(Op::Squeeze(rng.random_range(0..150)));
            }
        }
    }
    ops.push(Op::Ratchet);
    ops.push(Op::Squeeze(64));
    ops
}

fn run_ours<S: ShoApi>(label: &[u8], ops: &[Op]) -> Vec<Vec<u8>> {
    let mut sho = S::new(label);
    ops.iter()
        .filter_map(|op| match op {
            Op::Absorb(data) => {
                sho.absorb(data);
                None
            }
            Op::Ratchet => {
                sho.ratchet();
                None
            }
            Op::Squeeze(len) => Some(sho.squeeze_and_ratchet(*len)),
        })
        .collect()
}

fn run_theirs<S: ::poksho::ShoApi>(label: &[u8], ops: &[Op]) -> Vec<Vec<u8>> {
    let mut sho = S::new(label);
    ops.iter()
        .filter_map(|op| match op {
            Op::Absorb(data) => {
                sho.absorb(data);
                None
            }
            Op::Ratchet => {
                sho.ratchet();
                None
            }
            Op::Squeeze(len) => Some(sho.squeeze_and_ratchet(*len)),
        })
        .collect()
}

#[test]
fn sho_outputs_match_poksho() {
    for _ in 0..ROUNDS {
        let label = random_bytes(rng().random_range(0..80));
        let ops = random_ops();
        assert_eq!(
            run_ours::<ShoSha256>(&label, &ops),
            run_theirs::<::poksho::ShoSha256>(&label, &ops)
        );
        assert_eq!(
            run_ours::<ShoHmacSha256>(&label, &ops),
            run_theirs::<::poksho::ShoHmacSha256>(&label, &ops)
        );
    }
}

struct RandomStatement {
    equations: Vec<(String, Vec<(String, String)>)>,
    scalars: Vec<(String, Scalar)>,
    points: Vec<(String, curve25519_dalek::ristretto::RistrettoPoint)>,
}

fn random_statement() -> RandomStatement {
    let mut rng = rng();
    let scalar_count = rng.random_range(1..6);
    let base_count = rng.random_range(0..4);
    let scalars: Vec<(String, Scalar)> = (0..scalar_count)
        .map(|i| (format!("s{i}"), random_scalar()))
        .collect();
    let bases: Vec<(String, _)> = std::iter::once(("G".to_string(), RISTRETTO_BASEPOINT_POINT))
        .chain(
            (0..base_count).map(|i| (format!("B{i}"), random_scalar() * RISTRETTO_BASEPOINT_POINT)),
        )
        .collect();
    let mut points: Vec<(String, _)> = bases[1..].to_vec();
    let mut equations = Vec::new();
    let mut used = vec![false; scalar_count];
    for e in 0..rng.random_range(1..4) {
        let mut terms = Vec::new();
        let mut lhs = curve25519_dalek::ristretto::RistrettoPoint::default();
        for _ in 0..rng.random_range(1..4) {
            let si = rng.random_range(0..scalar_count);
            let bi = rng.random_range(0..bases.len());
            used[si] = true;
            lhs += scalars[si].1 * bases[bi].1;
            terms.push((scalars[si].0.clone(), bases[bi].0.clone()));
        }
        let name = format!("L{e}");
        points.push((name.clone(), lhs));
        equations.push((name, terms));
    }
    let scalars = scalars
        .into_iter()
        .zip(used)
        .filter_map(|(s, used)| used.then_some(s))
        .collect();
    let used_bases: Vec<&String> = equations
        .iter()
        .flat_map(|(_, terms)| terms.iter().map(|(_, b)| b))
        .collect();
    points.retain(|(name, _)| name.starts_with('L') || used_bases.contains(&name));
    RandomStatement {
        equations,
        scalars,
        points,
    }
}

#[test]
fn proofs_match_poksho_byte_for_byte() {
    for _ in 0..ROUNDS {
        let st = random_statement();
        let mut ours = Statement::new();
        let mut theirs = ::poksho::Statement::new();
        for (lhs, terms) in &st.equations {
            ours.add_owned(
                lhs.clone(),
                terms
                    .iter()
                    .map(|(s, p)| (s.clone().into(), p.clone().into())),
            );
            let borrowed: Vec<(&str, &str)> = terms
                .iter()
                .map(|(s, p)| (s.as_str(), p.as_str()))
                .collect();
            theirs.add(lhs, &borrowed);
        }
        let mut our_scalars = ScalarArgs::new();
        let mut their_scalars = ::poksho::ScalarArgs::new();
        for (name, value) in &st.scalars {
            our_scalars.add(name.clone(), *value);
            their_scalars.add(name.clone(), *value);
        }
        let mut our_points = PointArgs::new();
        let mut their_points = ::poksho::PointArgs::new();
        for (name, value) in &st.points {
            our_points.add(name.clone(), *value);
            their_points.add(name.clone(), *value);
        }
        let message = random_bytes(rng().random_range(0..100));
        let randomness: [u8; 32] = rng().random();

        let our_proof = ours
            .prove(&our_scalars, &our_points, &message, &randomness)
            .unwrap();
        let their_proof = theirs
            .prove(&their_scalars, &their_points, &message, &randomness)
            .unwrap();
        assert_eq!(our_proof, their_proof);
        theirs
            .verify_proof(&our_proof, &their_points, &message)
            .unwrap();
        ours.verify_proof(&their_proof, &our_points, &message)
            .unwrap();
    }
}

#[test]
fn signatures_cross_verify_with_poksho() {
    for _ in 0..ROUNDS {
        let key = random_scalar();
        let public = key * RISTRETTO_BASEPOINT_POINT;
        let message = random_bytes(rng().random_range(0..100));
        let randomness: [u8; 32] = rng().random();
        let ours = super::poksho::sign(key, public, &message, &randomness).unwrap();
        let theirs = ::poksho::sign(key, public, &message, &randomness).unwrap();
        assert_eq!(ours, theirs);
        ::poksho::verify_signature(&ours, public, &message).unwrap();
    }
}
