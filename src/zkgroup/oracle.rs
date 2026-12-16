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

fn random_service_id() -> (crate::ServiceId, libsignal_core::ServiceId) {
    let uuid: [u8; 16] = rng().random();
    if rng().random_bool(0.5) {
        (
            crate::Aci::from_uuid_bytes(uuid).into(),
            libsignal_core::Aci::from_uuid_bytes(uuid).into(),
        )
    } else {
        (
            crate::Pni::from_uuid_bytes(uuid).into(),
            libsignal_core::Pni::from_uuid_bytes(uuid).into(),
        )
    }
}

fn random_groups() -> (
    super::GroupSecretParams,
    ::zkgroup::groups::GroupSecretParams,
) {
    let master_key: [u8; 32] = rng().random();
    (
        super::GroupSecretParams::derive_from_master_key(super::GroupMasterKey::new(master_key)),
        ::zkgroup::groups::GroupSecretParams::derive_from_master_key(
            ::zkgroup::groups::GroupMasterKey::new(master_key),
        ),
    )
}

#[test]
fn group_params_match_zkgroup() {
    for _ in 0..ROUNDS {
        let (ours, theirs) = random_groups();
        assert_eq!(ours.serialize(), ::zkgroup::serialize(&theirs));
        assert_eq!(
            ours.public_params().serialize(),
            ::zkgroup::serialize(&theirs.get_public_params())
        );
        let parsed = super::GroupSecretParams::deserialize(&::zkgroup::serialize(&theirs)).unwrap();
        assert_eq!(parsed.serialize(), ours.serialize());
    }
}

#[test]
fn service_id_ciphertexts_match_zkgroup() {
    for _ in 0..ROUNDS {
        let (ours, theirs) = random_groups();
        let (our_id, their_id) = random_service_id();
        let our_ciphertext = ours.encrypt_service_id(our_id);
        let their_ciphertext = theirs.encrypt_service_id(their_id);
        assert_eq!(
            our_ciphertext.serialize(),
            ::zkgroup::serialize(&their_ciphertext)
        );
        let decrypted = theirs
            .decrypt_service_id(::zkgroup::deserialize(&our_ciphertext.serialize()).unwrap())
            .unwrap();
        assert_eq!(decrypted, their_id);
        let parsed =
            super::UuidCiphertext::deserialize(&::zkgroup::serialize(&their_ciphertext)).unwrap();
        assert_eq!(ours.decrypt_service_id(parsed), Ok(our_id));
    }
}

#[test]
fn profile_key_values_match_zkgroup() {
    for _ in 0..ROUNDS {
        let (ours, theirs) = random_groups();
        let key: [u8; 32] = rng().random();
        let uuid: [u8; 16] = rng().random();
        let our_owner = crate::Aci::from_uuid_bytes(uuid);
        let their_owner = libsignal_core::Aci::from_uuid_bytes(uuid);
        let our_key = super::ProfileKey::create(key);
        let their_key = ::zkgroup::profiles::ProfileKey::create(key);

        let our_ciphertext = ours.encrypt_profile_key(&our_key, our_owner);
        let their_ciphertext = theirs.encrypt_profile_key(their_key, their_owner);
        assert_eq!(
            our_ciphertext.serialize(),
            ::zkgroup::serialize(&their_ciphertext)
        );
        let parsed =
            super::ProfileKeyCiphertext::deserialize(&::zkgroup::serialize(&their_ciphertext))
                .unwrap();
        assert_eq!(
            ours.decrypt_profile_key(parsed, our_owner),
            Ok(our_key.clone())
        );

        assert_eq!(
            our_key.commitment(our_owner).serialize(),
            ::zkgroup::serialize(&their_key.get_commitment(their_owner))
        );
        assert_eq!(
            our_key.version(our_owner).hex().as_bytes(),
            ::zkgroup::serialize(&their_key.get_profile_key_version(their_owner))
        );
        assert_eq!(our_key.derive_access_key(), their_key.derive_access_key());
        let randomness: [u8; 32] = rng().random();
        assert_eq!(
            super::ProfileKey::generate(randomness).bytes,
            ::zkgroup::profiles::ProfileKey::generate(randomness).get_bytes()
        );
    }
}

#[test]
fn blobs_match_zkgroup() {
    for _ in 0..ROUNDS {
        let (ours, theirs) = random_groups();
        let plaintext = random_bytes(rng().random_range(0..300));
        let padding = rng().random_range(0..64);
        let randomness: [u8; 32] = rng().random();
        let blob = ours.encrypt_blob_with_padding(randomness, &plaintext, padding);
        assert_eq!(
            blob,
            theirs.encrypt_blob_with_padding(randomness, &plaintext, padding)
        );
        assert_eq!(theirs.decrypt_blob_with_padding(&blob).unwrap(), plaintext);
        let raw = theirs.encrypt_blob(randomness, &plaintext);
        assert_eq!(ours.decrypt_blob(&raw), Ok(plaintext));
    }
}

#[test]
fn credential_public_keys_match_zkcredential() {
    use super::zkcredential::credentials::{CredentialKeyPair, LegacyMode, StandardMode};
    for _ in 0..ROUNDS {
        let randomness: [u8; 32] = rng().random();
        let legacy = CredentialKeyPair::<LegacyMode>::generate(randomness);
        let their_legacy = ::zkcredential::credentials::CredentialKeyPair::<
            ::zkcredential::credentials::LegacyMode,
        >::generate(randomness);
        assert_eq!(
            super::wire::serialize(legacy.public_key()),
            ::zkgroup::serialize(their_legacy.public_key())
        );
        assert_eq!(
            super::wire::serialize(&legacy),
            ::zkgroup::serialize(&their_legacy)
        );
        let standard = CredentialKeyPair::<StandardMode>::generate(randomness);
        let their_standard = ::zkcredential::credentials::CredentialKeyPair::<
            ::zkcredential::credentials::StandardMode,
        >::generate(randomness);
        assert_eq!(
            super::wire::serialize(standard.public_key()),
            ::zkgroup::serialize(their_standard.public_key())
        );
    }
}

#[test]
fn server_public_params_and_signatures_match_zkgroup() {
    for _ in 0..8 {
        let secret = ::zkgroup::ServerSecretParams::generate(rng().random());
        let bytes = ::zkgroup::serialize(&secret.get_public_params());
        let ours = super::ServerPublicParams::deserialize(&bytes).unwrap();
        assert_eq!(ours.serialize(), bytes);
        let message = random_bytes(rng().random_range(0..200));
        let signature = secret.sign(rng().random(), &message);
        assert_eq!(ours.verify_signature(&message, &signature), Ok(()));
        assert!(ours.verify_signature(&random_bytes(8), &signature).is_err());
    }
    for ours in [
        super::ServerPublicParams::production(),
        super::ServerPublicParams::staging(),
    ] {
        let theirs: ::zkgroup::ServerPublicParams =
            ::zkgroup::deserialize(&ours.serialize()).unwrap();
        assert_eq!(::zkgroup::serialize(&theirs), ours.serialize());
    }
}

mod credential_flows {
    use curve25519_dalek::ristretto::RistrettoPoint;
    use rand::{rng, RngExt};

    use super::random_bytes;
    use crate::zkgroup::sho::{sho, ShoExt};
    use crate::zkgroup::wire::serialize;
    use crate::zkgroup::zkcredential::attributes::{
        default_generators, DomainKeyPair, EncryptionDomain,
    };
    use crate::zkgroup::zkcredential::credentials::{
        CompatibilityMode, CredentialKeyPair, LegacyMode, StandardMode,
    };
    use crate::zkgroup::zkcredential::issuance::IssuanceStatement;
    use crate::zkgroup::zkcredential::presentation::{PresentationProver, PresentationVerifier};
    use crate::zkgroup::{profile_key_encryption, uid_encryption};
    use ::zkcredential as theirs;
    use ::zkgroup::crypto as their_crypto;
    use theirs::attributes::Domain as _;

    struct OracleDomain;

    impl EncryptionDomain for OracleDomain {
        type Plaintext = [RistrettoPoint; 2];
        const ID: &'static str = "OracleDomain";
        fn generators() -> [RistrettoPoint; 2] {
            default_generators::<Self>()
        }
    }

    impl theirs::attributes::Domain for OracleDomain {
        type Attribute = [RistrettoPoint; 2];
        const ID: &'static str = "OracleDomain";
        fn G_a() -> [RistrettoPoint; 2] {
            static STORAGE: std::sync::OnceLock<[RistrettoPoint; 2]> = std::sync::OnceLock::new();
            *theirs::attributes::derive_default_generator_points::<Self>(&STORAGE)
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Domain {
        Uid,
        ProfileKey,
        Oracle,
    }

    #[derive(Clone, Debug)]
    enum Slot {
        Encrypted(Domain, [RistrettoPoint; 2]),
        Revealed(RistrettoPoint),
    }

    /// One key per domain on each side; `verified` says whether the proof covers the public key.
    struct Keys {
        uid: (
            uid_encryption::KeyPair,
            their_crypto::uid_encryption::KeyPair,
        ),
        profile_key: (
            profile_key_encryption::KeyPair,
            their_crypto::profile_key_encryption::KeyPair,
        ),
        oracle: (
            DomainKeyPair<OracleDomain>,
            theirs::attributes::KeyPair<OracleDomain>,
        ),
        verified: [bool; 3],
    }

    macro_rules! convert {
        ($ours:expr) => {
            ::zkgroup::deserialize(&serialize($ours)).unwrap()
        };
    }

    impl Keys {
        fn random() -> Self {
            let mut seed = sho(b"oracle keys", &rng().random::<[u8; 32]>());
            let uid = uid_encryption::KeyPair::derive(&mut seed);
            let profile_key = profile_key_encryption::KeyPair::derive(&mut seed);
            let oracle = DomainKeyPair::<OracleDomain>::derive(&mut seed);
            Self {
                uid: (uid.clone(), convert!(&uid)),
                profile_key: (profile_key.clone(), convert!(&profile_key)),
                oracle: (oracle.clone(), convert!(&oracle)),
                verified: rng().random(),
            }
        }
    }

    /// Runs `$body` with `$ours`/`$theirs` bound to that domain's keys and `$verified` to its
    /// flag; each arm is type-checked on its own, so the body stays generic over the domain.
    macro_rules! with_keys {
        ($keys:expr, $domain:expr, |$ours:ident, $theirs:ident, $verified:ident| $body:expr) => {
            match $domain {
                Domain::Uid => {
                    let ($ours, $theirs, $verified) =
                        (&$keys.uid.0, &$keys.uid.1, $keys.verified[0]);
                    $body
                }
                Domain::ProfileKey => {
                    let ($ours, $theirs, $verified) = (
                        &$keys.profile_key.0,
                        &$keys.profile_key.1,
                        $keys.verified[1],
                    );
                    $body
                }
                Domain::Oracle => {
                    let ($ours, $theirs, $verified) =
                        (&$keys.oracle.0, &$keys.oracle.1, $keys.verified[2]);
                    $body
                }
            }
        };
    }

    fn random_point() -> RistrettoPoint {
        sho(b"oracle point", &rng().random::<[u8; 32]>()).get_point()
    }

    fn encrypted(domain: Domain) -> Slot {
        Slot::Encrypted(domain, [random_point(), random_point()])
    }

    fn revealed_pair() -> [Slot; 2] {
        [
            Slot::Revealed(random_point()),
            Slot::Revealed(random_point()),
        ]
    }

    /// Up to six points; revealed slots come in pairs because issuance takes two-point attributes.
    fn random_shape() -> Vec<Slot> {
        let mut shape = Vec::new();
        let mut points = 0;
        while points == 0 || (points < 6 && rng().random_bool(0.6)) {
            if rng().random_bool(0.6) {
                let domain =
                    [Domain::Uid, Domain::ProfileKey, Domain::Oracle][rng().random_range(0..3)];
                shape.push(encrypted(domain));
            } else {
                shape.extend(revealed_pair());
            }
            points += 2;
        }
        shape
    }

    fn issued_points(shape: &[Slot]) -> Vec<RistrettoPoint> {
        shape
            .iter()
            .flat_map(|slot| match slot {
                Slot::Encrypted(_, points) => points.to_vec(),
                Slot::Revealed(point) => vec![*point],
            })
            .collect()
    }

    fn flow_matches<OurMode, TheirMode>(shape: &[Slot], message: &[u8], keys: &Keys)
    where
        OurMode: CompatibilityMode,
        TheirMode: theirs::credentials::CompatibilityMode,
    {
        let server_randomness: [u8; 32] = rng().random();
        let ours = CredentialKeyPair::<OurMode>::generate(server_randomness);
        let their_server =
            theirs::credentials::CredentialKeyPair::<TheirMode>::generate(server_randomness);
        let clear: u64 = rng().random();
        let points = issued_points(shape);
        let pairs: Vec<[RistrettoPoint; 2]> = points.as_chunks::<2>().0.to_vec();

        let agreed = || {
            pairs.iter().fold(
                IssuanceStatement::new(b"oracle", message).clear(&clear),
                |st, pair| st.hidden(pair),
            )
        };
        let issue_randomness: [u8; 32] = rng().random();
        let our_issued = agreed().issue(&ours, issue_randomness).unwrap();
        let their_issued = pairs
            .iter()
            .fold(
                theirs::issuance::IssuanceProofBuilder::with_authenticated_message(
                    b"oracle", message,
                )
                .add_public_attribute(&clear),
                |builder, pair| builder.add_attribute(pair),
            )
            .issue(&their_server, issue_randomness);
        assert_eq!(serialize(&our_issued), ::zkgroup::serialize(&their_issued));
        let credential = agreed().receive(ours.public_key(), our_issued).unwrap();
        let their_credential: theirs::credentials::Credential = convert!(&credential);

        let present_randomness: [u8; 32] = rng().random();
        let proof = shape
            .iter()
            .fold(
                PresentationProver::new(message),
                |prover, slot| match slot {
                    Slot::Revealed(_) => prover.revealed(),
                    Slot::Encrypted(domain, plain) => {
                        with_keys!(keys, *domain, |key, _t, verified| {
                            if verified {
                                prover.encrypted(plain, key)
                            } else {
                                prover.encrypted_with_unverified_key(plain, key)
                            }
                        })
                    }
                },
            )
            .prove::<OurMode>(ours.public_key(), &credential, present_randomness)
            .unwrap();
        let their_proof = shape
            .iter()
            .fold(
                theirs::presentation::PresentationProofBuilder::with_authenticated_message(
                    b"oracle", message,
                ),
                |prover, slot| match slot {
                    Slot::Revealed(point) => prover.add_revealed_attribute(point),
                    Slot::Encrypted(domain, plain) => {
                        with_keys!(keys, *domain, |_o, key, verified| {
                            if verified {
                                prover.add_attribute(plain, key)
                            } else {
                                prover.add_attribute_without_verified_key(plain, key)
                            }
                        })
                    }
                },
            )
            .present::<TheirMode>(
                their_server.public_key(),
                &their_credential,
                present_randomness,
            );
        assert_eq!(serialize(&proof), ::zkgroup::serialize(&their_proof));

        let ciphertexts: Vec<Option<[RistrettoPoint; 2]>> = shape
            .iter()
            .map(|slot| match slot {
                Slot::Revealed(_) => None,
                Slot::Encrypted(domain, plain) => with_keys!(keys, *domain, |key, _t, _v| {
                    Some(*key.encrypt_points::<()>(plain).get())
                }),
            })
            .collect();

        let our_verifier = shape.iter().zip(&ciphertexts).fold(
            PresentationVerifier::new(b"oracle", message).clear(&clear),
            |verifier, (slot, ciphertext)| match (slot, ciphertext) {
                (Slot::Encrypted(domain, _), Some(ct)) => {
                    with_keys!(keys, *domain, |key, _t, verified| {
                        if verified {
                            verifier.encrypted(ct, &key.public_key())
                        } else {
                            with_unverified(verifier, ct, key)
                        }
                    })
                }
                (Slot::Revealed(point), _) => verifier.revealed(point),
                _ => unreachable!(),
            },
        );
        assert_eq!(our_verifier.verify(&ours, &proof), Ok(()));

        let their_server_proof: theirs::presentation::PresentationProof = convert!(&proof);
        shape
            .iter()
            .zip(&ciphertexts)
            .fold(
                theirs::presentation::PresentationProofVerifier::with_authenticated_message(
                    b"oracle", message,
                )
                .add_public_attribute(&clear),
                |verifier, (slot, ciphertext)| match (slot, ciphertext) {
                    (Slot::Encrypted(domain, _), Some(ct)) => {
                        with_keys!(keys, *domain, |_o, key, verified| {
                            if verified {
                                verifier.add_attribute(ct, &key.public_key)
                            } else {
                                verifier.add_attribute_without_verified_key(ct, id_of(key))
                            }
                        })
                    }
                    (Slot::Revealed(point), _) => verifier.add_revealed_attribute(point),
                    _ => unreachable!(),
                },
            )
            .verify(&their_server, &their_server_proof)
            .unwrap();
    }

    fn with_unverified<'a, D: EncryptionDomain>(
        verifier: PresentationVerifier<'a>,
        ciphertext: &[RistrettoPoint; 2],
        _key: &DomainKeyPair<D>,
    ) -> PresentationVerifier<'a> {
        verifier.encrypted_with_unverified_key::<D>(ciphertext)
    }

    fn id_of<D: theirs::attributes::Domain>(_key: &theirs::attributes::KeyPair<D>) -> &'static str {
        D::ID
    }

    fn both_modes(shape: &[Slot], message: &[u8]) {
        let keys = Keys::random();
        flow_matches::<StandardMode, theirs::credentials::StandardMode>(shape, message, &keys);
        flow_matches::<LegacyMode, theirs::credentials::LegacyMode>(shape, message, &keys);
    }

    #[test]
    fn fixed_shapes_match_zkcredential() {
        let mut two_domains = vec![encrypted(Domain::Uid), encrypted(Domain::ProfileKey)];
        two_domains.extend(revealed_pair());
        for (shape, message) in [
            (vec![encrypted(Domain::Oracle)], b"msg".to_vec()),
            (vec![encrypted(Domain::Uid)], Vec::new()),
            (two_domains, b"two domains".to_vec()),
            (revealed_pair().to_vec(), Vec::new()),
            (
                vec![encrypted(Domain::Oracle), encrypted(Domain::Oracle)],
                Vec::new(),
            ),
        ] {
            both_modes(&shape, &message);
        }
    }

    #[test]
    fn random_shapes_match_zkcredential() {
        for _ in 0..12 {
            let message = random_bytes(rng().random_range(0..40));
            both_modes(&random_shape(), &message);
        }
    }

    #[test]
    fn real_domains_use_libsignal_ids_and_generators() {
        assert_eq!(
            uid_encryption::UidEncryptionDomain::ID,
            their_crypto::uid_encryption::UidEncryptionDomain::ID
        );
        assert_eq!(
            uid_encryption::UidEncryptionDomain::generators(),
            their_crypto::uid_encryption::UidEncryptionDomain::G_a()
        );
        assert_eq!(
            profile_key_encryption::ProfileKeyEncryptionDomain::ID,
            their_crypto::profile_key_encryption::ProfileKeyEncryptionDomain::ID
        );
        assert_eq!(
            profile_key_encryption::ProfileKeyEncryptionDomain::generators(),
            their_crypto::profile_key_encryption::ProfileKeyEncryptionDomain::G_a()
        );
    }
}
