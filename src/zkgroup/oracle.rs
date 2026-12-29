//! Randomised comparisons against libsignal's zkgroup crates (dev-dependency oracle only).

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use rand::{rng, RngExt};

use super::poksho::{PointArgs, ScalarArgs, Statement};
use super::sho::{ShoApi, ShoHmacSha256, ShoSha256};

const ROUNDS: usize = 32;

mod hostile;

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
fn server_secret_params_match_zkgroup() {
    for _ in 0..8 {
        let randomness: [u8; 32] = rng().random();
        let ours = super::ServerSecretParams::generate(randomness);
        let theirs = ::zkgroup::ServerSecretParams::generate(randomness);
        assert_eq!(ours.serialize(), ::zkgroup::serialize(&theirs));
        assert_eq!(
            ours.public_params().serialize(),
            ::zkgroup::serialize(&theirs.get_public_params())
        );
        let message = random_bytes(rng().random_range(0..100));
        let sign_randomness: [u8; 32] = rng().random();
        assert_eq!(
            ours.sign(sign_randomness, &message),
            theirs.sign(sign_randomness, &message)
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

#[test]
fn auth_credentials_match_zkgroup() {
    use ::zkgroup::auth::{AnyAuthCredentialPresentation, AuthCredentialWithPniZkcResponse};
    const DAY: u64 = 86_400;
    for round in 0..8 {
        let server_randomness: [u8; 32] = rng().random();
        let ours = super::ServerSecretParams::generate(server_randomness);
        let theirs = ::zkgroup::ServerSecretParams::generate(server_randomness);
        let their_public = theirs.get_public_params();
        let (our_groups, their_groups) = random_groups();
        let aci_bytes: [u8; 16] = rng().random();
        let pni_bytes: [u8; 16] = rng().random();
        let (aci, their_aci) = (
            crate::Aci::from_uuid_bytes(aci_bytes),
            libsignal_core::Aci::from_uuid_bytes(aci_bytes),
        );
        let (pni, their_pni) = (
            crate::Pni::from_uuid_bytes(pni_bytes),
            libsignal_core::Pni::from_uuid_bytes(pni_bytes),
        );
        let days = rng().random_range(10_000..30_000);
        let time = super::Timestamp::from_epoch_seconds(days * DAY);
        let their_time = ::zkgroup::Timestamp::from_epoch_seconds(days * DAY);
        let salt = random_bytes(rng().random_range(0..40));
        let without_pni = round % 2 == 1;

        let issue_randomness: [u8; 32] = rng().random();
        let (our_response, their_response) = if without_pni {
            (
                ours.issue_auth_credential_without_pni(issue_randomness, aci, &salt, time),
                AuthCredentialWithPniZkcResponse::issue_credential_without_pni(
                    their_aci,
                    &salt,
                    their_time,
                    &theirs,
                    issue_randomness,
                ),
            )
        } else {
            (
                ours.issue_auth_credential_with_pni(issue_randomness, aci, pni, time),
                AuthCredentialWithPniZkcResponse::issue_credential(
                    their_aci,
                    their_pni,
                    their_time,
                    &theirs,
                    issue_randomness,
                ),
            )
        };
        assert_eq!(
            our_response.serialize(),
            ::zkgroup::serialize(&their_response)
        );

        let our_public = ours.public_params();
        let our_credential = if without_pni {
            our_response.receive_without_pni(&our_public, aci, &salt, time)
        } else {
            our_response.receive(&our_public, aci, pni, time)
        }
        .unwrap();
        let their_credential = if without_pni {
            their_response.receive_without_pni(their_aci, &salt, their_time, &their_public)
        } else {
            their_response.receive(their_aci, their_pni, their_time, &their_public)
        }
        .unwrap();
        assert_eq!(
            our_credential.serialize(),
            ::zkgroup::serialize(&their_credential)
        );

        let present_randomness: [u8; 32] = rng().random();
        let our_presentation = our_credential.present(&our_public, &our_groups, present_randomness);
        let their_presentation =
            their_credential.present(&their_public, &their_groups, present_randomness);
        assert_eq!(
            our_presentation.serialize(),
            ::zkgroup::serialize(&their_presentation)
        );

        let parsed = AnyAuthCredentialPresentation::new(&our_presentation.serialize()).unwrap();
        theirs
            .verify_auth_credential_presentation(
                their_groups.get_public_params(),
                &parsed,
                their_time,
            )
            .unwrap();
        let back = super::AuthCredentialPresentation::deserialize(&::zkgroup::serialize(
            &their_presentation,
        ))
        .unwrap();
        assert_eq!(
            ours.verify_auth_credential_presentation(&our_groups.public_params(), &back, time),
            Ok(())
        );
    }
}

#[test]
fn expiring_profile_key_credentials_match_zkgroup() {
    use ::zkgroup::profiles::{AnyProfileKeyCredentialPresentation, ProfileKeyCredentialRequest};
    const DAY: u64 = 86_400;
    for _ in 0..8 {
        let server_randomness: [u8; 32] = rng().random();
        let ours = super::ServerSecretParams::generate(server_randomness);
        let theirs = ::zkgroup::ServerSecretParams::generate(server_randomness);
        let (our_public, their_public) = (ours.public_params(), theirs.get_public_params());
        let (our_groups, their_groups) = random_groups();
        let uuid: [u8; 16] = rng().random();
        let (aci, their_aci) = (
            crate::Aci::from_uuid_bytes(uuid),
            libsignal_core::Aci::from_uuid_bytes(uuid),
        );
        let key: [u8; 32] = rng().random();
        let (profile_key, their_profile_key) = (
            super::ProfileKey::create(key),
            ::zkgroup::profiles::ProfileKey::create(key),
        );

        let context_randomness: [u8; 32] = rng().random();
        let context = our_public.create_profile_key_credential_request_context(
            context_randomness,
            aci,
            &profile_key,
        );
        let their_context = their_public.create_profile_key_credential_request_context(
            context_randomness,
            their_aci,
            their_profile_key,
        );
        assert_eq!(context.serialize(), ::zkgroup::serialize(&their_context));
        let their_request: ProfileKeyCredentialRequest =
            ::zkgroup::deserialize(&context.request().serialize()).unwrap();

        let days = rng().random_range(10_000..30_000);
        let expiration = super::Timestamp::from_epoch_seconds(days * DAY);
        let their_expiration = ::zkgroup::Timestamp::from_epoch_seconds(days * DAY);
        let now_seconds = days * DAY - rng().random_range(DAY..8 * DAY);
        let issue_randomness: [u8; 32] = rng().random();
        let response = ours
            .issue_expiring_profile_key_credential(
                issue_randomness,
                &context.request(),
                aci,
                &profile_key.commitment(aci),
                expiration,
            )
            .unwrap();
        let their_response = theirs
            .issue_expiring_profile_key_credential(
                issue_randomness,
                &their_request,
                their_aci,
                their_profile_key.get_commitment(their_aci),
                their_expiration,
            )
            .unwrap();
        assert_eq!(response.serialize(), ::zkgroup::serialize(&their_response));

        let credential = our_public
            .receive_expiring_profile_key_credential(
                &context,
                &response,
                super::Timestamp::from_epoch_seconds(now_seconds),
            )
            .unwrap();
        let their_credential = their_public
            .receive_expiring_profile_key_credential(
                &their_context,
                &their_response,
                ::zkgroup::Timestamp::from_epoch_seconds(now_seconds),
            )
            .unwrap();
        assert_eq!(
            credential.serialize(),
            ::zkgroup::serialize(&their_credential)
        );

        let present_randomness: [u8; 32] = rng().random();
        let presentation = our_public.create_expiring_profile_key_credential_presentation(
            present_randomness,
            &our_groups,
            &credential,
        );
        let their_presentation = their_public.create_expiring_profile_key_credential_presentation(
            present_randomness,
            their_groups,
            their_credential,
        );
        assert_eq!(
            presentation.serialize(),
            ::zkgroup::serialize(&their_presentation)
        );

        let parsed = AnyProfileKeyCredentialPresentation::new(&presentation.serialize()).unwrap();
        theirs
            .verify_profile_key_credential_presentation(
                their_groups.get_public_params(),
                &parsed,
                ::zkgroup::Timestamp::from_epoch_seconds(now_seconds),
            )
            .unwrap();
        let back = super::ExpiringProfileKeyCredentialPresentation::deserialize(
            &::zkgroup::serialize(&their_presentation),
        )
        .unwrap();
        assert_eq!(
            ours.verify_expiring_profile_key_credential_presentation(
                &our_groups.public_params(),
                &back,
                super::Timestamp::from_epoch_seconds(now_seconds),
            ),
            Ok(())
        );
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

    /// zkcredential accepts the second key and proves with the first, so its verifier rejects
    /// the caller's ciphertext; we refuse before proving.
    #[test]
    fn one_domain_with_two_unverified_keys_is_refused_where_zkcredential_fails_later() {
        let server_randomness: [u8; 32] = rng().random();
        let ours = CredentialKeyPair::<StandardMode>::generate(server_randomness);
        let their_server = theirs::credentials::CredentialKeyPair::<
            theirs::credentials::StandardMode,
        >::generate(server_randomness);
        let pairs = [
            [random_point(), random_point()],
            [random_point(), random_point()],
        ];
        let issue_randomness: [u8; 32] = rng().random();
        let credential = IssuanceStatement::new(b"oracle", b"")
            .hidden(&pairs[0])
            .hidden(&pairs[1])
            .receive(
                ours.public_key(),
                IssuanceStatement::new(b"oracle", b"")
                    .hidden(&pairs[0])
                    .hidden(&pairs[1])
                    .issue(&ours, issue_randomness)
                    .unwrap(),
            )
            .unwrap();
        let their_credential: theirs::credentials::Credential = convert!(&credential);
        let (first, second) = (Keys::random(), Keys::random());
        let (key, their_key) = &first.oracle;
        let (other, their_other) = &second.oracle;
        let present_randomness: [u8; 32] = rng().random();

        let their_proof = theirs::presentation::PresentationProofBuilder::new(b"oracle")
            .add_attribute_without_verified_key(&pairs[0], their_key)
            .add_attribute_without_verified_key(&pairs[1], their_other)
            .present::<theirs::credentials::StandardMode>(
                their_server.public_key(),
                &their_credential,
                present_randomness,
            );
        let verdict = theirs::presentation::PresentationProofVerifier::new(b"oracle")
            .add_attribute_without_verified_key(
                key.encrypt_points::<()>(&pairs[0]).get(),
                id_of(their_key),
            )
            .add_attribute_without_verified_key(
                other.encrypt_points::<()>(&pairs[1]).get(),
                id_of(their_other),
            )
            .verify(&their_server, &their_proof);
        assert!(verdict.is_err());

        let proof = PresentationProver::new(b"")
            .encrypted_with_unverified_key(&pairs[0], key)
            .encrypted_with_unverified_key(&pairs[1], other)
            .prove::<StandardMode>(ours.public_key(), &credential, present_randomness);
        assert!(matches!(proof, Err(crate::zkgroup::Error::Usage(_))));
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

mod endorsements {
    use curve25519_dalek::ristretto::RistrettoPoint;
    use rand::{rng, RngExt};

    use super::{random_bytes, random_groups, random_scalar, random_service_id, ROUNDS};
    use crate::zkgroup::sho::{ShoApi, ShoExt, ShoHmacSha256, ShoSha256};
    use crate::zkgroup::timestamp::SECONDS_PER_DAY;
    use crate::zkgroup::wire::{deserialize, serialize};
    use crate::zkgroup::zkcredential::endorsements::{
        ClientDecryptionKey, DerivedKeyPair, Endorsement, EndorsementResponse, RootKeyPair,
    };
    use crate::zkgroup::{
        EndorsementRootKeyPair, GroupSendDerivedKeyPair, GroupSendEndorsement,
        GroupSendEndorsementsResponse, ServerPublicParams, Timestamp,
    };
    use ::poksho::ShoApi as _;
    use ::zkcredential::endorsements as theirs;
    use ::zkgroup::groups as their_groups;

    fn tag_infos(label: &[u8]) -> (ShoHmacSha256, ::poksho::ShoHmacSha256) {
        let mut ours = ShoHmacSha256::new(b"oracle tag");
        ours.absorb_and_ratchet(label);
        let mut theirs = ::poksho::ShoHmacSha256::new(b"oracle tag");
        theirs.absorb_and_ratchet(label);
        (ours, theirs)
    }

    fn random_points(count: usize) -> Vec<RistrettoPoint> {
        let mut sho = ShoSha256::new(&random_bytes(16));
        sho.ratchet();
        (0..count).map(|_| sho.get_point()).collect()
    }

    #[test]
    fn endorsement_primitives_match_zkcredential() {
        for _ in 0..ROUNDS {
            let root_randomness: [u8; 32] = rng().random();
            let issue_randomness: [u8; 32] = rng().random();
            let label = random_bytes(rng().random_range(0..40));
            let points = random_points(rng().random_range(1..12));
            let blinding = random_scalar();
            let blinded: Vec<RistrettoPoint> = points.iter().map(|p| blinding * p).collect();

            let root = RootKeyPair::generate(root_randomness);
            let their_root = theirs::ServerRootKeyPair::generate(root_randomness);
            assert_eq!(serialize(&root), ::zkgroup::serialize(&their_root));
            assert_eq!(
                serialize(&root.public_key()),
                ::zkgroup::serialize(their_root.public_key())
            );

            let (mut our_tag, their_tag) = tag_infos(&label);
            let key = root.derive(&mut our_tag.clone());
            let their_key = their_root.derive_key(their_tag.clone());
            assert_eq!(serialize(&key), ::zkgroup::serialize(&their_key));
            let parsed: DerivedKeyPair =
                deserialize(&::zkgroup::serialize(&their_key), "key").unwrap();
            assert_eq!(parsed, key);
            let public = root.public_key().derive(&mut our_tag);
            let their_public = their_root.public_key().derive_key(their_tag);

            let response = EndorsementResponse::issue(&blinded, &key, issue_randomness).unwrap();
            let their_response = theirs::EndorsementResponse::issue(
                blinded.iter().copied(),
                &their_key,
                issue_randomness,
            );
            assert_eq!(serialize(&response), ::zkgroup::serialize(&their_response));

            let their_bytes = ::zkgroup::serialize(&their_response);
            let received = deserialize::<EndorsementResponse>(&their_bytes, "response")
                .unwrap()
                .receive(&blinded, &public)
                .unwrap();
            let their_received =
                ::zkgroup::deserialize::<theirs::EndorsementResponse>(&serialize(&response))
                    .unwrap()
                    .receive(blinded.iter().copied(), &their_public)
                    .unwrap();

            let client_key = ClientDecryptionKey::from_blinding_scalar(blinding);
            let their_client_key = theirs::ClientDecryptionKey::from_blinding_scalar(blinding);
            for ((ours, their), point) in received
                .iter()
                .zip(&their_received.decompressed)
                .zip(&points)
            {
                let token = ours.to_token(&client_key);
                assert_eq!(&token[..], &*their.to_token(&their_client_key));
                their_key.verify(point, &token).unwrap();
            }
            let count = rng().random_range(0..=points.len());
            let combined = Endorsement::combine(received[..count].iter().copied());
            let their_combined =
                theirs::Endorsement::combine(their_received.decompressed[..count].iter().copied());
            let token = combined.to_token(&client_key);
            assert_eq!(&token[..], &*their_combined.to_token(&their_client_key));
            let sum: RistrettoPoint = points[..count].iter().sum();
            key.verify(&sum, &their_combined.to_token(&their_client_key))
                .unwrap();
            their_key.verify(&sum, &token).unwrap();
        }
    }

    fn their_time(time: Timestamp) -> ::zkgroup::Timestamp {
        ::zkgroup::Timestamp::from_epoch_seconds(time.epoch_seconds())
    }

    fn random_now() -> Timestamp {
        Timestamp::from_epoch_seconds(rng().random_range(1_600_000_000..2_000_000_000))
    }

    #[test]
    fn default_expirations_match_zkgroup() {
        for _ in 0..ROUNDS * 4 {
            let now = random_now();
            assert_eq!(
                GroupSendEndorsementsResponse::default_expiration(now).epoch_seconds(),
                their_groups::GroupSendEndorsementsResponse::default_expiration(their_time(now))
                    .epoch_seconds()
            );
        }
    }

    #[test]
    fn group_send_endorsements_match_zkgroup() {
        for _ in 0..ROUNDS / 2 {
            let server = ::zkgroup::ServerSecretParams::generate(rng().random());
            let server_public = ::zkgroup::serialize(&server.get_public_params());
            let root = EndorsementRootKeyPair::deserialize(&::zkgroup::serialize(
                &server.get_endorsement_root_key_pair(),
            ))
            .unwrap();
            let root_public = ServerPublicParams::deserialize(&server_public)
                .unwrap()
                .endorsement_public_key();
            assert_eq!(root.public_key(), root_public);
            let (group, their_group) = random_groups();
            let (members, their_members): (Vec<_>, Vec<_>) = (0..rng().random_range(1..10))
                .map(|_| random_service_id())
                .unzip();
            let ciphertexts: Vec<_> = members
                .iter()
                .map(|m| group.encrypt_service_id(*m))
                .collect();
            let their_ciphertexts: Vec<_> = their_members
                .iter()
                .map(|m| their_group.encrypt_service_id(*m))
                .collect();

            let now = random_now();
            let expiration = GroupSendEndorsementsResponse::default_expiration(now);
            let key = GroupSendDerivedKeyPair::for_expiration(expiration, &root);
            let their_key = their_groups::GroupSendDerivedKeyPair::for_expiration(
                their_time(expiration),
                &server,
            );
            assert_eq!(key.serialize(), ::zkgroup::serialize(&their_key));

            let randomness: [u8; 32] = rng().random();
            let response =
                GroupSendEndorsementsResponse::issue(&ciphertexts, &key, randomness).unwrap();
            let their_response = their_groups::GroupSendEndorsementsResponse::issue(
                their_ciphertexts.iter().copied(),
                &their_key,
                randomness,
            );
            assert_eq!(response.serialize(), ::zkgroup::serialize(&their_response));

            let parsed =
                GroupSendEndorsementsResponse::deserialize(&::zkgroup::serialize(&their_response))
                    .unwrap();
            let by_id = parsed
                .receive_with_service_ids(&members, now, &group, root_public)
                .unwrap();
            let by_ciphertext = parsed
                .receive_with_ciphertexts(&ciphertexts, now, root_public)
                .unwrap();
            assert_eq!(by_id, by_ciphertext);
            let their_params: ::zkgroup::ServerPublicParams =
                ::zkgroup::deserialize(&server_public).unwrap();
            let theirs_received = ::zkgroup::deserialize::<
                their_groups::GroupSendEndorsementsResponse,
            >(&response.serialize())
            .unwrap()
            .receive_with_service_ids(
                their_members.clone(),
                their_time(now),
                &their_group,
                &their_params,
            )
            .unwrap();
            for (ours, their) in by_id.iter().zip(&theirs_received) {
                assert_eq!(ours.serialize(), ::zkgroup::serialize(&their.compressed));
                assert_eq!(ours.serialize(), ::zkgroup::serialize(&their.decompressed));
                let parsed: GroupSendEndorsement =
                    GroupSendEndorsement::deserialize(&::zkgroup::serialize(&their.compressed))
                        .unwrap();
                assert_eq!(&parsed, ours);
            }

            let mut subset: Vec<usize> = (0..members.len())
                .filter(|_| rng().random_bool(0.6))
                .collect();
            if subset.is_empty() {
                subset.push(rng().random_range(0..members.len()));
            }
            let recipients: Vec<_> = subset.iter().map(|&i| members[i]).collect();
            let their_recipients: Vec<_> = subset.iter().map(|&i| their_members[i]).collect();
            let token = GroupSendEndorsement::combine(subset.iter().map(|&i| by_id[i]))
                .to_full_token(&group, response.expiration());
            let their_token = their_groups::GroupSendEndorsement::combine(
                subset.iter().map(|&i| theirs_received[i].decompressed),
            )
            .to_token(their_group)
            .into_full_token(their_response.expiration());
            assert_eq!(token.serialize(), ::zkgroup::serialize(&their_token));

            let all = GroupSendEndorsement::combine(by_id.iter().copied());
            let removed = subset
                .iter()
                .fold(all, |acc, &i| acc.remove(&by_id[i]))
                .to_token(&group);
            let their_removed = subset
                .iter()
                .fold(
                    their_groups::GroupSendEndorsement::combine(
                        theirs_received.iter().map(|r| r.decompressed),
                    ),
                    |acc, &i| acc.remove(&theirs_received[i].decompressed),
                )
                .to_token(their_group);
            assert_eq!(removed.serialize(), ::zkgroup::serialize(&their_removed));

            ::zkgroup::deserialize::<their_groups::GroupSendFullToken>(&token.serialize())
                .unwrap()
                .verify(their_recipients.clone(), their_time(now), &their_key)
                .unwrap();
            crate::zkgroup::GroupSendFullToken::deserialize(&::zkgroup::serialize(&their_token))
                .unwrap()
                .verify(&recipients, now, &key)
                .unwrap();
            let late = expiration.checked_add_seconds(1).unwrap();
            assert!(token.verify(&recipients, late, &key).is_err());
            assert!(their_token
                .verify(their_recipients, their_time(late), &their_key)
                .is_err());
        }
    }

    #[test]
    fn tokens_for_no_recipients_are_refused_where_zkgroup_accepts_them() {
        let server = ::zkgroup::ServerSecretParams::generate(rng().random());
        let root = EndorsementRootKeyPair::deserialize(&::zkgroup::serialize(
            &server.get_endorsement_root_key_pair(),
        ))
        .unwrap();
        let (group, their_group) = random_groups();
        let now = random_now();
        let expiration = GroupSendEndorsementsResponse::default_expiration(now);
        let key = GroupSendDerivedKeyPair::for_expiration(expiration, &root);
        let their_key =
            their_groups::GroupSendDerivedKeyPair::for_expiration(their_time(expiration), &server);

        let their_token = their_groups::GroupSendEndorsement::combine([])
            .to_token(their_group)
            .into_full_token(their_time(expiration));
        their_token
            .verify(vec![], their_time(now), &their_key)
            .unwrap();
        let token = GroupSendEndorsement::combine([]).to_full_token(&group, expiration);
        assert_eq!(token.serialize(), ::zkgroup::serialize(&their_token));
        assert!(matches!(
            token.verify(&[], now, &key),
            Err(crate::zkgroup::Error::Usage(_))
        ));
    }

    #[test]
    fn expiration_checks_match_zkgroup() {
        let server = ::zkgroup::ServerSecretParams::generate(rng().random());
        let their_params = server.get_public_params();
        let root = EndorsementRootKeyPair::deserialize(&::zkgroup::serialize(
            &server.get_endorsement_root_key_pair(),
        ))
        .unwrap();
        let (group, their_group) = random_groups();
        let (member, their_member) = random_service_id();
        let ciphertext = group.encrypt_service_id(member);
        let their_ciphertext = their_group.encrypt_service_id(their_member);
        let accepted = |now: Timestamp, expiration: Timestamp| {
            let key = GroupSendDerivedKeyPair::for_expiration(expiration, &root);
            let ours = GroupSendEndorsementsResponse::issue(&[ciphertext], &key, [7; 32])
                .unwrap()
                .receive_with_service_ids(&[member], now, &group, root.public_key())
                .is_ok();
            let their_key = their_groups::GroupSendDerivedKeyPair::for_expiration(
                their_time(expiration),
                &server,
            );
            let theirs = their_groups::GroupSendEndorsementsResponse::issue(
                [their_ciphertext],
                &their_key,
                [7; 32],
            )
            .receive_with_service_ids(
                vec![their_member],
                their_time(now),
                &their_group,
                &their_params,
            )
            .is_ok();
            assert_eq!(ours, theirs, "now {now:?}, expiration {expiration:?}");
        };
        let expiration = Timestamp::from_epoch_seconds(1_681_344_000 + 2 * SECONDS_PER_DAY);
        let seconds = expiration.epoch_seconds();
        for remaining in [
            0,
            1,
            7_199,
            7_200,
            86_400,
            7 * SECONDS_PER_DAY,
            7 * SECONDS_PER_DAY + 1,
        ] {
            accepted(
                Timestamp::from_epoch_seconds(seconds - remaining),
                expiration,
            );
        }
        accepted(Timestamp::from_epoch_seconds(seconds + 1), expiration);
        for _ in 0..ROUNDS {
            let now =
                Timestamp::from_epoch_seconds(seconds - rng().random_range(0..9 * SECONDS_PER_DAY));
            let misaligned = rng().random_bool(0.2);
            let candidate = Timestamp::from_epoch_seconds(
                seconds + u64::from(misaligned) * rng().random_range(1..1000),
            );
            accepted(now, candidate);
        }
    }
}
