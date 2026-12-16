//! Safety numbers against a recent libsignal: v0.20 predates ACI-based safety numbers.

use libsignal_protocol_recent as recent;
use rand::{Rng, RngExt};

use crate as native;

fn oracle_key(key: &native::IdentityKey) -> recent::IdentityKey {
    recent::IdentityKey::decode(&key.serialize()).unwrap()
}

fn random_key() -> native::IdentityKey {
    *native::IdentityKeyPair::generate(&mut rand::rng()).identity_key()
}

fn random_id(rng: &mut impl Rng) -> Vec<u8> {
    let len = rng.random_range(0..40);
    (0..len).map(|_| rng.random()).collect()
}

struct Pair {
    native: native::Fingerprint,
    oracle: recent::Fingerprint,
}

fn both(
    version: u32,
    iterations: u32,
    local: (&[u8], &native::IdentityKey),
    remote: (&[u8], &native::IdentityKey),
) -> Pair {
    Pair {
        native: native::Fingerprint::new(version, iterations, local.0, local.1, remote.0, remote.1)
            .unwrap(),
        oracle: recent::Fingerprint::new(
            version,
            iterations,
            local.0,
            &oracle_key(local.1),
            remote.0,
            &oracle_key(remote.1),
        )
        .unwrap(),
    }
}

#[test]
fn random_fingerprints_match_libsignal_byte_for_byte() {
    let mut rng = rand::rng();
    for _ in 0..64 {
        let (a, b) = (random_key(), random_key());
        let (id_a, id_b) = (random_id(&mut rng), random_id(&mut rng));
        let version = rng.random_range(0..4);
        let iterations = rng.random_range(2..64);
        let pair = both(version, iterations, (&id_a, &a), (&id_b, &b));

        assert_eq!(
            pair.native.display().to_string(),
            pair.oracle.display_string().unwrap()
        );
        assert_eq!(
            pair.native.scannable().serialize(),
            pair.oracle.scannable.serialize().unwrap()
        );
    }
}

#[test]
fn aci_safety_numbers_match_libsignal() {
    let mut rng = rand::rng();
    for _ in 0..4 {
        let (a, b) = (random_key(), random_key());
        let (aci_a, aci_b): ([u8; 16], [u8; 16]) = (rng.random(), rng.random());
        let native = native::Fingerprint::from_aci(&aci_a, &a, &aci_b, &b);
        let oracle =
            recent::Fingerprint::new(2, 5200, &aci_a, &oracle_key(&a), &aci_b, &oracle_key(&b))
                .unwrap();

        assert_eq!(
            native.display().to_string(),
            oracle.display_string().unwrap()
        );
        assert_eq!(
            native.scannable().serialize(),
            oracle.scannable.serialize().unwrap()
        );
    }
}

#[test]
fn each_implementation_accepts_the_others_scan() {
    let (a, b) = (random_key(), random_key());
    let (aci_a, aci_b) = ([7u8; 16], [9u8; 16]);
    let alice = both(2, 5200, (&aci_a, &a), (&aci_b, &b));
    let bob = both(2, 5200, (&aci_b, &b), (&aci_a, &a));

    let oracle_scan = bob.oracle.scannable.serialize().unwrap();
    assert!(alice.native.scannable().compare(&oracle_scan).unwrap());
    let native_scan = bob.native.scannable().serialize();
    assert!(alice.oracle.scannable.compare(&native_scan).unwrap());

    let native_scan = alice.native.scannable().serialize();
    let parsed = recent::ScannableFingerprint::deserialize(&native_scan).unwrap();
    assert_eq!(parsed.serialize().unwrap(), native_scan);
}

#[test]
fn mutated_scans_get_the_same_verdict_as_libsignal() {
    let mut rng = rand::rng();
    let (a, b) = (random_key(), random_key());
    let alice = both(2, 2, (b"alice", &a), (b"bob", &b));
    let genuine = both(2, 2, (b"bob", &b), (b"alice", &a))
        .native
        .scannable()
        .serialize();

    for _ in 0..2000 {
        let mut scan = genuine.clone();
        match rng.random_range(0..3) {
            0 => {
                let i = rng.random_range(0..scan.len());
                scan[i] ^= 1 << rng.random_range(0..8);
            }
            1 => scan.truncate(rng.random_range(0..scan.len())),
            _ => scan.insert(rng.random_range(0..=scan.len()), rng.random()),
        }
        let ours = alice.native.scannable().compare(&scan);
        let theirs = alice.oracle.scannable.compare(&scan);
        match (&ours, &theirs) {
            (Ok(x), Ok(y)) => assert_eq!(x, y, "verdicts differ on {scan:02x?}"),
            (Err(_), Err(_)) => {}
            _ => panic!("native {ours:?} vs libsignal {theirs:?} on {scan:02x?}"),
        }
    }
}
