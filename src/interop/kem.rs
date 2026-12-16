//! The KEM against a recent libsignal: keys, ciphertexts and shared secrets
//! must cross implementations in both directions, for both key types.

use libsignal_protocol_recent as pq_oracle;
use rand::rng;
use rand09::rng as pq_oracle_rng;

use crate as native;

#[test]
fn kem_interoperates_with_the_oracle_both_ways() {
    let mut ours_rng = rng();
    for key_type in [
        (
            native::kem::KeyType::Kyber1024,
            pq_oracle::kem::KeyType::Kyber1024,
        ),
        (
            native::kem::KeyType::MlKem1024,
            pq_oracle::kem::KeyType::MLKEM1024,
        ),
    ] {
        for _ in 0..10 {
            let ours = native::kem::KeyPair::generate(key_type.0, &mut ours_rng);
            let theirs_public =
                pq_oracle::kem::PublicKey::deserialize(&ours.public_key.serialize()).unwrap();
            let (secret, ciphertext) = theirs_public.encapsulate(&mut pq_oracle_rng()).unwrap();
            assert_eq!(*ours.secret_key.decapsulate(&ciphertext).unwrap(), *secret);

            let theirs = pq_oracle::kem::KeyPair::generate(key_type.1, &mut pq_oracle_rng());
            let ours_public =
                native::kem::PublicKey::deserialize(&theirs.public_key.serialize()).unwrap();
            let (secret, ciphertext) = ours_public.encapsulate(&mut ours_rng).unwrap();
            assert_eq!(
                *theirs.secret_key.decapsulate(&ciphertext).unwrap(),
                *secret
            );
            assert_eq!(
                *native::kem::SecretKey::deserialize(&theirs.secret_key.serialize())
                    .unwrap()
                    .serialize(),
                *theirs.secret_key.serialize()
            );
        }
    }
}
