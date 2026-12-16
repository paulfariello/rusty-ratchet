//! Incremental ML-KEM-768: the encapsulation key is split into a 64 byte header
//! (enough to compute the first ciphertext part) and the 1152 byte remainder,
//! so the braid can start encapsulating before the whole key arrived.

use libcrux_ml_kem::mlkem768::incremental;
use rand::{CryptoRng, Rng};
use zeroize::Zeroizing;

use super::Error;

pub(super) const HEADER_LEN: usize = 64;
pub(super) const EK_LEN: usize = 1152;
pub(super) const DK_LEN: usize = 2400;
pub(super) const CT1_LEN: usize = 960;
pub(super) const CT2_LEN: usize = 128;
pub(super) const ENCAPS_STATE_LEN: usize = 2080;

pub(super) struct Keys {
    pub header: Vec<u8>,
    pub ek: Vec<u8>,
    pub dk: Vec<u8>,
}

pub(super) fn generate<R: CryptoRng + Rng>(csprng: &mut R) -> Keys {
    let mut seed = Zeroizing::new([0u8; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE]);
    csprng.fill_bytes(&mut *seed);
    let pair = incremental::KeyPairCompressedBytes::from_seed(*seed);
    Keys {
        header: pair.pk1().to_vec(),
        ek: pair.pk2().to_vec(),
        dk: pair.sk().to_vec(),
    }
}

pub(super) fn ek_matches_header(ek: &[u8], header: &[u8]) -> bool {
    incremental::validate_pk_bytes(header, ek).is_ok()
}

pub(super) struct Encapsulated {
    pub ct1: Vec<u8>,
    /// What `encapsulate2` needs once the rest of the key arrives.
    pub state: Vec<u8>,
    pub secret: Zeroizing<Vec<u8>>,
}

pub(super) fn encapsulate1<R: CryptoRng + Rng>(
    header: &[u8],
    csprng: &mut R,
) -> Result<Encapsulated, Error> {
    let mut randomness = Zeroizing::new([0u8; 32]);
    csprng.fill_bytes(&mut *randomness);
    let mut state = vec![0u8; ENCAPS_STATE_LEN];
    let mut secret = Zeroizing::new(vec![0u8; 32]);
    let ct1 = incremental::encapsulate1(header, *randomness, &mut state, &mut secret)
        .map_err(|_| Error::ErroneousData)?;
    Ok(Encapsulated {
        ct1: ct1.value.to_vec(),
        state,
        secret,
    })
}

pub(super) fn encapsulate2(ek: &[u8], state: &[u8]) -> Result<Vec<u8>, Error> {
    let state = state.try_into().map_err(|_| Error::StateDecode)?;
    let ek = ek.try_into().map_err(|_| Error::StateDecode)?;
    incremental::encapsulate2(state, ek)
        .map(|ct2| ct2.value.to_vec())
        .map_err(|_| Error::StateDecode)
}

pub(super) fn decapsulate(dk: &[u8], ct1: &[u8], ct2: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let dk = dk.try_into().map_err(|_| Error::StateDecode)?;
    let ct1 = incremental::Ciphertext1 {
        value: ct1.try_into().map_err(|_| Error::StateDecode)?,
    };
    let ct2 = incremental::Ciphertext2 {
        value: ct2.try_into().map_err(|_| Error::ErroneousData)?,
    };
    Ok(Zeroizing::new(
        incremental::decapsulate_compressed_key(dk, &ct1, &ct2).to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use rand::rng;

    use super::*;

    #[test]
    fn sizes_match_the_braid() {
        assert_eq!(incremental::pk1_len(), HEADER_LEN);
        assert_eq!(incremental::pk2_len(), EK_LEN);
        assert_eq!(incremental::encaps_state_len(), ENCAPS_STATE_LEN);
        assert_eq!(incremental::Ciphertext1::len(), CT1_LEN);
        assert_eq!(incremental::Ciphertext2::len(), CT2_LEN);
        assert_eq!(incremental::key_pair_compressed_len(), DK_LEN);
    }

    #[test]
    fn incremental_encapsulation_round_trips() {
        let keys = generate(&mut rng());
        assert!(ek_matches_header(&keys.ek, &keys.header));
        let sent = encapsulate1(&keys.header, &mut rng()).unwrap();
        let ct2 = encapsulate2(&keys.ek, &sent.state).unwrap();
        assert_eq!(
            *decapsulate(&keys.dk, &sent.ct1, &ct2).unwrap(),
            *sent.secret
        );
        let other = generate(&mut rng());
        assert!(!ek_matches_header(&other.ek, &keys.header));
    }
}
