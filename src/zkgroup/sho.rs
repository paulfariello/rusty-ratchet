//! Stateful hash objects (SHO) from poksho: a duplex-like construction over SHA-256 or
//! HMAC-SHA256 used to derive every key, generator point and nonce in zkgroup.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

const BLOCK_LEN: usize = 64;
const HASH_LEN: usize = 32;

pub trait ShoApi {
    fn new(label: &[u8]) -> Self
    where
        Self: Sized;

    fn absorb(&mut self, input: &[u8]);

    fn ratchet(&mut self);

    /// Panics when called with unratcheted input: callers must ratchet first.
    fn squeeze_and_ratchet_into(&mut self, out: &mut [u8]);

    fn absorb_and_ratchet(&mut self, input: &[u8]) {
        self.absorb(input);
        self.ratchet();
    }

    fn squeeze_and_ratchet(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        self.squeeze_and_ratchet_into(&mut out);
        out
    }
}

pub trait ShoExt: ShoApi {
    fn squeeze_array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        self.squeeze_and_ratchet_into(&mut out);
        out
    }

    fn get_point(&mut self) -> RistrettoPoint {
        RistrettoPoint::from_uniform_bytes(&self.squeeze_array())
    }

    /// One Elligator map instead of two: only invertible points can be decrypted back to bytes.
    fn get_point_single_elligator(&mut self) -> RistrettoPoint {
        RistrettoPoint::map_to_curve(self.squeeze_array())
    }

    fn get_scalar(&mut self) -> Scalar {
        Scalar::from_bytes_mod_order_wide(&self.squeeze_array())
    }
}

impl<T: ShoApi + ?Sized> ShoExt for T {}

#[derive(Clone)]
pub struct ShoSha256 {
    absorbing: Option<Sha256>,
    cv: [u8; HASH_LEN],
}

/// The chaining value of a SHO that absorbed secrets (poksho's nonce derivation) yields
/// everything squeezed from it afterwards.
impl Drop for ShoSha256 {
    fn drop(&mut self) {
        self.cv.zeroize();
    }
}

impl ShoApi for ShoSha256 {
    fn new(label: &[u8]) -> Self {
        let mut sho = Self {
            absorbing: None,
            cv: [0; HASH_LEN],
        };
        sho.absorb_and_ratchet(label);
        sho
    }

    fn absorb(&mut self, input: &[u8]) {
        let cv = self.cv;
        self.absorbing
            .get_or_insert_with(|| {
                let mut hasher = Sha256::new();
                hasher.update([0u8; BLOCK_LEN]);
                hasher.update(cv);
                hasher
            })
            .update(input);
    }

    fn ratchet(&mut self) {
        if let Some(hasher) = self.absorbing.take() {
            self.cv = Sha256::digest(hasher.finalize()).into();
        }
    }

    fn squeeze_and_ratchet_into(&mut self, out: &mut [u8]) {
        assert!(self.absorbing.is_none(), "squeeze before ratchet");
        let prefixed = |separator: u8| {
            let mut hasher = Sha256::new();
            hasher.update([0u8; BLOCK_LEN - 1]);
            hasher.update([separator]);
            hasher.update(self.cv);
            hasher
        };
        let output_prefix = prefixed(1);
        for (counter, chunk) in (0u64..).zip(out.chunks_mut(HASH_LEN)) {
            let mut hasher = output_prefix.clone();
            hasher.update(counter.to_be_bytes());
            chunk.copy_from_slice(&hasher.finalize()[..chunk.len()]);
        }
        let mut next = prefixed(2);
        next.update((out.len() as u64).to_be_bytes());
        self.cv = next.finalize().into();
    }
}

#[derive(Clone)]
pub struct ShoHmacSha256 {
    absorbing: Option<Hmac<Sha256>>,
    cv: [u8; HASH_LEN],
}

impl ShoHmacSha256 {
    fn keyed(key: &[u8; HASH_LEN]) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts 256-bit keys")
    }
}

/// The chaining value of a SHO that absorbed secrets (poksho's nonce derivation) yields
/// everything squeezed from it afterwards.
impl Drop for ShoHmacSha256 {
    fn drop(&mut self) {
        self.cv.zeroize();
    }
}

impl ShoApi for ShoHmacSha256 {
    fn new(label: &[u8]) -> Self {
        let mut sho = Self {
            absorbing: None,
            cv: [0; HASH_LEN],
        };
        sho.absorb_and_ratchet(label);
        sho
    }

    fn absorb(&mut self, input: &[u8]) {
        let cv = self.cv;
        self.absorbing
            .get_or_insert_with(|| Self::keyed(&cv))
            .update(input);
    }

    fn ratchet(&mut self) {
        if let Some(mut mac) = self.absorbing.take() {
            mac.update(&[0x00]);
            self.cv = mac.finalize().into_bytes().into();
        }
    }

    fn squeeze_and_ratchet_into(&mut self, out: &mut [u8]) {
        assert!(self.absorbing.is_none(), "squeeze before ratchet");
        let keyed = Self::keyed(&self.cv);
        for (counter, chunk) in (0u64..).zip(out.chunks_mut(HASH_LEN)) {
            let mut mac = keyed.clone();
            mac.update(&counter.to_be_bytes());
            mac.update(&[0x01]);
            chunk.copy_from_slice(&mac.finalize().into_bytes()[..chunk.len()]);
        }
        let mut next = keyed;
        next.update(&(out.len() as u64).to_be_bytes());
        next.update(&[0x02]);
        self.cv = next.finalize().into_bytes().into();
    }
}

/// zkgroup's convenience wrapper: an HMAC-SHA256 SHO seeded with a label then one input.
pub fn sho(label: &[u8], input: &[u8]) -> ShoHmacSha256 {
    let mut sho = ShoHmacSha256::new(label);
    sho.absorb_and_ratchet(input);
    sho
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkgroup::test_util::unhex;

    fn long_run<S: ShoApi>() -> Vec<u8> {
        let mut sho = S::new(b"");
        sho.absorb_and_ratchet(b"abc");
        for len in [63, 64, 65, 127, 128, 129] {
            sho.absorb_and_ratchet(&vec![0u8; len]);
        }
        for len in [63, 64, 65, 127, 128, 129] {
            sho.squeeze_and_ratchet(len);
        }
        sho.absorb_and_ratchet(b"def");
        sho.squeeze_and_ratchet(63)
    }

    fn short_run<S: ShoApi>(len: usize) -> Vec<u8> {
        let mut sho = S::new(b"asd");
        sho.absorb_and_ratchet(b"asdasd");
        sho.squeeze_and_ratchet(len)
    }

    #[test]
    fn sha256_matches_poksho_vectors() {
        let expected = unhex(
            "ebe4ef29e18aa54137edd89c23f8bfeac2731c9f675da20e7c67d5ad68d7ee2d\
             40a45232b599552d46b520082fb2705971f07b3158b072b63ab0934a05e6af64",
        );
        assert_eq!(short_run::<ShoSha256>(64), expected);
        let mut longer = expected.clone();
        longer.push(0x48);
        assert_eq!(short_run::<ShoSha256>(65), longer);
        assert_eq!(
            long_run::<ShoSha256>(),
            unhex(
                "0ddeea973f3210f7725a3cdb2473f873aeab8feb32b80dee67f0cde7954e929a\
                 4e787aefee6dbe91d3fff1621aab8d0d29194f8af986d6f357add0150df7d9"
            )
        );
    }

    #[test]
    fn hmac_sha256_matches_poksho_vectors() {
        let expected = unhex(
            "392cb9449373037fa0c11aebed69cca3b7d3bc9790878f341729c65d5506442f\
             04986cb5c9098f277c3ea640a4dc6e90372b433a90af9aea7072eaba3398c4fe",
        );
        assert_eq!(short_run::<ShoHmacSha256>(64), expected);
        let mut longer = expected.clone();
        longer.push(0x7a);
        assert_eq!(short_run::<ShoHmacSha256>(65), longer);
        assert_eq!(
            long_run::<ShoHmacSha256>(),
            unhex(
                "c5c13bcc6596c25fc4514eac9269dd6e3e57ef70f4bfb8d67fd3082ed9732d77\
                 90d8d2686f19eb2533a65c94bb8ceda0a068e1b615c81bb26e411889da9fb7"
            )
        );
    }

    #[test]
    fn absorbing_nothing_still_changes_the_state() {
        let mut empty = ShoHmacSha256::new(b"label");
        empty.absorb_and_ratchet(b"");
        let mut untouched = ShoHmacSha256::new(b"label");
        assert_ne!(
            empty.squeeze_and_ratchet(32),
            untouched.squeeze_and_ratchet(32)
        );
    }

    #[test]
    #[should_panic(expected = "squeeze before ratchet")]
    fn squeezing_unratcheted_input_panics() {
        let mut sho = ShoSha256::new(b"label");
        sho.absorb(b"pending");
        sho.squeeze_and_ratchet(1);
    }
}
