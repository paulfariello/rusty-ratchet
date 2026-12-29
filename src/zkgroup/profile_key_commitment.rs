//! Pedersen-style commitment to a profile key, which the server stores to check later
//! credential requests against.

use std::sync::LazyLock;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::profile_key_encryption::{key_and_uuid, ProfileKeyStruct, PROFILE_KEY_LEN};
use super::sho::{sho, ShoExt};
use super::wire::wire_struct;

#[allow(non_snake_case)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemParams {
    pub G_j1: RistrettoPoint,
    pub G_j2: RistrettoPoint,
    pub G_j3: RistrettoPoint,
}

wire_struct!(SystemParams { G_j1, G_j2, G_j3 });

static SYSTEM_PARAMS: LazyLock<SystemParams> = LazyLock::new(|| {
    let mut s = sho(
        b"Signal_ZKGroup_20200424_Constant_ProfileKeyCommitment_SystemParams_Generate",
        b"",
    );
    SystemParams {
        G_j1: s.get_point(),
        G_j2: s.get_point(),
        G_j3: s.get_point(),
    }
});

impl SystemParams {
    pub fn get() -> &'static Self {
        &SYSTEM_PARAMS
    }
}

#[allow(non_snake_case)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment {
    pub J1: RistrettoPoint,
    pub J2: RistrettoPoint,
    pub J3: RistrettoPoint,
}

wire_struct!(Commitment { J1, J2, J3 });

/// The commitment plus its nonce `j3`, which credential request proofs need. `j3` and the
/// commitment together give away the profile key, so `j3` is wiped on drop and never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct CommitmentWithSecretNonce {
    pub commitment: Commitment,
    pub j3: Scalar,
}

impl Zeroize for CommitmentWithSecretNonce {
    fn zeroize(&mut self) {
        self.j3.zeroize();
    }
}

impl Drop for CommitmentWithSecretNonce {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CommitmentWithSecretNonce {}

impl std::fmt::Debug for CommitmentWithSecretNonce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitmentWithSecretNonce")
            .field("commitment", &self.commitment)
            .finish_non_exhaustive()
    }
}

impl CommitmentWithSecretNonce {
    pub fn new(profile_key: &ProfileKeyStruct, uuid: [u8; 16]) -> Self {
        let system = SystemParams::get();
        let j3 = Self::calc_j3(profile_key.bytes, uuid);
        Self {
            commitment: Commitment {
                J1: j3 * system.G_j1 + profile_key.M3,
                J2: j3 * system.G_j2 + profile_key.M4,
                J3: j3 * system.G_j3,
            },
            j3,
        }
    }

    /// Deterministic, so a client always commits to the same value for the same key.
    pub fn calc_j3(profile_key: [u8; PROFILE_KEY_LEN], uuid: [u8; 16]) -> Scalar {
        sho(
            b"Signal_ZKGroup_20200424_ProfileKeyAndUid_ProfileKeyCommitment_Calcj3",
            &key_and_uuid(profile_key, uuid),
        )
        .get_scalar()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkgroup::test_util::{assert_zeroize_on_drop, test_array_16, test_array_32, unhex};
    use crate::zkgroup::wire::serialize;

    fn commitment() -> CommitmentWithSecretNonce {
        let uuid = test_array_16(100);
        CommitmentWithSecretNonce::new(&ProfileKeyStruct::new(test_array_32(100), uuid), uuid)
    }

    #[test]
    fn debug_prints_the_commitment_but_not_the_nonce() {
        let commitment = commitment();
        let printed = format!("{commitment:?}");
        assert!(printed.contains(&format!("{:?}", commitment.commitment)));
        assert!(!printed.contains(&format!("{:?}", commitment.j3)));
        assert!(!printed.contains("j3"));
    }

    #[test]
    fn zeroize_wipes_the_nonce() {
        let mut commitment = commitment();
        commitment.zeroize();
        assert_eq!(commitment.j3, Scalar::ZERO);
        assert_zeroize_on_drop::<CommitmentWithSecretNonce>();
    }

    #[test]
    fn system_params_match_libsignal_hardcoded_bytes() {
        assert_eq!(
            serialize(SystemParams::get()),
            unhex(
                "a8ca0bbd1148c466725860640ac53d2772b14eeae0170a38c62c7b3dd29c3e4a\
                 14b9462d948f059450799f4cc2a06e55dec807735670b94a5ce80f59f1950861\
                 b0c0f7b91f6ef9c7556093d8930a86bd36188cec740554657d92dcd86aad251c"
            )
        );
    }
}
