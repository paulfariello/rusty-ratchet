//! The server's zkgroup public parameters: credential issuing keys, the notary signature key and
//! the group send endorsement root key.

use std::sync::LazyLock;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use zeroize::Zeroize;

use super::error::{Error, Result};
use super::group_send_endorsement::EndorsementRootKeyPair;
use super::legacy_credentials::LegacyCredentialKeyPair;
pub use super::legacy_credentials::LegacyCredentialPublicKey;
use super::poksho;
use super::sho::{sho, ShoApi, ShoExt};
use super::wire::{public_bytes, wire_struct, Reserved};
use super::zkcredential::credentials::{
    CredentialKeyPair, CredentialPublicKey, LegacyMode, RANDOMNESS_LEN,
};
use super::zkcredential::endorsements::{RootKeyPair, RootPublicKey};

pub const SERVER_PUBLIC_PARAMS_LEN: usize = 673;
pub const SERVER_SECRET_PARAMS_LEN: usize = 2721;
pub const SIGNATURE_LEN: usize = 64;

/// Signal's production parameters, as shipped in Signal-Android and Signal-Desktop
/// (`AMhf5ywVwITZ...`).
const PRODUCTION_HEX: &str = "00c85fe72c15c084d932c7dffde0b2b9d671f490e692491b57a3c89f31b8a7cc\
    7756a54948588cbe7be510a5ae4686ffd5e6887ad477d4861e01b9b435d3ae1c\
    7f108be45ec62d702e5a73228d60b2d1d605f673cb5faa1d15790384ea3e9d79\
    63304f9b45928205ba3db4a7f85e257f9ed50a71c5ee9f12bf3000d996493d82\
    5446df17edb6e0f87de2f8f1231fd0d722d344aacdac35cba0dfbc594032e6ed\
    7dfa9cea063ece785ec106ccf74457e8ad40d1941448d8e97f54bfe01cba4b3b\
    369c86bc2a0ac46c202a01395f227e9cd2a5c871ce2dbe8dd4db87c81ad9ae0b\
    58fc96091d1a28a39084a98281a9d16799b4d5184902bc92b12e78f02967fe7c\
    43e859e4058f939b0e370a3197f6266d807baf71fa2914e60057b119a817de06\
    5d32df374fef2edf7c2833e7c700102fd8f95758c6398f23425e8c2f112ce7a7\
    305cdd1da829c89b3547dd3653d5c27c496d41457eaa215c44ce3b121b1df2c4\
    5decb808a53cca86469e1f7f2a298cc0f525788a4764702cace2cd47b97bc5f2\
    18ecbd7e9973870de35734d1c9465345264a90c2d6710fe0bf413868e34daace\
    0ff8d6a6780658383d76a91931a2c4103f9baec7a0769d1c99eec015e780e017\
    22e245cab516fc0ac3610f41d9381c3a1e3eb3bf44d51bc8d75d9ccfe63208f8\
    156eb9c42a13d4b9a3ac88ecbff1a0765c78eae79cce1320b41ba7c75ff0f24f\
    15fa5f0b559f20013eb0914e49f833d06a5420b8c835d89cee837ab84db74788\
    60a60fd12e9c2c0e9ac2ee2c9933e84712617b6b94312700cfa189cc3b89eae0\
    60b2e5317a5f4dd1b124258998fe33a9415e4d39ac9a1b23181b7b362101ffda\
    45144077a526dfe22894ba4c3adc4a3c02a9dfe22c286fa5f542f8825ae73cb7\
    42d4953f6f00b821fdfd833d538e991d115ba6e046f73b0d2176d15fe89a0f98\
    07";

/// Signal's staging parameters, as shipped in Signal-Android's staging flavor (`ABSY21VckQcb...`).
const STAGING_HEX: &str = "001498db555c91071b49754d08645825c7d61e200c666a53b5310b7039b181d1\
    5bb69fdb5ac4b165d30acdf0a9f2bbc8b3ca1c094dc1dfb7d3debe0c8b9a807a\
    6786791d97fbf626386479a1fba2eed0f998341fb2d008f62fb85a932d21ef0a\
    0b7c14e70dc89eadee356566a06b692a776c35fc09ac28341ddf7398e6e1ca95\
    274a47d89f6a2830e3a70697dd6a746daef7ad6546b20cc482e624917172a976\
    5ba4ae9cf3b0222f1308f042525854f3903e3e15d05e145d705d1d22cad39ba8\
    3c10901bc1bdad820679d62c0a52579dbae01981b778c4c6e619f1e17e27b404\
    418042ee3165941047d22b49a35e0fbfda53e659c4d9591f6792a81040fd2d6f\
    3ba23e6ef81f6c0c3b8bb559a7def94c32225213f4beca2d2d7d030f2be2c3eb\
    5d9492b0e67ab3b335fab4c93746c8e42298d8f5f6f72e4e9378d25ae7c829c8\
    0a3a75a83faedde5bd9dbb6655263a637e26cd2076d3fdc7a0cbfb012e8170b4\
    7a2055851ec0035401721a30fc822d102bb0a85f279c01b539a29c6fcf02fb81\
    749ef467f6d754f7fc4d5b11dbddb343ae71c2f5937a344e5ba0195fa6aab9c5\
    2394434012b0667b560798e4a953ab6be9da09eba74fcd501621a9e63bfe6682\
    33440de2bb0c3a90741d71774dc74f642cd93c58de408af1a01bff488cd07422\
    5e3c59f472206216edbc61270ca5b920b494c9da87fca0615b83dbd236569ea3\
    7f6206d60ca789c670db61c5286f9658e4bb7964230ab9a194bc2251ac2b6eba\
    048c6aa8e8c021917a6a6c0dd244b7e70c69a96167a81cce494907f21b77010d\
    5bd29e5453e814d173871594212e4c2fdae2558840b44e891398d7d318873552\
    083ed85be39f1c7c0f1d691d2761f60050aa20400ae6d2205ecce3be98f939bc\
    235623ec30932142a8d0d7cffab19758009edb8226d49fabd382dcd91d850960\
    61";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerPublicParams {
    reserved: Reserved,
    pub(crate) auth_credentials_public_key: LegacyCredentialPublicKey,
    pub(crate) profile_key_credentials_public_key: LegacyCredentialPublicKey,
    pub(crate) sig_public_key: RistrettoPoint,
    pub(crate) receipt_credentials_public_key: LegacyCredentialPublicKey,
    pub(crate) pni_credentials_public_key: LegacyCredentialPublicKey,
    pub(crate) expiring_profile_key_credentials_public_key: LegacyCredentialPublicKey,
    pub(crate) auth_credentials_with_pni_public_key: LegacyCredentialPublicKey,
    pub(crate) generic_credential_public_key: CredentialPublicKey,
    pub(crate) endorsement_public_key: RootPublicKey,
}

wire_struct!(ServerPublicParams {
    reserved,
    auth_credentials_public_key,
    profile_key_credentials_public_key,
    sig_public_key,
    receipt_credentials_public_key,
    pni_credentials_public_key,
    expiring_profile_key_credentials_public_key,
    auth_credentials_with_pni_public_key,
    generic_credential_public_key,
    endorsement_public_key
});
public_bytes!(ServerPublicParams);

/// The notary key that signs group invite links and other server-attested values.
#[derive(Clone)]
struct SignatureKeyPair {
    signing_key: Scalar,
    public_key: RistrettoPoint,
}

wire_struct!(SignatureKeyPair {
    signing_key,
    public_key
});

impl Drop for SignatureKeyPair {
    fn drop(&mut self) {
        self.signing_key.zeroize();
    }
}

impl SignatureKeyPair {
    fn generate(sho: &mut dyn ShoApi) -> Self {
        let signing_key = sho.get_scalar();
        Self {
            signing_key,
            public_key: RistrettoPoint::mul_base(&signing_key),
        }
    }
}

/// The server's secret counterpart of [`ServerPublicParams`]. Signal's servers hold the real
/// ones; this crate uses it for test servers and to check client flows end to end. Retired
/// credential kinds keep their keys because they are part of the byte layout.
#[derive(Clone)]
pub struct ServerSecretParams {
    reserved: Reserved,
    auth_credentials_key_pair: LegacyCredentialKeyPair<4>,
    profile_key_credentials_key_pair: LegacyCredentialKeyPair<4>,
    sig_key_pair: SignatureKeyPair,
    receipt_credentials_key_pair: LegacyCredentialKeyPair<4>,
    pni_credentials_key_pair: LegacyCredentialKeyPair<6>,
    pub(crate) expiring_profile_key_credentials_key_pair: LegacyCredentialKeyPair<5>,
    auth_credentials_with_pni_key_pair: LegacyCredentialKeyPair<5>,
    pub(crate) generic_credential_key_pair: CredentialKeyPair<LegacyMode>,
    endorsement_key_pair: RootKeyPair,
}

wire_struct!(ServerSecretParams {
    reserved,
    auth_credentials_key_pair,
    profile_key_credentials_key_pair,
    sig_key_pair,
    receipt_credentials_key_pair,
    pni_credentials_key_pair,
    expiring_profile_key_credentials_key_pair,
    auth_credentials_with_pni_key_pair,
    generic_credential_key_pair,
    endorsement_key_pair
});
public_bytes!(ServerSecretParams);

impl ServerSecretParams {
    pub fn generate(randomness: [u8; RANDOMNESS_LEN]) -> Self {
        let mut s = sho(
            b"Signal_ZKGroup_20200424_Random_ServerSecretParams_Generate",
            &randomness,
        );
        // The derivation order, and the attribute counts of the retired kinds, are fixed by
        // the deployed params.
        let auth_credentials_key_pair = LegacyCredentialKeyPair::generate(&mut s, 3);
        let profile_key_credentials_key_pair = LegacyCredentialKeyPair::generate(&mut s, 4);
        let sig_key_pair = SignatureKeyPair::generate(&mut s);
        let receipt_credentials_key_pair = LegacyCredentialKeyPair::generate(&mut s, 2);
        let pni_credentials_key_pair = LegacyCredentialKeyPair::generate(&mut s, 6);
        let expiring_profile_key_credentials_key_pair =
            LegacyCredentialKeyPair::generate(&mut s, 5);
        let auth_credentials_with_pni_key_pair = LegacyCredentialKeyPair::generate(&mut s, 5);
        Self {
            reserved: Reserved::default(),
            auth_credentials_key_pair,
            profile_key_credentials_key_pair,
            sig_key_pair,
            receipt_credentials_key_pair,
            pni_credentials_key_pair,
            expiring_profile_key_credentials_key_pair,
            auth_credentials_with_pni_key_pair,
            generic_credential_key_pair: CredentialKeyPair::generate(randomness),
            endorsement_key_pair: RootKeyPair::generate(randomness),
        }
    }

    pub fn public_params(&self) -> ServerPublicParams {
        ServerPublicParams {
            reserved: Reserved::default(),
            auth_credentials_public_key: self.auth_credentials_key_pair.public_key(),
            profile_key_credentials_public_key: self.profile_key_credentials_key_pair.public_key(),
            sig_public_key: self.sig_key_pair.public_key,
            receipt_credentials_public_key: self.receipt_credentials_key_pair.public_key(),
            pni_credentials_public_key: self.pni_credentials_key_pair.public_key(),
            expiring_profile_key_credentials_public_key: self
                .expiring_profile_key_credentials_key_pair
                .public_key(),
            auth_credentials_with_pni_public_key: self
                .auth_credentials_with_pni_key_pair
                .public_key(),
            generic_credential_public_key: self.generic_credential_key_pair.public_key().clone(),
            endorsement_public_key: self.endorsement_key_pair.public_key(),
        }
    }

    /// The root key a test server derives its daily group send endorsement keys from.
    pub fn endorsement_root_key_pair(&self) -> EndorsementRootKeyPair {
        EndorsementRootKeyPair::from_key_pair(self.endorsement_key_pair.clone())
    }

    /// A notary signature that [`ServerPublicParams::verify_signature`] accepts.
    pub fn sign(&self, randomness: [u8; RANDOMNESS_LEN], message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let nonce = sho(
            b"Signal_ZKGroup_20200424_Random_ServerSecretParams_Sign",
            &randomness,
        )
        .squeeze_array();
        let signature = poksho::sign(
            self.sig_key_pair.signing_key,
            self.sig_key_pair.public_key,
            message,
            &nonce,
        )
        .expect("a key pair derived together always signs");
        signature
            .try_into()
            .expect("a Schnorr signature is a challenge and one response")
    }
}

/// Decoded at compile time, so a typo in the embedded params fails the build, not a call.
const fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("embedded params are lowercase hex"),
        }
    }
    let hex = hex.as_bytes();
    assert!(hex.len() == 2 * N, "embedded params have the wrong length");
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = (nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]);
        i += 1;
    }
    out
}

const PRODUCTION_BYTES: [u8; SERVER_PUBLIC_PARAMS_LEN] = decode_hex(PRODUCTION_HEX);
const STAGING_BYTES: [u8; SERVER_PUBLIC_PARAMS_LEN] = decode_hex(STAGING_HEX);

static PRODUCTION: LazyLock<ServerPublicParams> = LazyLock::new(|| {
    ServerPublicParams::deserialize(&PRODUCTION_BYTES).expect("valid production params")
});

static STAGING: LazyLock<ServerPublicParams> = LazyLock::new(|| {
    ServerPublicParams::deserialize(&STAGING_BYTES).expect("valid staging params")
});

impl ServerPublicParams {
    pub fn production() -> &'static Self {
        &PRODUCTION
    }

    pub fn staging() -> &'static Self {
        &STAGING
    }

    /// Checks a server notary signature (a poksho Schnorr signature).
    pub fn verify_signature(&self, message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> Result<()> {
        poksho::verify_signature(signature, self.sig_public_key, message)
            .map_err(|_| Error::Verification)
    }

    /// Issuing key of the zkcredential-based credentials (auth credentials with PNI, call links).
    pub fn generic_credential_public_key(&self) -> &CredentialPublicKey {
        &self.generic_credential_public_key
    }

    /// Root key group send endorsements are derived from.
    pub fn endorsement_public_key(&self) -> RootPublicKey {
        self.endorsement_public_key
    }

    pub fn expiring_profile_key_credentials_public_key(&self) -> LegacyCredentialPublicKey {
        self.expiring_profile_key_credentials_public_key
    }

    pub fn receipt_credentials_public_key(&self) -> LegacyCredentialPublicKey {
        self.receipt_credentials_public_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkgroup::test_util::{test_array_32, unhex, unhex_array};

    /// libsignal's `ServerSecretParams::generate(TEST_ARRAY_32).get_public_params()`.
    const TEST_PUBLIC_PARAMS: &str =
        "002c6c2ce268cd682650212f0b6207234b6ab87994d53a134b69ff30564748c4\
        2f04b24006437c6c5dd4d6698c7c2f6c4b115efd11457e558854f898129b1679\
        48904c61bd301f66430526f3b0da96e92369c6e00febd095828e3e8e8281b7a4\
        2cd6890d8b25a2935b4fd811c123327aa7ba6edc6f90016576c10ca093b431c3\
        252ea6a26de65a111a0ffb88ed51cb1b4d68ad33e4f8d43ef160b5da11302b07\
        515c3c20fb291b50c57714fc3ef13d03ab440d5b972b0baea6ea3021bf019a2d\
        48b81db01cd8fd71bb284fdb9fb570e88fd3d21d07fc31fbeaa243246d99f4a1\
        43e20b6d4e9be867972d254166f58394cd65ffcc77dcc149e620d49a70307ab3\
        740cd5744959637390167be118f3159a71699392f0d14e7ef977c1f85b969aba\
        6282e1e286da282dd29eebf6ded6fc40c70bad2a6be14c9d20140e357c52e7d4\
        69c2634a0ade057b520dabbc6c9f378dbcc1f5fd42b2ad295db0c8585484af6c\
        48144e000f6388ed826d74dd7f643779a73909a5853c61e67b9cecc66488f6be\
        0b20683a3c5572cd7eae0aa897dfc831802636913181cb5991bc0fdb5b2f9849\
        67903c77d37f4c00b9f4cb4ceb640a905a543d8b2638be0230c56e9a9f2021cb\
        143c63eab44db246d12c7e701e511929d948414b0738674917d5134ef588cdde\
        7b88d3e7634e2d0dfd51632506ddc64dcc2060dc153623335d1e41b592e2aede\
        5e9c02ac74af5af11cd8bcb2b23b1083e263ae0e4966df0583441ab45bb33250\
        17aa551be67ea65848d4a4a2ce1bcae81ebf8a4a5411e117110ba87fba346880\
        2f3a9ec3816429f0727f411cd99a59f26c7f1b70551a644237be82b907ee378c\
        35bee2c295eca804aa1c4a5bca7bc6cdfbc5625639bea849f865af554694dcb9\
        4032232e96f23925fefbad358bdb82435f3925d2ea35735d77a26fe11508dcab\
        55";

    #[test]
    fn generated_secret_params_match_libsignal_public_params_and_signature() {
        let secret = ServerSecretParams::generate(test_array_32(0));
        assert_eq!(
            secret.public_params().serialize(),
            unhex(TEST_PUBLIC_PARAMS)
        );
        let bytes = secret.serialize();
        assert_eq!(bytes.len(), SERVER_SECRET_PARAMS_LEN);
        let parsed = ServerSecretParams::deserialize(&bytes).unwrap();
        assert_eq!(parsed.serialize(), bytes);
        assert!(ServerSecretParams::deserialize(&bytes[..bytes.len() - 1]).is_err());

        let message = test_array_32(100);
        let signature = secret.sign(test_array_32(200), &message);
        assert_eq!(
            signature,
            unhex_array::<SIGNATURE_LEN>(
                "87d354564d35ef91edba851e0815612e864c227a0471d50c270698604406d003\
                 a55473f576cf241fc6b41c6b16e5e63b333c02fe4a33858022fdd7a4ab367b06"
            )
        );
        assert_eq!(
            secret
                .public_params()
                .verify_signature(&message, &signature),
            Ok(())
        );
    }

    #[test]
    fn parses_signal_production_and_staging_params() {
        for (params, hex) in [
            (ServerPublicParams::production(), PRODUCTION_HEX),
            (ServerPublicParams::staging(), STAGING_HEX),
        ] {
            assert_eq!(params.serialize(), unhex(hex));
            assert_eq!(params.serialize().len(), SERVER_PUBLIC_PARAMS_LEN);
        }
        assert_ne!(
            ServerPublicParams::production(),
            ServerPublicParams::staging()
        );
    }

    #[test]
    fn verifies_libsignal_server_signature_vector() {
        let params = ServerPublicParams::deserialize(&unhex(TEST_PUBLIC_PARAMS)).unwrap();
        let message = test_array_32(100);
        let signature = unhex_array(
            "87d354564d35ef91edba851e0815612e864c227a0471d50c270698604406d003\
             a55473f576cf241fc6b41c6b16e5e63b333c02fe4a33858022fdd7a4ab367b06",
        );
        assert_eq!(params.verify_signature(&message, &signature), Ok(()));
        let mut altered = message;
        altered[0] ^= 1;
        assert_eq!(
            params.verify_signature(&altered, &signature),
            Err(Error::Verification)
        );
        assert_eq!(
            ServerPublicParams::production().verify_signature(&message, &signature),
            Err(Error::Verification)
        );
    }

    #[test]
    fn rejects_truncated_extended_and_corrupted_params() {
        let bytes = unhex(PRODUCTION_HEX);
        assert!(ServerPublicParams::deserialize(&bytes[..bytes.len() - 1]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(ServerPublicParams::deserialize(&longer).is_err());
        let mut wrong_reserved = bytes.clone();
        wrong_reserved[0] = 1;
        assert!(ServerPublicParams::deserialize(&wrong_reserved).is_err());
        let mut bad_point = bytes;
        bad_point[1..33].copy_from_slice(&[0xff; 32]);
        assert!(ServerPublicParams::deserialize(&bad_point).is_err());
    }

    #[test]
    fn issues_group_send_endorsements_its_public_params_accept() {
        use crate::zkgroup::{
            GroupSecretParams, GroupSendDerivedKeyPair, GroupSendEndorsementsResponse, Timestamp,
            SECONDS_PER_DAY,
        };
        use crate::{Aci, ServiceId};

        let secret = ServerSecretParams::generate(test_array_32(0));
        let now = Timestamp::from_epoch_seconds(1_681_344_000);
        let expiration = now.checked_add_seconds(SECONDS_PER_DAY).unwrap();
        let key = GroupSendDerivedKeyPair::for_expiration(
            expiration,
            &secret.endorsement_root_key_pair(),
        );
        let group = GroupSecretParams::generate([7; 32]);
        let member: ServiceId = Aci::from_uuid_bytes([8; 16]).into();
        let response = GroupSendEndorsementsResponse::issue(
            &[group.encrypt_service_id(member)],
            &key,
            [9; 32],
        )
        .unwrap();
        let endorsements = response
            .receive_with_service_ids(
                &[member],
                now,
                &group,
                secret.public_params().endorsement_public_key(),
            )
            .unwrap();
        endorsements[0]
            .to_full_token(&group, expiration)
            .verify(&[member], now, &key)
            .unwrap();
    }
}
