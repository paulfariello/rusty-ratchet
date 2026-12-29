//! The group auth credential (`AuthCredentialWithPni`, zkcredential form, version 3), as
//! returned by Signal's `/v1/certificate/auth/group`: the server MACs the account's ACI and PNI
//! for one day, and the client presents it to the groups server with both IDs encrypted under
//! the group's key, proving membership without revealing who it is.

use super::error::{Error, Result};
use super::group_params::{GroupPublicParams, GroupSecretParams, UuidCiphertext};
use super::server_params::{ServerPublicParams, ServerSecretParams};
use super::timestamp::{Timestamp, SECONDS_PER_DAY};
use super::uid_encryption::{self, UidStruct};
use super::wire::{public_bytes, wire_struct, VersionByte};
use super::zkcredential::credentials::{
    Credential, CredentialPublicKey, LegacyMode, RANDOMNESS_LEN,
};
use super::zkcredential::issuance::{IssuanceProof, IssuanceStatement};
use super::zkcredential::presentation::{
    PresentationProof, PresentationProver, PresentationVerifier,
};
use crate::{Aci, Pni};

pub const AUTH_CREDENTIAL_WITH_PNI_LEN: usize = 265;
pub const AUTH_CREDENTIAL_WITH_PNI_RESPONSE_LEN: usize = 425;

const CREDENTIAL_LABEL: &[u8] = b"20240222_Signal_AuthCredentialZkc";

/// Credentials and responses carry the credential format, 3 for zkcredential; presentations
/// carry the presentation format, whose fourth version is also the byte 3.
type ZkcVersion = VersionByte<3>;

/// What the server returns for one redemption day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthCredentialWithPniResponse {
    version: ZkcVersion,
    proof: IssuanceProof,
}

wire_struct!(AuthCredentialWithPniResponse { version, proof });
public_bytes!(AuthCredentialWithPniResponse);

/// A received credential, kept by the client until its redemption day is over.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthCredentialWithPni {
    version: ZkcVersion,
    credential: Credential,
    aci: UidStruct,
    pni: UidStruct,
    redemption_time: Timestamp,
}

wire_struct!(AuthCredentialWithPni {
    version,
    credential,
    aci,
    pni,
    redemption_time
});
public_bytes!(AuthCredentialWithPni);

impl std::fmt::Debug for AuthCredentialWithPni {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthCredentialWithPni")
            .field("redemption_time", &self.redemption_time)
            .finish_non_exhaustive()
    }
}

/// Sent to the groups server, which learns the encrypted ACI and PNI and the redemption day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthCredentialPresentation {
    version: ZkcVersion,
    proof: PresentationProof,
    aci_ciphertext: uid_encryption::Ciphertext,
    pni_ciphertext: uid_encryption::Ciphertext,
    redemption_time: Timestamp,
}

wire_struct!(AuthCredentialPresentation {
    version,
    proof,
    aci_ciphertext,
    pni_ciphertext,
    redemption_time
});
public_bytes!(AuthCredentialPresentation);

/// Issuer and receiver add the attributes in the same order.
fn issuance(
    aci: &UidStruct,
    pni: &UidStruct,
    redemption_time: Timestamp,
) -> IssuanceStatement<'static> {
    IssuanceStatement::new(CREDENTIAL_LABEL, &[])
        .hidden(aci)
        .hidden(pni)
        .clear(&redemption_time)
}

impl ServerSecretParams {
    pub fn issue_auth_credential_with_pni(
        &self,
        randomness: [u8; RANDOMNESS_LEN],
        aci: Aci,
        pni: Pni,
        redemption_time: Timestamp,
    ) -> AuthCredentialWithPniResponse {
        self.issue_auth_credential(
            randomness,
            aci,
            UidStruct::from_service_id(pni.into()),
            redemption_time,
        )
    }

    /// For accounts without a PNI: a stand-in derived from the ACI and the server's salt.
    pub fn issue_auth_credential_without_pni(
        &self,
        randomness: [u8; RANDOMNESS_LEN],
        aci: Aci,
        pni_salt: &[u8],
        redemption_time: Timestamp,
    ) -> AuthCredentialWithPniResponse {
        self.issue_auth_credential(
            randomness,
            aci,
            UidStruct::for_false_pni_derived_from_aci(aci, pni_salt),
            redemption_time,
        )
    }

    fn issue_auth_credential(
        &self,
        randomness: [u8; RANDOMNESS_LEN],
        aci: Aci,
        pni: UidStruct,
        redemption_time: Timestamp,
    ) -> AuthCredentialWithPniResponse {
        let proof = issuance(
            &UidStruct::from_service_id(aci.into()),
            &pni,
            redemption_time,
        )
        .issue(&self.generic_credential_key_pair, randomness)
        .expect("a two-attribute credential always issues");
        AuthCredentialWithPniResponse {
            version: ZkcVersion::default(),
            proof,
        }
    }

    /// Checks the proof and that `current_time` lies between a day before and two days after
    /// the redemption day, which absorbs clock skew between clients and server.
    pub fn verify_auth_credential_presentation(
        &self,
        group: &GroupPublicParams,
        presentation: &AuthCredentialPresentation,
        current_time: Timestamp,
    ) -> Result<()> {
        let redemption_time = presentation.redemption_time;
        let earliest = redemption_time.checked_sub_seconds(SECONDS_PER_DAY);
        let latest = redemption_time.checked_add_seconds(2 * SECONDS_PER_DAY);
        match (earliest, latest) {
            (Some(earliest), Some(latest)) if (earliest..=latest).contains(&current_time) => {}
            _ => return Err(Error::Verification),
        }
        PresentationVerifier::new(CREDENTIAL_LABEL, &[])
            .encrypted(&presentation.aci_ciphertext, &group.uid_enc_public_key)
            .encrypted(&presentation.pni_ciphertext, &group.uid_enc_public_key)
            .clear(&redemption_time)
            .verify(&self.generic_credential_key_pair, &presentation.proof)
    }
}

impl AuthCredentialWithPniResponse {
    pub fn receive(
        self,
        params: &ServerPublicParams,
        aci: Aci,
        pni: Pni,
        redemption_time: Timestamp,
    ) -> Result<AuthCredentialWithPni> {
        self.receive_for(
            params.generic_credential_public_key(),
            aci,
            UidStruct::from_service_id(pni.into()),
            redemption_time,
        )
    }

    /// The counterpart of [`ServerSecretParams::issue_auth_credential_without_pni`].
    pub fn receive_without_pni(
        self,
        params: &ServerPublicParams,
        aci: Aci,
        pni_salt: &[u8],
        redemption_time: Timestamp,
    ) -> Result<AuthCredentialWithPni> {
        self.receive_for(
            params.generic_credential_public_key(),
            aci,
            UidStruct::for_false_pni_derived_from_aci(aci, pni_salt),
            redemption_time,
        )
    }

    /// Only day-aligned redemption times are accepted, so the server cannot tag a client with
    /// a time of its own choosing.
    fn receive_for(
        self,
        public_key: &CredentialPublicKey,
        aci: Aci,
        pni: UidStruct,
        redemption_time: Timestamp,
    ) -> Result<AuthCredentialWithPni> {
        if !redemption_time.is_day_aligned() {
            return Err(Error::Verification);
        }
        let aci = UidStruct::from_service_id(aci.into());
        let credential = issuance(&aci, &pni, redemption_time).receive(public_key, self.proof)?;
        Ok(AuthCredentialWithPni {
            version: ZkcVersion::default(),
            credential,
            aci,
            pni,
            redemption_time,
        })
    }
}

impl AuthCredentialWithPni {
    pub fn redemption_time(&self) -> Timestamp {
        self.redemption_time
    }

    pub fn present(
        &self,
        params: &ServerPublicParams,
        group: &GroupSecretParams,
        randomness: [u8; RANDOMNESS_LEN],
    ) -> AuthCredentialPresentation {
        let key = &group.uid_enc_key_pair;
        let proof = PresentationProver::new(&[])
            .encrypted(&self.aci, key)
            .encrypted(&self.pni, key)
            .prove::<LegacyMode>(
                params.generic_credential_public_key(),
                &self.credential,
                randomness,
            )
            .expect("a two-attribute presentation always proves");
        AuthCredentialPresentation {
            version: ZkcVersion::default(),
            proof,
            aci_ciphertext: key.encrypt(&self.aci),
            pni_ciphertext: key.encrypt(&self.pni),
            redemption_time: self.redemption_time,
        }
    }
}

impl AuthCredentialPresentation {
    pub fn aci_ciphertext(&self) -> UuidCiphertext {
        UuidCiphertext::new(self.aci_ciphertext)
    }

    pub fn pni_ciphertext(&self) -> UuidCiphertext {
        UuidCiphertext::new(self.pni_ciphertext)
    }

    pub fn redemption_time(&self) -> Timestamp {
        self.redemption_time
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkgroup::test_util::{test_array_16, test_array_32, unhex};
    use crate::zkgroup::timestamp::SECONDS_PER_DAY;
    use crate::zkgroup::{GroupMasterKey, GroupSecretParams};
    use crate::{Aci, Pni};

    const ACI: Aci = Aci::from_uuid_bytes([b'a'; 16]);
    const PNI: Pni = Pni::from_uuid_bytes([b'p'; 16]);

    /// libsignal's `test_integration_auth_zkc` presentation.
    const PRESENTATION_VECTOR: &str =
        "035e3e79afda8dc0d489fcf7c78f71e1502f2e06e8aeb20149046f85b3004d3f\
        7f982d57dfad49cd1e6c335755cef4cc5e8d3de1eb4f5e8f24d71cf9f2220ae7\
        50f47181d71aaabbd48a1916813ec08eea935eb013395bf72f9139da8ef4f953\
        0d05000000000000007a080544e6ee8ee2ff0dc298f18841103a9f9ec38631df\
        8682e241755f86f74e26301872f4f32a9bb80f5b17651c0c83253a8013532384\
        061a1febf79e58e60fa215b31da678305fa2a271655e35824630d0804680ec0b\
        f29b1c775652683c3a5cec537c3514df730f267371d909f29cc6252af30afe3e\
        a846c0cf56478bdc5b7a7f983ea7c24ecef4b371286a6414b2c38a57a7f59a9d\
        f33e430736c1a2ca14e00000000000000015416082ff7e3a741a4c3c31be3c95\
        d4a31f2cf742685e0b17cd7f7205230e0e4e67b4b6ed45e705de13a1cb717089\
        7bb32c9db6f9a1108fddfc7fae9eb2ca0c5fc3d8ccbd79d992eeed333626a1f0\
        c37f0b25625955611e5ba33c782c50550045923582280cd93c3e9555b4e36eec\
        20993f60b6aeb9ddb7f2856c4659546f037b33534a0292c77a501a70796f24ff\
        37c8311bdfea8bb6c78f909563fe6e3b0386f36adc92090694ebb106a837bac0\
        46ad26e2472ee16408e9fd84269fd78c00c5dde91fcf202a6afad3441b9e2a34\
        f4831d5bf560c81b38d951cb7c88e4d701765de9df4cfa5487f360e29e99343e\
        91811baec331c4680985e608ca5d408e21725c6aa1b61d5a8b48d75f4aaa9a3c\
        be88d3e0f1a54319081f77c72c8f525474de749a0fef17b06bbce74ca5d0f7a0\
        c45f443a1901f1e3e016d3548e50a2fa19ce6b27ac467ed9c9f5018b2a4456b6\
        c2b1a91454422fdd473c9636a8459e1c170060c77b02000000";

    fn day(days: u64) -> Timestamp {
        Timestamp::from_epoch_seconds(days * SECONDS_PER_DAY)
    }

    fn group() -> GroupSecretParams {
        GroupSecretParams::derive_from_master_key(GroupMasterKey::new(test_array_32(100)))
    }

    #[test]
    fn debug_prints_no_mac() {
        let server = ServerSecretParams::generate(test_array_32(0));
        let credential = server
            .issue_auth_credential_with_pni(test_array_32(200), ACI, PNI, day(123_456))
            .receive(&server.public_params(), ACI, PNI, day(123_456))
            .unwrap();
        let printed = format!("{credential:?}");
        assert!(printed.contains("redemption_time"), "{printed}");
        for secret in [
            format!("{:?}", credential.credential.t),
            format!("{:?}", credential.credential.U),
            format!("{:?}", credential.credential.V),
        ] {
            assert!(!printed.contains(&secret), "{printed}");
        }
    }

    #[test]
    fn presentation_matches_libsignal_vector() {
        let server = ServerSecretParams::generate(test_array_32(0));
        let params = server.public_params();
        let aci = Aci::from_uuid_bytes(test_array_16(0));
        let pni = Pni::from_uuid_bytes(test_array_16(100));
        let redemption_time = day(123_456);
        let response =
            server.issue_auth_credential_with_pni(test_array_32(200), aci, pni, redemption_time);
        let response_bytes = response.serialize();
        assert_eq!(response_bytes.len(), AUTH_CREDENTIAL_WITH_PNI_RESPONSE_LEN);

        let credential = AuthCredentialWithPniResponse::deserialize(&response_bytes)
            .unwrap()
            .receive(&params, aci, pni, redemption_time)
            .unwrap();
        let credential_bytes = credential.serialize();
        assert_eq!(credential_bytes.len(), AUTH_CREDENTIAL_WITH_PNI_LEN);
        let credential = AuthCredentialWithPni::deserialize(&credential_bytes).unwrap();
        assert_eq!(credential.redemption_time(), redemption_time);

        let presentation = credential.present(&params, &group(), test_array_32(3));
        assert_eq!(presentation.serialize(), unhex(PRESENTATION_VECTOR));
        let presentation =
            AuthCredentialPresentation::deserialize(&presentation.serialize()).unwrap();
        assert_eq!(presentation.redemption_time(), redemption_time);
        assert_eq!(
            presentation.aci_ciphertext(),
            group().encrypt_service_id(aci.into())
        );
        assert_eq!(
            presentation.pni_ciphertext(),
            group().encrypt_service_id(pni.into())
        );
        assert_eq!(
            server.verify_auth_credential_presentation(
                &group().public_params(),
                &presentation,
                redemption_time
            ),
            Ok(())
        );
    }

    #[test]
    fn presentations_are_accepted_from_a_day_before_to_two_days_after_redemption() {
        let server = ServerSecretParams::generate([1; 32]);
        let redemption_time = day(20_000);
        let presentation = server
            .issue_auth_credential_with_pni([2; 32], ACI, PNI, redemption_time)
            .receive(&server.public_params(), ACI, PNI, redemption_time)
            .unwrap()
            .present(&server.public_params(), &group(), [3; 32]);
        let verify_at = |seconds: i64| {
            let time = redemption_time
                .epoch_seconds()
                .checked_add_signed(seconds)
                .unwrap();
            server.verify_auth_credential_presentation(
                &group().public_params(),
                &presentation,
                Timestamp::from_epoch_seconds(time),
            )
        };
        let day = SECONDS_PER_DAY as i64;
        assert_eq!(verify_at(-day), Ok(()));
        assert_eq!(verify_at(2 * day), Ok(()));
        assert_eq!(verify_at(-day - 1), Err(Error::Verification));
        assert_eq!(verify_at(2 * day + 1), Err(Error::Verification));
    }

    #[test]
    fn receive_checks_every_issued_attribute_and_day_alignment() {
        let server = ServerSecretParams::generate([1; 32]);
        let params = server.public_params();
        let time = day(20_000);
        let response = server.issue_auth_credential_with_pni([2; 32], ACI, PNI, time);
        let other_aci = Aci::from_uuid_bytes([b'b'; 16]);
        let other_pni = Pni::from_uuid_bytes([b'q'; 16]);
        let next_day = self::day(20_001);
        for (aci, pni, time) in [
            (other_aci, PNI, time),
            (ACI, other_pni, time),
            (ACI, PNI, next_day),
        ] {
            assert!(response.clone().receive(&params, aci, pni, time).is_err());
        }
        assert!(response
            .clone()
            .receive_without_pni(&params, ACI, b"salt", time)
            .is_err());
        assert!(response
            .clone()
            .receive(ServerPublicParams::staging(), ACI, PNI, time)
            .is_err());

        let unaligned = time.checked_add_seconds(1).unwrap();
        let response = server.issue_auth_credential_with_pni([2; 32], ACI, PNI, unaligned);
        assert_eq!(
            response.receive(&params, ACI, PNI, unaligned).err(),
            Some(Error::Verification)
        );
    }

    #[test]
    fn credentials_without_a_pni_bind_a_salted_stand_in() {
        let server = ServerSecretParams::generate([1; 32]);
        let params = server.public_params();
        let time = day(20_000);
        let response = server.issue_auth_credential_without_pni([2; 32], ACI, b"salt", time);
        assert!(response
            .clone()
            .receive_without_pni(&params, ACI, b"pepper", time)
            .is_err());
        assert!(response.clone().receive(&params, ACI, PNI, time).is_err());
        let presentation = response
            .receive_without_pni(&params, ACI, b"salt", time)
            .unwrap()
            .present(&params, &group(), [3; 32]);
        assert_ne!(presentation.aci_ciphertext(), presentation.pni_ciphertext());
        assert_eq!(
            server.verify_auth_credential_presentation(
                &group().public_params(),
                &presentation,
                time
            ),
            Ok(())
        );
    }

    #[test]
    fn presentations_do_not_verify_for_another_group_or_tampered_bytes() {
        let server = ServerSecretParams::generate([1; 32]);
        let time = day(20_000);
        let presentation = server
            .issue_auth_credential_with_pni([2; 32], ACI, PNI, time)
            .receive(&server.public_params(), ACI, PNI, time)
            .unwrap()
            .present(&server.public_params(), &group(), [3; 32]);
        let other_group = GroupSecretParams::generate([9; 32]).public_params();
        assert_eq!(
            server.verify_auth_credential_presentation(&other_group, &presentation, time),
            Err(Error::Verification)
        );
        let other_server = ServerSecretParams::generate([7; 32]);
        assert_eq!(
            other_server.verify_auth_credential_presentation(
                &group().public_params(),
                &presentation,
                time
            ),
            Err(Error::Verification)
        );

        // The presentation ends with the poksho proof's responses, the ACI and PNI ciphertexts
        // and the redemption time. These edits all keep it parseable (the responses are parsed
        // only by the verifier), so only the proof can refuse them; the verification time stays
        // inside the claimed redemption window.
        let bytes = presentation.serialize();
        let time_at = bytes.len() - 8;
        let pni_at = time_at - 64;
        let aci_at = pni_at - 64;
        let last_response_at = aci_at - 32;
        let tamper = |edit: &dyn Fn(&mut Vec<u8>)| {
            let mut tampered = bytes.clone();
            edit(&mut tampered);
            assert_ne!(tampered, bytes);
            let tampered = AuthCredentialPresentation::deserialize(&tampered).unwrap();
            server.verify_auth_credential_presentation(&group().public_params(), &tampered, time)
        };
        assert_eq!(
            tamper(&|b| b[last_response_at] ^= 1),
            Err(Error::Verification)
        );
        assert_eq!(
            tamper(&|b| b[time_at..].copy_from_slice(&day(20_001).epoch_seconds().to_le_bytes())),
            Err(Error::Verification)
        );
        assert_eq!(
            tamper(&|b| {
                let (aci, pni) = b[aci_at..time_at].split_at_mut(64);
                aci.swap_with_slice(pni);
            }),
            Err(Error::Verification)
        );
        let mut wrong_version = presentation.serialize();
        wrong_version[0] = 2;
        assert!(AuthCredentialPresentation::deserialize(&wrong_version).is_err());
    }
}
