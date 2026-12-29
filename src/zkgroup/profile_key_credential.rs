//! The expiring profile key credential, which a client presents to add itself to a group
//! (accepting an invitation, joining by link): the server blindly MACs the client's profile
//! key, checked against the commitment it stores, together with the ACI and an expiration day.
//!
//! Issuance is blind: the client encrypts the profile key points under a one-off ElGamal key
//! `Y = y*G` and the server MACs the ciphertext, so only the client can strip the blinding. It
//! is built on the legacy credentials, so the poksho statements below are fixed by the protocol
//! (names and order feed the proof transcript).

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use zeroize::Zeroize;

use super::error::{Error, Result};
use super::group_params::{
    GroupPublicParams, GroupSecretParams, ProfileKeyCiphertext, UuidCiphertext,
};
use super::legacy_credentials::{LegacyCredential, LegacyCredentialPublicKey, SystemParams};
use super::poksho::{PointArgs, ScalarArgs, Statement};
use super::profile_key::{ProfileKey, ProfileKeyCommitment};
use super::profile_key_commitment::{self, Commitment, CommitmentWithSecretNonce};
use super::profile_key_encryption::{
    self, ProfileKeyEncryptionDomain, ProfileKeyStruct, PROFILE_KEY_LEN,
};
use super::server_params::{ServerPublicParams, ServerSecretParams};
use super::sho::{sho, ShoExt};
use super::timestamp::{Timestamp, SECONDS_PER_DAY};
use super::uid_encryption::{self, UidEncryptionDomain, UidStruct};
use super::wire::{public_bytes, wire_struct, Reserved, VersionByte};
use super::zkcredential::attributes::EncryptionDomain;
use crate::Aci;

pub const PROFILE_KEY_CREDENTIAL_REQUEST_CONTEXT_LEN: usize = 473;
pub const PROFILE_KEY_CREDENTIAL_REQUEST_LEN: usize = 329;
pub const EXPIRING_PROFILE_KEY_CREDENTIAL_RESPONSE_LEN: usize = 497;
pub const EXPIRING_PROFILE_KEY_CREDENTIAL_LEN: usize = 153;

/// Longest validity a client accepts, so the server cannot tag it with a far-off expiration.
const MAX_VALIDITY_DAYS: u64 = 7;

/// Presentation format 4, whose version byte is 3; formats 1 to 3 are retired.
type PresentationVersion = VersionByte<3>;

const CONTEXT_LABEL: &[u8] =
    b"Signal_ZKGroup_20200424_Random_ServerPublicParams_CreateProfileKeyCredentialRequestContext";
const ISSUE_LABEL: &[u8] =
    b"Signal_ZKGroup_20220508_Random_ServerSecretParams_IssueExpiringProfileKeyCredential";
const PRESENT_LABEL: &[u8] =
    b"Signal_ZKGroup_20220508_Random_ServerPublicParams_CreateExpiringProfileKeyCredentialPresentation";

#[allow(non_snake_case)]
#[derive(Clone)]
struct BlindingKeyPair {
    y: Scalar,
    Y: RistrettoPoint,
}

wire_struct!(BlindingKeyPair { y, Y });

impl Drop for BlindingKeyPair {
    fn drop(&mut self) {
        self.y.zeroize();
    }
}

/// The profile key points `(M3, M4)` ElGamal-encrypted as `(D1, D2)` and `(E1, E2)`.
#[allow(non_snake_case)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BlindedProfileKey {
    D1: RistrettoPoint,
    D2: RistrettoPoint,
    E1: RistrettoPoint,
    E2: RistrettoPoint,
}

wire_struct!(BlindedProfileKey { D1, D2, E1, E2 });

#[allow(non_snake_case)]
#[derive(Clone)]
struct BlindedProfileKeyWithNonces {
    r1: Scalar,
    r2: Scalar,
    D1: RistrettoPoint,
    D2: RistrettoPoint,
    E1: RistrettoPoint,
    E2: RistrettoPoint,
}

wire_struct!(BlindedProfileKeyWithNonces {
    r1,
    r2,
    D1,
    D2,
    E1,
    E2
});

impl Drop for BlindedProfileKeyWithNonces {
    fn drop(&mut self) {
        self.r1.zeroize();
        self.r2.zeroize();
    }
}

impl BlindedProfileKeyWithNonces {
    fn public(&self) -> BlindedProfileKey {
        BlindedProfileKey {
            D1: self.D1,
            D2: self.D2,
            E1: self.E1,
            E2: self.E2,
        }
    }
}

/// The MAC still encrypted under the client's blinding key: `S2 - y*S1 = V`.
#[allow(non_snake_case)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BlindedCredential {
    t: Scalar,
    U: RistrettoPoint,
    S1: RistrettoPoint,
    S2: RistrettoPoint,
}

wire_struct!(BlindedCredential { t, U, S1, S2 });

/// Kept by the client between sending the request and receiving the credential.
#[derive(Clone)]
pub struct ProfileKeyCredentialRequestContext {
    reserved: Reserved,
    aci_bytes: [u8; 16],
    profile_key_bytes: [u8; PROFILE_KEY_LEN],
    key_pair: BlindingKeyPair,
    blinded: BlindedProfileKeyWithNonces,
    proof: Vec<u8>,
}

wire_struct!(ProfileKeyCredentialRequestContext {
    reserved,
    aci_bytes,
    profile_key_bytes,
    key_pair,
    blinded,
    proof
});
public_bytes!(ProfileKeyCredentialRequestContext);

impl Drop for ProfileKeyCredentialRequestContext {
    fn drop(&mut self) {
        self.profile_key_bytes.zeroize();
    }
}

impl std::fmt::Debug for ProfileKeyCredentialRequestContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileKeyCredentialRequestContext")
            .field("aci", &self.aci())
            .finish_non_exhaustive()
    }
}

/// Sent to the server (hex-encoded in `GET /v1/profile/{aci}/{version}/{request}`).
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileKeyCredentialRequest {
    reserved: Reserved,
    Y: RistrettoPoint,
    blinded: BlindedProfileKey,
    proof: Vec<u8>,
}

wire_struct!(ProfileKeyCredentialRequest {
    reserved,
    Y,
    blinded,
    proof
});
public_bytes!(ProfileKeyCredentialRequest);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiringProfileKeyCredentialResponse {
    reserved: Reserved,
    blinded_credential: BlindedCredential,
    expiration_time: Timestamp,
    proof: Vec<u8>,
}

wire_struct!(ExpiringProfileKeyCredentialResponse {
    reserved,
    blinded_credential,
    expiration_time,
    proof
});
public_bytes!(ExpiringProfileKeyCredentialResponse);

#[derive(Clone)]
pub struct ExpiringProfileKeyCredential {
    reserved: Reserved,
    credential: LegacyCredential,
    aci_bytes: [u8; 16],
    profile_key_bytes: [u8; PROFILE_KEY_LEN],
    expiration_time: Timestamp,
}

wire_struct!(ExpiringProfileKeyCredential {
    reserved,
    credential,
    aci_bytes,
    profile_key_bytes,
    expiration_time
});
public_bytes!(ExpiringProfileKeyCredential);

impl Drop for ExpiringProfileKeyCredential {
    fn drop(&mut self) {
        self.profile_key_bytes.zeroize();
    }
}

impl std::fmt::Debug for ExpiringProfileKeyCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExpiringProfileKeyCredential")
            .field("aci", &self.aci())
            .field("expiration_time", &self.expiration_time)
            .finish_non_exhaustive()
    }
}

#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq)]
struct PresentationProof {
    C_x0: RistrettoPoint,
    C_x1: RistrettoPoint,
    /// `C_y1` to `C_y5`.
    C_y: [RistrettoPoint; 5],
    C_V: RistrettoPoint,
    poksho_proof: Vec<u8>,
}

wire_struct!(PresentationProof {
    C_x0,
    C_x1,
    C_y,
    C_V,
    poksho_proof
});

/// Sent to the groups server, which learns the encrypted ACI and profile key and the expiration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiringProfileKeyCredentialPresentation {
    version: PresentationVersion,
    proof: PresentationProof,
    uid_ciphertext: uid_encryption::Ciphertext,
    profile_key_ciphertext: profile_key_encryption::Ciphertext,
    expiration_time: Timestamp,
}

wire_struct!(ExpiringProfileKeyCredentialPresentation {
    version,
    proof,
    uid_ciphertext,
    profile_key_ciphertext,
    expiration_time
});
public_bytes!(ExpiringProfileKeyCredentialPresentation);

/// The blinding key is well formed, the ciphertext encrypts exactly the committed profile key.
fn request_statement() -> Statement {
    let mut st = Statement::new();
    st.add("Y", &[("y", "G")]);
    st.add("D1", &[("r1", "G")]);
    st.add("E1", &[("r2", "G")]);
    st.add("J3", &[("j3", "G_j3")]);
    st.add("D2-J1", &[("r1", "Y"), ("j3", "-G_j1")]);
    st.add("E2-J2", &[("r2", "Y"), ("j3", "-G_j2")]);
    st
}

#[allow(non_snake_case)]
fn request_points(Y: RistrettoPoint, blinded: &BlindedProfileKey, J: &Commitment) -> PointArgs {
    let system = profile_key_commitment::SystemParams::get();
    let mut args = PointArgs::new();
    for (name, point) in [
        ("Y", Y),
        ("D1", blinded.D1),
        ("E1", blinded.E1),
        ("J3", J.J3),
        ("G_j3", system.G_j3),
        ("D2-J1", blinded.D2 - J.J1),
        ("-G_j1", -system.G_j1),
        ("E2-J2", blinded.E2 - J.J2),
        ("-G_j2", -system.G_j2),
    ] {
        args.add(name, point);
    }
    args
}

/// The server used its published key and MACed the ACI, the blinded profile key and the
/// expiration, encrypting the result under the client's blinding key.
fn issuance_statement() -> Statement {
    let mut st = Statement::new();
    st.add("C_W", &[("w", "G_w"), ("wprime", "G_wprime")]);
    st.add(
        "G_V-I",
        &[
            ("x0", "G_x0"),
            ("x1", "G_x1"),
            ("y1", "G_y1"),
            ("y2", "G_y2"),
            ("y3", "G_y3"),
            ("y4", "G_y4"),
            ("y5", "G_y5"),
        ],
    );
    st.add("S1", &[("y3", "D1"), ("y4", "E1"), ("rprime", "G")]);
    st.add(
        "S2",
        &[
            ("y3", "D2"),
            ("y4", "E2"),
            ("rprime", "Y"),
            ("w", "G_w"),
            ("x0", "U"),
            ("x1", "tU"),
            ("y1", "M1"),
            ("y2", "M2"),
            ("y5", "M5"),
        ],
    );
    st
}

#[allow(non_snake_case)]
fn issuance_points(
    key: &LegacyCredentialPublicKey,
    Y: RistrettoPoint,
    blinded: &BlindedProfileKey,
    credential: &BlindedCredential,
    uid: &UidStruct,
    expiration_time: Timestamp,
) -> PointArgs {
    let system = SystemParams::get();
    let mut args = PointArgs::new();
    for (name, point) in [
        ("C_W", key.C_W),
        ("G_w", system.G_w),
        ("G_wprime", system.G_wprime),
        ("G_V-I", system.G_V - key.I),
        ("G_x0", system.G_x0),
        ("G_x1", system.G_x1),
        ("G_y1", system.G_y[0]),
        ("G_y2", system.G_y[1]),
        ("G_y3", system.G_y[2]),
        ("G_y4", system.G_y[3]),
        ("G_y5", system.G_y[4]),
        ("S1", credential.S1),
        ("D1", blinded.D1),
        ("E1", blinded.E1),
        ("S2", credential.S2),
        ("D2", blinded.D2),
        ("E2", blinded.E2),
        ("Y", Y),
        ("U", credential.U),
        ("tU", credential.t * credential.U),
        ("M1", uid.M1),
        ("M2", uid.M2),
        ("M5", expiration_point(expiration_time)),
    ] {
        args.add(name, point);
    }
    args
}

fn expiration_point(expiration_time: Timestamp) -> RistrettoPoint {
    expiration_time.to_scalar() * SystemParams::get().G_m[4]
}

/// The commitments hide a valid MAC over the ACI and profile key encrypted in the ciphertexts,
/// with the group's own keys (`A+B` binds both public keys at once).
fn presentation_statement() -> Statement {
    let mut st = Statement::new();
    st.add("Z", &[("z", "I")]);
    st.add("C_x1", &[("t", "C_x0"), ("z0", "G_x0"), ("z", "G_x1")]);
    st.add(
        "A+B",
        &[
            ("a1", "G_a1"),
            ("a2", "G_a2"),
            ("b1", "G_b1"),
            ("b2", "G_b2"),
        ],
    );
    st.add("C_y2-E_A2", &[("z", "G_y2"), ("a2", "-E_A1")]);
    st.add("E_A1", &[("a1", "C_y1"), ("z1", "G_y1")]);
    st.add("C_y4-E_B2", &[("z", "G_y4"), ("b2", "-E_B1")]);
    st.add("E_B1", &[("b1", "C_y3"), ("z2", "G_y3")]);
    st.add("0", &[("z1", "I"), ("a1", "Z")]);
    st.add("0", &[("z2", "I"), ("b1", "Z")]);
    st.add("C_y5", &[("z", "G_y5")]);
    st
}

#[allow(non_snake_case)]
fn presentation_points(
    proof: &PresentationProof,
    I: RistrettoPoint,
    Z: RistrettoPoint,
    uid_key: &uid_encryption::PublicKey,
    profile_key_key: &profile_key_encryption::PublicKey,
    uid_ciphertext: &uid_encryption::Ciphertext,
    profile_key_ciphertext: &profile_key_encryption::Ciphertext,
) -> PointArgs {
    let system = SystemParams::get();
    let [G_a1, G_a2] = UidEncryptionDomain::generators();
    let [G_b1, G_b2] = ProfileKeyEncryptionDomain::generators();
    let [E_A1, E_A2] = *uid_ciphertext.get();
    let [E_B1, E_B2] = *profile_key_ciphertext.get();
    let [C_y1, C_y2, C_y3, C_y4, C_y5] = proof.C_y;
    let mut args = PointArgs::new();
    for (name, point) in [
        ("Z", Z),
        ("I", I),
        ("C_x1", proof.C_x1),
        ("C_x0", proof.C_x0),
        ("G_x0", system.G_x0),
        ("G_x1", system.G_x1),
        ("A+B", uid_key.get() + profile_key_key.get()),
        ("G_a1", G_a1),
        ("G_a2", G_a2),
        ("G_b1", G_b1),
        ("G_b2", G_b2),
        ("C_y2-E_A2", C_y2 - E_A2),
        ("G_y2", system.G_y[1]),
        ("-E_A1", -E_A1),
        ("E_A1", E_A1),
        ("C_y1", C_y1),
        ("G_y1", system.G_y[0]),
        ("C_y4-E_B2", C_y4 - E_B2),
        ("G_y4", system.G_y[3]),
        ("-E_B1", -E_B1),
        ("E_B1", E_B1),
        ("C_y3", C_y3),
        ("G_y3", system.G_y[2]),
        ("0", RistrettoPoint::identity()),
        ("C_y5", C_y5),
        ("G_y5", system.G_y[4]),
    ] {
        args.add(name, point);
    }
    args
}

impl ServerPublicParams {
    pub fn create_profile_key_credential_request_context(
        &self,
        randomness: [u8; 32],
        aci: Aci,
        profile_key: &ProfileKey,
    ) -> ProfileKeyCredentialRequestContext {
        let mut sho = sho(CONTEXT_LABEL, &randomness);
        let uuid = aci.uuid_bytes();
        let attribute = ProfileKeyStruct::new(profile_key.bytes, uuid);
        let commitment = CommitmentWithSecretNonce::new(&attribute, uuid);

        let y = sho.get_scalar();
        let key_pair = BlindingKeyPair {
            y,
            Y: y * RISTRETTO_BASEPOINT_POINT,
        };
        let r1 = sho.get_scalar();
        let r2 = sho.get_scalar();
        let blinded = BlindedProfileKeyWithNonces {
            r1,
            r2,
            D1: r1 * RISTRETTO_BASEPOINT_POINT,
            D2: r1 * key_pair.Y + attribute.M3,
            E1: r2 * RISTRETTO_BASEPOINT_POINT,
            E2: r2 * key_pair.Y + attribute.M4,
        };

        let mut secrets = ScalarArgs::new();
        secrets.add("y", key_pair.y);
        secrets.add("r1", blinded.r1);
        secrets.add("r2", blinded.r2);
        secrets.add("j3", commitment.j3);
        let proof = request_statement()
            .prove(
                &secrets,
                &request_points(key_pair.Y, &blinded.public(), &commitment.commitment),
                &[],
                &sho.squeeze_array(),
            )
            .expect("an honestly built request always proves");

        ProfileKeyCredentialRequestContext {
            reserved: Reserved::default(),
            aci_bytes: uuid,
            profile_key_bytes: profile_key.bytes,
            key_pair,
            blinded,
            proof,
        }
    }

    /// Checks the issuance proof and that the expiration is a whole day, one to seven days
    /// after `current_time`.
    pub fn receive_expiring_profile_key_credential(
        &self,
        context: &ProfileKeyCredentialRequestContext,
        response: &ExpiringProfileKeyCredentialResponse,
        current_time: Timestamp,
    ) -> Result<ExpiringProfileKeyCredential> {
        let uid = UidStruct::from_service_id(context.aci().into());
        issuance_statement()
            .verify_proof(
                &response.proof,
                &issuance_points(
                    &self.expiring_profile_key_credentials_public_key,
                    context.key_pair.Y,
                    &context.blinded.public(),
                    &response.blinded_credential,
                    &uid,
                    response.expiration_time,
                ),
                &[],
            )
            .map_err(|_| Error::Verification)?;

        let expiration_time = response.expiration_time;
        let days_left = expiration_time.saturating_seconds_since(current_time) / SECONDS_PER_DAY;
        if !expiration_time.is_day_aligned() || !(1..=MAX_VALIDITY_DAYS).contains(&days_left) {
            return Err(Error::Verification);
        }

        let blinded = &response.blinded_credential;
        Ok(ExpiringProfileKeyCredential {
            reserved: Reserved::default(),
            credential: LegacyCredential {
                t: blinded.t,
                U: blinded.U,
                V: blinded.S2 - context.key_pair.y * blinded.S1,
            },
            aci_bytes: context.aci_bytes,
            profile_key_bytes: context.profile_key_bytes,
            expiration_time,
        })
    }

    #[allow(non_snake_case)]
    pub fn create_expiring_profile_key_credential_presentation(
        &self,
        randomness: [u8; 32],
        group: &GroupSecretParams,
        credential: &ExpiringProfileKeyCredential,
    ) -> ExpiringProfileKeyCredentialPresentation {
        let mut sho = sho(PRESENT_LABEL, &randomness);
        let system = SystemParams::get();
        let aci = credential.aci();
        let uid = UidStruct::from_service_id(aci.into());
        let profile_key = ProfileKeyStruct::new(credential.profile_key_bytes, aci.uuid_bytes());
        let uid_ciphertext = group.uid_enc_key_pair.encrypt(&uid);
        let profile_key_ciphertext = group.profile_key_enc_key_pair.encrypt(&profile_key);
        let [a1, a2] = group.uid_enc_key_pair.secret();
        let [b1, b2] = group.profile_key_enc_key_pair.secret();
        let mac = &credential.credential;

        let z = sho.get_scalar();
        let attributes = [uid.M1, uid.M2, profile_key.M3, profile_key.M4];
        let mut C_y = [RistrettoPoint::identity(); 5];
        for (i, commitment) in C_y.iter_mut().enumerate() {
            *commitment = z * system.G_y[i] + attributes.get(i).copied().unwrap_or_default();
        }
        let proof = PresentationProof {
            C_x0: z * system.G_x0 + mac.U,
            C_x1: z * system.G_x1 + mac.t * mac.U,
            C_y,
            C_V: z * system.G_V + mac.V,
            poksho_proof: Vec::new(),
        };

        let I = self.expiring_profile_key_credentials_public_key.I;
        let mut secrets = ScalarArgs::new();
        for (name, value) in [
            ("z", z),
            ("t", mac.t),
            ("z0", -z * mac.t),
            ("a1", a1),
            ("a2", a2),
            ("b1", b1),
            ("b2", b2),
            ("z1", -z * a1),
            ("z2", -z * b1),
        ] {
            secrets.add(name, value);
        }
        let points = presentation_points(
            &proof,
            I,
            z * I,
            &group.uid_enc_key_pair.public_key(),
            &group.profile_key_enc_key_pair.public_key(),
            &uid_ciphertext,
            &profile_key_ciphertext,
        );
        let poksho_proof = presentation_statement()
            .prove(&secrets, &points, &[], &sho.squeeze_array())
            .expect("a received credential always proves");

        ExpiringProfileKeyCredentialPresentation {
            version: PresentationVersion::default(),
            proof: PresentationProof {
                poksho_proof,
                ..proof
            },
            uid_ciphertext,
            profile_key_ciphertext,
            expiration_time: credential.expiration_time,
        }
    }
}

impl ServerSecretParams {
    /// Fails when the request does not encrypt the profile key behind `commitment`.
    pub fn issue_expiring_profile_key_credential(
        &self,
        randomness: [u8; 32],
        request: &ProfileKeyCredentialRequest,
        aci: Aci,
        commitment: &ProfileKeyCommitment,
        expiration_time: Timestamp,
    ) -> Result<ExpiringProfileKeyCredentialResponse> {
        let mut sho = sho(ISSUE_LABEL, &randomness);
        request_statement()
            .verify_proof(
                &request.proof,
                &request_points(request.Y, &request.blinded, &commitment.commitment),
                &[],
            )
            .map_err(|_| Error::Verification)?;

        let key = &self.expiring_profile_key_credentials_key_pair;
        let uid = UidStruct::from_service_id(aci.into());
        let mac = key.mac(&[uid.M1, uid.M2], &mut sho);
        let [_, _, y3, y4, y5] = key.y;
        let v = mac.V + y5 * expiration_point(expiration_time);
        let rprime = sho.get_scalar();
        let blinded = &request.blinded;
        let blinded_credential = BlindedCredential {
            t: mac.t,
            U: mac.U,
            S1: rprime * RISTRETTO_BASEPOINT_POINT + y3 * blinded.D1 + y4 * blinded.E1,
            S2: rprime * request.Y + v + y3 * blinded.D2 + y4 * blinded.E2,
        };

        let mut secrets = ScalarArgs::new();
        for (name, value) in [
            ("w", key.w),
            ("wprime", key.wprime),
            ("x0", key.x0),
            ("x1", key.x1),
            ("y1", key.y[0]),
            ("y2", key.y[1]),
            ("y3", y3),
            ("y4", y4),
            ("y5", y5),
            ("rprime", rprime),
        ] {
            secrets.add(name, value);
        }
        let proof = issuance_statement()
            .prove(
                &secrets,
                &issuance_points(
                    &key.public_key(),
                    request.Y,
                    blinded,
                    &blinded_credential,
                    &uid,
                    expiration_time,
                ),
                &[],
                &sho.squeeze_array(),
            )
            .map_err(|_| Error::Verification)?;

        Ok(ExpiringProfileKeyCredentialResponse {
            reserved: Reserved::default(),
            blinded_credential,
            expiration_time,
            proof,
        })
    }

    /// Checks the proof and that the credential has not expired at `current_time`.
    #[allow(non_snake_case)]
    pub fn verify_expiring_profile_key_credential_presentation(
        &self,
        group: &GroupPublicParams,
        presentation: &ExpiringProfileKeyCredentialPresentation,
        current_time: Timestamp,
    ) -> Result<()> {
        let key = &self.expiring_profile_key_credentials_key_pair;
        let proof = &presentation.proof;
        let [y1, y2, y3, y4, y5] = key.y;
        let [C_y1, C_y2, C_y3, C_y4, C_y5] = proof.C_y;
        let Z = proof.C_V
            - key.W
            - key.x0 * proof.C_x0
            - key.x1 * proof.C_x1
            - y1 * C_y1
            - y2 * C_y2
            - y3 * C_y3
            - y4 * C_y4
            - y5 * (C_y5 + expiration_point(presentation.expiration_time));
        let points = presentation_points(
            proof,
            key.public_key().I,
            Z,
            &group.uid_enc_public_key,
            &group.profile_key_enc_public_key,
            &presentation.uid_ciphertext,
            &presentation.profile_key_ciphertext,
        );
        presentation_statement()
            .verify_proof(&proof.poksho_proof, &points, &[])
            .map_err(|_| Error::Verification)?;
        if presentation.expiration_time <= current_time {
            return Err(Error::Verification);
        }
        Ok(())
    }
}

impl ProfileKeyCredentialRequestContext {
    pub fn request(&self) -> ProfileKeyCredentialRequest {
        ProfileKeyCredentialRequest {
            reserved: Reserved::default(),
            Y: self.key_pair.Y,
            blinded: self.blinded.public(),
            proof: self.proof.clone(),
        }
    }

    pub fn aci(&self) -> Aci {
        Aci::from_uuid_bytes(self.aci_bytes)
    }

    pub fn profile_key(&self) -> ProfileKey {
        ProfileKey::create(self.profile_key_bytes)
    }
}

impl ExpiringProfileKeyCredential {
    pub fn aci(&self) -> Aci {
        Aci::from_uuid_bytes(self.aci_bytes)
    }

    pub fn expiration_time(&self) -> Timestamp {
        self.expiration_time
    }
}

impl ExpiringProfileKeyCredentialPresentation {
    pub fn uuid_ciphertext(&self) -> UuidCiphertext {
        UuidCiphertext::new(self.uid_ciphertext)
    }

    pub fn profile_key_ciphertext(&self) -> ProfileKeyCiphertext {
        ProfileKeyCiphertext::new(self.profile_key_ciphertext)
    }

    pub fn expiration_time(&self) -> Timestamp {
        self.expiration_time
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkgroup::test_util::{test_array_16, test_array_32, unhex};
    use crate::zkgroup::GroupMasterKey;

    /// libsignal's `test_integration_expiring_profile` presentation.
    const PRESENTATION_VECTOR: &str =
        "03fc58a4f2c9bd736238abfc28890c8b2363d084bee430692f05ee559bd37dea\
        3378949e72b271fe0d815b6d908035106cd670b45892df40780c62c37fae106c\
        41be38371fe042a4d4f697db112972d79204b3d48d1253d3231c22926e107f66\
        1d40897cb7fdb4777c1680a57008655db71efaac1f69cd9ddf8cda33b226662d\
        7ba443416281508fcdbb026d63f83168470a83e12803a6d2ee2c907343f2f6b0\
        63fe6bf0f17a032fabe61e77e904dfe7d3042125728c1984c86a094a0e3991ba\
        554c1ebf604c14a8b13c384c5c01909656c114b24f9d3615d3b14bde7ce9cf12\
        6aca3e073e804b2016f7c5affa158a3a68ed9024c6880ecb441a346e7e91aedd\
        6240010000000000006b4403e6adc3322acd34eea13fcc1ae971aab14386fa9b\
        4d85ba0490dfca2f0d21de78e92719ad40a6a49d7549551a4bc6f7e4e4f0da81\
        e9d6cc054da9529e053d1360b9d83e3ab9d3c8a9b7d3b07e2bab0979f3912c4b\
        b41f621bf7685ee607fc147670196e009a9cd92b0fb525ca9b8e8fdf4c332732\
        c02ccbcf57b5c19f001df37a5104d367f0f3f5cc0d9a2bd299e1f37872d7580b\
        05596eadd5dec3e80366ab47357205c407bbcac49540a1fd69f36d308d0fdb72\
        d0273f0c7a0d92220fe25daba5885a162bf238495463971c61b380084b7f79ad\
        817d6f343e254722019da9ad32e72f2d864074023096cb8dd615b6fbbb47c6be\
        f0926290a68403340e0a4dfb961e5b9002fc104e480823f12178cb91fafd51eb\
        5dc9eb9fec4e6f7c0a130f31eb84cc70be9e5fd0bfb7d279590bdb49e7a4fe3b\
        156a922fc73f78a50e765de9df4cfa5487f360e29e99343e91811baec331c468\
        0985e608ca5d408e21725c6aa1b61d5a8b48d75f4aaa9a3cbe88d3e0f1a54319\
        081f77c72c8f52547448c03ab4afbf6b8fb0e126c037a0ad4094600dd0e0634d\
        76f88c21087f3cfb485a89bc1e3abc4c95041d1d170eccf02933ec5393d4be1d\
        c573f83c33d3b9a7468069160000000000";

    fn day(days: u64) -> Timestamp {
        Timestamp::from_epoch_seconds(days * SECONDS_PER_DAY)
    }

    fn group() -> GroupSecretParams {
        GroupSecretParams::derive_from_master_key(GroupMasterKey::new(test_array_32(100)))
    }

    struct Flow {
        server: ServerSecretParams,
        params: ServerPublicParams,
        aci: Aci,
        profile_key: ProfileKey,
        context: ProfileKeyCredentialRequestContext,
    }

    fn flow(server_seed: [u8; 32]) -> Flow {
        let server = ServerSecretParams::generate(server_seed);
        let params = server.public_params();
        let aci = Aci::from_uuid_bytes(test_array_16(0));
        let profile_key = ProfileKey::create(test_array_32(100));
        let context = params.create_profile_key_credential_request_context(
            test_array_32(1),
            aci,
            &profile_key,
        );
        Flow {
            server,
            params,
            aci,
            profile_key,
            context,
        }
    }

    impl Flow {
        fn issue(&self, expiration: Timestamp) -> ExpiringProfileKeyCredentialResponse {
            self.server
                .issue_expiring_profile_key_credential(
                    test_array_32(2),
                    &self.context.request(),
                    self.aci,
                    &self.profile_key.commitment(self.aci),
                    expiration,
                )
                .unwrap()
        }
    }

    #[test]
    fn presentation_matches_libsignal_vector() {
        let flow = flow(test_array_32(0));
        let context_bytes = flow.context.serialize();
        assert_eq!(
            context_bytes.len(),
            PROFILE_KEY_CREDENTIAL_REQUEST_CONTEXT_LEN
        );
        let context = ProfileKeyCredentialRequestContext::deserialize(&context_bytes).unwrap();
        assert_eq!(context.aci(), flow.aci);
        assert_eq!(context.profile_key(), flow.profile_key);
        let request_bytes = context.request().serialize();
        assert_eq!(request_bytes.len(), PROFILE_KEY_CREDENTIAL_REQUEST_LEN);
        let request = ProfileKeyCredentialRequest::deserialize(&request_bytes).unwrap();

        let expiration = day(17);
        let response = flow
            .server
            .issue_expiring_profile_key_credential(
                test_array_32(2),
                &request,
                flow.aci,
                &flow.profile_key.commitment(flow.aci),
                expiration,
            )
            .unwrap();
        let response_bytes = response.serialize();
        assert_eq!(
            response_bytes.len(),
            EXPIRING_PROFILE_KEY_CREDENTIAL_RESPONSE_LEN
        );
        let response = ExpiringProfileKeyCredentialResponse::deserialize(&response_bytes).unwrap();

        let credential = flow
            .params
            .receive_expiring_profile_key_credential(&context, &response, day(15))
            .unwrap();
        let credential_bytes = credential.serialize();
        assert_eq!(credential_bytes.len(), EXPIRING_PROFILE_KEY_CREDENTIAL_LEN);
        let credential = ExpiringProfileKeyCredential::deserialize(&credential_bytes).unwrap();
        assert_eq!(credential.aci(), flow.aci);
        assert_eq!(credential.expiration_time(), expiration);

        let presentation = flow
            .params
            .create_expiring_profile_key_credential_presentation(
                test_array_32(3),
                &group(),
                &credential,
            );
        assert_eq!(presentation.serialize(), unhex(PRESENTATION_VECTOR));
        let presentation =
            ExpiringProfileKeyCredentialPresentation::deserialize(&presentation.serialize())
                .unwrap();
        assert_eq!(presentation.expiration_time(), expiration);
        assert_eq!(
            presentation.uuid_ciphertext(),
            group().encrypt_service_id(flow.aci.into())
        );
        assert_eq!(
            group().decrypt_profile_key(presentation.profile_key_ciphertext(), flow.aci),
            Ok(flow.profile_key.clone())
        );

        let verify = |time: Timestamp| {
            flow.server
                .verify_expiring_profile_key_credential_presentation(
                    &group().public_params(),
                    &presentation,
                    time,
                )
        };
        assert_eq!(verify(expiration.checked_sub_seconds(5).unwrap()), Ok(()));
        assert_eq!(verify(expiration), Err(Error::Verification));
        assert_eq!(
            verify(expiration.checked_add_seconds(5).unwrap()),
            Err(Error::Verification)
        );
    }

    #[test]
    fn requests_for_another_profile_key_are_refused() {
        let flow = flow([1; 32]);
        let other = ProfileKey::create([9; 32]).commitment(flow.aci);
        assert_eq!(
            flow.server.issue_expiring_profile_key_credential(
                [2; 32],
                &flow.context.request(),
                flow.aci,
                &other,
                day(17),
            ),
            Err(Error::Verification)
        );
    }

    #[test]
    fn receive_accepts_only_whole_days_one_to_seven_days_ahead() {
        let flow = flow([1; 32]);
        let receive = |expiration: Timestamp, now: Timestamp| {
            flow.params
                .receive_expiring_profile_key_credential(
                    &flow.context,
                    &flow.issue(expiration),
                    now,
                )
                .map(|credential| credential.expiration_time())
        };
        assert_eq!(receive(day(17), day(10)), Ok(day(17)));
        assert_eq!(
            receive(day(17), day(16).checked_add_seconds(1).unwrap()),
            Err(Error::Verification)
        );
        assert_eq!(receive(day(17), day(16)), Ok(day(17)));
        assert_eq!(receive(day(18), day(10)), Err(Error::Verification));
        assert_eq!(receive(day(17), day(17)), Err(Error::Verification));
        let unaligned = day(17).checked_add_seconds(1).unwrap();
        assert_eq!(receive(unaligned, day(15)), Err(Error::Verification));
    }

    #[test]
    fn receive_rejects_responses_from_another_server_or_for_another_context() {
        let flow = flow([1; 32]);
        let response = flow.issue(day(17));
        assert!(ServerPublicParams::production()
            .receive_expiring_profile_key_credential(&flow.context, &response, day(15))
            .is_err());
        let other_context = flow.params.create_profile_key_credential_request_context(
            [5; 32],
            flow.aci,
            &flow.profile_key,
        );
        assert!(flow
            .params
            .receive_expiring_profile_key_credential(&other_context, &response, day(15))
            .is_err());
    }

    #[test]
    fn presentations_do_not_verify_for_another_group_or_server() {
        let flow = flow([1; 32]);
        let credential = flow
            .params
            .receive_expiring_profile_key_credential(&flow.context, &flow.issue(day(17)), day(15))
            .unwrap();
        let presentation = flow
            .params
            .create_expiring_profile_key_credential_presentation([3; 32], &group(), &credential);
        let other_group = GroupSecretParams::generate([4; 32]).public_params();
        assert_eq!(
            flow.server
                .verify_expiring_profile_key_credential_presentation(
                    &other_group,
                    &presentation,
                    day(15)
                ),
            Err(Error::Verification)
        );
        assert_eq!(
            ServerSecretParams::generate([2; 32])
                .verify_expiring_profile_key_credential_presentation(
                    &group().public_params(),
                    &presentation,
                    day(15)
                ),
            Err(Error::Verification)
        );
        let mut retired = presentation.serialize();
        retired[0] = 2;
        assert!(ExpiringProfileKeyCredentialPresentation::deserialize(&retired).is_err());
    }
}
