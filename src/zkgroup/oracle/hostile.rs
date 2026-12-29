//! Hostile zkgroup values that still parse: forged points, altered timestamps, swapped and
//! borrowed ciphertexts, empty sets. This crate must refuse each one; libsignal's verdict is
//! asserted beside it, so a departure from libsignal is visible here.

use std::ops::Range;
use std::panic::{catch_unwind, AssertUnwindSafe};

use rand::{rng, RngExt};

use super::random_groups;
use crate::zkgroup::profile_key_encryption::ProfileKeyStruct;
use crate::zkgroup::timestamp::SECONDS_PER_DAY;
use crate::zkgroup::uid_encryption::UidStruct;
use crate::zkgroup::wire::serialize;
use crate::zkgroup::zkcredential::attributes::HiddenAttribute;
use crate::zkgroup::{
    AuthCredentialPresentation, EndorsementRootKeyPair, ExpiringProfileKeyCredentialPresentation,
    GroupSecretParams, GroupSendDerivedKeyPair, GroupSendEndorsement,
    GroupSendEndorsementsResponse, GroupSendFullToken, ProfileKey, ProfileKeyCiphertext,
    ProfileKeyVersion, ServerPublicParams, ServerSecretParams, Timestamp, UuidCiphertext,
};
use crate::{Aci, Pni, ServiceId};
use ::zkgroup::auth::AnyAuthCredentialPresentation;
use ::zkgroup::groups as their_groups;
use ::zkgroup::profiles::AnyProfileKeyCredentialPresentation;

const DAY: i64 = SECONDS_PER_DAY as i64;
const POINT_LEN: usize = 32;
const CIPHERTEXT_LEN: usize = 2 * POINT_LEN;
const TIME_LEN: usize = 8;

fn their_time(time: Timestamp) -> ::zkgroup::Timestamp {
    ::zkgroup::Timestamp::from_epoch_seconds(time.epoch_seconds())
}

fn shifted(time: Timestamp, seconds: i64) -> Timestamp {
    Timestamp::from_epoch_seconds(time.epoch_seconds().checked_add_signed(seconds).unwrap())
}

fn random_day() -> Timestamp {
    Timestamp::from_epoch_seconds(rng().random_range(10_000..30_000) * SECONDS_PER_DAY)
}

fn their_service_id(id: ServiceId) -> libsignal_core::ServiceId {
    match id {
        ServiceId::Aci(aci) => libsignal_core::Aci::from_uuid_bytes(aci.uuid_bytes()).into(),
        ServiceId::Pni(pni) => libsignal_core::Pni::from_uuid_bytes(pni.uuid_bytes()).into(),
    }
}

/// Both presentation formats end with two ciphertexts, then a timestamp.
#[derive(Clone, Copy, Debug)]
enum Part {
    FirstCiphertext,
    SecondCiphertext,
    Time,
}

fn range(bytes: &[u8], part: Part) -> Range<usize> {
    let time = bytes.len() - TIME_LEN;
    match part {
        Part::Time => time..bytes.len(),
        Part::SecondCiphertext => time - CIPHERTEXT_LEN..time,
        Part::FirstCiphertext => time - 2 * CIPHERTEXT_LEN..time - CIPHERTEXT_LEN,
    }
}

/// The identity point compresses to 32 zero bytes, a valid encoding.
fn with_identity_e1(bytes: &[u8], part: Part) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let start = range(bytes, part).start;
    out[start..start + POINT_LEN].fill(0);
    out
}

fn borrowed(bytes: &[u8], from: &[u8], part: Part) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[range(bytes, part)].copy_from_slice(&from[range(from, part)]);
    out
}

fn swapped(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[range(bytes, Part::FirstCiphertext)]
        .copy_from_slice(&bytes[range(bytes, Part::SecondCiphertext)]);
    out[range(bytes, Part::SecondCiphertext)]
        .copy_from_slice(&bytes[range(bytes, Part::FirstCiphertext)]);
    out
}

fn with_time_shifted(bytes: &[u8], seconds: i64) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let at = range(bytes, Part::Time);
    let time = u64::from_le_bytes(bytes[at.clone()].try_into().unwrap());
    out[at].copy_from_slice(&time.checked_add_signed(seconds).unwrap().to_le_bytes());
    out
}

fn random_aci() -> Aci {
    Aci::from_uuid_bytes(rng().random())
}

/// One server, one group and the presentations a hostile client could splice together.
struct World {
    ours: ServerSecretParams,
    theirs: ::zkgroup::ServerSecretParams,
    public: ServerPublicParams,
    group: GroupSecretParams,
    their_group: their_groups::GroupSecretParams,
    other_group: GroupSecretParams,
}

impl World {
    fn new() -> Self {
        let seed: [u8; 32] = rng().random();
        let ours = ServerSecretParams::generate(seed);
        let public = ours.public_params();
        let (group, their_group) = random_groups();
        Self {
            ours,
            theirs: ::zkgroup::ServerSecretParams::generate(seed),
            public,
            group,
            their_group,
            other_group: random_groups().0,
        }
    }
}

struct Auth {
    world: World,
    redemption: Timestamp,
    presentation: Vec<u8>,
    /// Another account's, in the same group on the same day.
    stranger: Vec<u8>,
    /// The same account's, in another group.
    elsewhere: Vec<u8>,
}

impl Auth {
    fn new() -> Self {
        let world = World::new();
        let redemption = random_day();
        let (aci, pni) = (random_aci(), Pni::from_uuid_bytes(rng().random()));
        let present = |aci: Aci, pni: Pni, group: &GroupSecretParams| {
            world
                .ours
                .issue_auth_credential_with_pni(rng().random(), aci, pni, redemption)
                .receive(&world.public, aci, pni, redemption)
                .unwrap()
                .present(&world.public, group, rng().random())
                .serialize()
        };
        let presentation = present(aci, pni, &world.group);
        let stranger = present(
            random_aci(),
            Pni::from_uuid_bytes(rng().random()),
            &world.group,
        );
        let elsewhere = present(aci, pni, &world.other_group);
        Self {
            world,
            redemption,
            presentation,
            stranger,
            elsewhere,
        }
    }

    /// Whether this crate and libsignal accept `bytes` at `now`; both must parse it.
    fn verdicts(&self, bytes: &[u8], now: Timestamp) -> (bool, bool) {
        let w = &self.world;
        let ours = AuthCredentialPresentation::deserialize(bytes).unwrap();
        let theirs = AnyAuthCredentialPresentation::new(bytes).unwrap();
        (
            w.ours
                .verify_auth_credential_presentation(&w.group.public_params(), &ours, now)
                .is_ok(),
            w.theirs
                .verify_auth_credential_presentation(
                    w.their_group.get_public_params(),
                    &theirs,
                    their_time(now),
                )
                .is_ok(),
        )
    }
}

#[test]
fn auth_presentations_with_forged_or_spliced_ciphertexts_are_refused_like_zkgroup() {
    let auth = Auth::new();
    let now = auth.redemption;
    let genuine = &auth.presentation;
    assert_eq!(auth.verdicts(genuine, now), (true, true));
    for (case, bytes) in [
        (
            "identity E1 in the ACI ciphertext",
            with_identity_e1(genuine, Part::FirstCiphertext),
        ),
        (
            "identity E1 in the PNI ciphertext",
            with_identity_e1(genuine, Part::SecondCiphertext),
        ),
        ("ACI and PNI ciphertexts swapped", swapped(genuine)),
        (
            "ACI ciphertext of another account",
            borrowed(genuine, &auth.stranger, Part::FirstCiphertext),
        ),
        (
            "PNI ciphertext of another account",
            borrowed(genuine, &auth.stranger, Part::SecondCiphertext),
        ),
        (
            "ACI ciphertext from another group",
            borrowed(genuine, &auth.elsewhere, Part::FirstCiphertext),
        ),
    ] {
        assert_eq!(auth.verdicts(&bytes, now), (false, false), "{case}");
    }
}

#[test]
fn auth_redemption_times_outside_the_window_or_altered_are_refused_like_zkgroup() {
    let auth = Auth::new();
    let genuine = &auth.presentation;
    for (offset, accepted) in [
        (-DAY - 1, false),
        (-DAY, true),
        (2 * DAY, true),
        (2 * DAY + 1, false),
    ] {
        assert_eq!(
            auth.verdicts(genuine, shifted(auth.redemption, offset)),
            (accepted, accepted),
            "verified {offset} s from the redemption day"
        );
    }
    // The genuine redemption day lies inside the window of each altered time, so only the
    // proof can refuse them.
    for shift in [-DAY, -1, 1, DAY] {
        let bytes = with_time_shifted(genuine, shift);
        assert_eq!(
            auth.verdicts(&bytes, auth.redemption),
            (false, false),
            "redemption time moved by {shift} s"
        );
    }
}

struct Profile {
    world: World,
    expiration: Timestamp,
    presentation: Vec<u8>,
    /// Another account's, with another profile key, in the same group.
    stranger: Vec<u8>,
    /// The same account's, in another group.
    elsewhere: Vec<u8>,
}

impl Profile {
    fn new() -> Self {
        let world = World::new();
        let expiration = random_day();
        let received = shifted(expiration, -3 * DAY);
        let present = |aci: Aci, profile_key: &ProfileKey, group: &GroupSecretParams| {
            let context = world.public.create_profile_key_credential_request_context(
                rng().random(),
                aci,
                profile_key,
            );
            let response = world
                .ours
                .issue_expiring_profile_key_credential(
                    rng().random(),
                    &context.request(),
                    aci,
                    &profile_key.commitment(aci),
                    expiration,
                )
                .unwrap();
            let credential = world
                .public
                .receive_expiring_profile_key_credential(&context, &response, received)
                .unwrap();
            world
                .public
                .create_expiring_profile_key_credential_presentation(
                    rng().random(),
                    group,
                    &credential,
                )
                .serialize()
        };
        let (aci, profile_key) = (random_aci(), ProfileKey::create(rng().random()));
        let presentation = present(aci, &profile_key, &world.group);
        let stranger = present(
            random_aci(),
            &ProfileKey::create(rng().random()),
            &world.group,
        );
        let elsewhere = present(aci, &profile_key, &world.other_group);
        Self {
            world,
            expiration,
            presentation,
            stranger,
            elsewhere,
        }
    }

    fn verdicts(&self, bytes: &[u8], now: Timestamp) -> (bool, bool) {
        let w = &self.world;
        let ours = ExpiringProfileKeyCredentialPresentation::deserialize(bytes).unwrap();
        let theirs = AnyProfileKeyCredentialPresentation::new(bytes).unwrap();
        (
            w.ours
                .verify_expiring_profile_key_credential_presentation(
                    &w.group.public_params(),
                    &ours,
                    now,
                )
                .is_ok(),
            w.theirs
                .verify_profile_key_credential_presentation(
                    w.their_group.get_public_params(),
                    &theirs,
                    their_time(now),
                )
                .is_ok(),
        )
    }
}

#[test]
fn profile_key_presentations_with_forged_or_spliced_ciphertexts_are_refused_like_zkgroup() {
    let profile = Profile::new();
    let now = shifted(profile.expiration, -2 * DAY);
    let genuine = &profile.presentation;
    assert_eq!(profile.verdicts(genuine, now), (true, true));
    for (case, bytes) in [
        (
            "identity E1 in the ACI ciphertext",
            with_identity_e1(genuine, Part::FirstCiphertext),
        ),
        (
            "identity E1 in the profile key ciphertext",
            with_identity_e1(genuine, Part::SecondCiphertext),
        ),
        ("ACI and profile key ciphertexts swapped", swapped(genuine)),
        (
            "ACI ciphertext of another account",
            borrowed(genuine, &profile.stranger, Part::FirstCiphertext),
        ),
        (
            "profile key ciphertext of another account",
            borrowed(genuine, &profile.stranger, Part::SecondCiphertext),
        ),
        (
            "ACI ciphertext from another group",
            borrowed(genuine, &profile.elsewhere, Part::FirstCiphertext),
        ),
        (
            "profile key ciphertext from another group",
            borrowed(genuine, &profile.elsewhere, Part::SecondCiphertext),
        ),
    ] {
        assert_eq!(profile.verdicts(&bytes, now), (false, false), "{case}");
    }
}

#[test]
fn profile_key_expirations_reached_or_altered_are_refused_like_zkgroup() {
    let profile = Profile::new();
    let genuine = &profile.presentation;
    for (offset, accepted) in [(-1, true), (0, false), (1, false), (DAY, false)] {
        assert_eq!(
            profile.verdicts(genuine, shifted(profile.expiration, offset)),
            (accepted, accepted),
            "verified {offset} s from the expiration"
        );
    }
    let now = shifted(profile.expiration, -2 * DAY);
    for shift in [-DAY, -1, 1, DAY] {
        let bytes = with_time_shifted(genuine, shift);
        assert_eq!(
            profile.verdicts(&bytes, now),
            (false, false),
            "expiration moved by {shift} s"
        );
    }
}

/// `E1 = 0` makes `E2` the plaintext's second point, which anyone can compute: without the
/// recomputed first point, these ciphertexts would decrypt to an ID or key of the forger's choice.
#[test]
fn ciphertexts_forged_with_an_identity_e1_do_not_decrypt_like_zkgroup() {
    for _ in 0..8 {
        let (group, their_group) = random_groups();
        let forge = |genuine: Vec<u8>, m2| {
            let mut bytes = genuine;
            let e1 = bytes.len() - CIPHERTEXT_LEN;
            bytes[e1..e1 + POINT_LEN].fill(0);
            bytes[e1 + POINT_LEN..].copy_from_slice(&serialize(&m2));
            bytes
        };

        let aci = random_aci();
        let their_aci = libsignal_core::Aci::from_uuid_bytes(aci.uuid_bytes());
        let [_, m2] = UidStruct::from_service_id(aci.into()).to_points();
        let bytes = forge(group.encrypt_service_id(aci.into()).serialize(), m2);
        assert!(group
            .decrypt_service_id(UuidCiphertext::deserialize(&bytes).unwrap())
            .is_err());
        assert!(their_group
            .decrypt_service_id(::zkgroup::deserialize(&bytes).unwrap())
            .is_err());

        let key = ProfileKey::create(rng().random());
        let [_, m4] = ProfileKeyStruct::new(key.bytes, aci.uuid_bytes()).to_points();
        let bytes = forge(group.encrypt_profile_key(&key, aci).serialize(), m4);
        assert!(group
            .decrypt_profile_key(ProfileKeyCiphertext::deserialize(&bytes).unwrap(), aci)
            .is_err());
        assert!(their_group
            .decrypt_profile_key(::zkgroup::deserialize(&bytes).unwrap(), their_aci)
            .is_err());
    }
}

struct Endorsements {
    group: GroupSecretParams,
    their_group: their_groups::GroupSecretParams,
    root: EndorsementRootKeyPair,
    their_server: ::zkgroup::ServerSecretParams,
    their_public: ::zkgroup::ServerPublicParams,
    members: Vec<ServiceId>,
    now: Timestamp,
    expiration: Timestamp,
    response: GroupSendEndorsementsResponse,
}

impl Endorsements {
    fn new() -> Self {
        let their_server = ::zkgroup::ServerSecretParams::generate(rng().random());
        let root = EndorsementRootKeyPair::deserialize(&::zkgroup::serialize(
            &their_server.get_endorsement_root_key_pair(),
        ))
        .unwrap();
        let (group, their_group) = random_groups();
        let members: Vec<ServiceId> = vec![
            random_aci().into(),
            Pni::from_uuid_bytes(rng().random()).into(),
            random_aci().into(),
        ];
        let ciphertexts: Vec<_> = members
            .iter()
            .map(|m| group.encrypt_service_id(*m))
            .collect();
        let now = Timestamp::from_epoch_seconds(rng().random_range(1_600_000_000..2_000_000_000));
        let expiration = GroupSendEndorsementsResponse::default_expiration(now);
        let key = GroupSendDerivedKeyPair::for_expiration(expiration, &root);
        let response =
            GroupSendEndorsementsResponse::issue(&ciphertexts, &key, rng().random()).unwrap();
        Self {
            group,
            their_group,
            root,
            their_public: their_server.get_public_params(),
            their_server,
            members,
            now,
            expiration,
            response,
        }
    }

    fn their_members(&self) -> Vec<libsignal_core::ServiceId> {
        self.members.iter().copied().map(their_service_id).collect()
    }

    fn receive_verdicts(&self, bytes: &[u8]) -> (bool, bool) {
        let ours = GroupSendEndorsementsResponse::deserialize(bytes)
            .unwrap()
            .receive_with_service_ids(&self.members, self.now, &self.group, self.root.public_key())
            .is_ok();
        let theirs = ::zkgroup::deserialize::<their_groups::GroupSendEndorsementsResponse>(bytes)
            .unwrap()
            .receive_with_service_ids(
                self.their_members(),
                their_time(self.now),
                &self.their_group,
                &self.their_public,
            )
            .is_ok();
        (ours, theirs)
    }

    /// Verdicts on a full token, verified with the key of the expiration it claims.
    fn token_verdicts(&self, bytes: &[u8], now: Timestamp) -> (bool, bool) {
        let ours = GroupSendFullToken::deserialize(bytes).unwrap();
        let key = GroupSendDerivedKeyPair::for_expiration(ours.expiration(), &self.root);
        let theirs = ::zkgroup::deserialize::<their_groups::GroupSendFullToken>(bytes).unwrap();
        let their_key = their_groups::GroupSendDerivedKeyPair::for_expiration(
            theirs.expiration(),
            &self.their_server,
        );
        (
            ours.verify(&self.members, now, &key).is_ok(),
            theirs
                .verify(self.their_members(), their_time(now), &their_key)
                .is_ok(),
        )
    }

    fn token_for_everyone(&self) -> Vec<u8> {
        let endorsements = self
            .response
            .receive(&self.members, self.now, &self.group, self.root.public_key())
            .unwrap();
        endorsements
            .full_token_for(&self.members, &self.group)
            .unwrap()
            .serialize()
    }
}

/// Layout: a reserved byte, the endorsements (a `u64` count, then compressed points), the proof
/// and the expiration.
const FIRST_ENDORSEMENT_AT: usize = 1 + 8;

#[test]
fn identity_endorsements_are_refused_like_zkgroup() {
    let e = Endorsements::new();
    let genuine = e.response.serialize();
    assert_eq!(e.receive_verdicts(&genuine), (true, true));
    let mut forged = genuine.clone();
    forged[FIRST_ENDORSEMENT_AT..FIRST_ENDORSEMENT_AT + POINT_LEN].fill(0);
    assert_eq!(e.receive_verdicts(&forged), (false, false));

    let identity = [0u8; 1 + POINT_LEN];
    let ours = GroupSendEndorsement::deserialize(&identity)
        .unwrap()
        .to_full_token(&e.group, e.expiration)
        .serialize();
    let theirs = ::zkgroup::deserialize::<their_groups::GroupSendEndorsement>(&identity)
        .unwrap()
        .to_token(e.their_group)
        .into_full_token(their_time(e.expiration));
    assert_eq!(ours, ::zkgroup::serialize(&theirs));
    assert_eq!(e.token_verdicts(&ours, e.now), (false, false));
}

#[test]
fn group_send_token_expirations_reached_or_altered_are_refused_like_zkgroup() {
    let e = Endorsements::new();
    let genuine = e.token_for_everyone();
    for (offset, accepted) in [(-1, true), (0, true), (1, false), (DAY, false)] {
        assert_eq!(
            e.token_verdicts(&genuine, shifted(e.expiration, offset)),
            (accepted, accepted),
            "verified {offset} s from the expiration"
        );
    }
    let before_every_shift = shifted(e.expiration, -DAY - 1);
    for shift in [-DAY, -1, 1, DAY] {
        let bytes = with_time_shifted(&genuine, shift);
        assert_eq!(
            e.token_verdicts(&bytes, before_every_shift),
            (false, false),
            "expiration moved by {shift} s"
        );
    }
}

/// libsignal indexes the first point of a batch without checking that there is one.
#[test]
fn empty_endorsement_sets_are_refused_where_zkgroup_panics() {
    let e = Endorsements::new();
    let key = GroupSendDerivedKeyPair::for_expiration(e.expiration, &e.root);
    assert!(GroupSendEndorsementsResponse::issue(&[], &key, rng().random()).is_err());
    let their_key = their_groups::GroupSendDerivedKeyPair::for_expiration(
        their_time(e.expiration),
        &e.their_server,
    );
    assert!(catch_unwind(AssertUnwindSafe(|| {
        their_groups::GroupSendEndorsementsResponse::issue([], &their_key, rng().random())
    }))
    .is_err());

    let genuine = e.response.serialize();
    let proof_at = FIRST_ENDORSEMENT_AT + e.members.len() * POINT_LEN;
    let mut empty = genuine[..1].to_vec();
    empty.extend(0u64.to_le_bytes());
    empty.extend(&genuine[proof_at..]);
    let response = GroupSendEndorsementsResponse::deserialize(&empty).unwrap();
    assert!(response
        .receive_with_service_ids(&[], e.now, &e.group, e.root.public_key())
        .is_err());
    assert!(response
        .receive_with_ciphertexts(&[], e.now, e.root.public_key())
        .is_err());
    let theirs =
        ::zkgroup::deserialize::<their_groups::GroupSendEndorsementsResponse>(&empty).unwrap();
    assert!(catch_unwind(AssertUnwindSafe(|| {
        theirs.receive_with_service_ids(
            Vec::<libsignal_core::ServiceId>::new(),
            their_time(e.now),
            &e.their_group,
            &e.their_public,
        )
    }))
    .is_err());
}

#[test]
fn profile_key_versions_parse_exactly_the_hex_zkgroup_parses() {
    let version = ProfileKey::create(rng().random())
        .version(random_aci())
        .hex();
    let mixed: String = version
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 3 == 0 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect();
    let mut cases = vec![
        version.clone(),
        version.to_ascii_uppercase(),
        mixed,
        "+f".repeat(32),
        "-0".repeat(32),
        " f".repeat(32),
        "f ".repeat(32),
        format!("+{}", &version[1..]),
        format!("{}g", &version[..63]),
        format!("0x{}", &version[2..]),
        format!("{}é", &version[..62]),
        version[..63].to_string(),
        format!("{version}0"),
        String::new(),
    ];
    for _ in 0..64 {
        let mut bytes = version.clone().into_bytes();
        let at = rng().random_range(0..bytes.len());
        bytes[at] = rng().random_range(0x20..0x7f);
        cases.push(String::from_utf8(bytes).unwrap());
    }
    for case in cases {
        let ours = ProfileKeyVersion::from_hex(&case).ok().map(|v| v.bytes);
        let theirs = ::zkgroup::profiles::ProfileKeyVersion::from_hex_bytes(case.as_bytes())
            .ok()
            .map(|v| v.bytes);
        assert_eq!(ours, theirs, "{case:?}");
    }
}
