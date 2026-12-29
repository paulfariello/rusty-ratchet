//! Forged, replayed and corrupted inputs: each must be rejected, or tolerated,
//! without touching persisted state and within bounded work.

use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::montgomery::MontgomeryPoint;
use prost::Message;

use super::super::message::{PreKeyMessage, RatchetMessage};
use super::super::proto;
use super::super::ratchet::work;
use super::super::state::{MAX_FORWARD_JUMPS, MAX_MESSAGE_KEYS};
use super::*;

fn key_of(address: &Address) -> String {
    native_addr(address).to_string()
}

fn mallory_bundle() -> Bundle {
    Native::generate("mallory@example.org", 333).bundle()
}

fn foreign_public_key() -> native::PublicKey {
    native::PublicKey::deserialize(&mallory_bundle().signed_pre_key).unwrap()
}

fn ratchet_key_of(msg: &Msg) -> native::PublicKey {
    *RatchetMessage::try_from(msg.bytes.as_slice())
        .unwrap()
        .sender_ratchet_key()
}

/// A message no session can authenticate: the MAC key is unknown to the sender too.
pub(super) fn forged(ratchet_key: native::PublicKey, counter: u32) -> Msg {
    let identity = native::IdentityKey::decode(&mallory_bundle().identity).unwrap();
    let message = RatchetMessage::new(
        3,
        &[0x42; 32],
        ratchet_key,
        counter,
        0,
        &[0u8; 16],
        &identity,
        &identity,
        &[],
        None,
    );
    Msg {
        prekey: false,
        bytes: message.serialized().to_vec(),
    }
}

fn with_bad_inner_mac(msg: &Msg) -> Msg {
    let genuine = PreKeyMessage::try_from(msg.bytes.as_slice()).unwrap();
    let mut inner = genuine.message().serialized().to_vec();
    *inner.last_mut().unwrap() ^= 0x01;
    let tampered = PreKeyMessage::new(
        genuine.message_version(),
        genuine.registration_id(),
        genuine.pre_key_id(),
        genuine.signed_pre_key_id(),
        genuine.kyber().cloned(),
        *genuine.base_key(),
        *genuine.identity_key(),
        RatchetMessage::try_from(inner.as_slice()).unwrap(),
    );
    Msg {
        prekey: true,
        bytes: tampered.serialized().to_vec(),
    }
}

/// The same X25519 public key under other encodings: plus each non-trivial 8-torsion point, and
/// with bit 255 set. Clamped scalars annihilate the torsion and X25519 ignores bit 255, so every
/// DH output, and hence the MAC, is unchanged.
pub(super) fn re_encodings(key: &native::PublicKey) -> Vec<Vec<u8>> {
    let u = *key.djb_bytes();
    let point = MontgomeryPoint(u).to_edwards(0).unwrap();
    let mut high_bit = u;
    high_bit[31] |= 0x80;
    EIGHT_TORSION[1..]
        .iter()
        .map(|torsion| (point + torsion).to_montgomery().to_bytes())
        .chain([high_bit])
        .map(|raw| [&[0x05][..], &raw].concat())
        .collect()
}

pub(super) fn with_base_key(msg: &Msg, base_key: Vec<u8>) -> Msg {
    let mut structure = proto::PreKeyMessageStructure::decode(&msg.bytes[1..]).unwrap();
    structure.base_key = Some(base_key);
    let mut bytes = vec![msg.bytes[0]];
    structure.encode(&mut bytes).unwrap();
    Msg {
        prekey: true,
        bytes,
    }
}

fn base_key_of(msg: &Msg) -> native::PublicKey {
    *PreKeyMessage::try_from(msg.bytes.as_slice())
        .unwrap()
        .base_key()
}

/// Without a one-time pre key nothing is consumed, so only the base key tells a replay apart.
fn connected_without_one_time_pre_key<B: Party>() -> (Native, B) {
    let mut alice = Native::generate("alice@example.org", 111);
    let bob = B::generate("bob@example.org", 222);
    let b = bob.bundle();
    let bundle = native::PreKeyBundle {
        pre_key: None,
        signed_pre_key_id: b.signed_pre_key_id.into(),
        signed_pre_key_public: native::PublicKey::deserialize(&b.signed_pre_key).unwrap(),
        signed_pre_key_signature: b.signature.clone(),
        identity_key: native::IdentityKey::decode(&b.identity).unwrap(),
    };
    native::process_prekey_bundle(
        &native_addr(&bob.address()),
        &mut alice.store,
        &bundle,
        &mut rng(),
    )
    .unwrap();
    (alice, bob)
}

/// Alice ends with a current session plus the archived one Bob replaced; returns
/// Bob's message delivered on the old session and one still in flight on it.
fn alice_with_archived_session() -> (Native, Native, Msg, Msg) {
    let (mut alice, mut bob) = connected::<Native, Native>();
    assert_eq!(send(&mut alice, &mut bob, b"first"), b"first");
    let delivered = bob.encrypt(&alice.address(), b"reply");
    assert_eq!(alice.decrypt(&bob.address(), &delivered).unwrap(), b"reply");
    let in_flight = bob.encrypt(&alice.address(), b"late on old session");

    bob.start_session(&alice.address(), &alice.bundle())
        .expect("bob restarts the session");
    let restart = bob.encrypt(&alice.address(), b"restart");
    assert!(restart.prekey);
    assert_eq!(alice.decrypt(&bob.address(), &restart).unwrap(), b"restart");
    (alice, bob, delivered, in_flight)
}

fn assert_rejected_untouched(receiver: &mut Native, from: &Address, attack: &Msg) {
    let before = receiver.store.sessions.clone();
    assert!(receiver.decrypt(from, attack).is_err());
    assert_eq!(receiver.store.sessions, before);
}

#[test]
fn rejected_forward_jump_on_a_new_ratchet_key_derives_no_skipped_keys() {
    let (alice, mut bob) = established::<Native, Native>();

    let attack = forged(foreign_public_key(), MAX_FORWARD_JUMPS);
    work::take();
    assert_rejected_untouched(&mut bob, &alice.address(), &attack);

    let (chain_steps, message_keys) = work::take();
    assert_eq!(
        message_keys, 1,
        "only the target counter's keys before the MAC"
    );
    assert!(chain_steps <= u64::from(MAX_FORWARD_JUMPS) + 1);
}

#[test]
fn rejected_forward_jump_on_a_known_chain_leaves_state_untouched() {
    let (mut alice, mut bob) = established::<Native, Native>();
    let genuine = alice.encrypt(&bob.address(), b"sets the chain");
    assert!(bob.decrypt(&alice.address(), &genuine).is_ok());

    let attack = forged(ratchet_key_of(&genuine), MAX_FORWARD_JUMPS);
    work::take();
    assert_rejected_untouched(&mut bob, &alice.address(), &attack);

    let (_, message_keys) = work::take();
    assert_eq!(message_keys, 1);
    assert_eq!(send(&mut alice, &mut bob, b"still fine"), b"still fine");
}

#[test]
fn forged_counter_leaves_state_untouched() {
    let (mut alice, mut bob) = established::<Native, Native>();
    let genuine = alice.encrypt(&bob.address(), b"one");
    let next = alice.encrypt(&bob.address(), b"two");
    assert!(bob.decrypt(&alice.address(), &genuine).is_ok());

    let attack = forged(ratchet_key_of(&genuine), 5);
    assert_rejected_untouched(&mut bob, &alice.address(), &attack);
    assert_eq!(bob.decrypt(&alice.address(), &next).unwrap(), b"two");
}

#[test]
fn forged_ratchet_key_leaves_state_untouched() {
    let (mut alice, mut bob) = established::<Native, Native>();
    let attack = forged(foreign_public_key(), 0);
    assert_rejected_untouched(&mut bob, &alice.address(), &attack);
    assert_eq!(send(&mut alice, &mut bob, b"still fine"), b"still fine");
}

#[test]
fn accepted_forward_jump_materializes_only_the_retained_keys() {
    let (mut alice, mut bob) = established::<Native, Native>();
    let msgs: Vec<Msg> = (0..4000u32)
        .map(|i| alice.encrypt(&bob.address(), &i.to_be_bytes()))
        .collect();
    work::take();

    assert!(bob.decrypt(&alice.address(), msgs.last().unwrap()).is_ok());

    let (_, message_keys) = work::take();
    assert_eq!(message_keys, MAX_MESSAGE_KEYS as u64 + 1);
    let oldest_kept = msgs.len() - 1 - MAX_MESSAGE_KEYS;
    assert!(bob
        .decrypt(&alice.address(), &msgs[oldest_kept - 1])
        .is_err());
    assert!(bob.decrypt(&alice.address(), &msgs[oldest_kept]).is_ok());
    assert!(bob.decrypt(&alice.address(), &msgs[msgs.len() - 2]).is_ok());
}

#[test]
fn prekey_message_with_bad_mac_leaves_no_trace() {
    let (mut alice, mut bob) = connected::<Native, Native>();
    let genuine = alice.encrypt(&bob.address(), b"hello");

    assert!(bob
        .decrypt(&alice.address(), &with_bad_inner_mac(&genuine))
        .is_err());
    assert!(
        bob.store.identities.is_empty(),
        "identity saved before auth"
    );
    assert!(bob.store.sessions.is_empty());
    assert!(bob.has_pre_key(1));

    assert_eq!(bob.decrypt(&alice.address(), &genuine).unwrap(), b"hello");
    assert!(bob.store.identities.contains_key(&key_of(&alice.address())));
}

#[test]
fn replay_after_the_session_was_archived_is_rejected() {
    let (mut alice, bob, delivered, _) = alice_with_archived_session();
    assert_rejected_untouched(&mut alice, &bob.address(), &delivered);
}

#[test]
fn late_message_reaches_an_archived_session_past_an_undecodable_one() {
    let (mut alice, bob, _, in_flight) = alice_with_archived_session();
    let key = key_of(&bob.address());
    let mut record = proto::RecordStructure::decode(alice.store.sessions[&key].as_slice()).unwrap();
    let undecodable = vec![0xFF; 8];
    let target = record.previous_sessions[0].clone();
    record.previous_sessions.insert(0, undecodable.clone());
    alice
        .store
        .sessions
        .insert(key.clone(), record.encode_to_vec());

    assert_eq!(
        alice.decrypt(&bob.address(), &in_flight).unwrap(),
        b"late on old session"
    );
    let after = proto::RecordStructure::decode(alice.store.sessions[&key].as_slice()).unwrap();
    assert_eq!(after.previous_sessions.len(), 2);
    assert_eq!(after.previous_sessions[1], undecodable);
    assert!(
        !after.previous_sessions.contains(&target),
        "promoted blob stays archived"
    );
}

/// Archived sessions beyond the cap, as older records may hold, are dropped on load: a forged
/// message is tried against the current session and three archived ones only.
#[test]
fn forged_message_tries_at_most_three_archived_sessions_of_an_oversized_record() {
    let (mut alice, bob, _, _) = alice_with_archived_session();
    let key = key_of(&bob.address());
    let mut record = proto::RecordStructure::decode(alice.store.sessions[&key].as_slice()).unwrap();
    let archived = record.previous_sessions[0].clone();
    record.previous_sessions = vec![archived; 40];
    alice.store.sessions.insert(key, record.encode_to_vec());

    let attack = forged(foreign_public_key(), 0);
    work::take();
    assert_rejected_untouched(&mut alice, &bob.address(), &attack);

    let (_, message_keys) = work::take();
    assert_eq!(message_keys, 4, "current session plus three archived ones");
}

fn with_three_archived_sessions(receiver: &mut Native, from: &Address) {
    let key = key_of(from);
    let mut record =
        proto::RecordStructure::decode(receiver.store.sessions[&key].as_slice()).unwrap();
    let archived = record.previous_sessions[0].clone();
    record.previous_sessions = vec![archived; 3];
    receiver.store.sessions.insert(key, record.encode_to_vec());
}

/// libsignal walks every archived session up to 25 000 steps before its MAC; we walk an archived
/// session only as far as it keeps skipped keys (ADR 0020).
#[test]
fn forged_message_on_a_new_ratchet_key_costs_archived_sessions_no_chain_step() {
    let (mut alice, bob, _, _) = alice_with_archived_session();
    with_three_archived_sessions(&mut alice, &bob.address());

    let attack = forged(foreign_public_key(), MAX_FORWARD_JUMPS);
    work::take();
    assert_rejected_untouched(&mut alice, &bob.address(), &attack);

    let (chain_steps, message_keys) = work::take();
    assert_eq!(message_keys, 1, "the current session only");
    assert!(chain_steps <= u64::from(MAX_FORWARD_JUMPS) + 1);
}

/// Ratchet keys travel in clear, so a forger can name a chain the archived sessions know.
#[test]
fn forged_message_on_a_chain_archived_sessions_know_walks_them_to_the_stored_key_cap_at_most() {
    let (mut alice, bob, delivered, _) = alice_with_archived_session();
    with_three_archived_sessions(&mut alice, &bob.address());
    let known = ratchet_key_of(&delivered);

    work::take();
    assert_rejected_untouched(
        &mut alice,
        &bob.address(),
        &forged(known, MAX_FORWARD_JUMPS),
    );
    let (chain_steps, message_keys) = work::take();
    assert_eq!(message_keys, 1, "the current session only");
    assert!(chain_steps <= u64::from(MAX_FORWARD_JUMPS) + 1);

    let at_cap = 1 + MAX_MESSAGE_KEYS as u32;
    assert_rejected_untouched(&mut alice, &bob.address(), &forged(known, at_cap));
    let (chain_steps, message_keys) = work::take();
    assert_eq!(message_keys, 4);
    assert!(chain_steps <= 4 * (u64::from(at_cap) + 1));
}

fn native_late_on_archived(known: usize, fresh: usize) -> (Native, Native, LateOnArchived) {
    let (mut alice, mut bob) = connected::<Native, Native>();
    let restart = restart_v3(&bob);
    let late = late_on_archived(&mut alice, &mut bob, restart, known, fresh);
    (alice, bob, late)
}

#[test]
fn late_message_reaches_a_stored_key_of_an_archived_session() {
    let (mut alice, bob, late) = native_late_on_archived(2, 0);
    assert_eq!(
        alice.decrypt(&bob.address(), &late.known[0]).unwrap(),
        late_text(0)
    );
}

/// A deliberate difference with libsignal, which accepts jumps up to 25 000 on archived sessions:
/// the message is lost, as the thousands before it already were.
#[test]
fn late_message_past_the_stored_key_cap_of_an_archived_chain_is_refused() {
    let (mut alice, bob, late) = native_late_on_archived(MAX_MESSAGE_KEYS + 4, 0);
    let beyond = MAX_MESSAGE_KEYS + 3;

    work::take();
    assert_rejected_untouched(&mut alice, &bob.address(), &late.known[beyond]);
    let (_, message_keys) = work::take();
    assert_eq!(message_keys, 1, "no key derived on the archived session");

    assert_eq!(
        alice.decrypt(&bob.address(), &late.known[0]).unwrap(),
        late_text(0)
    );
    assert_eq!(
        alice.decrypt(&bob.address(), &late.known[beyond]).unwrap(),
        late_text(beyond),
        "the promoted session is current, with its full reach"
    );
}

#[test]
fn late_message_past_the_stored_key_cap_of_a_new_chain_on_an_archived_session_is_refused() {
    let (mut alice, bob, late) = native_late_on_archived(0, MAX_MESSAGE_KEYS + 2);
    let beyond = MAX_MESSAGE_KEYS + 1;

    work::take();
    assert_rejected_untouched(&mut alice, &bob.address(), &late.fresh[beyond]);
    let (chain_steps, message_keys) = work::take();
    assert_eq!(message_keys, 1, "no key derived on the archived session");
    assert!(
        chain_steps <= beyond as u64 + 1,
        "the current session's walk only"
    );

    for i in [MAX_MESSAGE_KEYS, beyond, 0] {
        assert_eq!(
            alice.decrypt(&bob.address(), &late.fresh[i]).unwrap(),
            late_text(i)
        );
    }
}

#[test]
fn oversized_record_keeps_its_three_newest_archived_sessions() {
    let (alice, bob, _, _) = alice_with_archived_session();
    let key = key_of(&bob.address());
    let mut record = proto::RecordStructure::decode(alice.store.sessions[&key].as_slice()).unwrap();
    let archived = record.previous_sessions[0].clone();
    record.previous_sessions = (0..40u8)
        .map(|i| {
            let mut session = proto::SessionStructure::decode(archived.as_slice()).unwrap();
            session.previous_counter = i.into();
            session.encode_to_vec()
        })
        .collect();

    let loaded = native::SessionRecord::deserialize(&record.encode_to_vec()).unwrap();
    let kept = proto::RecordStructure::decode(loaded.serialize().as_slice()).unwrap();
    assert_eq!(kept.previous_sessions.len(), 3);
    assert!(kept.previous_sessions == record.previous_sessions[..3]);
}

#[test]
fn prekey_message_replaces_an_undecodable_session() {
    let (mut alice, mut bob) = connected::<Native, Native>();
    bob.store
        .sessions
        .insert(key_of(&alice.address()), vec![0xFF; 8]);
    let first = alice.encrypt(&bob.address(), b"hello");
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");
    assert_eq!(send(&mut bob, &mut alice, b"reply"), b"reply");
}

#[test]
fn changed_identity_in_a_prekey_message_is_untrusted() {
    let (alice, mut bob) = established::<Native, Native>();
    let mut impostor = Native::generate("alice@example.org", 111);
    impostor
        .start_session(&bob.address(), &bob.bundle_for_pre_key(2))
        .unwrap();
    let msg = impostor.encrypt(&bob.address(), b"trust me");
    let sessions = bob.store.sessions.clone();
    let identities = bob.store.identities.clone();

    let err = bob.decrypt(&alice.address(), &msg).unwrap_err();
    assert!(err.contains("untrusted identity"), "{}", err);
    assert_eq!(bob.store.sessions, sessions);
    assert_eq!(bob.store.identities, identities);
    assert!(bob.has_pre_key(2));
}

#[test]
fn changed_identity_in_a_bundle_is_untrusted() {
    let (mut alice, bob) = established::<Native, Native>();
    let impostor = Native::generate("bob@example.org", 222);
    let sessions = alice.store.sessions.clone();

    let err = alice
        .start_session(&bob.address(), &impostor.bundle())
        .unwrap_err();
    assert!(err.contains("untrusted identity"), "{}", err);
    assert_eq!(alice.store.sessions, sessions);
}

#[test]
fn encrypting_to_a_no_longer_trusted_identity_fails() {
    let (mut alice, bob) = established::<Native, Native>();
    let impostor = Native::generate("bob@example.org", 222);
    alice
        .store
        .identities
        .insert(key_of(&bob.address()), impostor.bundle().identity);
    let sessions = alice.store.sessions.clone();

    let result = native::message_encrypt(b"secret", &native_addr(&bob.address()), &mut alice.store);
    assert!(matches!(result, Err(Error::UntrustedIdentity(_))));
    assert_eq!(alice.store.sessions, sessions);
}

#[test]
fn re_encoded_base_key_does_not_replay_a_prekey_message() {
    let (mut alice, mut bob) = connected_without_one_time_pre_key::<Native>();
    let first = alice.encrypt(&bob.address(), b"hello");
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");
    assert_rejected_untouched(&mut bob, &alice.address(), &first);

    for base_key in re_encodings(&base_key_of(&first)) {
        let replay = with_base_key(&first, base_key);
        assert_rejected_untouched(&mut bob, &alice.address(), &replay);
    }
    assert_eq!(send(&mut bob, &mut alice, b"reply"), b"reply");
}

/// Proves the probe above sends authentic replays: libsignal v0.20 lacks the check and
/// decrypts each of them again into a new session.
#[test]
fn re_encoded_base_key_replays_a_prekey_message_on_the_oracle() {
    let (mut alice, mut bob) = connected_without_one_time_pre_key::<Oracle>();
    let first = alice.encrypt(&bob.address(), b"hello");
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");
    assert!(bob.decrypt(&alice.address(), &first).is_err());

    for base_key in re_encodings(&base_key_of(&first)) {
        let replay = with_base_key(&first, base_key);
        assert_eq!(bob.decrypt(&alice.address(), &replay).unwrap(), b"hello");
    }
}
