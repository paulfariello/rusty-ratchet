//! Forged, replayed, downgraded and corrupted PQXDH input: each must be refused
//! without leaving a session, a saved identity or a consumed pre key behind.

use prost::encoding::{decode_varint, encode_varint};
use prost::Message;

use super::super::message::{KyberPayload, PreKeyMessage, RatchetMessage};
use super::super::proto;
use super::super::ratchet::work;
use super::super::state::MAX_FORWARD_JUMPS;
use super::hostile::re_encodings;
use super::pq::{pq_connected, restart_v4, PqNative, PqOracle, PqParty};
use super::*;

const POLICY: native::ProtocolPolicy = native::ProtocolPolicy::PqRequired;

fn first_message() -> (PqNative, PqNative, Msg) {
    let (mut alice, bob) = pq_connected::<PqNative, PqNative>(Some(1), 1);
    let first = alice.encrypt(&bob.address(), b"hello");
    (alice, bob, first)
}

fn rebuilt(msg: &Msg, edit: impl FnOnce(&mut proto::PreKeyMessageStructure)) -> Msg {
    let mut structure = proto::PreKeyMessageStructure::decode(&msg.bytes[1..]).unwrap();
    edit(&mut structure);
    let mut bytes = vec![msg.bytes[0]];
    structure.encode(&mut bytes).unwrap();
    Msg {
        prekey: true,
        bytes,
    }
}

fn assert_no_trace(bob: &PqNative, alice: &Address) {
    let key = native_addr(alice).to_string();
    assert!(!bob.store.sessions.contains_key(&key), "no session kept");
    assert!(
        !bob.store.identities.contains_key(&key),
        "no identity saved"
    );
    assert!(bob.store.pre_keys.contains_key(&1), "one time pre key kept");
    assert!(bob.has_kyber_pre_key(1), "kyber pre key kept");
    assert!(bob.store.last_resort_uses.is_empty());
}

fn refused(bob: &mut PqNative, alice: &Address, msg: &Msg) -> String {
    let err = bob
        .decrypt(alice, msg)
        .expect_err("hostile message accepted");
    assert_no_trace(bob, alice);
    err
}

#[test]
fn accepted_message_consumes_the_one_time_keys_only() {
    let (alice, mut bob, first) = first_message();
    let decrypted = bob.decrypt_raw(&alice.address(), &first).unwrap();
    assert_eq!(decrypted.plaintext, b"hello");
    assert_eq!(decrypted.pre_key_id, Some(1.into()));
    assert_eq!(decrypted.kyber_pre_key_id, Some(1.into()));
    assert!(!bob.store.pre_keys.contains_key(&1));
    assert!(!bob.has_kyber_pre_key(1));
    assert!(bob.has_kyber_pre_key(100));
}

#[test]
fn flipped_kyber_ciphertext_leaves_no_trace() {
    let (alice, mut bob, first) = first_message();
    let attack = rebuilt(&first, |m| {
        m.kyber_ciphertext.as_mut().unwrap()[200] ^= 0x01;
    });
    refused(&mut bob, &alice.address(), &attack);
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");
}

#[test]
fn malformed_kyber_ciphertext_leaves_no_trace() {
    let (alice, mut bob, first) = first_message();
    let edits: [fn(&mut proto::PreKeyMessageStructure); 4] = [
        |m| {
            m.kyber_ciphertext.as_mut().unwrap().pop();
        },
        |m| m.kyber_ciphertext.as_mut().unwrap()[0] = 0x0A,
        |m| m.kyber_ciphertext.as_mut().unwrap()[0] = 0x05,
        |m| m.kyber_ciphertext = Some(Vec::new()),
    ];
    for edit in edits {
        refused(&mut bob, &alice.address(), &rebuilt(&first, edit));
    }
}

#[test]
fn unknown_or_swapped_kyber_pre_key_leaves_no_trace() {
    let (alice, mut bob, first) = first_message();
    refused(
        &mut bob,
        &alice.address(),
        &rebuilt(&first, |m| m.kyber_pre_key_id = Some(77)),
    );
    refused(
        &mut bob,
        &alice.address(),
        &rebuilt(&first, |m| m.kyber_pre_key_id = Some(2)),
    );
}

#[test]
fn stripping_the_kyber_payload_is_refused() {
    let (alice, mut bob, first) = first_message();
    let edits: [fn(&mut proto::PreKeyMessageStructure); 2] =
        [|m| m.kyber_ciphertext = None, |m| m.kyber_pre_key_id = None];
    for edit in edits {
        let attack = rebuilt(&first, edit);
        assert!(PreKeyMessage::try_from(attack.bytes.as_slice()).is_err());
        refused(&mut bob, &alice.address(), &attack);
    }
    let both = rebuilt(&first, |m| {
        m.kyber_ciphertext = None;
        m.kyber_pre_key_id = None;
    });
    refused(&mut bob, &alice.address(), &both);
}

#[test]
fn downgrade_to_v3_is_refused_by_the_policy() {
    let (alice, mut bob, first) = first_message();
    let mut stripped = rebuilt(&first, |m| {
        m.kyber_ciphertext = None;
        m.kyber_pre_key_id = None;
    });
    stripped.bytes[0] = 0x33;
    let err = refused(&mut bob, &alice.address(), &stripped);
    assert!(err.contains("policy"), "{err}");
}

#[test]
fn v3_session_from_an_omemo_peer_is_refused_by_the_policy() {
    let mut alice = Native::generate("alice@example.org", 11);
    let mut bob = PqNative::generate("bob@example.org", 22);
    let mut bundle = bob.bundle(Some(1), 1);
    let v3_bundle = Bundle {
        device_id: 22,
        identity: bundle.identity.clone(),
        signed_pre_key_id: 1,
        signed_pre_key: std::mem::take(&mut bundle.signed_pre_key),
        signature: std::mem::take(&mut bundle.signed_pre_key_signature),
        pre_key_id: 1,
        pre_key: bundle.pre_key.take().unwrap().1,
    };
    alice.start_session(&bob.address(), &v3_bundle).unwrap();
    let first = alice.encrypt(&bob.address(), b"hello");
    let err = refused(&mut bob, &alice.address(), &first);
    assert!(err.contains("policy"), "{err}");
}

#[test]
fn v4_session_is_refused_under_the_v3_only_policy() {
    let (alice, mut bob, first) = first_message();
    let message = native::CiphertextMessage::parse(true, &first.bytes).unwrap();
    let err = native::message_decrypt(
        &message,
        &native_addr(&alice.address()),
        &mut bob.store,
        &mut rand::rng(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("policy"), "{err}");
    assert_no_trace(&bob, &alice.address());
}

#[test]
fn encrypting_refuses_a_session_of_the_other_version() {
    let (mut alice, bob) = pq_connected::<PqNative, PqNative>(Some(1), 1);
    let refused = native::message_encrypt(b"x", &native_addr(&bob.address()), &mut alice.store);
    assert!(refused.unwrap_err().to_string().contains("policy"));

    let (mut omemo, other) = connected::<Native, Native>();
    let refused = native::message_encrypt_with_rng(
        b"x",
        &native_addr(&other.address()),
        &mut omemo.store,
        POLICY,
        &mut rand::rng(),
    );
    assert!(refused.unwrap_err().to_string().contains("policy"));
}

#[test]
fn v3_labelled_message_on_a_v4_session_is_refused() {
    let (mut alice, mut bob) = pq_connected::<PqNative, PqNative>(Some(1), 1);
    assert_eq!(
        bob.decrypt(&alice.address(), &alice.encrypt(&bob.address(), b"a"))
            .unwrap(),
        b"a"
    );
    let reply = bob.encrypt(&alice.address(), b"b");
    let mut relabelled = reply.clone();
    relabelled.bytes[0] = 0x34;
    assert!(alice.decrypt(&bob.address(), &relabelled).is_err());
    assert_eq!(alice.decrypt(&bob.address(), &reply).unwrap(), b"b");
}

#[test]
fn replayed_last_resort_message_is_refused_once_its_session_is_gone() {
    let (mut alice, mut bob) = pq_connected::<PqNative, PqNative>(None, 100);
    let first = alice.encrypt(&bob.address(), b"hello");
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");
    assert!(bob.has_kyber_pre_key(100), "last resort key kept");

    let key = native_addr(&alice.address()).to_string();
    bob.store.sessions.remove(&key);
    let err = bob.decrypt(&alice.address(), &first).unwrap_err();
    assert!(err.contains("last resort"), "{err}");
    assert!(
        !bob.store.sessions.contains_key(&key),
        "replay kept no session"
    );
}

#[test]
fn non_canonical_base_key_is_refused_before_decapsulation() {
    let (alice, mut bob, first) = first_message();
    let genuine = PreKeyMessage::try_from(first.bytes.as_slice()).unwrap();
    for base_key in re_encodings(genuine.base_key()) {
        let attack = rebuilt(&first, |m| m.base_key = Some(base_key));
        let err = refused(&mut bob, &alice.address(), &attack);
        assert!(err.contains("non canonical"), "{err}");
    }
}

#[test]
fn non_canonical_base_key_is_refused_by_the_oracle() {
    let (mut alice, mut bob) = pq_connected::<PqNative, PqOracle>(Some(1), 1);
    let first = alice.encrypt(&bob.address(), b"hello");
    let genuine = PreKeyMessage::try_from(first.bytes.as_slice()).unwrap();
    for base_key in re_encodings(genuine.base_key()) {
        let attack = rebuilt(&first, |m| m.base_key = Some(base_key));
        assert!(bob.decrypt(&alice.address(), &attack).is_err());
    }
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");
}

#[test]
fn bad_inner_mac_leaves_no_trace() {
    let (alice, mut bob, first) = first_message();
    let genuine = PreKeyMessage::try_from(first.bytes.as_slice()).unwrap();
    let mut inner = genuine.message().serialized().to_vec();
    *inner.last_mut().unwrap() ^= 0x01;
    let tampered = PreKeyMessage::new(
        genuine.message_version(),
        genuine.registration_id(),
        genuine.pre_key_id(),
        genuine.signed_pre_key_id(),
        genuine.kyber().map(|kyber| KyberPayload {
            pre_key_id: kyber.pre_key_id,
            ciphertext: kyber.ciphertext.clone(),
        }),
        *genuine.base_key(),
        *genuine.identity_key(),
        RatchetMessage::try_from(inner.as_slice()).unwrap(),
    );
    let attack = Msg {
        prekey: true,
        bytes: tampered.serialized().to_vec(),
    };
    refused(&mut bob, &alice.address(), &attack);
}

#[derive(Clone, PartialEq, prost::Message)]
struct WithAddresses {
    #[prost(bytes = "vec", optional, tag = "6")]
    addresses: Option<Vec<u8>>,
}

#[test]
fn oracle_messages_binding_addresses_still_decrypt() {
    let mut alice = PqOracle::generate("3f2a5c1e-7b4d-4e8a-9c6f-0d1b2e3a4f50", 1);
    let mut bob = PqNative::generate("a1b2c3d4-e5f6-4789-8abc-def012345678", 2);
    alice
        .start_session(&bob.address(), &bob.bundle(Some(1), 1))
        .unwrap();
    let first = alice.encrypt(&bob.address(), b"hello");
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");
    let reply = bob.encrypt(&alice.address(), b"hi");
    assert_eq!(alice.decrypt(&bob.address(), &reply).unwrap(), b"hi");
    let bound = alice.encrypt(&bob.address(), b"bound");
    assert_eq!(bob.decrypt(&alice.address(), &bound).unwrap(), b"bound");
    let inner = PreKeyMessage::try_from(first.bytes.as_slice()).unwrap();
    let body = inner.message().serialized();
    let fields = WithAddresses::decode(&body[1..body.len() - 8]).unwrap();
    assert_eq!(fields.addresses.map(|a| a.len()), Some(36));
}

/// SPQR runs before the MAC check, on bytes the sender alone vouches for: a
/// corrupted SPQR message must be refused without moving either ratchet.
#[test]
fn corrupted_spqr_messages_leave_the_session_intact() {
    let (mut alice, mut bob) = pq_connected::<PqNative, PqNative>(Some(1), 1);
    for i in 0..40u8 {
        let msg = alice.encrypt(&bob.address(), &[i]);
        assert_eq!(bob.decrypt(&alice.address(), &msg).unwrap(), [i]);
        let reply = bob.encrypt(&alice.address(), &[i]);
        assert_eq!(alice.decrypt(&bob.address(), &reply).unwrap(), [i]);
    }
    let genuine = alice.encrypt(&bob.address(), b"genuine");
    let (body, mac) = genuine.bytes.split_at(genuine.bytes.len() - 8);
    let structure = proto::RatchetMessageStructure::decode(&body[1..]).unwrap();
    let pq_ratchet = structure.pq_ratchet.clone().unwrap();
    let mut rng = rand::rng();
    let record = bob.store.sessions.clone();
    for _ in 0..64 {
        let mut corrupted = pq_ratchet.clone();
        let at = rng.random_range(0..corrupted.len());
        corrupted[at] ^= 1 << rng.random_range(0..8);
        let mut bytes = vec![body[0]];
        proto::RatchetMessageStructure {
            pq_ratchet: Some(corrupted),
            ..structure.clone()
        }
        .encode(&mut bytes)
        .unwrap();
        bytes.extend_from_slice(mac);
        let attack = Msg {
            prekey: false,
            bytes,
        };
        assert!(bob.decrypt(&alice.address(), &attack).is_err());
        assert!(
            bob.store.sessions == record,
            "refused message changed the session"
        );
    }
    assert_eq!(bob.decrypt(&alice.address(), &genuine).unwrap(), b"genuine");
}

/// Copies of a genuine message with its Double Ratchet counter or its SPQR counter replaced.
fn with_counters(msg: &Msg, counter: Option<u32>, spqr_counter: Option<u64>) -> Msg {
    let (body, mac) = msg.bytes.split_at(msg.bytes.len() - 8);
    let mut structure = proto::RatchetMessageStructure::decode(&body[1..]).unwrap();
    if let Some(counter) = counter {
        structure.counter = Some(counter);
    }
    if let Some(spqr_counter) = spqr_counter {
        let pq = structure.pq_ratchet.take().unwrap();
        let mut rest = &pq[1..];
        let epoch = decode_varint(&mut rest).unwrap();
        decode_varint(&mut rest).unwrap();
        let mut rewritten = vec![pq[0]];
        encode_varint(epoch, &mut rewritten);
        encode_varint(spqr_counter, &mut rewritten);
        rewritten.extend_from_slice(rest);
        structure.pq_ratchet = Some(rewritten);
    }
    let mut bytes = vec![body[0]];
    structure.encode(&mut bytes).unwrap();
    bytes.extend_from_slice(mac);
    Msg {
        prekey: false,
        bytes,
    }
}

fn spqr_counter_of(msg: &Msg) -> u64 {
    let structure =
        proto::RatchetMessageStructure::decode(&msg.bytes[1..msg.bytes.len() - 8]).unwrap();
    let pq = structure.pq_ratchet.unwrap();
    let mut rest = &pq[1..];
    decode_varint(&mut rest).unwrap();
    decode_varint(&mut rest).unwrap()
}

/// libsignal walks both ratchets of every archived session up to 25 000 steps before the MAC; we
/// walk an archived session only as far as it keeps skipped keys (ADR 0020).
#[test]
fn forged_message_walks_neither_ratchet_far_on_archived_sessions() {
    let (mut alice, mut bob) = pq_connected::<PqNative, PqNative>(Some(1), 1);
    let restart = restart_v4(&bob);
    let late = late_on_archived(&mut alice, &mut bob, restart, 1, 0);
    let key = native_addr(&bob.address()).to_string();
    let mut record = proto::RecordStructure::decode(alice.store.sessions[&key].as_slice()).unwrap();
    let archived = record.previous_sessions[0].clone();
    record.previous_sessions = vec![archived; 3];
    alice.store.sessions.insert(key, record.encode_to_vec());
    let genuine = &late.known[0];
    let far = u64::from(MAX_FORWARD_JUMPS) - 1;

    for (attack, what) in [
        (
            with_counters(genuine, Some(MAX_FORWARD_JUMPS), None),
            "double ratchet",
        ),
        (
            with_counters(genuine, None, Some(spqr_counter_of(genuine) + far)),
            "spqr",
        ),
    ] {
        let before = alice.store.sessions.clone();
        work::take();
        work::take_spqr_steps();
        assert!(alice.decrypt(&bob.address(), &attack).is_err(), "{what}");
        assert!(alice.store.sessions == before, "{what}");
        let (chain_steps, _) = work::take();
        let spqr_steps = work::take_spqr_steps();
        let current_only = u64::from(MAX_FORWARD_JUMPS) + 1;
        assert!(
            chain_steps <= current_only,
            "{what}: {chain_steps} chain steps"
        );
        assert!(
            spqr_steps <= current_only,
            "{what}: {spqr_steps} spqr steps"
        );
    }
    assert_eq!(
        alice.decrypt(&bob.address(), genuine).unwrap(),
        late_text(0)
    );
}
