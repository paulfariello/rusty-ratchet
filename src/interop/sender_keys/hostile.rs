//! Forged, replayed and corrupted group input: rejected without touching the
//! stored record, within bounded work, and the parsers agree with the oracle.

use prost::Message;

use super::super::super::cipher::aes_cbc_decrypt;
use super::super::super::curve::PrivateKey;
use super::super::super::proto;
use super::super::super::ratchet::work;
use super::*;

fn established() -> (Native, Native, Address) {
    let (alice, bob) = group::<Native, Native>();
    let from = alice.address();
    (alice, bob, from)
}

fn signing_key_of(member: &mut Native, owner: &Address) -> PrivateKey {
    let record = member.record(owner, GROUP).unwrap();
    let structure = proto::SenderKeyRecordStructure::decode(record.as_slice()).unwrap();
    let signing = structure.sender_key_states[0]
        .sender_signing_key
        .clone()
        .unwrap();
    PrivateKey::deserialize(&signing.private).unwrap()
}

fn chain_id_of(skm: &[u8]) -> u32 {
    native::SenderKeyMessage::try_from(skm).unwrap().chain_id()
}

fn signed(
    key: &PrivateKey,
    dist: Dist,
    chain_id: u32,
    iteration: u32,
    ciphertext: &[u8],
) -> Vec<u8> {
    native::SenderKeyMessage::new(
        dist.into(),
        chain_id,
        iteration,
        ciphertext,
        key,
        &mut rng(),
    )
    .serialized()
    .to_vec()
}

fn assert_rejected_untouched(bob: &mut Native, from: &Address, skm: &[u8]) {
    let before = bob.store.clone();
    assert!(bob.decrypt(from, skm).is_err());
    assert_eq!(
        bob.store, before,
        "a rejected message must not touch the store"
    );
}

#[test]
fn every_single_bit_flip_is_rejected_without_damage() {
    let (mut alice, mut bob, from) = established();
    let skm = alice.encrypt(GROUP, b"payload");
    for position in 0..skm.len() {
        for bit in [0x01, 0x80] {
            let mut tampered = skm.clone();
            tampered[position] ^= bit;
            assert_rejected_untouched(&mut bob, &from, &tampered);
        }
    }
    assert_eq!(bob.decrypt(&from, &skm).unwrap(), b"payload");
}

#[test]
fn message_signed_by_another_key_is_rejected() {
    let (mut alice, mut bob, from) = established();
    let genuine = alice.encrypt(GROUP, b"genuine");
    let mallory = native::KeyPair::generate(&mut rng());
    let forged = signed(
        &mallory.private_key,
        GROUP,
        chain_id_of(&genuine),
        0,
        &[0u8; 16],
    );
    assert_rejected_untouched(&mut bob, &from, &forged);
    assert_eq!(bob.decrypt(&from, &genuine).unwrap(), b"genuine");
}

/// The chain key is random, so a fixed block decrypts with valid PKCS#7 padding about once in
/// 256 runs: it is then a genuine (if meaningless) message. Bob's message key for `iteration`
/// tells which variant of `ciphertext` is padding-invalid; only the last block holds the
/// padding, so that is the block to vary.
fn padding_invalid_under(
    bob: &mut Native,
    from: &Address,
    chain_id: u32,
    iteration: u32,
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut record =
        native::SenderKeyRecord::deserialize(&bob.record(from, GROUP).unwrap()).unwrap();
    let mut chain = record
        .state_for_chain_id_mut(chain_id)
        .unwrap()
        .chain_key()
        .unwrap();
    while chain.iteration < iteration {
        chain = chain.next().unwrap();
    }
    let key = chain.message_key();
    let mut ciphertext = ciphertext.to_vec();
    while aes_cbc_decrypt(&key.cipher_key, &key.iv, &ciphertext).is_ok() {
        let last = ciphertext.len() - 1;
        ciphertext[last] = ciphertext[last].wrapping_add(1);
    }
    ciphertext
}

#[test]
fn validly_signed_garbage_does_not_consume_the_iteration() {
    let (mut alice, mut bob, from) = established();
    let key = signing_key_of(&mut alice, &from);
    let genuine = alice.encrypt(GROUP, b"genuine");
    let chain_id = chain_id_of(&genuine);
    for ciphertext in [&[][..], &[0u8; 15][..], &[0u8; 16][..], &[0x55u8; 48][..]] {
        for iteration in [0, 40] {
            let ciphertext =
                padding_invalid_under(&mut bob, &from, chain_id, iteration, ciphertext);
            let garbage = signed(&key, GROUP, chain_id, iteration, &ciphertext);
            assert_rejected_untouched(&mut bob, &from, &garbage);
        }
    }
    assert_eq!(bob.decrypt(&from, &genuine).unwrap(), b"genuine");
}

#[test]
fn unknown_chain_or_distribution_is_rejected() {
    let (mut alice, mut bob, from) = established();
    let key = signing_key_of(&mut alice, &from);
    let genuine = alice.encrypt(GROUP, b"genuine");
    let chain_id = chain_id_of(&genuine);
    let wrong_chain = signed(&key, GROUP, chain_id ^ 1, 0, &[0u8; 16]);
    assert_rejected_untouched(&mut bob, &from, &wrong_chain);
    let wrong_group = signed(&key, OTHER_GROUP, chain_id, 0, &[0u8; 16]);
    assert_rejected_untouched(&mut bob, &from, &wrong_group);
    let stranger = ("stranger@example.org".to_string(), 9);
    assert_rejected_untouched(&mut bob, &stranger, &genuine);
}

#[test]
fn extreme_iteration_is_rejected_with_bounded_work() {
    let (mut alice, mut bob, from) = established();
    let key = signing_key_of(&mut alice, &from);
    let chain_id = chain_id_of(&alice.encrypt(GROUP, b"x"));
    work::take();
    for iteration in [u32::MAX, u32::MAX - 1, 25_001] {
        let skm = signed(&key, GROUP, chain_id, iteration, &[0u8; 16]);
        assert_rejected_untouched(&mut bob, &from, &skm);
    }
    let (chain_steps, message_keys) = work::take();
    assert_eq!((chain_steps, message_keys), (0, 0));
}

#[test]
fn receiver_record_cannot_encrypt() {
    let (alice, mut bob, from) = established();
    let record = bob.record(&from, GROUP).unwrap();
    let mut impostor = Native::new(&alice.name, alice.device);
    impostor.put_record(&from, GROUP, &record);
    let result = native::group_encrypt(
        b"impostor",
        &native_addr(&from),
        GROUP.into(),
        &mut impostor.store,
        &mut rng(),
    );
    assert!(result.is_err());
    assert_eq!(impostor.record(&from, GROUP).unwrap(), record);
}

#[test]
fn encrypt_without_a_record_fails() {
    let mut alice = Native::new("alice@example.org", 1);
    let result = native::group_encrypt(
        b"no key yet",
        &native_addr(&alice.address()),
        GROUP.into(),
        &mut alice.store,
        &mut rng(),
    );
    assert!(result.is_err());
    assert!(alice.store.records.is_empty());
}

#[test]
fn undecodable_record_fails_decrypt_and_is_replaced_by_a_distribution() {
    let mut alice = Native::new("alice@example.org", 1);
    let mut bob = Native::new("bob@example.org", 2);
    let from = alice.address();
    bob.put_record(&from, GROUP, &[0xff, 0xff, 0xff]);
    let skdm = alice.distribute(GROUP);
    let skm = alice.encrypt(GROUP, b"after repair");
    assert!(bob.decrypt(&from, &skm).is_err());
    bob.accept(&from, &skdm).unwrap();
    assert_eq!(bob.decrypt(&from, &skm).unwrap(), b"after repair");
}

#[test]
fn distribution_with_small_order_signing_key_is_rejected() {
    let mut alice = Native::new("alice@example.org", 1);
    let skdm = alice.distribute(GROUP);
    let mut structure = proto::SenderKeyDistributionMessageStructure::decode(&skdm[1..]).unwrap();
    let mut small_order = vec![0x05];
    small_order.extend_from_slice(&[0u8; 32]);
    small_order[1] = 1;
    structure.signing_key = Some(small_order);
    let mut forged = vec![skdm[0]];
    structure.encode(&mut forged).unwrap();
    assert!(native::SenderKeyDistributionMessage::try_from(forged.as_slice()).is_err());
}

type Edit<T> = Box<dyn Fn(&mut T)>;

fn reencode(
    skdm: &[u8],
    edit: impl FnOnce(&mut proto::SenderKeyDistributionMessageStructure),
) -> Vec<u8> {
    let mut structure = proto::SenderKeyDistributionMessageStructure::decode(&skdm[1..]).unwrap();
    edit(&mut structure);
    let mut out = vec![skdm[0]];
    structure.encode(&mut out).unwrap();
    out
}

fn parsers_agree_on_distribution(bytes: &[u8]) {
    let ours = native::SenderKeyDistributionMessage::try_from(bytes).is_ok();
    assert_eq!(
        ours,
        oracle::SenderKeyDistributionMessage::try_from(bytes).is_ok(),
        "distribution parsers disagree on {bytes:02x?}"
    );
    assert_eq!(
        ours,
        recent::parses_distribution(bytes),
        "recent distribution parser disagrees on {bytes:02x?}"
    );
}

fn parsers_agree_on_group_message(bytes: &[u8]) {
    let ours = native::SenderKeyMessage::try_from(bytes).is_ok();
    assert_eq!(
        ours,
        oracle::SenderKeyMessage::try_from(bytes).is_ok(),
        "group message parsers disagree on {bytes:02x?}"
    );
    assert_eq!(
        ours,
        recent::parses_group_message(bytes),
        "recent group message parser disagrees on {bytes:02x?}"
    );
}

#[test]
fn distribution_parser_agrees_with_the_oracle_on_malformed_input() {
    let mut alice = Native::new("alice@example.org", 1);
    let skdm = alice.distribute(GROUP);
    for len in 0..skdm.len() {
        parsers_agree_on_distribution(&skdm[..len]);
    }
    for first in 0..=255u8 {
        let mut bytes = skdm.clone();
        bytes[0] = first;
        parsers_agree_on_distribution(&bytes);
    }
    let edits: Vec<Edit<proto::SenderKeyDistributionMessageStructure>> = vec![
        Box::new(|s| s.distribution_uuid = None),
        Box::new(|s| s.distribution_uuid = Some(vec![1; 15])),
        Box::new(|s| s.distribution_uuid = Some(vec![1; 17])),
        Box::new(|s| s.chain_id = None),
        Box::new(|s| s.iteration = None),
        Box::new(|s| s.chain_key = None),
        Box::new(|s| s.chain_key = Some(vec![1; 31])),
        Box::new(|s| s.chain_key = Some(vec![1; 33])),
        Box::new(|s| s.signing_key = None),
        Box::new(|s| s.signing_key.as_mut().unwrap()[0] = 0x04),
        Box::new(|s| s.signing_key.as_mut().unwrap().truncate(32)),
        Box::new(|s| s.signing_key.as_mut().unwrap().push(0)),
        Box::new(|s| s.iteration = Some(u32::MAX)),
    ];
    for edit in edits {
        parsers_agree_on_distribution(&reencode(&skdm, edit));
    }
    let mut trailing = skdm.clone();
    trailing.extend_from_slice(&[0xff; 3]);
    parsers_agree_on_distribution(&trailing);
}

#[test]
fn group_message_parser_agrees_with_the_oracle_on_malformed_input() {
    let (mut alice, _, _) = established();
    let skm = alice.encrypt(GROUP, b"payload");
    for len in 0..skm.len() {
        parsers_agree_on_group_message(&skm[..len]);
    }
    for first in 0..=255u8 {
        let mut bytes = skm.clone();
        bytes[0] = first;
        parsers_agree_on_group_message(&bytes);
    }
    let body_end = skm.len() - 64;
    let structure = proto::SenderKeyMessageStructure::decode(&skm[1..body_end]).unwrap();
    let edits: Vec<Edit<proto::SenderKeyMessageStructure>> = vec![
        Box::new(|s| s.distribution_uuid = None),
        Box::new(|s| s.distribution_uuid = Some(vec![1; 15])),
        Box::new(|s| s.chain_id = None),
        Box::new(|s| s.iteration = None),
        Box::new(|s| s.ciphertext = None),
        Box::new(|s| s.ciphertext = Some(vec![])),
    ];
    for edit in edits {
        let mut edited = structure.clone();
        edit(&mut edited);
        let mut bytes = vec![skm[0]];
        edited.encode(&mut bytes).unwrap();
        bytes.extend_from_slice(&skm[body_end..]);
        parsers_agree_on_group_message(&bytes);
    }
}

#[test]
fn random_garbage_never_panics_and_parsers_agree() {
    let mut rng = rng();
    for _ in 0..2000 {
        let len = rng.random_range(0..200);
        let mut bytes: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        if let Some(first) = bytes.first_mut() {
            *first = 0x33;
        }
        parsers_agree_on_group_message(&bytes);
        parsers_agree_on_distribution(&bytes);
    }
}
