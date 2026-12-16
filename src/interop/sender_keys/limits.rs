use hmac::{Hmac, KeyInit, Mac};
use prost::Message;
use sha2::Sha256;

use super::super::super::proto;
use super::super::super::ratchet::work;
use super::*;

/// Moves a sender's chain forward without encrypting, so far iterations stay cheap to reach.
fn advance_sender(member: &mut impl Member, iterations: u32) {
    let owner = member.address();
    let record = member.record(&owner, GROUP).unwrap();
    let mut structure = proto::SenderKeyRecordStructure::decode(record.as_slice()).unwrap();
    let chain = structure.sender_key_states[0]
        .sender_chain_key
        .as_mut()
        .unwrap();
    for _ in 0..iterations {
        let mut mac = Hmac::<Sha256>::new_from_slice(&chain.seed).unwrap();
        mac.update(&[0x02]);
        chain.seed = mac.finalize().into_bytes().to_vec();
        chain.iteration += 1;
    }
    member.put_record(&owner, GROUP, &structure.encode_to_vec());
}

/// One sender record cloned at several iterations, plus both receivers holding its distribution.
struct Fixture {
    sender: Native,
    receivers: (Native, Oracle, Recent),
}

impl Fixture {
    fn new() -> Self {
        let mut sender = Native::new("alice@example.org", 1);
        let skdm = sender.distribute(GROUP);
        let mut native_bob = Native::new("bob@example.org", 2);
        let mut oracle_bob = Oracle::new("bob@example.org", 2);
        let mut recent_bob = Recent::new("bob@example.org", 2);
        native_bob.accept(&sender.address(), &skdm).unwrap();
        oracle_bob.accept(&sender.address(), &skdm).unwrap();
        recent_bob.accept(&sender.address(), &skdm).unwrap();
        Self {
            sender,
            receivers: (native_bob, oracle_bob, recent_bob),
        }
    }

    fn message_at(&self, iteration: u32) -> Vec<u8> {
        let mut sender = Native::new("alice@example.org", 1);
        sender.store = self.sender.store.clone();
        advance_sender(&mut sender, iteration);
        sender.encrypt(GROUP, &iteration.to_be_bytes())
    }

    /// Delivers to both receivers, asserts they agree, and returns whether it decrypted.
    fn deliver(&mut self, skm: &[u8]) -> bool {
        let from = self.sender.address();
        let by_native = self.receivers.0.decrypt(&from, skm);
        let by_oracle = self.receivers.1.decrypt(&from, skm);
        let by_recent = self.receivers.2.decrypt(&from, skm);
        assert_eq!(by_native.is_ok(), by_oracle.is_ok());
        assert_eq!(by_native.is_ok(), by_recent.is_ok());
        if let (Ok(ours), Ok(theirs), Ok(recent)) = (&by_native, &by_oracle, &by_recent) {
            assert_eq!(ours, theirs);
            assert_eq!(ours, recent);
        }
        let record = self.receivers.0.record(&from, GROUP);
        assert_eq!(record, self.receivers.1.record(&from, GROUP));
        assert_eq!(record, self.receivers.2.record(&from, GROUP));
        by_oracle.is_ok()
    }
}

#[test]
fn forward_jump_limit_matches_the_oracle() {
    let mut fixture = Fixture::new();
    let too_far = fixture.message_at(25_001);
    assert!(!fixture.deliver(&too_far));

    let limit = fixture.message_at(25_000);
    work::take();
    assert!(fixture.deliver(&limit));
    let (chain_steps, message_keys) = work::take();
    assert!(chain_steps <= 25_001, "{chain_steps} chain steps");
    assert!(message_keys <= 2_001, "{message_keys} message keys");
}

#[test]
fn skipped_keys_are_capped_like_the_oracle() {
    let mut fixture = Fixture::new();
    assert!(fixture.deliver(&fixture.message_at(2_600)));
    assert!(!fixture.deliver(&fixture.message_at(599)));
    assert!(fixture.deliver(&fixture.message_at(600)));
    assert!(fixture.deliver(&fixture.message_at(2_599)));
    assert!(!fixture.deliver(&fixture.message_at(2_599)));
}

#[test]
fn second_jump_keeps_the_newest_skipped_keys_like_the_oracle() {
    let mut fixture = Fixture::new();
    assert!(fixture.deliver(&fixture.message_at(1_500)));
    assert!(fixture.deliver(&fixture.message_at(3_000)));
    assert!(!fixture.deliver(&fixture.message_at(998)));
    assert!(fixture.deliver(&fixture.message_at(999)));
    assert!(fixture.deliver(&fixture.message_at(1_499)));
    assert!(fixture.deliver(&fixture.message_at(2_999)));
}

#[test]
fn states_are_capped_at_five_like_the_oracle() {
    let mut native_bob = Native::new("bob@example.org", 2);
    let mut oracle_bob = Oracle::new("bob@example.org", 2);
    let mut recent_bob = Recent::new("bob@example.org", 2);
    let mut in_flight = Vec::new();
    let mut from = None;
    for _ in 0..7 {
        let mut alice = Native::new("alice@example.org", 1);
        let skdm = alice.distribute(GROUP);
        native_bob.accept(&alice.address(), &skdm).unwrap();
        oracle_bob.accept(&alice.address(), &skdm).unwrap();
        recent_bob.accept(&alice.address(), &skdm).unwrap();
        in_flight.push(alice.encrypt(GROUP, b"in flight"));
        from = Some(alice.address());
    }
    let from = from.unwrap();
    let outcomes: Vec<bool> = in_flight
        .iter()
        .map(|skm| {
            let ours = native_bob.decrypt(&from, skm).is_ok();
            assert_eq!(ours, oracle_bob.decrypt(&from, skm).is_ok());
            assert_eq!(ours, recent_bob.decrypt(&from, skm).is_ok());
            ours
        })
        .collect();
    assert_eq!(outcomes, [false, false, true, true, true, true, true]);
    let record = native_bob.record(&from, GROUP);
    assert_eq!(record, oracle_bob.record(&from, GROUP));
    assert_eq!(record, recent_bob.record(&from, GROUP));
}
