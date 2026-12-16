//! Sender keys checked against libsignal v0.20 and a recent release: every
//! scenario runs with each pairing of sender and receiver implementations, and
//! randomised deliveries must give the same outcomes and byte-identical records
//! in every receiver.

use std::collections::HashMap;
use std::convert::TryFrom;

use futures::executor::block_on;
use libsignal_protocol as oracle;
use oracle::SenderKeyStore as _;
use rand::seq::{IndexedRandom, SliceRandom};
use rand::{rng, RngExt};
use rand07::thread_rng as oracle_rng;

use super::super::error::Result;
use super::super::sender_keys::SenderKeyStore;
use super::{native_addr, oracle_addr, Address};
use crate as native;

mod errors;
mod golden;
mod hostile;
mod limits;
mod recent;
mod wire;

use recent::Recent;

type Dist = [u8; 16];

const GROUP: Dist = *b"group distributi";
const OTHER_GROUP: Dist = *b"other distributi";

trait Member: Sized {
    fn new(name: &str, device: u32) -> Self;
    fn address(&self) -> Address;
    fn distribute(&mut self, dist: Dist) -> Vec<u8>;
    fn accept(&mut self, sender: &Address, skdm: &[u8]) -> std::result::Result<(), String>;
    fn encrypt(&mut self, dist: Dist, plaintext: &[u8]) -> Vec<u8>;
    fn decrypt(&mut self, sender: &Address, skm: &[u8]) -> std::result::Result<Vec<u8>, String>;
    fn record(&mut self, sender: &Address, dist: Dist) -> Option<Vec<u8>>;
    fn put_record(&mut self, sender: &Address, dist: Dist, record: &[u8]);
}

#[derive(Default, Clone, PartialEq, Debug)]
struct SenderKeyMem {
    records: HashMap<(String, Dist), Vec<u8>>,
}

impl SenderKeyStore for SenderKeyMem {
    fn store_sender_key(
        &mut self,
        sender: &native::ProtocolAddress,
        distribution_id: native::DistributionId,
        record: &native::SenderKeyRecord,
    ) -> Result<()> {
        self.records.insert(
            (sender.to_string(), *distribution_id.as_bytes()),
            record.serialize(),
        );
        Ok(())
    }

    fn load_sender_key(
        &self,
        sender: &native::ProtocolAddress,
        distribution_id: native::DistributionId,
    ) -> Result<Option<native::SenderKeyRecord>> {
        self.records
            .get(&(sender.to_string(), *distribution_id.as_bytes()))
            .map(|bytes| native::SenderKeyRecord::deserialize(bytes))
            .transpose()
    }
}

struct Native {
    name: String,
    device: u32,
    store: SenderKeyMem,
}

impl Member for Native {
    fn new(name: &str, device: u32) -> Self {
        Self {
            name: name.to_string(),
            device,
            store: SenderKeyMem::default(),
        }
    }

    fn address(&self) -> Address {
        (self.name.clone(), self.device)
    }

    fn distribute(&mut self, dist: Dist) -> Vec<u8> {
        native::create_sender_key_distribution_message(
            &native_addr(&self.address()),
            dist.into(),
            &mut self.store,
            &mut rng(),
        )
        .expect("native distribution")
        .serialized()
        .to_vec()
    }

    fn accept(&mut self, sender: &Address, skdm: &[u8]) -> std::result::Result<(), String> {
        let message =
            native::SenderKeyDistributionMessage::try_from(skdm).map_err(|e| e.to_string())?;
        native::process_sender_key_distribution_message(
            &native_addr(sender),
            &message,
            &mut self.store,
        )
        .map_err(|e| e.to_string())
    }

    fn encrypt(&mut self, dist: Dist, plaintext: &[u8]) -> Vec<u8> {
        native::group_encrypt(
            plaintext,
            &native_addr(&self.address()),
            dist.into(),
            &mut self.store,
            &mut rng(),
        )
        .expect("native group encrypt")
        .serialized()
        .to_vec()
    }

    fn decrypt(&mut self, sender: &Address, skm: &[u8]) -> std::result::Result<Vec<u8>, String> {
        let message = native::SenderKeyMessage::try_from(skm).map_err(|e| e.to_string())?;
        native::group_decrypt(&message, &native_addr(sender), &mut self.store)
            .map_err(|e| e.to_string())
    }

    fn record(&mut self, sender: &Address, dist: Dist) -> Option<Vec<u8>> {
        self.store
            .records
            .get(&(native_addr(sender).to_string(), dist))
            .cloned()
    }

    fn put_record(&mut self, sender: &Address, dist: Dist, record: &[u8]) {
        self.store
            .records
            .insert((native_addr(sender).to_string(), dist), record.to_vec());
    }
}

struct Oracle {
    name: String,
    device: u32,
    store: oracle::InMemSenderKeyStore,
}

fn uuid(dist: Dist) -> uuid::Uuid {
    uuid::Uuid::from_bytes(dist)
}

impl Member for Oracle {
    fn new(name: &str, device: u32) -> Self {
        Self {
            name: name.to_string(),
            device,
            store: oracle::InMemSenderKeyStore::new(),
        }
    }

    fn address(&self) -> Address {
        (self.name.clone(), self.device)
    }

    fn distribute(&mut self, dist: Dist) -> Vec<u8> {
        block_on(oracle::create_sender_key_distribution_message(
            &oracle_addr(&self.address()),
            uuid(dist),
            &mut self.store,
            &mut oracle_rng(),
            None,
        ))
        .expect("oracle distribution")
        .serialized()
        .to_vec()
    }

    fn accept(&mut self, sender: &Address, skdm: &[u8]) -> std::result::Result<(), String> {
        let message =
            oracle::SenderKeyDistributionMessage::try_from(skdm).map_err(|e| e.to_string())?;
        block_on(oracle::process_sender_key_distribution_message(
            &oracle_addr(sender),
            &message,
            &mut self.store,
            None,
        ))
        .map_err(|e| e.to_string())
    }

    fn encrypt(&mut self, dist: Dist, plaintext: &[u8]) -> Vec<u8> {
        let sender = oracle_addr(&self.address());
        block_on(oracle::group_encrypt(
            &mut self.store,
            &sender,
            uuid(dist),
            plaintext,
            &mut oracle_rng(),
            None,
        ))
        .expect("oracle group encrypt")
        .serialized()
        .to_vec()
    }

    fn decrypt(&mut self, sender: &Address, skm: &[u8]) -> std::result::Result<Vec<u8>, String> {
        block_on(oracle::group_decrypt(
            skm,
            &mut self.store,
            &oracle_addr(sender),
            None,
        ))
        .map_err(|e| e.to_string())
    }

    fn record(&mut self, sender: &Address, dist: Dist) -> Option<Vec<u8>> {
        block_on(
            self.store
                .load_sender_key(&oracle_addr(sender), uuid(dist), None),
        )
        .unwrap()
        .map(|record| record.serialize().unwrap())
    }

    fn put_record(&mut self, sender: &Address, dist: Dist, record: &[u8]) {
        block_on(self.store.store_sender_key(
            &oracle_addr(sender),
            uuid(dist),
            &oracle::SenderKeyRecord::deserialize(record).unwrap(),
            None,
        ))
        .unwrap()
    }
}

fn group<S: Member, R: Member>() -> (S, R) {
    let mut alice = S::new("alice@example.org", 1);
    let mut bob = R::new("bob@example.org", 2);
    let skdm = alice.distribute(GROUP);
    bob.accept(&alice.address(), &skdm).expect("accept");
    (alice, bob)
}

fn messages_decrypt_after_distribution<S: Member, R: Member>() {
    let (mut alice, mut bob) = group::<S, R>();
    for i in 0..10 {
        let text = format!("group message {i}").into_bytes();
        let skm = alice.encrypt(GROUP, &text);
        assert_eq!(bob.decrypt(&alice.address(), &skm).unwrap(), text);
    }
}

fn late_distribution_starts_at_the_current_iteration<S: Member, R: Member>() {
    let mut alice = S::new("alice@example.org", 1);
    let mut bob = R::new("bob@example.org", 2);
    alice.distribute(GROUP);
    let early: Vec<_> = (0..3).map(|_| alice.encrypt(GROUP, b"early")).collect();
    let skdm = alice.distribute(GROUP);
    bob.accept(&alice.address(), &skdm).unwrap();
    for skm in &early {
        assert!(bob.decrypt(&alice.address(), skm).is_err());
    }
    let skm = alice.encrypt(GROUP, b"late");
    assert_eq!(bob.decrypt(&alice.address(), &skm).unwrap(), b"late");
}

fn out_of_order_delivery_and_replay<S: Member, R: Member>() {
    let (mut alice, mut bob) = group::<S, R>();
    let mut messages: Vec<_> = (0..60u32)
        .map(|i| (i, alice.encrypt(GROUP, &i.to_be_bytes())))
        .collect();
    messages.shuffle(&mut rng());
    for (i, skm) in &messages {
        assert_eq!(bob.decrypt(&alice.address(), skm).unwrap(), i.to_be_bytes());
    }
    for (_, skm) in messages.iter().take(10) {
        assert!(bob.decrypt(&alice.address(), skm).is_err());
    }
}

fn distributions_and_senders_are_isolated<S: Member, R: Member>() {
    let (mut alice, mut bob) = group::<S, R>();
    let mut carol = S::new("carol@example.org", 3);
    carol.distribute(OTHER_GROUP);
    alice.distribute(OTHER_GROUP);

    let other = alice.encrypt(OTHER_GROUP, b"other group");
    assert!(bob.decrypt(&alice.address(), &other).is_err());

    let genuine = alice.encrypt(GROUP, b"from alice");
    assert!(bob.decrypt(&carol.address(), &genuine).is_err());
    assert_eq!(
        bob.decrypt(&alice.address(), &genuine).unwrap(),
        b"from alice"
    );
}

fn redistribution_does_not_rewind_the_chain<S: Member, R: Member>() {
    let mut alice = S::new("alice@example.org", 1);
    let mut bob = R::new("bob@example.org", 2);
    let skdm = alice.distribute(GROUP);
    bob.accept(&alice.address(), &skdm).unwrap();
    let first = alice.encrypt(GROUP, b"first");
    assert!(bob.decrypt(&alice.address(), &first).is_ok());

    bob.accept(&alice.address(), &skdm).unwrap();
    assert!(
        bob.decrypt(&alice.address(), &first).is_err(),
        "a replayed distribution must not reopen consumed iterations"
    );
    let second = alice.encrypt(GROUP, b"second");
    assert_eq!(bob.decrypt(&alice.address(), &second).unwrap(), b"second");
}

fn sender_restart_replaces_the_chain<S: Member, R: Member>() {
    let (mut alice, mut bob) = group::<S, R>();
    let old = alice.encrypt(GROUP, b"old chain in flight");

    let mut restarted = S::new("alice@example.org", 1);
    let skdm = restarted.distribute(GROUP);
    bob.accept(&restarted.address(), &skdm).unwrap();
    let new = restarted.encrypt(GROUP, b"new chain");
    assert_eq!(bob.decrypt(&alice.address(), &new).unwrap(), b"new chain");
    assert_eq!(
        bob.decrypt(&alice.address(), &old).unwrap(),
        b"old chain in flight",
        "older chains stay usable for messages still in flight"
    );
}

fn records_continue_in_the_other_implementation<S: Member, R: Member>() {
    let (mut alice, mut bob) = group::<S, R>();
    let skm = alice.encrypt(GROUP, b"before migration");
    assert!(bob.decrypt(&alice.address(), &skm).is_ok());
    let skipped = alice.encrypt(GROUP, b"skipped before migration");
    let after_skip = alice.encrypt(GROUP, b"after skip");
    assert!(bob.decrypt(&alice.address(), &after_skip).is_ok());

    let alice_address = alice.address();
    let mut alice2 = R::new(&alice_address.0, alice_address.1);
    alice2.put_record(
        &alice_address,
        GROUP,
        &alice.record(&alice_address, GROUP).unwrap(),
    );
    let mut bob2 = S::new("bob@example.org", 2);
    bob2.put_record(
        &alice_address,
        GROUP,
        &bob.record(&alice_address, GROUP).unwrap(),
    );

    assert_eq!(
        bob2.decrypt(&alice_address, &skipped).unwrap(),
        b"skipped before migration"
    );
    let skm = alice2.encrypt(GROUP, b"after migration");
    assert_eq!(
        bob2.decrypt(&alice_address, &skm).unwrap(),
        b"after migration"
    );
}

/// Both receivers get the same shuffled stream with replays, redistributions and
/// sender restarts: every outcome and every stored record must match the oracle.
fn receivers_agree_on_random_delivery<S: Member>() {
    let mut rng = rng();
    let mut alice = S::new("alice@example.org", 1);
    let from = alice.address();
    let mut native_bob = Native::new("bob@example.org", 2);
    let mut oracle_bob = Oracle::new("bob@example.org", 2);
    let mut recent_bob = Recent::new("bob@example.org", 2);
    let mut skdm = alice.distribute(GROUP);
    native_bob.accept(&from, &skdm).unwrap();
    oracle_bob.accept(&from, &skdm).unwrap();
    recent_bob.accept(&from, &skdm).unwrap();

    let mut pending: Vec<Vec<u8>> = Vec::new();
    let mut delivered: Vec<Vec<u8>> = Vec::new();
    for round in 0..400u32 {
        match rng.random_range(0..20) {
            0 => {
                alice = S::new("alice@example.org", 1);
                skdm = alice.distribute(GROUP);
                native_bob.accept(&from, &skdm).unwrap();
                oracle_bob.accept(&from, &skdm).unwrap();
                recent_bob.accept(&from, &skdm).unwrap();
            }
            1 => {
                native_bob.accept(&from, &skdm).unwrap();
                oracle_bob.accept(&from, &skdm).unwrap();
                recent_bob.accept(&from, &skdm).unwrap();
            }
            2..=9 => {
                for _ in 0..rng.random_range(1..6) {
                    pending.push(alice.encrypt(GROUP, &round.to_be_bytes()));
                }
            }
            10..=11 if !delivered.is_empty() => {
                let replay = delivered.choose(&mut rng).unwrap().clone();
                pending.push(replay);
            }
            _ if !pending.is_empty() => {
                let skm = pending.swap_remove(rng.random_range(0..pending.len()));
                let by_native = native_bob.decrypt(&from, &skm);
                let by_oracle = oracle_bob.decrypt(&from, &skm);
                let by_recent = recent_bob.decrypt(&from, &skm);
                assert_eq!(by_native.is_ok(), by_oracle.is_ok(), "round {round}");
                assert_eq!(by_native.is_ok(), by_recent.is_ok(), "round {round}");
                if let (Ok(ours), Ok(theirs), Ok(recent)) = (&by_native, &by_oracle, &by_recent) {
                    assert_eq!(ours, theirs);
                    assert_eq!(ours, recent);
                }
                delivered.push(skm);
            }
            _ => {}
        }
        assert_eq!(
            native_bob.record(&from, GROUP),
            oracle_bob.record(&from, GROUP),
            "records diverged at round {round}"
        );
        assert_eq!(
            native_bob.record(&from, GROUP),
            recent_bob.record(&from, GROUP),
            "records diverged from the recent release at round {round}"
        );
    }
}

macro_rules! pairings {
    ($scenario:ident) => {
        mod $scenario {
            use super::*;
            #[test]
            fn native_to_native() {
                super::$scenario::<Native, Native>();
            }
            #[test]
            fn native_to_oracle() {
                super::$scenario::<Native, Oracle>();
            }
            #[test]
            fn oracle_to_native() {
                super::$scenario::<Oracle, Native>();
            }
            #[test]
            fn oracle_to_oracle() {
                super::$scenario::<Oracle, Oracle>();
            }
            #[test]
            fn native_to_recent() {
                super::$scenario::<Native, Recent>();
            }
            #[test]
            fn recent_to_native() {
                super::$scenario::<Recent, Native>();
            }
        }
    };
}

pairings!(messages_decrypt_after_distribution);
pairings!(late_distribution_starts_at_the_current_iteration);
pairings!(out_of_order_delivery_and_replay);
pairings!(distributions_and_senders_are_isolated);
pairings!(redistribution_does_not_rewind_the_chain);
pairings!(sender_restart_replaces_the_chain);
pairings!(records_continue_in_the_other_implementation);

mod receivers_agree_on_random_delivery {
    use super::*;
    #[test]
    fn native_sender() {
        super::receivers_agree_on_random_delivery::<Native>();
    }
    #[test]
    fn oracle_sender() {
        super::receivers_agree_on_random_delivery::<Oracle>();
    }
    #[test]
    fn recent_sender() {
        super::receivers_agree_on_random_delivery::<Recent>();
    }
}
