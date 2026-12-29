//! The pending pre key of an unacknowledged session, checked against libsignal v0.109.3.

use futures::executor::block_on;
use libsignal_protocol_recent as pq_oracle;
use rand::rng;
use rand09::rng as pq_oracle_rng;

use super::pq::{PqNative, PqOracle, PqParty, ALICE_ACI, BOB_ACI};
use super::*;

const KYBER: u32 = 1;

trait WithPreKeyZero: PqParty {
    fn add_pre_key_zero(&mut self);
    fn has_pre_key_zero(&self) -> bool;
}

impl WithPreKeyZero for PqNative {
    fn add_pre_key_zero(&mut self) {
        self.store
            .save_pre_key(&native::PreKeyRecord {
                id: 0.into(),
                key_pair: native::KeyPair::generate(&mut rng()),
            })
            .unwrap();
    }

    fn has_pre_key_zero(&self) -> bool {
        self.store.pre_keys.contains_key(&0)
    }
}

impl WithPreKeyZero for PqOracle {
    fn add_pre_key_zero(&mut self) {
        use pq_oracle::PreKeyStore as _;
        let key_pair = pq_oracle::KeyPair::generate(&mut pq_oracle_rng());
        block_on(
            self.store
                .save_pre_key(0.into(), &pq_oracle::PreKeyRecord::new(0.into(), &key_pair)),
        )
        .unwrap();
    }

    fn has_pre_key_zero(&self) -> bool {
        use pq_oracle::PreKeyStore as _;
        block_on(self.store.get_pre_key(0.into())).is_ok()
    }
}

fn offered_pre_key(msg: &Msg) -> Option<native::PreKeyId> {
    assert!(msg.prekey);
    PreKeyMessage::try_from(msg.bytes.as_slice())
        .unwrap()
        .pre_key_id()
}

/// Signal clients draw pre key ids modulo 2^24, so a bundle may offer id 0.
fn pre_key_zero_is_offered_and_consumed<A: WithPreKeyZero, B: WithPreKeyZero>() {
    let mut alice = A::generate(ALICE_ACI, 1);
    let mut bob = B::generate(BOB_ACI, 2);
    bob.add_pre_key_zero();
    alice
        .start_session(&bob.address(), &bob.bundle(Some(0), KYBER))
        .expect("session from bundle");

    let first = alice.encrypt(&bob.address(), b"hello");
    assert_eq!(offered_pre_key(&first), Some(0.into()));
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");
    assert!(!bob.has_pre_key_zero());

    let reply = bob.encrypt(&alice.address(), b"hi");
    assert_eq!(alice.decrypt(&bob.address(), &reply).unwrap(), b"hi");
}

/// The initiator's record keeps the offered id 0 whichever implementation wrote it.
fn pending_pre_key_zero_changes_implementation<
    A: WithPreKeyZero,
    C: WithPreKeyZero,
    B: WithPreKeyZero,
>() {
    let mut alice = A::generate(ALICE_ACI, 1);
    let mut bob = B::generate(BOB_ACI, 2);
    bob.add_pre_key_zero();
    alice
        .start_session(&bob.address(), &bob.bundle(Some(0), KYBER))
        .expect("session from bundle");
    let record = alice.session_record(&bob.address());
    let mut carried = C::adopt(
        ALICE_ACI,
        1,
        &alice.identity_pair(),
        &bob.address(),
        &record,
    );

    let first = carried.encrypt(&bob.address(), b"hello");
    assert_eq!(offered_pre_key(&first), Some(0.into()));
    assert_eq!(bob.decrypt(&carried.address(), &first).unwrap(), b"hello");
    assert!(!bob.has_pre_key_zero());
}

macro_rules! pairs {
    ($scenario:ident) => {
        mod $scenario {
            use super::*;
            #[test]
            fn native_to_native() {
                super::$scenario::<PqNative, PqNative>();
            }
            #[test]
            fn native_to_oracle() {
                super::$scenario::<PqNative, PqOracle>();
            }
            #[test]
            fn oracle_to_native() {
                super::$scenario::<PqOracle, PqNative>();
            }
            #[test]
            fn oracle_to_oracle() {
                super::$scenario::<PqOracle, PqOracle>();
            }
        }
    };
}

pairs!(pre_key_zero_is_offered_and_consumed);

mod pending_pre_key_zero_changes_implementation {
    use super::*;

    #[test]
    fn oracle_record_into_native_with_native_peer() {
        super::pending_pre_key_zero_changes_implementation::<PqOracle, PqNative, PqNative>();
    }

    #[test]
    fn oracle_record_into_native_with_oracle_peer() {
        super::pending_pre_key_zero_changes_implementation::<PqOracle, PqNative, PqOracle>();
    }
}

#[test]
fn v3_session_offers_pre_key_zero_to_native_and_libsignal_v0_20() {
    let mut alice = Native::generate("alice@example.org", 111);
    let mut native_bob = Native::generate("bob@example.org", 222);
    native_bob
        .store
        .save_pre_key(&native::PreKeyRecord {
            id: 0.into(),
            key_pair: native::KeyPair::generate(&mut rng()),
        })
        .unwrap();
    alice
        .start_session(&native_bob.address(), &native_bob.bundle_for_pre_key(0))
        .unwrap();
    let first = alice.encrypt(&native_bob.address(), b"hello");
    assert_eq!(offered_pre_key(&first), Some(0.into()));
    assert_eq!(
        native_bob.decrypt(&alice.address(), &first).unwrap(),
        b"hello"
    );
    assert!(!native_bob.has_pre_key(0));

    use oracle::PreKeyStore as _;
    let mut alice = Native::generate("alice@example.org", 111);
    let mut oracle_bob = Oracle::generate("bob@example.org", 333);
    let key_pair = oracle::KeyPair::generate(&mut oracle_rng());
    block_on(oracle_bob.store.save_pre_key(
        0.into(),
        &oracle::PreKeyRecord::new(0.into(), &key_pair),
        None,
    ))
    .unwrap();
    let bundle = Bundle {
        pre_key_id: 0,
        pre_key: key_pair.public_key.serialize().to_vec(),
        ..oracle_bob.bundle()
    };
    alice.start_session(&oracle_bob.address(), &bundle).unwrap();
    let first = alice.encrypt(&oracle_bob.address(), b"hello");
    assert_eq!(offered_pre_key(&first), Some(0.into()));
    assert_eq!(
        oracle_bob.decrypt(&alice.address(), &first).unwrap(),
        b"hello"
    );
    assert!(!oracle_bob.has_pre_key(0));
}
