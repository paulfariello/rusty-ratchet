//! The pending pre key of an unacknowledged session, checked against libsignal v0.109.3: a one
//! time pre key id 0, the creation time behind the 30-day expiry, and the session management
//! fields libsignal keeps in the records.

use std::time::{Duration, SystemTime};

use futures::executor::block_on;
use libsignal_protocol_recent as pq_oracle;
use prost::Message as _;
use rand::rng;
use rand09::rng as pq_oracle_rng;

use super::pq::{
    native_bundle, oracle_bundle, pq_oracle_addr, PqBundle, PqNative, PqOracle, PqParty, ALICE_ACI,
    BOB_ACI,
};
use super::*;
use crate::proto;

const POLICY: native::ProtocolPolicy = native::ProtocolPolicy::PqRequired;
const CREATED: u64 = 1_750_000_000;
const MAX_AGE: u64 = 30 * 24 * 60 * 60;
const KYBER: u32 = 1;

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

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

trait Clocked: PqParty {
    fn start_session_at(
        &mut self,
        remote: &Address,
        bundle: &PqBundle,
        now: SystemTime,
    ) -> std::result::Result<(), String>;
    fn encrypt_at(
        &mut self,
        remote: &Address,
        plaintext: &[u8],
        now: SystemTime,
    ) -> std::result::Result<Msg, String>;
    /// Whether encrypting at `now` fails as an expired session does: `SessionNotFound`.
    fn refused_as_session_not_found(&mut self, remote: &Address, now: SystemTime) -> bool;
}

/// The refusal leaves the stored record as it was.
fn assert_expired<C: Clocked>(party: &mut C, remote: &Address, now: SystemTime) {
    let before = party.session_record(remote);
    assert!(party.refused_as_session_not_found(remote, now));
    assert_eq!(party.session_record(remote), before);
}

impl Clocked for PqNative {
    fn refused_as_session_not_found(&mut self, remote: &Address, now: SystemTime) -> bool {
        matches!(
            native::message_encrypt_at(
                b"refused",
                &native_addr(remote),
                Some(&native_addr(&self.address())),
                &mut self.store,
                POLICY,
                now,
                &mut rng(),
            ),
            Err(Error::SessionNotFound(_))
        )
    }

    fn start_session_at(
        &mut self,
        remote: &Address,
        bundle: &PqBundle,
        now: SystemTime,
    ) -> std::result::Result<(), String> {
        native::process_pq_prekey_bundle_at(
            &native_addr(remote),
            &mut self.store,
            &native_bundle(bundle)?,
            now,
            &mut rng(),
        )
        .map_err(|e| e.to_string())
    }

    fn encrypt_at(
        &mut self,
        remote: &Address,
        plaintext: &[u8],
        now: SystemTime,
    ) -> std::result::Result<Msg, String> {
        let message = native::message_encrypt_at(
            plaintext,
            &native_addr(remote),
            Some(&native_addr(&self.address())),
            &mut self.store,
            POLICY,
            now,
            &mut rng(),
        )
        .map_err(|e| e.to_string())?;
        Ok(Msg {
            prekey: message.is_prekey(),
            bytes: message.serialized().to_vec(),
        })
    }
}

impl Clocked for PqOracle {
    fn refused_as_session_not_found(&mut self, remote: &Address, now: SystemTime) -> bool {
        matches!(
            block_on(pq_oracle::message_encrypt(
                b"refused",
                &pq_oracle_addr(remote),
                &pq_oracle_addr(&self.address()),
                &mut self.store.session_store,
                &mut self.store.identity_store,
                now,
                &mut pq_oracle_rng(),
            )),
            Err(pq_oracle::SignalProtocolError::SessionNotFound(_))
        )
    }

    fn start_session_at(
        &mut self,
        remote: &Address,
        bundle: &PqBundle,
        now: SystemTime,
    ) -> std::result::Result<(), String> {
        block_on(pq_oracle::process_prekey_bundle(
            &pq_oracle_addr(remote),
            &pq_oracle_addr(&self.address()),
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &oracle_bundle(remote, bundle)?,
            now,
            &mut pq_oracle_rng(),
        ))
        .map_err(|e| e.to_string())
    }

    fn encrypt_at(
        &mut self,
        remote: &Address,
        plaintext: &[u8],
        now: SystemTime,
    ) -> std::result::Result<Msg, String> {
        let message = block_on(pq_oracle::message_encrypt(
            plaintext,
            &pq_oracle_addr(remote),
            &pq_oracle_addr(&self.address()),
            &mut self.store.session_store,
            &mut self.store.identity_store,
            now,
            &mut pq_oracle_rng(),
        ))
        .map_err(|e| e.to_string())?;
        Ok(Msg {
            prekey: matches!(
                message,
                pq_oracle::CiphertextMessage::PreKeySignalMessage(_)
            ),
            bytes: message.serialize().to_vec(),
        })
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

/// libsignal refuses to send on a session the peer has not acknowledged for more than 30
/// days: its pre key messages likely name pre keys the peer has rotated out.
fn unacknowledged_session_expires_after_thirty_days<A: Clocked, C: Clocked>() {
    let mut alice = A::generate(ALICE_ACI, 1);
    let bob = PqNative::generate(BOB_ACI, 2);
    alice
        .start_session_at(&bob.address(), &bob.bundle(Some(1), KYBER), at(CREATED))
        .expect("session from bundle");
    let record = alice.session_record(&bob.address());
    let carried = || {
        C::adopt(
            ALICE_ACI,
            1,
            &alice.identity_pair(),
            &bob.address(),
            &record,
        )
    };

    let last_day = carried()
        .encrypt_at(&bob.address(), b"hello", at(CREATED + MAX_AGE))
        .expect("still fresh");
    assert_eq!(offered_pre_key(&last_day), Some(1.into()));
    assert_expired(&mut carried(), &bob.address(), at(CREATED + MAX_AGE + 1));
}

fn acknowledged_session_never_expires<A: Clocked>() {
    let mut alice = A::generate(ALICE_ACI, 1);
    let mut bob = PqNative::generate(BOB_ACI, 2);
    alice
        .start_session_at(&bob.address(), &bob.bundle(Some(1), KYBER), at(CREATED))
        .expect("session from bundle");
    let first = alice
        .encrypt_at(&bob.address(), b"hello", at(CREATED))
        .unwrap();
    bob.decrypt(&alice.address(), &first).unwrap();
    let reply = bob.encrypt(&alice.address(), b"hi");
    alice.decrypt(&bob.address(), &reply).unwrap();

    let later = alice
        .encrypt_at(&bob.address(), b"a year later", at(CREATED + 12 * MAX_AGE))
        .expect("acknowledged sessions do not expire");
    assert!(!later.prekey);
    assert_eq!(
        bob.decrypt(&alice.address(), &later).unwrap(),
        b"a year later"
    );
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
pairs!(unacknowledged_session_expires_after_thirty_days);

mod pending_pre_key_zero_changes_implementation {
    use super::*;

    #[test]
    fn native_record_into_oracle_with_native_peer() {
        super::pending_pre_key_zero_changes_implementation::<PqNative, PqOracle, PqNative>();
    }

    #[test]
    fn native_record_into_oracle_with_oracle_peer() {
        super::pending_pre_key_zero_changes_implementation::<PqNative, PqOracle, PqOracle>();
    }

    #[test]
    fn oracle_record_into_native_with_native_peer() {
        super::pending_pre_key_zero_changes_implementation::<PqOracle, PqNative, PqNative>();
    }

    #[test]
    fn oracle_record_into_native_with_oracle_peer() {
        super::pending_pre_key_zero_changes_implementation::<PqOracle, PqNative, PqOracle>();
    }
}

mod acknowledged_session_never_expires {
    use super::*;

    #[test]
    fn native() {
        super::acknowledged_session_never_expires::<PqNative>();
    }

    #[test]
    fn oracle() {
        super::acknowledged_session_never_expires::<PqOracle>();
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

/// Without a clock the initiators stamp the current time (whole seconds, as the record keeps
/// it), as libsignal does, so libsignal expires the session 30 days later.
#[test]
fn initiation_without_clock_stamps_the_current_time() {
    let mut alice = PqNative::generate(ALICE_ACI, 1);
    let bob = PqNative::generate(BOB_ACI, 2);
    let before = SystemTime::now();
    alice
        .start_session(&bob.address(), &bob.bundle(Some(1), KYBER))
        .unwrap();
    let record = alice.session_record(&bob.address());
    let carried = || {
        PqOracle::adopt(
            ALICE_ACI,
            1,
            &alice.identity_pair(),
            &bob.address(),
            &record,
        )
    };
    let max_age = Duration::from_secs(MAX_AGE);

    let second = Duration::from_secs(1);

    assert!(carried()
        .encrypt_at(&bob.address(), b"hello", before + max_age - second)
        .is_ok());
    assert_expired(
        &mut carried(),
        &bob.address(),
        SystemTime::now() + max_age + second,
    );
}

/// The encrypting functions without a clock never expire a session, as in 0.1.0. With one, a
/// session recorded without its creation time (by 0.1.0) reads as created at the epoch and is
/// expired, as libsignal reads it.
#[test]
fn encryption_without_clock_never_expires() {
    let mut alice = PqNative::generate(ALICE_ACI, 1);
    let mut bob = PqNative::generate(BOB_ACI, 2);
    alice
        .start_session_at(&bob.address(), &bob.bundle(Some(1), KYBER), at(0))
        .unwrap();
    assert_expired(&mut alice, &bob.address(), at(MAX_AGE + 1));
    let first = alice.encrypt(&bob.address(), b"hello");
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");
}

#[test]
fn creation_time_after_now_does_not_expire() {
    let mut alice = PqNative::generate(ALICE_ACI, 1);
    let bob = PqNative::generate(BOB_ACI, 2);
    alice
        .start_session_at(&bob.address(), &bob.bundle(Some(1), KYBER), at(CREATED))
        .unwrap();
    assert!(alice
        .encrypt_at(&bob.address(), b"hello", at(CREATED - MAX_AGE))
        .is_ok());
}

/// Before the epoch counts as the epoch, as libsignal clamps it, for creation and for `now`.
#[test]
fn times_before_1970_count_as_the_epoch() {
    let before_1970 = SystemTime::UNIX_EPOCH - Duration::from_secs(MAX_AGE);
    let mut alice = PqNative::generate(ALICE_ACI, 1);
    let bob = PqNative::generate(BOB_ACI, 2);
    alice
        .start_session_at(&bob.address(), &bob.bundle(Some(1), KYBER), before_1970)
        .unwrap();
    assert!(alice
        .encrypt_at(&bob.address(), b"hello", before_1970)
        .is_ok());
    assert!(alice
        .encrypt_at(&bob.address(), b"hello", at(MAX_AGE))
        .is_ok());
    assert_expired(&mut alice, &bob.address(), at(MAX_AGE + 1));
}

fn session_of(record: &[u8]) -> proto::SessionStructure {
    proto::RecordStructure::decode(record)
        .unwrap()
        .current_session
        .take()
        .unwrap()
}

#[test]
fn creation_time_round_trips_with_libsignal() {
    let mut alice = PqOracle::generate(ALICE_ACI, 1);
    let bob = PqNative::generate(BOB_ACI, 2);
    alice
        .start_session_at(&bob.address(), &bob.bundle(Some(1), KYBER), at(CREATED))
        .unwrap();
    let written = alice.session_record(&bob.address());
    let pending = session_of(&written).pending_pre_key.take().unwrap();
    assert_eq!(pending.timestamp, CREATED);
    assert_eq!(
        native::SessionRecord::deserialize(&written)
            .unwrap()
            .serialize(),
        written
    );

    let mut native = PqNative::generate(ALICE_ACI, 1);
    native
        .start_session_at(&bob.address(), &bob.bundle(Some(1), KYBER), at(CREATED))
        .unwrap();
    let ours = session_of(&native.session_record(&bob.address()))
        .pending_pre_key
        .take()
        .unwrap();
    assert_eq!(ours.timestamp, CREATED);
}

/// libsignal's session management state (the session's origin, the record's last action and
/// direction changes) survives a record's stay in this crate, which does not maintain it.
#[test]
fn libsignal_session_management_fields_survive_this_crate() {
    let mut alice = PqOracle::generate(ALICE_ACI, 1);
    let mut bob = PqNative::generate(BOB_ACI, 2);
    alice
        .start_session(&bob.address(), &bob.bundle(Some(1), KYBER))
        .unwrap();
    let first = alice.encrypt(&bob.address(), b"hello");
    bob.decrypt(&alice.address(), &first).unwrap();
    let reply = bob.encrypt(&alice.address(), b"hi");
    alice.decrypt(&bob.address(), &reply).unwrap();
    let again = alice.encrypt(&bob.address(), b"again");
    bob.decrypt(&alice.address(), &again).unwrap();

    let written = alice.session_record(&bob.address());
    let before = proto::RecordStructure::decode(written.as_slice()).unwrap();
    assert!(before.tahini.is_some());
    assert_ne!(before.current_session.as_ref().unwrap().origin, 0);
    assert_eq!(
        native::SessionRecord::deserialize(&written)
            .unwrap()
            .serialize(),
        written
    );

    let mut carried = PqNative::adopt(
        ALICE_ACI,
        1,
        &alice.identity_pair(),
        &bob.address(),
        &written,
    );
    let msg = carried.encrypt(&bob.address(), b"from the other side");
    bob.decrypt(&carried.address(), &msg).unwrap();
    let reply = bob.encrypt(&carried.address(), b"ok");
    carried.decrypt(&bob.address(), &reply).unwrap();

    let after =
        proto::RecordStructure::decode(carried.session_record(&bob.address()).as_slice()).unwrap();
    assert_eq!(after.tahini, before.tahini);
    assert_eq!(
        after.current_session.as_ref().unwrap().origin,
        before.current_session.as_ref().unwrap().origin
    );
}

/// libsignal resets its direction counter whenever it installs a new active session; this crate
/// drops the state instead, which libsignal reads as its defaults. Kept, a counter at the limit
/// plus one late message on the archived session would make libsignal archive the new session.
#[test]
fn a_new_session_from_this_crate_resets_libsignal_session_management() {
    let mut alice = PqOracle::generate(ALICE_ACI, 1);
    let mut bob = PqNative::generate(BOB_ACI, 2);
    alice
        .start_session(&bob.address(), &bob.bundle(Some(1), 1))
        .unwrap();
    let first = alice.encrypt(&bob.address(), b"hello");
    bob.decrypt(&alice.address(), &first).unwrap();
    let reply = bob.encrypt(&alice.address(), b"hi");
    alice.decrypt(&bob.address(), &reply).unwrap();
    let late = bob.encrypt(&alice.address(), b"late");

    let mut record =
        proto::RecordStructure::decode(alice.session_record(&bob.address()).as_slice()).unwrap();
    record.tahini = Some(proto::TahiniSessionManagementState {
        last_act: 0,
        direction_change_ctr: 5,
    });
    let mut moved = PqNative::adopt(
        ALICE_ACI,
        1,
        &alice.identity_pair(),
        &bob.address(),
        &record.encode_to_vec(),
    );
    moved
        .start_session(&bob.address(), &bob.bundle(Some(2), 2))
        .unwrap();
    let written = moved.session_record(&bob.address());
    assert_eq!(
        proto::RecordStructure::decode(written.as_slice())
            .unwrap()
            .tahini,
        None
    );
    let fresh = std::mem::take(&mut session_of(&written).alice_base_key);

    let mut back = PqOracle::adopt(
        ALICE_ACI,
        1,
        &alice.identity_pair(),
        &bob.address(),
        &written,
    );
    assert_eq!(back.decrypt(&bob.address(), &late).unwrap(), b"late");
    let after = back.session_record(&bob.address());
    assert_eq!(session_of(&after).alice_base_key, fresh);
}

/// The same reset when the new session comes from a pre key message this crate receives.
#[test]
fn a_received_pre_key_message_resets_libsignal_session_management() {
    let mut alice = PqNative::generate(ALICE_ACI, 1);
    let mut bob = PqNative::generate(BOB_ACI, 2);
    alice
        .start_session(&bob.address(), &bob.bundle(Some(1), 1))
        .unwrap();
    let first = alice.encrypt(&bob.address(), b"hello");
    bob.decrypt(&alice.address(), &first).unwrap();

    let key = native_addr(&alice.address()).to_string();
    let mut record = proto::RecordStructure::decode(bob.store.sessions[&key].as_slice()).unwrap();
    record.tahini = Some(proto::TahiniSessionManagementState {
        last_act: 0,
        direction_change_ctr: 5,
    });
    bob.store
        .sessions
        .insert(key.clone(), record.encode_to_vec());

    alice
        .start_session(&bob.address(), &bob.bundle(Some(2), 2))
        .unwrap();
    let second = alice.encrypt(&bob.address(), b"again");
    assert_eq!(bob.decrypt(&alice.address(), &second).unwrap(), b"again");
    let written = proto::RecordStructure::decode(bob.store.sessions[&key].as_slice()).unwrap();
    assert_eq!(written.tahini, None);
    assert_eq!(written.previous_sessions.len(), 1);
}
