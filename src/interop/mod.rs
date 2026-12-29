//! This crate's implementation is checked against libsignal as an oracle: every
//! scenario runs with each pairing of the two implementations.

use std::collections::{HashMap, HashSet};
use std::convert::TryFrom;

use futures::executor::block_on;
use libsignal_protocol as oracle;
use rand::seq::SliceRandom;
use rand::{rng, RngExt};
use rand07::thread_rng as oracle_rng;

use super::error::{Error, Result};
use super::message::{PreKeyMessage, RatchetMessage};
use super::state::MAX_MESSAGE_KEYS;
use super::store::CryptoStore;
use crate as native;

mod addresses;
mod errors;
mod fingerprint;
mod golden;
mod hostile;
mod kem;
mod limits;
#[cfg(feature = "message-backup")]
mod message_backup;
#[cfg(feature = "message-backup")]
mod message_backup_fixtures;
mod pending_pre_key;
mod pq;
mod pq_hostile;
mod retry;
#[cfg(feature = "sealed-sender")]
mod sealed_sender;
#[cfg(feature = "sender-keys")]
mod sender_keys;
mod wire;

type Address = (String, u32);

const FIXED_TIMESTAMP: u64 = 1_700_000_000;

#[derive(Clone)]
struct Bundle {
    device_id: u32,
    identity: Vec<u8>,
    signed_pre_key_id: u32,
    signed_pre_key: Vec<u8>,
    signature: Vec<u8>,
    pre_key_id: u32,
    pre_key: Vec<u8>,
}

#[derive(Clone)]
struct Msg {
    prekey: bool,
    bytes: Vec<u8>,
}

#[derive(Clone, Default)]
struct Snapshot {
    name: String,
    device: u32,
    identity_pair: Vec<u8>,
    pre_keys: Vec<(u32, Vec<u8>)>,
    signed_pre_keys: Vec<(u32, Vec<u8>)>,
    sessions: Vec<(String, u32, Vec<u8>)>,
    identities: Vec<(String, u32, Vec<u8>)>,
}

/// What a conversation needs from either side, whatever the protocol version.
trait Peer {
    fn address(&self) -> Address;
    fn encrypt(&mut self, remote: &Address, plaintext: &[u8]) -> Msg;
    fn decrypt(&mut self, remote: &Address, msg: &Msg) -> std::result::Result<Vec<u8>, String>;
}

trait Party: Peer + Sized {
    fn generate(name: &str, device: u32) -> Self;
    fn from_snapshot(snapshot: &Snapshot) -> Self;
    fn snapshot(&self, remotes: &[Address]) -> Snapshot;
    fn bundle(&self) -> Bundle;
    fn start_session(
        &mut self,
        remote: &Address,
        bundle: &Bundle,
    ) -> std::result::Result<(), String>;
    fn has_pre_key(&self, id: u32) -> bool;
}

#[derive(Default)]
struct MemStore {
    identity_pair: Vec<u8>,
    registration_id: u32,
    identities: HashMap<String, Vec<u8>>,
    sessions: HashMap<String, Vec<u8>>,
    pre_keys: HashMap<u32, Vec<u8>>,
    signed_pre_keys: HashMap<u32, Vec<u8>>,
    kyber_pre_keys: HashMap<u32, (Vec<u8>, native::KyberPreKeyKind)>,
    last_resort_uses: HashSet<(u32, u32, [u8; 33])>,
}

fn store_err(what: &str) -> Error {
    Error::store(what.to_string())
}

impl CryptoStore for MemStore {
    fn get_identity_key_pair(&self) -> Result<native::IdentityKeyPair> {
        native::IdentityKeyPair::try_from(self.identity_pair.as_slice())
    }

    fn get_local_registration_id(&self) -> Result<u32> {
        Ok(self.registration_id)
    }

    fn save_identity(
        &mut self,
        address: &native::ProtocolAddress,
        identity: &native::IdentityKey,
    ) -> Result<bool> {
        let new = identity.serialize().to_vec();
        let replaced = self
            .identities
            .insert(address.to_string(), new.clone())
            .is_some_and(|old| old != new);
        Ok(replaced)
    }

    fn is_trusted_identity(
        &self,
        address: &native::ProtocolAddress,
        identity: &native::IdentityKey,
    ) -> Result<bool> {
        Ok(self
            .identities
            .get(&address.to_string())
            .is_none_or(|stored| *stored == identity.serialize()))
    }

    fn load_session(
        &self,
        address: &native::ProtocolAddress,
    ) -> Result<Option<native::SessionRecord>> {
        self.sessions
            .get(&address.to_string())
            .map(|bytes| native::SessionRecord::deserialize(bytes))
            .transpose()
    }

    fn store_session(
        &mut self,
        address: &native::ProtocolAddress,
        record: &native::SessionRecord,
    ) -> Result<()> {
        self.sessions
            .insert(address.to_string(), record.serialize());
        Ok(())
    }

    fn get_pre_key(&self, id: native::PreKeyId) -> Result<native::PreKeyRecord> {
        self.pre_keys
            .get(&u32::from(id))
            .ok_or_else(|| store_err("pre key not found"))
            .and_then(|bytes| native::PreKeyRecord::deserialize(bytes))
    }

    fn save_pre_key(&mut self, record: &native::PreKeyRecord) -> Result<()> {
        self.pre_keys.insert(record.id.into(), record.serialize());
        Ok(())
    }

    fn remove_pre_key(&mut self, id: native::PreKeyId) -> Result<()> {
        self.pre_keys.remove(&u32::from(id));
        Ok(())
    }

    fn get_signed_pre_key(&self, id: native::SignedPreKeyId) -> Result<native::SignedPreKeyRecord> {
        self.signed_pre_keys
            .get(&u32::from(id))
            .ok_or_else(|| store_err("signed pre key not found"))
            .and_then(|bytes| native::SignedPreKeyRecord::deserialize(bytes))
    }

    fn save_signed_pre_key(&mut self, record: &native::SignedPreKeyRecord) -> Result<()> {
        self.signed_pre_keys
            .insert(record.id.into(), record.serialize());
        Ok(())
    }

    fn get_kyber_pre_key(&self, id: native::KyberPreKeyId) -> Result<native::KyberPreKeyRecord> {
        self.kyber_pre_keys
            .get(&u32::from(id))
            .ok_or_else(|| store_err("kyber pre key not found"))
            .and_then(|(bytes, _)| native::KyberPreKeyRecord::deserialize(bytes))
    }

    fn save_kyber_pre_key(
        &mut self,
        record: &native::KyberPreKeyRecord,
        kind: native::KyberPreKeyKind,
    ) -> Result<()> {
        self.kyber_pre_keys
            .insert(record.id.into(), (record.serialize(), kind));
        Ok(())
    }

    fn mark_kyber_pre_key_used(
        &mut self,
        id: native::KyberPreKeyId,
        signed_pre_key_id: native::SignedPreKeyId,
        base_key: &native::PublicKey,
    ) -> Result<()> {
        let id = u32::from(id);
        match self.kyber_pre_keys.get(&id) {
            Some((_, native::KyberPreKeyKind::OneTime)) => {
                self.kyber_pre_keys.remove(&id);
                Ok(())
            }
            Some((_, native::KyberPreKeyKind::LastResort)) => {
                let use_ = (id, signed_pre_key_id.into(), base_key.serialize());
                if self.last_resort_uses.insert(use_) {
                    Ok(())
                } else {
                    Err(store_err(
                        "last resort kyber pre key reused with the same base key",
                    ))
                }
            }
            None => Err(store_err("kyber pre key not found")),
        }
    }
}

struct Native {
    name: String,
    device: u32,
    store: MemStore,
}

fn native_addr(remote: &Address) -> native::ProtocolAddress {
    native::ProtocolAddress::new(remote.0.to_string(), remote.1.into())
}

impl Native {
    fn bundle_for_pre_key(&self, pre_key_id: u32) -> Bundle {
        let identity = self.store.get_identity_key_pair().unwrap();
        let spk = self.store.get_signed_pre_key(1.into()).unwrap();
        let pre_key = self.store.get_pre_key(pre_key_id.into()).unwrap();
        Bundle {
            device_id: self.device,
            identity: identity.identity_key().serialize().to_vec(),
            signed_pre_key_id: 1,
            signed_pre_key: spk.key_pair.public_key.serialize().to_vec(),
            signature: spk.signature,
            pre_key_id,
            pre_key: pre_key.key_pair.public_key.serialize().to_vec(),
        }
    }
}

impl Peer for Native {
    fn address(&self) -> Address {
        (self.name.clone(), self.device)
    }

    fn encrypt(&mut self, remote: &Address, plaintext: &[u8]) -> Msg {
        let message = native::message_encrypt(plaintext, &native_addr(remote), &mut self.store)
            .expect("native encrypt");
        Msg {
            prekey: message.is_prekey(),
            bytes: message.serialized().to_vec(),
        }
    }

    fn decrypt(&mut self, remote: &Address, msg: &Msg) -> std::result::Result<Vec<u8>, String> {
        let message =
            native::CiphertextMessage::parse(msg.prekey, &msg.bytes).map_err(|e| e.to_string())?;
        native::message_decrypt(&message, &native_addr(remote), &mut self.store, &mut rng())
            .map(|(plaintext, _)| plaintext)
            .map_err(|e| e.to_string())
    }
}

impl Party for Native {
    fn generate(name: &str, device: u32) -> Self {
        let mut rng = rng();
        let identity = native::IdentityKeyPair::generate(&mut rng);
        let mut store = MemStore {
            identity_pair: identity.serialize().to_vec(),
            registration_id: device,
            ..Default::default()
        };
        store
            .save_signed_pre_key(&native::SignedPreKeyRecord::generate(
                1.into(),
                FIXED_TIMESTAMP,
                &identity,
                &mut rng,
            ))
            .unwrap();
        for id in 1..=5u32 {
            store
                .save_pre_key(&native::PreKeyRecord {
                    id: id.into(),
                    key_pair: native::KeyPair::generate(&mut rng),
                })
                .unwrap();
        }
        Self {
            name: name.to_string(),
            device,
            store,
        }
    }

    fn from_snapshot(s: &Snapshot) -> Self {
        let mut store = MemStore {
            identity_pair: s.identity_pair.clone(),
            registration_id: s.device,
            ..Default::default()
        };
        store.pre_keys = s.pre_keys.iter().cloned().collect();
        store.signed_pre_keys = s.signed_pre_keys.iter().cloned().collect();
        for (name, device, bytes) in &s.sessions {
            store
                .sessions
                .insert(format!("{name}.{device}"), bytes.clone());
        }
        for (name, device, bytes) in &s.identities {
            store
                .identities
                .insert(format!("{name}.{device}"), bytes.clone());
        }
        Self {
            name: s.name.clone(),
            device: s.device,
            store,
        }
    }

    fn snapshot(&self, remotes: &[Address]) -> Snapshot {
        let mut snapshot = Snapshot {
            name: self.name.clone(),
            device: self.device,
            identity_pair: self.store.identity_pair.clone(),
            pre_keys: self
                .store
                .pre_keys
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect(),
            signed_pre_keys: self
                .store
                .signed_pre_keys
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect(),
            ..Default::default()
        };
        for (name, device) in remotes {
            let key = format!("{name}.{device}");
            if let Some(bytes) = self.store.sessions.get(&key) {
                snapshot
                    .sessions
                    .push((name.to_string(), *device, bytes.clone()));
            }
            if let Some(bytes) = self.store.identities.get(&key) {
                snapshot
                    .identities
                    .push((name.to_string(), *device, bytes.clone()));
            }
        }
        snapshot
    }

    fn bundle(&self) -> Bundle {
        self.bundle_for_pre_key(1)
    }

    fn start_session(&mut self, remote: &Address, b: &Bundle) -> std::result::Result<(), String> {
        let public_key =
            |bytes: &[u8]| native::PublicKey::deserialize(bytes).map_err(|e| e.to_string());
        let bundle = native::PreKeyBundle {
            pre_key: Some((b.pre_key_id.into(), public_key(&b.pre_key)?)),
            signed_pre_key_id: b.signed_pre_key_id.into(),
            signed_pre_key_public: public_key(&b.signed_pre_key)?,
            signed_pre_key_signature: b.signature.clone(),
            identity_key: native::IdentityKey::decode(&b.identity).map_err(|e| e.to_string())?,
        };
        native::process_prekey_bundle(&native_addr(remote), &mut self.store, &bundle, &mut rng())
            .map_err(|e| e.to_string())
    }

    fn has_pre_key(&self, id: u32) -> bool {
        self.store.pre_keys.contains_key(&id)
    }
}

struct Oracle {
    name: String,
    device: u32,
    store: oracle::InMemSignalProtocolStore,
    identity: oracle::IdentityKeyPair,
    pre_keys: Vec<u32>,
}

fn oracle_addr(remote: &Address) -> oracle::ProtocolAddress {
    oracle::ProtocolAddress::new(remote.0.to_string(), remote.1.into())
}

impl Peer for Oracle {
    fn address(&self) -> Address {
        (self.name.clone(), self.device)
    }

    fn encrypt(&mut self, remote: &Address, plaintext: &[u8]) -> Msg {
        let message = block_on(oracle::message_encrypt(
            plaintext,
            &oracle_addr(remote),
            &mut self.store.session_store,
            &mut self.store.identity_store,
            None,
        ))
        .expect("oracle encrypt");
        match message {
            oracle::CiphertextMessage::PreKeySignalMessage(m) => Msg {
                prekey: true,
                bytes: m.serialized().to_vec(),
            },
            oracle::CiphertextMessage::SignalMessage(m) => Msg {
                prekey: false,
                bytes: m.serialized().to_vec(),
            },
            _ => unreachable!(),
        }
    }

    fn decrypt(&mut self, remote: &Address, msg: &Msg) -> std::result::Result<Vec<u8>, String> {
        let message = if msg.prekey {
            oracle::CiphertextMessage::PreKeySignalMessage(
                oracle::PreKeySignalMessage::try_from(msg.bytes.as_slice())
                    .map_err(|e| e.to_string())?,
            )
        } else {
            oracle::CiphertextMessage::SignalMessage(
                oracle::SignalMessage::try_from(msg.bytes.as_slice()).map_err(|e| e.to_string())?,
            )
        };
        block_on(oracle::message_decrypt(
            &message,
            &oracle_addr(remote),
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &mut self.store.pre_key_store,
            &mut self.store.signed_pre_key_store,
            &mut oracle_rng(),
            None,
        ))
        .map_err(|e| e.to_string())
    }
}

impl Party for Oracle {
    fn generate(name: &str, device: u32) -> Self {
        use oracle::{PreKeyStore as _, SignedPreKeyStore as _};
        let mut rng = oracle_rng();
        let identity = oracle::IdentityKeyPair::generate(&mut rng);
        let mut store = oracle::InMemSignalProtocolStore::new(identity, device).unwrap();
        let spk = oracle::KeyPair::generate(&mut rng);
        let signature = identity
            .private_key()
            .calculate_signature(&spk.public_key.serialize(), &mut rng)
            .unwrap();
        block_on(store.save_signed_pre_key(
            1.into(),
            &oracle::SignedPreKeyRecord::new(1.into(), FIXED_TIMESTAMP, &spk, &signature),
            None,
        ))
        .unwrap();
        for id in 1..=5u32 {
            block_on(store.save_pre_key(
                id.into(),
                &oracle::PreKeyRecord::new(id.into(), &oracle::KeyPair::generate(&mut rng)),
                None,
            ))
            .unwrap();
        }
        Self {
            name: name.to_string(),
            device,
            store,
            identity,
            pre_keys: (1..=5).collect(),
        }
    }

    fn from_snapshot(s: &Snapshot) -> Self {
        use oracle::{
            IdentityKeyStore as _, PreKeyStore as _, SessionStore as _, SignedPreKeyStore as _,
        };
        let identity = oracle::IdentityKeyPair::try_from(s.identity_pair.as_slice()).unwrap();
        let mut store = oracle::InMemSignalProtocolStore::new(identity, s.device).unwrap();
        for (id, bytes) in &s.pre_keys {
            block_on(store.save_pre_key(
                (*id).into(),
                &oracle::PreKeyRecord::deserialize(bytes).unwrap(),
                None,
            ))
            .unwrap();
        }
        for (id, bytes) in &s.signed_pre_keys {
            block_on(store.save_signed_pre_key(
                (*id).into(),
                &oracle::SignedPreKeyRecord::deserialize(bytes).unwrap(),
                None,
            ))
            .unwrap();
        }
        for (name, device, bytes) in &s.sessions {
            block_on(store.store_session(
                &oracle_addr(&(name.clone(), *device)),
                &oracle::SessionRecord::deserialize(bytes).unwrap(),
                None,
            ))
            .unwrap();
        }
        for (name, device, bytes) in &s.identities {
            block_on(store.save_identity(
                &oracle_addr(&(name.clone(), *device)),
                &oracle::IdentityKey::decode(bytes).unwrap(),
                None,
            ))
            .unwrap();
        }
        Self {
            name: s.name.clone(),
            device: s.device,
            store,
            identity,
            pre_keys: s.pre_keys.iter().map(|(id, _)| *id).collect(),
        }
    }

    fn snapshot(&self, remotes: &[Address]) -> Snapshot {
        use oracle::{
            IdentityKeyStore as _, PreKeyStore as _, SessionStore as _, SignedPreKeyStore as _,
        };
        let mut snapshot = Snapshot {
            name: self.name.clone(),
            device: self.device,
            identity_pair: self.identity.serialize().to_vec(),
            ..Default::default()
        };
        for id in &self.pre_keys {
            if let Ok(record) = block_on(self.store.get_pre_key((*id).into(), None)) {
                snapshot.pre_keys.push((*id, record.serialize().unwrap()));
            }
        }
        let spk = block_on(self.store.get_signed_pre_key(1.into(), None)).unwrap();
        snapshot.signed_pre_keys.push((1, spk.serialize().unwrap()));
        for (name, device) in remotes {
            let address = oracle_addr(&(name.clone(), *device));
            if let Some(record) = block_on(self.store.load_session(&address, None)).unwrap() {
                snapshot
                    .sessions
                    .push((name.to_string(), *device, record.serialize().unwrap()));
            }
            if let Some(identity) = block_on(self.store.get_identity(&address, None)).unwrap() {
                snapshot.identities.push((
                    name.to_string(),
                    *device,
                    identity.serialize().to_vec(),
                ));
            }
        }
        snapshot
    }

    fn bundle(&self) -> Bundle {
        use oracle::{PreKeyStore as _, SignedPreKeyStore as _};
        let spk = block_on(self.store.get_signed_pre_key(1.into(), None)).unwrap();
        let pre_key = block_on(self.store.get_pre_key(1.into(), None)).unwrap();
        Bundle {
            device_id: self.device,
            identity: self.identity.identity_key().serialize().to_vec(),
            signed_pre_key_id: 1,
            signed_pre_key: spk.public_key().unwrap().serialize().to_vec(),
            signature: spk.signature().unwrap(),
            pre_key_id: 1,
            pre_key: pre_key.public_key().unwrap().serialize().to_vec(),
        }
    }

    fn start_session(&mut self, remote: &Address, b: &Bundle) -> std::result::Result<(), String> {
        let bundle = oracle::PreKeyBundle::new(
            0,
            b.device_id.into(),
            Some((
                b.pre_key_id.into(),
                oracle::PublicKey::deserialize(&b.pre_key).map_err(|e| e.to_string())?,
            )),
            b.signed_pre_key_id.into(),
            oracle::PublicKey::deserialize(&b.signed_pre_key).map_err(|e| e.to_string())?,
            b.signature.clone(),
            oracle::IdentityKey::decode(&b.identity).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        block_on(oracle::process_prekey_bundle(
            &oracle_addr(remote),
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &bundle,
            &mut oracle_rng(),
            None,
        ))
        .map_err(|e| e.to_string())
    }

    fn has_pre_key(&self, id: u32) -> bool {
        use oracle::PreKeyStore as _;
        block_on(self.store.get_pre_key(id.into(), None)).is_ok()
    }
}

fn connected<A: Party, B: Party>() -> (A, B) {
    let mut alice = A::generate("alice@example.org", 111);
    let bob = B::generate("bob@example.org", 222);
    alice
        .start_session(&bob.address(), &bob.bundle())
        .expect("session from bundle");
    (alice, bob)
}

fn send<S: Party, R: Party>(from: &mut S, to: &mut R, text: &[u8]) -> Vec<u8> {
    let msg = from.encrypt(&to.address(), text);
    to.decrypt(&from.address(), &msg).expect("decrypt")
}

fn established<A: Party, B: Party>() -> (A, B) {
    let (mut alice, mut bob) = connected::<A, B>();
    assert_eq!(send(&mut alice, &mut bob, b"first"), b"first");
    assert_eq!(send(&mut bob, &mut alice, b"reply"), b"reply");
    (alice, bob)
}

fn handshake_and_reply<A: Party, B: Party>() {
    let (mut alice, mut bob) = connected::<A, B>();
    let first = alice.encrypt(&bob.address(), b"hello");
    assert!(first.prekey);
    assert_eq!(first.bytes[0], 0x33);
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");
    assert!(!bob.has_pre_key(1), "one time pre key must be consumed");

    let reply = bob.encrypt(&alice.address(), b"hi");
    assert!(!reply.prekey);
    assert_eq!(alice.decrypt(&bob.address(), &reply).unwrap(), b"hi");
    let next = alice.encrypt(&bob.address(), b"after ack");
    assert!(!next.prekey);
    assert_eq!(bob.decrypt(&alice.address(), &next).unwrap(), b"after ack");
}

fn prekey_messages_until_answered<A: Party, B: Party>() {
    let (mut alice, mut bob) = connected::<A, B>();
    for i in 0..3u8 {
        let msg = alice.encrypt(&bob.address(), &[i]);
        assert!(msg.prekey);
        assert_eq!(bob.decrypt(&alice.address(), &msg).unwrap(), vec![i]);
    }
}

fn prekey_messages_delivered_out_of_order<A: Party, B: Party>() {
    let (mut alice, mut bob) = connected::<A, B>();
    let msgs: Vec<Msg> = (0..4u8)
        .map(|i| alice.encrypt(&bob.address(), &[i]))
        .collect();
    for i in [2usize, 0, 3, 1] {
        assert_eq!(
            bob.decrypt(&alice.address(), &msgs[i]).unwrap(),
            vec![i as u8]
        );
    }
}

fn long_conversation_with_shuffled_delivery<A: Party, B: Party>() {
    let (mut alice, mut bob) = connected::<A, B>();
    shuffled_conversation(&mut alice, &mut bob);
}

/// Random bursts in both directions, shuffled, some held back past later ratchet steps.
fn shuffled_conversation<A: Peer, B: Peer>(alice: &mut A, bob: &mut B) {
    let mut rng = rng();

    let mut held_for_bob: Vec<(Msg, Vec<u8>)> = Vec::new();
    let mut held_for_alice: Vec<(Msg, Vec<u8>)> = Vec::new();
    let mut counter = 0u32;
    let mut bob_ready = false;

    for round in 0..60 {
        let alice_turn = round % 2 == 0 || !bob_ready;
        let burst = rng.random_range(1..5);
        let mut batch: Vec<(Msg, Vec<u8>)> = Vec::new();
        for _ in 0..burst {
            counter += 1;
            let text = format!("message {counter}").into_bytes();
            let msg = if alice_turn {
                alice.encrypt(&bob.address(), &text)
            } else {
                bob.encrypt(&alice.address(), &text)
            };
            batch.push((msg, text));
        }
        batch.shuffle(&mut rng);
        let delayed = if batch.len() > 1 && rng.random_bool(0.3) {
            batch.pop()
        } else {
            None
        };

        let (inbox_of_recipient, other_inbox) = if alice_turn {
            (&mut held_for_bob, &mut held_for_alice)
        } else {
            (&mut held_for_alice, &mut held_for_bob)
        };
        let mut deliveries = std::mem::take(inbox_of_recipient);
        deliveries.extend(batch);
        deliveries.shuffle(&mut rng);
        let _ = other_inbox;
        for (msg, text) in deliveries {
            let result = if alice_turn {
                bob.decrypt(&alice.address(), &msg)
            } else {
                alice.decrypt(&bob.address(), &msg)
            };
            assert_eq!(result.as_deref(), Ok(text.as_slice()), "round {round}");
            if alice_turn {
                bob_ready = true;
            }
        }
        if let Some(late) = delayed {
            if alice_turn {
                held_for_bob.push(late);
            } else {
                held_for_alice.push(late);
            }
        }
    }
}

fn late_message_survives_ratchet_step<A: Party, B: Party>() {
    let (mut alice, mut bob) = established::<A, B>();
    let late = alice.encrypt(&bob.address(), b"late");
    let on_time = alice.encrypt(&bob.address(), b"on time");
    assert_eq!(bob.decrypt(&alice.address(), &on_time).unwrap(), b"on time");
    assert_eq!(send(&mut bob, &mut alice, b"bob"), b"bob");
    assert_eq!(send(&mut alice, &mut bob, b"new chain"), b"new chain");
    assert_eq!(bob.decrypt(&alice.address(), &late).unwrap(), b"late");
}

/// Bob's messages on a session Alice archived while he kept using it: `known` continues the
/// chain she received on (she decrypted `known[1]` before archiving, so `known[i]` carries
/// counter `i + 1` and her chain is at 3), `fresh` is the chain he starts once he reads the
/// message she sent before archiving (`fresh[i]` carries counter `i`).
struct LateOnArchived {
    known: Vec<Msg>,
    fresh: Vec<Msg>,
}

fn late_text(i: usize) -> Vec<u8> {
    format!("late {i}").into_bytes()
}

/// Alice must have a session with Bob that he has not read from yet.
fn late_on_archived<A: Peer, B: Peer>(
    alice: &mut A,
    bob: &mut B,
    restart: impl FnOnce(&mut A),
    known: usize,
    fresh: usize,
) -> LateOnArchived {
    let first = alice.encrypt(&bob.address(), b"first");
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"first");
    let reply = bob.encrypt(&alice.address(), b"reply");
    assert_eq!(alice.decrypt(&bob.address(), &reply).unwrap(), b"reply");
    let ping = alice.encrypt(&bob.address(), b"ping");
    let known: Vec<Msg> = (0..known)
        .map(|i| bob.encrypt(&alice.address(), &late_text(i)))
        .collect();
    if let Some(msg) = known.get(1) {
        assert_eq!(alice.decrypt(&bob.address(), msg).unwrap(), late_text(1));
    }
    restart(alice);
    assert_eq!(bob.decrypt(&alice.address(), &ping).unwrap(), b"ping");
    let fresh = (0..fresh)
        .map(|i| bob.encrypt(&alice.address(), &late_text(i)))
        .collect();
    LateOnArchived { known, fresh }
}

/// Takes Bob's bundle before Alice's first message consumes its one-time pre key.
fn restart_v3<A: Party, B: Party>(bob: &B) -> impl FnOnce(&mut A) {
    let (address, bundle) = (bob.address(), bob.bundle());
    move |alice| {
        alice
            .start_session(&address, &bundle)
            .expect("alice restarts the session");
    }
}

/// The first late message on the known chain jumps as far as the archived session keeps keys.
fn late_message_on_a_known_chain_of_an_archived_session<A: Party, B: Party>() {
    let (mut alice, mut bob) = connected::<A, B>();
    let at_cap = MAX_MESSAGE_KEYS + 2;
    let restart = restart_v3(&bob);
    let late = late_on_archived(&mut alice, &mut bob, restart, at_cap + 1, 0);
    for i in [at_cap, 2, at_cap - 1] {
        assert_eq!(
            alice.decrypt(&bob.address(), &late.known[i]).unwrap(),
            late_text(i)
        );
    }
}

fn late_message_on_a_new_chain_of_an_archived_session<A: Party, B: Party>() {
    let (mut alice, mut bob) = connected::<A, B>();
    let restart = restart_v3(&bob);
    let late = late_on_archived(&mut alice, &mut bob, restart, 0, MAX_MESSAGE_KEYS + 1);
    for i in [MAX_MESSAGE_KEYS, 0, MAX_MESSAGE_KEYS - 1] {
        assert_eq!(
            alice.decrypt(&bob.address(), &late.fresh[i]).unwrap(),
            late_text(i)
        );
    }
}

fn replay_is_rejected<A: Party, B: Party>() {
    let (mut alice, mut bob) = established::<A, B>();
    let msg = alice.encrypt(&bob.address(), b"once");
    assert!(bob.decrypt(&alice.address(), &msg).is_ok());
    assert!(bob.decrypt(&alice.address(), &msg).is_err());
    assert_eq!(send(&mut alice, &mut bob, b"still fine"), b"still fine");
}

fn tampered_message_is_rejected_without_damage<A: Party, B: Party>() {
    let (mut alice, mut bob) = established::<A, B>();
    let msg = alice.encrypt(&bob.address(), b"payload");
    for position in [msg.bytes.len() - 1, msg.bytes.len() / 2, 0] {
        let mut tampered = msg.clone();
        tampered.bytes[position] ^= 0x01;
        assert!(bob.decrypt(&alice.address(), &tampered).is_err());
    }
    assert_eq!(bob.decrypt(&alice.address(), &msg).unwrap(), b"payload");
}

fn forged_bundle_signature_is_rejected<A: Party, B: Party>() {
    let mut alice = A::generate("alice@example.org", 111);
    let bob = B::generate("bob@example.org", 222);
    let mallory = Native::generate("mallory@example.org", 333);
    let mut forged = bob.bundle();
    forged.signature = mallory.bundle().signature;
    assert!(alice.start_session(&bob.address(), &forged).is_err());

    let mut flipped = bob.bundle();
    flipped.signature[10] ^= 0x01;
    assert!(alice.start_session(&bob.address(), &flipped).is_err());
}

fn conversation_continues_after_migrating_alice<A: Party, B: Party, C: Party>() {
    let (alice, mut bob) = established::<A, B>();
    let remote = bob.address();
    let snapshot = alice.snapshot(&[remote]);
    let mut migrated = C::from_snapshot(&snapshot);
    for i in 0..5 {
        let text = format!("after migration {i}").into_bytes();
        assert_eq!(send(&mut migrated, &mut bob, &text), text);
        assert_eq!(send(&mut bob, &mut migrated, &text), text);
    }
}

fn conversation_continues_after_migrating_bob<A: Party, B: Party, C: Party>() {
    let (mut alice, bob) = established::<A, B>();
    let remote = alice.address();
    let snapshot = bob.snapshot(&[remote]);
    let mut migrated = C::from_snapshot(&snapshot);
    for i in 0..5 {
        let text = format!("after migration {i}").into_bytes();
        assert_eq!(send(&mut alice, &mut migrated, &text), text);
        assert_eq!(send(&mut migrated, &mut alice, &text), text);
    }
}

fn migrated_before_first_message<A: Party, B: Party, C: Party>() {
    let (mut alice, bob) = connected::<A, B>();
    let snapshot = bob.snapshot(&[]);
    let mut migrated = C::from_snapshot(&snapshot);
    assert_eq!(send(&mut alice, &mut migrated, b"first"), b"first");
    assert_eq!(send(&mut migrated, &mut alice, b"reply"), b"reply");
}

macro_rules! combos {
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
        }
    };
}

combos!(handshake_and_reply);
combos!(prekey_messages_until_answered);
combos!(prekey_messages_delivered_out_of_order);
combos!(long_conversation_with_shuffled_delivery);
combos!(late_message_survives_ratchet_step);
combos!(replay_is_rejected);
combos!(tampered_message_is_rejected_without_damage);
combos!(forged_bundle_signature_is_rejected);
combos!(late_message_on_a_known_chain_of_an_archived_session);
combos!(late_message_on_a_new_chain_of_an_archived_session);

macro_rules! migrations {
    ($scenario:ident) => {
        mod $scenario {
            use super::*;
            #[test]
            fn oracle_pair_continued_by_native() {
                super::$scenario::<Oracle, Oracle, Native>();
            }
            #[test]
            fn native_pair_continued_by_oracle() {
                super::$scenario::<Native, Native, Oracle>();
            }
            #[test]
            fn mixed_pair_continued_by_native() {
                super::$scenario::<Native, Oracle, Native>();
            }
            #[test]
            fn mixed_pair_continued_by_oracle() {
                super::$scenario::<Oracle, Native, Oracle>();
            }
        }
    };
}

migrations!(conversation_continues_after_migrating_alice);
migrations!(conversation_continues_after_migrating_bob);
migrations!(migrated_before_first_message);

mod keys {
    use super::*;

    #[test]
    fn signatures_verify_across_implementations() {
        let mut rng = rng();
        for _ in 0..50 {
            let native_pair = native::IdentityKeyPair::generate(&mut rng);
            let oracle_pair =
                oracle::IdentityKeyPair::try_from(&native_pair.serialize()[..]).unwrap();
            assert_eq!(
                oracle_pair.public_key().serialize()[..],
                native_pair.public_key().serialize()[..],
                "public key derivation must agree"
            );

            let message: Vec<u8> = (0..rng.random_range(0..200))
                .map(|_| rng.random())
                .collect();
            let by_native = native_pair
                .private_key()
                .calculate_signature(&message, &mut rng);
            assert!(oracle_pair
                .public_key()
                .verify_signature(&message, &by_native)
                .unwrap());
            assert!(native_pair
                .public_key()
                .verify_signature(&message, &by_native));

            let by_oracle = oracle_pair
                .private_key()
                .calculate_signature(&message, &mut oracle_rng())
                .unwrap();
            assert!(native_pair
                .public_key()
                .verify_signature(&message, &by_oracle));

            let mut tampered = message.clone();
            tampered.push(0);
            assert!(!native_pair
                .public_key()
                .verify_signature(&tampered, &by_oracle));
            assert!(!native_pair
                .public_key()
                .verify_signature(&message, &by_oracle[..63]));
        }
    }

    #[test]
    fn agreement_matches_the_oracle() {
        let mut rng = rng();
        let a = native::KeyPair::generate(&mut rng);
        let b = native::KeyPair::generate(&mut rng);
        let ours = a.private_key.calculate_agreement(&b.public_key).unwrap();
        let oracle_a = oracle::PrivateKey::deserialize(&a.private_key.serialize()).unwrap();
        let oracle_b = oracle::PublicKey::deserialize(&b.public_key.serialize()).unwrap();
        assert_eq!(
            &ours[..],
            &*oracle_a.calculate_agreement(&oracle_b).unwrap()
        );
    }

    #[test]
    fn identity_and_records_serialize_identically() {
        let mut rng = rng();
        let pair = native::IdentityKeyPair::generate(&mut rng);
        let theirs = oracle::IdentityKeyPair::try_from(&pair.serialize()[..]).unwrap();
        assert_eq!(pair.serialize(), theirs.serialize());

        let kp = native::KeyPair::generate(&mut rng);
        let ok = oracle::KeyPair::new(
            oracle::PublicKey::deserialize(&kp.public_key.serialize()).unwrap(),
            oracle::PrivateKey::deserialize(&kp.private_key.serialize()).unwrap(),
        );
        assert_eq!(
            native::PreKeyRecord {
                id: 9.into(),
                key_pair: kp.clone()
            }
            .serialize(),
            oracle::PreKeyRecord::new(9.into(), &ok)
                .serialize()
                .unwrap()
        );
        assert_eq!(
            native::SignedPreKeyRecord {
                id: 4.into(),
                timestamp: FIXED_TIMESTAMP,
                key_pair: kp.clone(),
                signature: vec![7; 64]
            }
            .serialize(),
            oracle::SignedPreKeyRecord::new(4.into(), FIXED_TIMESTAMP, &ok, &[7; 64])
                .serialize()
                .unwrap()
        );
    }

    #[test]
    fn rejects_small_order_public_keys() {
        let small_order = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        for hex in small_order {
            assert!(
                native::PublicKey::deserialize(&golden::from_hex(&format!("05{hex}"))).is_err(),
                "small order key {hex} must be rejected"
            );
        }
    }

    #[test]
    fn accepts_generated_public_keys() {
        for _ in 0..50 {
            let pair = native::KeyPair::generate(&mut rng());
            assert!(native::PublicKey::deserialize(&pair.public_key.serialize()).is_ok());
        }
    }

    /// Encodings of reduced points that are not reduced themselves: bit 255 set, or u >= p
    /// (p + 0 and p + 1 are the small order points 0 and 1).
    fn non_canonical_encodings() -> Vec<[u8; 32]> {
        let mut keys: Vec<[u8; 32]> = (0..20)
            .map(|_| {
                let mut raw = *native::KeyPair::generate(&mut rng()).public_key.djb_bytes();
                raw[31] |= 0x80;
                raw
            })
            .collect();
        for k in 2..=18u8 {
            let mut raw = [0xFF; 32];
            raw[0] = 0xED + k;
            raw[31] = 0x7F;
            keys.push(raw);
            raw[31] = 0xFF;
            keys.push(raw);
        }
        keys
    }

    #[test]
    fn rejects_non_canonical_encodings_libsignal_calls_non_canonical() {
        for raw in non_canonical_encodings() {
            let serialized = [&[0x05][..], &raw].concat();
            assert!(
                native::PublicKey::deserialize(&serialized).is_err(),
                "{raw:02x?} must be rejected"
            );
            assert!(native::PublicKey::from_djb_bytes(&raw).is_err());
            let theirs = libsignal_protocol_recent::PublicKey::deserialize(&serialized).unwrap();
            assert!(!theirs.is_canonical());
        }
    }

    #[test]
    fn accepts_every_key_libsignal_generates() {
        for _ in 0..200 {
            let v0_20 = oracle::KeyPair::generate(&mut oracle_rng()).public_key;
            assert!(native::PublicKey::deserialize(&v0_20.serialize()).is_ok());
            let recent =
                libsignal_protocol_recent::KeyPair::generate(&mut rand09::rng()).public_key;
            assert!(recent.is_canonical());
            assert!(native::PublicKey::deserialize(&recent.serialize()).is_ok());
        }
    }

    #[test]
    fn rejects_malformed_keys() {
        assert!(native::PublicKey::deserialize(&[]).is_err());
        assert!(native::PublicKey::deserialize(&[0x05; 32]).is_err());
        assert!(native::PublicKey::deserialize(&[0x04; 33]).is_err());
        assert!(native::PublicKey::deserialize(&[0x05; 34]).is_err());
    }
}
