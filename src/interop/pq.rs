//! PQXDH, SPQR and Signal v4 checked against a recent libsignal as an oracle,
//! every scenario in each pairing of the two implementations.
//!
//! [`PqOracle::without_spqr`] emulates a peer that does not speak SPQR: its
//! fresh session records lose their SPQR state, which libsignal reads as "no
//! post-quantum ratchet". The pre key message it receives is parsed, agreed
//! (PQXDH) and decrypted by libsignal, but the session is built with its public
//! PQXDH initializer instead of `message_decrypt_prekey`, whose SPQR check would
//! refuse it. See ADR 0006 and 0011.

use std::collections::HashSet;
use std::time::SystemTime;

use futures::executor::block_on;
use libsignal_protocol_recent as pq_oracle;
use pq_oracle::GenericSignedPreKey as _;
use prost::encoding::{decode_varint, encode_varint};
use rand::rng;
use rand::seq::{IndexedRandom, SliceRandom};
use rand::RngExt;
use rand09::rng as pq_oracle_rng;

use prost::Message as _;

use super::*;
use crate::message::KYBER_VERSION;
use crate::proto;

const SIGNED_PRE_KEY: u32 = 1;
const ONE_TIME_KYBER: std::ops::RangeInclusive<u32> = 1..=5;
const LAST_RESORT_KYBER: u32 = 100;
const POLICY: native::ProtocolPolicy = native::ProtocolPolicy::PqRequired;

#[derive(Clone)]
pub(super) struct PqBundle {
    pub registration_id: u32,
    pub identity: Vec<u8>,
    pub signed_pre_key: Vec<u8>,
    pub signed_pre_key_signature: Vec<u8>,
    pub pre_key: Option<(u32, Vec<u8>)>,
    pub kyber_pre_key_id: u32,
    pub kyber_pre_key: Vec<u8>,
    pub kyber_pre_key_signature: Vec<u8>,
}

pub(super) trait PqParty: Peer + Sized {
    fn generate(name: &str, device: u8) -> Self;
    fn bundle(&self, pre_key: Option<u32>, kyber_pre_key_id: u32) -> PqBundle;
    fn start_session(
        &mut self,
        remote: &Address,
        bundle: &PqBundle,
    ) -> std::result::Result<(), String>;
    fn identity_pair(&self) -> Vec<u8>;
    fn session_record(&self, remote: &Address) -> Vec<u8>;
    /// The same device, rebuilt from its identity and one session record.
    fn adopt(name: &str, device: u8, identity_pair: &[u8], remote: &Address, record: &[u8])
        -> Self;
}

pub(super) struct PqNative {
    name: String,
    device: u32,
    pub store: MemStore,
}

impl PqNative {
    pub fn has_kyber_pre_key(&self, id: u32) -> bool {
        self.store.kyber_pre_keys.contains_key(&id)
    }

    pub fn decrypt_raw(&mut self, remote: &Address, msg: &Msg) -> Result<native::Decrypted> {
        self.decrypt_as(Some(&self.address()), remote, msg)
    }

    /// Decrypts as if this device were `local`, or without checking the addresses for `None`.
    pub fn decrypt_as(
        &mut self,
        local: Option<&Address>,
        remote: &Address,
        msg: &Msg,
    ) -> Result<native::Decrypted> {
        let message = native::CiphertextMessage::parse(msg.prekey, &msg.bytes)?;
        native::message_decrypt_with_local_address(
            &message,
            &native_addr(remote),
            local.map(native_addr).as_ref(),
            &mut self.store,
            POLICY,
            &mut rng(),
        )
    }

    /// Encrypts claiming to be `local`, or binding no addresses for `None`.
    pub fn encrypt_as(
        &mut self,
        local: Option<&Address>,
        remote: &Address,
        plaintext: &[u8],
    ) -> Msg {
        let message = native::message_encrypt_with_local_address(
            plaintext,
            &native_addr(remote),
            local.map(native_addr).as_ref(),
            &mut self.store,
            POLICY,
            &mut rng(),
        )
        .expect("native encrypt");
        Msg {
            prekey: message.is_prekey(),
            bytes: message.serialized().to_vec(),
        }
    }
}

impl Peer for PqNative {
    fn address(&self) -> Address {
        (self.name.clone(), self.device)
    }

    fn encrypt(&mut self, remote: &Address, plaintext: &[u8]) -> Msg {
        self.encrypt_as(Some(&self.address()), remote, plaintext)
    }

    fn decrypt(&mut self, remote: &Address, msg: &Msg) -> std::result::Result<Vec<u8>, String> {
        self.decrypt_raw(remote, msg)
            .map(|decrypted| decrypted.plaintext)
            .map_err(|e| e.to_string())
    }
}

impl PqParty for PqNative {
    fn generate(name: &str, device: u8) -> Self {
        let mut rng = rng();
        let identity = native::IdentityKeyPair::generate(&mut rng);
        let mut store = MemStore {
            identity_pair: identity.serialize().to_vec(),
            registration_id: device.into(),
            ..Default::default()
        };
        store
            .save_signed_pre_key(&native::SignedPreKeyRecord::generate(
                SIGNED_PRE_KEY.into(),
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
        let kyber = |id: u32, rng: &mut _| {
            native::KyberPreKeyRecord::generate(
                native::kem::KeyType::Kyber1024,
                id.into(),
                FIXED_TIMESTAMP,
                &identity,
                rng,
            )
        };
        for id in ONE_TIME_KYBER {
            store
                .save_kyber_pre_key(&kyber(id, &mut rng), native::KyberPreKeyKind::OneTime)
                .unwrap();
        }
        store
            .save_kyber_pre_key(
                &kyber(LAST_RESORT_KYBER, &mut rng),
                native::KyberPreKeyKind::LastResort,
            )
            .unwrap();
        Self {
            name: name.to_string(),
            device: device.into(),
            store,
        }
    }

    fn bundle(&self, pre_key: Option<u32>, kyber_pre_key_id: u32) -> PqBundle {
        let identity = self.store.get_identity_key_pair().unwrap();
        let signed = self
            .store
            .get_signed_pre_key(SIGNED_PRE_KEY.into())
            .unwrap();
        let kyber = self
            .store
            .get_kyber_pre_key(kyber_pre_key_id.into())
            .unwrap();
        PqBundle {
            registration_id: self.store.registration_id,
            identity: identity.identity_key().serialize().to_vec(),
            signed_pre_key: signed.key_pair.public_key.serialize().to_vec(),
            signed_pre_key_signature: signed.signature,
            pre_key: pre_key.map(|id| {
                let record = self.store.get_pre_key(id.into()).unwrap();
                (id, record.key_pair.public_key.serialize().to_vec())
            }),
            kyber_pre_key_id,
            kyber_pre_key: kyber.key_pair.public_key.serialize().to_vec(),
            kyber_pre_key_signature: kyber.signature,
        }
    }

    fn start_session(&mut self, remote: &Address, b: &PqBundle) -> std::result::Result<(), String> {
        native::process_pq_prekey_bundle(
            &native_addr(remote),
            &mut self.store,
            &native_bundle(b)?,
            &mut rng(),
        )
        .map_err(|e| e.to_string())
    }

    fn identity_pair(&self) -> Vec<u8> {
        self.store.identity_pair.clone()
    }

    fn session_record(&self, remote: &Address) -> Vec<u8> {
        self.store.sessions[&native_addr(remote).to_string()].clone()
    }

    fn adopt(
        name: &str,
        device: u8,
        identity_pair: &[u8],
        remote: &Address,
        record: &[u8],
    ) -> Self {
        let mut store = MemStore {
            identity_pair: identity_pair.to_vec(),
            registration_id: device.into(),
            ..Default::default()
        };
        store
            .sessions
            .insert(native_addr(remote).to_string(), record.to_vec());
        Self {
            name: name.to_string(),
            device: device.into(),
            store,
        }
    }
}

pub(super) fn native_bundle(b: &PqBundle) -> std::result::Result<native::PqPreKeyBundle, String> {
    let e = |e: Error| e.to_string();
    let public_key = |bytes: &[u8]| native::PublicKey::deserialize(bytes).map_err(e);
    Ok(native::PqPreKeyBundle {
        registration_id: b.registration_id,
        pre_key: b
            .pre_key
            .as_ref()
            .map(|(id, key)| Ok::<_, String>(((*id).into(), public_key(key)?)))
            .transpose()?,
        signed_pre_key_id: SIGNED_PRE_KEY.into(),
        signed_pre_key_public: public_key(&b.signed_pre_key)?,
        signed_pre_key_signature: b.signed_pre_key_signature.clone(),
        kyber_pre_key_id: b.kyber_pre_key_id.into(),
        kyber_pre_key_public: native::kem::PublicKey::deserialize(&b.kyber_pre_key).map_err(e)?,
        kyber_pre_key_signature: b.kyber_pre_key_signature.clone(),
        identity_key: native::IdentityKey::decode(&b.identity).map_err(e)?,
    })
}

pub(super) fn oracle_bundle(
    remote: &Address,
    b: &PqBundle,
) -> std::result::Result<pq_oracle::PreKeyBundle, String> {
    let e = |e: pq_oracle::SignalProtocolError| e.to_string();
    let public_key =
        |bytes: &[u8]| pq_oracle::PublicKey::deserialize(bytes).map_err(|e| e.to_string());
    pq_oracle::PreKeyBundle::new(
        b.registration_id,
        pq_oracle_addr(remote).device_id(),
        b.pre_key
            .as_ref()
            .map(|(id, key)| Ok::<_, String>(((*id).into(), public_key(key)?)))
            .transpose()?,
        SIGNED_PRE_KEY.into(),
        public_key(&b.signed_pre_key)?,
        b.signed_pre_key_signature.clone(),
        b.kyber_pre_key_id.into(),
        pq_oracle::kem::PublicKey::deserialize(&b.kyber_pre_key).map_err(e)?,
        b.kyber_pre_key_signature.clone(),
        pq_oracle::IdentityKey::decode(&b.identity).map_err(e)?,
    )
    .map_err(e)
}

pub(super) struct PqOracle {
    name: String,
    device: u8,
    pub store: pq_oracle::InMemSignalProtocolStore,
    spqr: bool,
    accepted_base_keys: HashSet<Vec<u8>>,
}

enum Edit {
    Keep,
    Drop,
    Replace(Vec<u8>),
}

/// Copies a protobuf message field by field, letting `edit` drop or replace length delimited fields.
fn rewrite(message: &[u8], edit: &dyn Fn(u64, &[u8]) -> Edit) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len());
    let mut rest = message;
    while !rest.is_empty() {
        let field_start = rest;
        let key = decode_varint(&mut rest).expect("valid protobuf");
        let end = match key & 7 {
            0 => {
                decode_varint(&mut rest).expect("valid protobuf");
                0
            }
            1 => 8,
            5 => 4,
            2 => {
                let len = decode_varint(&mut rest).expect("valid protobuf") as usize;
                let (payload, tail) = rest.split_at(len);
                rest = tail;
                match edit(key >> 3, payload) {
                    Edit::Keep => {
                        out.extend_from_slice(&field_start[..field_start.len() - rest.len()])
                    }
                    Edit::Drop => {}
                    Edit::Replace(new) => {
                        encode_varint(key, &mut out);
                        encode_varint(new.len() as u64, &mut out);
                        out.extend_from_slice(&new);
                    }
                }
                continue;
            }
            wire_type => panic!("unexpected wire type {wire_type}"),
        };
        rest = &rest[end..];
        out.extend_from_slice(&field_start[..field_start.len() - rest.len()]);
    }
    out
}

const PQ_RATCHET_STATE: u64 = 15;

/// Drops `pq_ratchet_state` from the current and archived sessions of a record.
fn without_spqr(record: &[u8]) -> Vec<u8> {
    let session = |_: u64, payload: &[u8]| {
        Edit::Replace(rewrite(payload, &|field, _| {
            if field == PQ_RATCHET_STATE {
                Edit::Drop
            } else {
                Edit::Keep
            }
        }))
    };
    rewrite(record, &session)
}

impl PqOracle {
    pub fn without_spqr(name: &str, device: u8) -> Self {
        Self {
            spqr: false,
            ..Self::generate(name, device)
        }
    }

    fn strip_spqr(&mut self, remote: &pq_oracle::ProtocolAddress) {
        use pq_oracle::SessionStore as _;
        let record = block_on(self.store.load_session(remote)).unwrap().unwrap();
        let stripped = without_spqr(&record.serialize().unwrap());
        let record = pq_oracle::SessionRecord::deserialize(&stripped).unwrap();
        block_on(self.store.store_session(remote, &record)).unwrap();
    }

    fn accept(
        &mut self,
        remote: &pq_oracle::ProtocolAddress,
        message: &pq_oracle::PreKeySignalMessage,
    ) -> std::result::Result<pq_oracle::SessionRecord, String> {
        use pq_oracle::{
            IdentityKeyStore as _, KyberPreKeyStore as _, PreKeyStore as _, SignedPreKeyStore as _,
        };
        let e = |e: pq_oracle::SignalProtocolError| e.to_string();
        if message.message_version() != KYBER_VERSION {
            return Err("X3DH no longer supported".to_string());
        }
        let trusted = block_on(self.store.is_trusted_identity(
            remote,
            message.identity_key(),
            pq_oracle::Direction::Receiving,
        ))
        .map_err(e)?;
        if !trusted {
            return Err("untrusted identity".to_string());
        }
        let kyber_id = message.kyber_pre_key_id().ok_or("missing pq pre key id")?;
        let ciphertext = message.kyber_ciphertext().ok_or("missing pq ciphertext")?;
        let signed = block_on(self.store.get_signed_pre_key(message.signed_pre_key_id()))
            .and_then(|record| record.key_pair())
            .map_err(e)?;
        let one_time = message
            .pre_key_id()
            .map(|id| block_on(self.store.get_pre_key(id)).and_then(|record| record.key_pair()))
            .transpose()
            .map_err(e)?;
        let kyber = block_on(self.store.get_kyber_pre_key(kyber_id))
            .and_then(|record| record.key_pair())
            .map_err(e)?;
        let identity = block_on(self.store.get_identity_key_pair()).map_err(e)?;
        let parameters = pq_oracle::pqxdh::RecipientParameters::new(
            identity,
            signed,
            one_time,
            kyber,
            *message.identity_key(),
            *message.base_key(),
            ciphertext,
            false,
        );
        let record = pq_oracle::initialize_bob_session_record(&parameters, &signed).map_err(e)?;
        pq_oracle::SessionRecord::deserialize(&without_spqr(&record.serialize().map_err(e)?))
            .map_err(e)
    }
}

pub(super) fn pq_oracle_addr(remote: &Address) -> pq_oracle::ProtocolAddress {
    let device = u8::try_from(remote.1).expect("device ids fit libsignal's range");
    pq_oracle::ProtocolAddress::new(
        remote.0.to_string(),
        pq_oracle::DeviceId::new(device).expect("device id in 1..=127"),
    )
}

impl Peer for PqOracle {
    fn address(&self) -> Address {
        (self.name.clone(), self.device.into())
    }

    fn encrypt(&mut self, remote: &Address, plaintext: &[u8]) -> Msg {
        let message = block_on(pq_oracle::message_encrypt(
            plaintext,
            &pq_oracle_addr(remote),
            &pq_oracle_addr(&self.address()),
            &mut self.store.session_store,
            &mut self.store.identity_store,
            SystemTime::now(),
            &mut pq_oracle_rng(),
        ))
        .expect("oracle encrypt");
        match message {
            pq_oracle::CiphertextMessage::PreKeySignalMessage(m) => Msg {
                prekey: true,
                bytes: m.serialized().to_vec(),
            },
            pq_oracle::CiphertextMessage::SignalMessage(m) => Msg {
                prekey: false,
                bytes: m.serialized().to_vec(),
            },
            _ => unreachable!(),
        }
    }

    /// Without SPQR, a new session is tried in a scratch store and kept only once
    /// its first message decrypted.
    fn decrypt(&mut self, remote: &Address, msg: &Msg) -> std::result::Result<Vec<u8>, String> {
        use pq_oracle::{PreKeyStore as _, SessionStore as _};
        let e = |e: pq_oracle::SignalProtocolError| e.to_string();
        let remote = pq_oracle_addr(remote);
        let local = pq_oracle_addr(&self.address());
        if !msg.prekey {
            let message = pq_oracle::SignalMessage::try_from(msg.bytes.as_slice()).map_err(e)?;
            return block_on(pq_oracle::message_decrypt_signal(
                &message,
                &remote,
                &local,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                &mut pq_oracle_rng(),
            ))
            .map_err(e);
        }
        let message = pq_oracle::PreKeySignalMessage::try_from(msg.bytes.as_slice()).map_err(e)?;
        if self.spqr {
            return block_on(pq_oracle::message_decrypt(
                &pq_oracle::CiphertextMessage::PreKeySignalMessage(message),
                &remote,
                &local,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                &mut self.store.pre_key_store,
                &self.store.signed_pre_key_store,
                &mut self.store.kyber_pre_key_store,
                &mut pq_oracle_rng(),
            ))
            .map_err(e);
        }
        let base_key = message.base_key().serialize().to_vec();
        if self.accepted_base_keys.contains(&base_key) {
            return block_on(pq_oracle::message_decrypt_signal(
                message.message(),
                &remote,
                &local,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                &mut pq_oracle_rng(),
            ))
            .map_err(e);
        }
        let mut scratch = pq_oracle::InMemSessionStore::new();
        block_on(scratch.store_session(&remote, &self.accept(&remote, &message)?)).map_err(e)?;
        let plaintext = block_on(pq_oracle::message_decrypt_signal(
            message.message(),
            &remote,
            &local,
            &mut scratch,
            &mut self.store.identity_store,
            &mut pq_oracle_rng(),
        ))
        .map_err(e)?;
        let record = block_on(scratch.load_session(&remote)).map_err(e)?.unwrap();
        block_on(self.store.store_session(&remote, &record)).map_err(e)?;
        if let Some(id) = message.pre_key_id() {
            block_on(self.store.remove_pre_key(id)).map_err(e)?;
        }
        self.accepted_base_keys.insert(base_key);
        Ok(plaintext)
    }
}

impl PqParty for PqOracle {
    fn generate(name: &str, device: u8) -> Self {
        use pq_oracle::{KyberPreKeyStore as _, PreKeyStore as _, SignedPreKeyStore as _};
        let mut rng = pq_oracle_rng();
        let identity = pq_oracle::IdentityKeyPair::generate(&mut rng);
        let mut store = pq_oracle::InMemSignalProtocolStore::new(identity, device.into()).unwrap();
        let signed = pq_oracle::KeyPair::generate(&mut rng);
        let signature = identity
            .private_key()
            .calculate_signature(&signed.public_key.serialize(), &mut rng)
            .unwrap();
        block_on(store.save_signed_pre_key(
            SIGNED_PRE_KEY.into(),
            &pq_oracle::SignedPreKeyRecord::new(
                SIGNED_PRE_KEY.into(),
                pq_oracle::Timestamp::from_epoch_millis(FIXED_TIMESTAMP),
                &signed,
                &signature,
            ),
        ))
        .unwrap();
        for id in 1..=5u32 {
            block_on(store.save_pre_key(
                id.into(),
                &pq_oracle::PreKeyRecord::new(id.into(), &pq_oracle::KeyPair::generate(&mut rng)),
            ))
            .unwrap();
        }
        for id in ONE_TIME_KYBER.chain([LAST_RESORT_KYBER]) {
            let record = pq_oracle::KyberPreKeyRecord::generate(
                pq_oracle::kem::KeyType::Kyber1024,
                id.into(),
                identity.private_key(),
            )
            .unwrap();
            block_on(store.save_kyber_pre_key(id.into(), &record)).unwrap();
        }
        Self {
            name: name.to_string(),
            device,
            store,
            spqr: true,
            accepted_base_keys: HashSet::new(),
        }
    }

    fn bundle(&self, pre_key: Option<u32>, kyber_pre_key_id: u32) -> PqBundle {
        use pq_oracle::{
            IdentityKeyStore as _, KyberPreKeyStore as _, PreKeyStore as _, SignedPreKeyStore as _,
        };
        let signed = block_on(self.store.get_signed_pre_key(SIGNED_PRE_KEY.into())).unwrap();
        let kyber = block_on(self.store.get_kyber_pre_key(kyber_pre_key_id.into())).unwrap();
        let identity = block_on(self.store.get_identity_key_pair()).unwrap();
        PqBundle {
            registration_id: block_on(self.store.get_local_registration_id()).unwrap(),
            identity: identity.identity_key().serialize().to_vec(),
            signed_pre_key: signed.public_key().unwrap().serialize().to_vec(),
            signed_pre_key_signature: signed.signature().unwrap(),
            pre_key: pre_key.map(|id| {
                let record = block_on(self.store.get_pre_key(id.into())).unwrap();
                (id, record.public_key().unwrap().serialize().to_vec())
            }),
            kyber_pre_key_id,
            kyber_pre_key: kyber.public_key().unwrap().serialize().to_vec(),
            kyber_pre_key_signature: kyber.signature().unwrap(),
        }
    }

    fn start_session(&mut self, remote: &Address, b: &PqBundle) -> std::result::Result<(), String> {
        let e = |e: pq_oracle::SignalProtocolError| e.to_string();
        block_on(pq_oracle::process_prekey_bundle(
            &pq_oracle_addr(remote),
            &pq_oracle_addr(&self.address()),
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &oracle_bundle(remote, b)?,
            SystemTime::now(),
            &mut pq_oracle_rng(),
        ))
        .map_err(e)?;
        if !self.spqr {
            self.strip_spqr(&pq_oracle_addr(remote));
        }
        Ok(())
    }

    fn identity_pair(&self) -> Vec<u8> {
        use pq_oracle::IdentityKeyStore as _;
        block_on(self.store.get_identity_key_pair())
            .unwrap()
            .serialize()
            .to_vec()
    }

    fn session_record(&self, remote: &Address) -> Vec<u8> {
        use pq_oracle::SessionStore as _;
        block_on(self.store.load_session(&pq_oracle_addr(remote)))
            .unwrap()
            .unwrap()
            .serialize()
            .unwrap()
    }

    fn adopt(
        name: &str,
        device: u8,
        identity_pair: &[u8],
        remote: &Address,
        record: &[u8],
    ) -> Self {
        use pq_oracle::SessionStore as _;
        let identity = pq_oracle::IdentityKeyPair::try_from(identity_pair).unwrap();
        let mut store = pq_oracle::InMemSignalProtocolStore::new(identity, device.into()).unwrap();
        let record =
            pq_oracle::SessionRecord::deserialize(record).expect("oracle reads the record");
        block_on(store.store_session(&pq_oracle_addr(remote), &record)).unwrap();
        Self {
            name: name.to_string(),
            device,
            store,
            spqr: true,
            accepted_base_keys: HashSet::new(),
        }
    }
}

/// Service id names make libsignal bind both addresses into every message it sends.
pub(super) const ALICE_ACI: &str = "3f2a5c1e-7b4d-4e8a-9c6f-0d1b2e3a4f50";
pub(super) const BOB_ACI: &str = "a1b2c3d4-e5f6-4789-8abc-def012345678";

pub(super) fn pq_connected<A: PqParty, B: PqParty>(
    pre_key: Option<u32>,
    kyber_pre_key_id: u32,
) -> (A, B) {
    let mut alice = A::generate("alice@example.org", 11);
    let bob = B::generate("bob@example.org", 22);
    alice
        .start_session(&bob.address(), &bob.bundle(pre_key, kyber_pre_key_id))
        .expect("session from bundle");
    (alice, bob)
}

fn sent<S: Peer, R: Peer>(from: &mut S, to: &mut R, text: &[u8]) -> Vec<u8> {
    let msg = from.encrypt(&to.address(), text);
    to.decrypt(&from.address(), &msg).expect("decrypt")
}

fn pq_handshake_and_reply<A: PqParty, B: PqParty>() {
    let (mut alice, mut bob) = pq_connected::<A, B>(Some(1), 1);
    let first = alice.encrypt(&bob.address(), b"hello");
    assert!(first.prekey);
    assert_eq!(first.bytes[0], 0x44);
    let parsed = PreKeyMessage::try_from(first.bytes.as_slice()).unwrap();
    assert_eq!(parsed.message_version(), KYBER_VERSION);
    let kyber = parsed.kyber().expect("kyber payload");
    assert_eq!(u32::from(kyber.pre_key_id), 1);
    assert_eq!((kyber.ciphertext[0], kyber.ciphertext.len()), (0x08, 1569));
    assert_eq!(parsed.message().serialized()[0], 0x44);
    assert_eq!(
        parsed.message().pq_ratchet().first(),
        Some(&1),
        "SPQR v1 message"
    );
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");

    let reply = bob.encrypt(&alice.address(), b"hi");
    assert!(!reply.prekey);
    assert_eq!(reply.bytes[0], 0x44);
    assert_eq!(alice.decrypt(&bob.address(), &reply).unwrap(), b"hi");
    let next = alice.encrypt(&bob.address(), b"after ack");
    assert!(!next.prekey);
    assert_eq!(bob.decrypt(&alice.address(), &next).unwrap(), b"after ack");
}

fn last_resort_without_one_time_pre_key<A: PqParty, B: PqParty>() {
    let (mut alice, mut bob) = pq_connected::<A, B>(None, LAST_RESORT_KYBER);
    let first = alice.encrypt(&bob.address(), b"hello");
    let parsed = PreKeyMessage::try_from(first.bytes.as_slice()).unwrap();
    assert_eq!(parsed.pre_key_id(), None);
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");
    assert_eq!(sent(&mut bob, &mut alice, b"reply"), b"reply");
}

fn pq_prekey_messages_delivered_out_of_order<A: PqParty, B: PqParty>() {
    let (mut alice, mut bob) = pq_connected::<A, B>(Some(2), 3);
    let msgs: Vec<Msg> = (0..4u8)
        .map(|i| alice.encrypt(&bob.address(), &[i]))
        .collect();
    assert!(msgs.iter().all(|msg| msg.prekey));
    for i in [2usize, 0, 3, 1] {
        assert_eq!(
            bob.decrypt(&alice.address(), &msgs[i]).unwrap(),
            vec![i as u8]
        );
    }
}

fn pq_randomized_conversation<A: PqParty, B: PqParty>() {
    let mut rng = rng();
    for _ in 0..4 {
        let mut alice = A::generate(ALICE_ACI, 1);
        let mut bob = B::generate(BOB_ACI, 2);
        let pre_key = [None, Some(4)].choose(&mut rng).copied().flatten();
        let kyber = *[2, LAST_RESORT_KYBER].choose(&mut rng).unwrap();
        alice
            .start_session(&bob.address(), &bob.bundle(pre_key, kyber))
            .expect("session from bundle");
        shuffled_conversation(&mut alice, &mut bob);
    }
}

fn pq_replay_and_tamper_are_rejected<A: PqParty, B: PqParty>() {
    let (mut alice, mut bob) = pq_connected::<A, B>(Some(1), 1);
    assert_eq!(sent(&mut alice, &mut bob, b"first"), b"first");
    assert_eq!(sent(&mut bob, &mut alice, b"reply"), b"reply");
    let msg = alice.encrypt(&bob.address(), b"once");
    for position in [msg.bytes.len() - 1, msg.bytes.len() / 2, 0] {
        let mut tampered = msg.clone();
        tampered.bytes[position] ^= 0x01;
        assert!(bob.decrypt(&alice.address(), &tampered).is_err());
    }
    assert_eq!(bob.decrypt(&alice.address(), &msg).unwrap(), b"once");
    assert!(bob.decrypt(&alice.address(), &msg).is_err());
    assert_eq!(sent(&mut alice, &mut bob, b"still fine"), b"still fine");
}

fn forged_kyber_signature_is_rejected<A: PqParty, B: PqParty>() {
    let mut alice = A::generate("alice@example.org", 11);
    let bob = B::generate("bob@example.org", 22);
    let mallory = PqNative::generate("mallory@example.org", 33);

    let mut forged = bob.bundle(Some(1), 1);
    forged.kyber_pre_key_signature = mallory.bundle(Some(1), 1).kyber_pre_key_signature;
    assert!(alice.start_session(&bob.address(), &forged).is_err());

    let mut flipped = bob.bundle(Some(1), 1);
    flipped.kyber_pre_key_signature[10] ^= 0x01;
    assert!(alice.start_session(&bob.address(), &flipped).is_err());

    let mut swapped = bob.bundle(Some(1), 1);
    swapped.kyber_pre_key = mallory.bundle(Some(1), 1).kyber_pre_key;
    assert!(alice.start_session(&bob.address(), &swapped).is_err());
}

fn spqr_epoch<P: PqParty>(party: &P, remote: &Address) -> u64 {
    let record = proto::RecordStructure::decode(party.session_record(remote).as_slice()).unwrap();
    let state = &record
        .current_session
        .as_ref()
        .expect("current session")
        .pq_ratchet_state;
    crate::spqr::current_epoch(state).unwrap_or(0)
}

/// In flight towards one side: the message and the plaintext it must decrypt to.
type Inbox = Vec<(Msg, Vec<u8>)>;

/// Random bursts both ways, delivered in a random order, some held back for a
/// long time and some never delivered, long enough for several SPQR epochs.
fn lossy_reordered_exchange<A: PqParty, B: PqParty>(
    alice: &mut A,
    bob: &mut B,
    rounds: usize,
    held: &mut [Inbox; 2],
) {
    let mut rng = rng();
    let mut counter = 0u32;
    let mut bob_ready = false;
    for round in 0..rounds {
        let from = if bob_ready {
            usize::from(rng.random_bool(0.5))
        } else {
            0
        };
        for _ in 0..rng.random_range(1..5) {
            counter += 1;
            let text = format!("message {counter}").into_bytes();
            let msg = if from == 0 {
                alice.encrypt(&bob.address(), &text)
            } else {
                bob.encrypt(&alice.address(), &text)
            };
            if msg.prekey || !rng.random_bool(0.05) {
                held[1 - from].push((msg, text));
            }
        }
        let to = 1 - from;
        let mut deliveries = std::mem::take(&mut held[to]);
        deliveries.shuffle(&mut rng);
        for (msg, text) in deliveries {
            if rng.random_bool(0.1) {
                held[to].push((msg, text));
                continue;
            }
            let decrypted = if to == 1 {
                bob.decrypt(&alice.address(), &msg)
            } else {
                alice.decrypt(&bob.address(), &msg)
            };
            assert_eq!(decrypted.as_deref(), Ok(text.as_slice()), "round {round}");
            bob_ready |= to == 1;
        }
    }
}

fn deliver_all<A: PqParty, B: PqParty>(alice: &mut A, bob: &mut B, held: &mut [Inbox; 2]) {
    for (msg, text) in std::mem::take(&mut held[0]) {
        assert_eq!(
            alice.decrypt(&bob.address(), &msg).as_deref(),
            Ok(text.as_slice())
        );
    }
    for (msg, text) in std::mem::take(&mut held[1]) {
        assert_eq!(
            bob.decrypt(&alice.address(), &msg).as_deref(),
            Ok(text.as_slice())
        );
    }
}

fn spqr_epochs_advance_through_loss_and_reordering<A: PqParty, B: PqParty>() {
    let mut alice = A::generate(ALICE_ACI, 1);
    let mut bob = B::generate(BOB_ACI, 2);
    alice
        .start_session(&bob.address(), &bob.bundle(Some(1), 1))
        .expect("session from bundle");
    let mut held = [Vec::new(), Vec::new()];
    lossy_reordered_exchange(&mut alice, &mut bob, 300, &mut held);
    deliver_all(&mut alice, &mut bob, &mut held);
    let (alice_epoch, bob_epoch) = (
        spqr_epoch(&alice, &bob.address()),
        spqr_epoch(&bob, &alice.address()),
    );
    assert!(
        alice_epoch >= 3 && bob_epoch >= 3,
        "epochs {alice_epoch} {bob_epoch}"
    );
}

/// A record written by one implementation, with SPQR state and skipped message
/// keys in it, carries on in the other.
fn spqr_session_record_changes_implementation<A: PqParty, B: PqParty, C: PqParty>() {
    let mut alice = A::generate(ALICE_ACI, 1);
    let mut bob = B::generate(BOB_ACI, 2);
    alice
        .start_session(&bob.address(), &bob.bundle(Some(1), 1))
        .expect("session from bundle");
    let mut held = [Vec::new(), Vec::new()];
    lossy_reordered_exchange(&mut alice, &mut bob, 150, &mut held);
    let mut skipped: Inbox = (0..3u8)
        .map(|i| (bob.encrypt(&alice.address(), &[i]), vec![i]))
        .collect();
    let last = bob.encrypt(&alice.address(), b"last");
    assert_eq!(alice.decrypt(&bob.address(), &last).unwrap(), b"last");
    let record = alice.session_record(&bob.address());
    let stored = proto::RecordStructure::decode(record.as_slice()).unwrap();
    let chains = &stored.current_session.as_ref().unwrap().receiver_chains;
    assert!(
        chains
            .iter()
            .flat_map(|chain| &chain.message_keys)
            .any(|key| key.seed.len() == 32 && key.cipher_key.is_empty()),
        "skipped keys are kept as seeds"
    );
    assert!(spqr_epoch(&alice, &bob.address()) >= 1);

    let mut migrated = C::adopt(
        ALICE_ACI,
        1,
        &alice.identity_pair(),
        &bob.address(),
        &record,
    );
    skipped.extend(std::mem::take(&mut held[0]));
    skipped.shuffle(&mut rng());
    let mut held = [skipped, std::mem::take(&mut held[1])];
    deliver_all(&mut migrated, &mut bob, &mut held);
    lossy_reordered_exchange(&mut migrated, &mut bob, 150, &mut held);
    deliver_all(&mut migrated, &mut bob, &mut held);
}

fn archived_session_count<P: PqParty>(party: &P, remote: &Address) -> usize {
    proto::RecordStructure::decode(party.session_record(remote).as_slice())
        .unwrap()
        .previous_sessions
        .len()
}

/// Current libsignal keeps three archived sessions: after five sessions with the same peer, a
/// late message on the oldest one no longer decrypts, one on the third newest still does.
fn archived_sessions_are_capped_at_three<A: PqParty, B: PqParty>() {
    let mut alice = A::generate(ALICE_ACI, 1);
    let mut bob = B::generate(BOB_ACI, 2);
    let late: Vec<Msg> = (0..5u8)
        .map(|session| {
            alice
                .start_session(&bob.address(), &bob.bundle(None, LAST_RESORT_KYBER))
                .expect("session from bundle");
            assert_eq!(sent(&mut alice, &mut bob, &[session]), [session]);
            assert_eq!(sent(&mut bob, &mut alice, &[session]), [session]);
            let msg = alice.encrypt(&bob.address(), &[session, session]);
            assert!(!msg.prekey);
            msg
        })
        .collect();
    assert_eq!(archived_session_count(&bob, &alice.address()), 3);

    assert!(bob.decrypt(&alice.address(), &late[0]).is_err());
    assert_eq!(bob.decrypt(&alice.address(), &late[1]).unwrap(), [1, 1]);
    assert_eq!(archived_session_count(&bob, &alice.address()), 3);
}

pub(super) fn restart_v4<A: PqParty, B: PqParty>(bob: &B) -> impl FnOnce(&mut A) {
    let (address, bundle) = (bob.address(), bob.bundle(None, LAST_RESORT_KYBER));
    move |alice| {
        alice
            .start_session(&address, &bundle)
            .expect("alice restarts the session");
    }
}

/// The first late message on the known chain jumps as far as the archived session keeps keys,
/// on both ratchets: the SPQR counter skips as many keys as the chain does.
fn pq_late_message_on_a_known_chain_of_an_archived_session<A: PqParty, B: PqParty>() {
    let (mut alice, mut bob) = pq_connected::<A, B>(Some(1), 1);
    let at_cap = MAX_MESSAGE_KEYS + 2;
    let restart = restart_v4(&bob);
    let late = late_on_archived(&mut alice, &mut bob, restart, at_cap + 1, 0);
    for i in [at_cap, 2, at_cap - 1] {
        assert_eq!(
            alice.decrypt(&bob.address(), &late.known[i]).unwrap(),
            late_text(i)
        );
    }
}

fn pq_late_message_on_a_new_chain_of_an_archived_session<A: PqParty, B: PqParty>() {
    let (mut alice, mut bob) = pq_connected::<A, B>(Some(1), 1);
    let restart = restart_v4(&bob);
    let late = late_on_archived(&mut alice, &mut bob, restart, 0, MAX_MESSAGE_KEYS + 1);
    for i in [MAX_MESSAGE_KEYS, 0, MAX_MESSAGE_KEYS - 1] {
        assert_eq!(
            alice.decrypt(&bob.address(), &late.fresh[i]).unwrap(),
            late_text(i)
        );
    }
}

/// Current libsignal requires SPQR on every session, and so do we: a peer that
/// cannot speak it can neither open a session nor accept one.
fn a_peer_without_spqr_is_refused<P: PqParty>() {
    let mut legacy = PqOracle::without_spqr(ALICE_ACI, 1);
    let mut bob = P::generate(BOB_ACI, 2);
    legacy
        .start_session(&bob.address(), &bob.bundle(Some(1), 1))
        .expect("session from bundle");
    let first = legacy.encrypt(&bob.address(), b"hello");
    assert!(bob.decrypt(&legacy.address(), &first).is_err());

    let mut alice = P::generate(ALICE_ACI, 3);
    let mut legacy = PqOracle::without_spqr(BOB_ACI, 4);
    alice
        .start_session(&legacy.address(), &legacy.bundle(Some(1), 1))
        .expect("session from bundle");
    let first = alice.encrypt(&legacy.address(), b"hello");
    assert!(legacy.decrypt(&alice.address(), &first).is_err());
}

mod without_spqr {
    use super::*;

    #[test]
    fn native() {
        a_peer_without_spqr_is_refused::<PqNative>();
    }

    #[test]
    fn oracle() {
        a_peer_without_spqr_is_refused::<PqOracle>();
    }
}

mod record_changes_implementation {
    use super::*;

    #[test]
    fn native_record_into_oracle_with_native_peer() {
        spqr_session_record_changes_implementation::<PqNative, PqNative, PqOracle>();
    }

    #[test]
    fn native_record_into_oracle_with_oracle_peer() {
        spqr_session_record_changes_implementation::<PqNative, PqOracle, PqOracle>();
    }

    #[test]
    fn oracle_record_into_native_with_native_peer() {
        spqr_session_record_changes_implementation::<PqOracle, PqNative, PqNative>();
    }

    #[test]
    fn oracle_record_into_native_with_oracle_peer() {
        spqr_session_record_changes_implementation::<PqOracle, PqOracle, PqNative>();
    }
}

macro_rules! pq_combos {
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

pq_combos!(pq_handshake_and_reply);
pq_combos!(last_resort_without_one_time_pre_key);
pq_combos!(pq_prekey_messages_delivered_out_of_order);
pq_combos!(pq_randomized_conversation);
pq_combos!(pq_replay_and_tamper_are_rejected);
pq_combos!(forged_kyber_signature_is_rejected);
pq_combos!(spqr_epochs_advance_through_loss_and_reordering);
pq_combos!(archived_sessions_are_capped_at_three);
pq_combos!(pq_late_message_on_a_known_chain_of_an_archived_session);
pq_combos!(pq_late_message_on_a_new_chain_of_an_archived_session);

mod keys {
    use super::*;

    #[test]
    fn kyber_pre_key_records_serialize_identically() {
        let mut rng = rng();
        let identity = native::IdentityKeyPair::generate(&mut rng);
        let ours = native::KyberPreKeyRecord::generate(
            native::kem::KeyType::Kyber1024,
            7.into(),
            FIXED_TIMESTAMP,
            &identity,
            &mut rng,
        );
        let theirs = pq_oracle::KyberPreKeyRecord::deserialize(&ours.serialize()).unwrap();
        assert_eq!(theirs.serialize().unwrap(), ours.serialize());
        assert_eq!(theirs.timestamp().unwrap().epoch_millis(), FIXED_TIMESTAMP);
        let oracle_identity =
            pq_oracle::IdentityKey::decode(&identity.identity_key().serialize()).unwrap();
        assert!(oracle_identity.public_key().verify_signature(
            &theirs.public_key().unwrap().serialize(),
            &theirs.signature().unwrap()
        ));

        let oracle_identity = pq_oracle::IdentityKeyPair::generate(&mut pq_oracle_rng());
        let generated = pq_oracle::KyberPreKeyRecord::generate(
            pq_oracle::kem::KeyType::Kyber1024,
            9.into(),
            oracle_identity.private_key(),
        )
        .unwrap();
        let bytes = generated.serialize().unwrap();
        let decoded = native::KyberPreKeyRecord::deserialize(&bytes).unwrap();
        assert_eq!(decoded.serialize(), bytes);
        let signer =
            native::IdentityKey::decode(&oracle_identity.identity_key().serialize()).unwrap();
        assert!(signer
            .public_key()
            .verify_signature(&decoded.key_pair.public_key.serialize(), &decoded.signature));
    }
}
