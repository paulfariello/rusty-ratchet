//! One no-panic target per public parser, shared by the seeded driver of `tests/parsers` and by
//! the cargo-fuzz targets in `fuzz/` (ADR 0025).
//!
//! A target takes arbitrary bytes and must never panic, whatever they hold. Where it is cheap it
//! also checks what the parser promises: what it accepts serializes to bytes it accepts again,
//! to the same value. Parsers whose output feeds a protocol step (messages, records, envelopes,
//! presentations) go on to run that step against a fixed world, since that is where hostile
//! values are used.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::rngs::StdRng;
use rand::SeedableRng;
use rusty_ratchet::{
    kem, message_decrypt_with_policy, message_encrypt_at, message_encrypt_with_rng,
    process_pq_prekey_bundle_at, process_prekey_bundle_at, Aci, CiphertextMessage, CryptoStore,
    DecryptionErrorMessage, DeviceId, Fingerprint, IdentityKey, IdentityKeyPair, KeyPair,
    KyberPreKeyId, KyberPreKeyKind, KyberPreKeyRecord, PlaintextContent, PqPreKeyBundle,
    PreKeyBundle, PreKeyId, PreKeyRecord, PrivateKey, ProtocolAddress, ProtocolPolicy, PublicKey,
    Result, ScannableFingerprint, ServiceId, SessionRecord, SignedPreKeyId, SignedPreKeyRecord,
};

pub struct Target {
    pub name: &'static str,
    pub run: fn(&[u8]),
    /// Mutated inputs in a default run, set from the measured time per input so that each
    /// target takes about a second in a debug build, and more for the protocol steps.
    pub inputs: u64,
    /// The cargo feature the parser needs, which its fuzz target must require.
    pub feature: Option<&'static str>,
}

macro_rules! feature {
    () => {
        None
    };
    ($feature:literal) => {
        Some($feature)
    };
}

macro_rules! targets {
    ($($(#[cfg(feature = $feature:literal)])? $name:ident: $inputs:expr,)+) => {
        pub const TARGETS: &[Target] = &[
            $($(#[cfg(feature = $feature)])? Target {
                name: stringify!($name),
                run: $name,
                inputs: $inputs,
                feature: feature!($($feature)?),
            },)+
        ];
    };
}

targets! {
    public_key: 1_000,
    private_key: 5_000,
    identity_key: 5_000,
    identity_key_pair: 5_000,
    kem_public_key: 2_000,
    kem_secret_key: 5_000,
    kem_key_pair: 5_000,
    service_id_binary: 5_000,
    service_id_fixed_width: 5_000,
    service_id_string: 5_000,
    scannable_fingerprint: 5_000,
    pre_key_message: 1_000,
    ratchet_message: 10_000,
    decryption_error_message: 5_000,
    plaintext_content: 5_000,
    session_record: 10_000,
    pre_key_record: 5_000,
    signed_pre_key_record: 5_000,
    kyber_pre_key_record: 5_000,
    #[cfg(feature = "sealed-sender")]
    server_certificate: 5_000,
    #[cfg(feature = "sealed-sender")]
    sender_certificate: 1_000,
    #[cfg(feature = "sealed-sender")]
    unidentified_sender_message_content: 1_000,
    #[cfg(feature = "sealed-sender")]
    sealed_sender_message: 1_000,
    #[cfg(feature = "sealed-sender")]
    sealed_sender_decrypt: 400,
    #[cfg(feature = "sealed-sender")]
    sealed_sender_v2_sent_message: 2_000,
    #[cfg(feature = "sealed-sender")]
    sealed_sender_service_id: 5_000,
    #[cfg(feature = "sender-keys")]
    sender_key_message: 2_000,
    #[cfg(feature = "sender-keys")]
    sender_key_distribution_message: 400,
    #[cfg(feature = "sender-keys")]
    sender_key_record: 400,
    #[cfg(feature = "message-backup")]
    backup_archive: 5_000,
    #[cfg(feature = "message-backup")]
    backup_plaintext: 1_000,
    #[cfg(feature = "zkgroup")]
    zk_server_public_params: 2_000,
    #[cfg(feature = "zkgroup")]
    zk_server_secret_params: 200,
    #[cfg(feature = "zkgroup")]
    zk_group_secret_params: 5_000,
    #[cfg(feature = "zkgroup")]
    zk_group_public_params: 5_000,
    #[cfg(feature = "zkgroup")]
    zk_uuid_ciphertext: 2_000,
    #[cfg(feature = "zkgroup")]
    zk_profile_key_ciphertext: 2_000,
    #[cfg(feature = "zkgroup")]
    zk_group_blob: 2_000,
    #[cfg(feature = "zkgroup")]
    zk_profile_key_version_hex: 5_000,
    #[cfg(feature = "zkgroup")]
    zk_profile_key_commitment: 5_000,
    #[cfg(feature = "zkgroup")]
    zk_auth_credential_response: 400,
    #[cfg(feature = "zkgroup")]
    zk_auth_credential: 5_000,
    #[cfg(feature = "zkgroup")]
    zk_auth_credential_presentation: 400,
    #[cfg(feature = "zkgroup")]
    zk_profile_key_credential_request_context: 5_000,
    #[cfg(feature = "zkgroup")]
    zk_profile_key_credential_request: 400,
    #[cfg(feature = "zkgroup")]
    zk_expiring_profile_key_credential_response: 200,
    #[cfg(feature = "zkgroup")]
    zk_expiring_profile_key_credential: 5_000,
    #[cfg(feature = "zkgroup")]
    zk_expiring_profile_key_credential_presentation: 200,
    #[cfg(feature = "zkgroup")]
    zk_endorsement_root_key_pair: 1_000,
    #[cfg(feature = "zkgroup")]
    zk_group_send_derived_key_pair: 5_000,
    #[cfg(feature = "zkgroup")]
    zk_group_send_endorsements_response: 400,
    #[cfg(feature = "zkgroup")]
    zk_group_send_endorsement: 1_000,
    #[cfg(feature = "zkgroup")]
    zk_group_send_token: 2_000,
    #[cfg(feature = "zkgroup")]
    zk_group_send_full_token: 2_000,
}

/// Valid inputs for `target`, built through the public API: mutating them reaches the code past
/// the first length and tag checks, which random bytes almost never do.
pub fn seeds(target: &str) -> Vec<Vec<u8>> {
    let w = world();
    match target {
        "public_key" => vec![w.bob_identity.public_key().serialize().to_vec()],
        "private_key" => vec![w.bob_identity.private_key().serialize()],
        "identity_key" => vec![w.bob_identity.identity_key().serialize().to_vec()],
        "identity_key_pair" => vec![w.bob_identity.serialize().to_vec()],
        "kem_public_key" => vec![w.kyber.key_pair.public_key.serialize().to_vec()],
        "kem_secret_key" => vec![w.kyber.key_pair.secret_key.serialize().to_vec()],
        "kem_key_pair" => vec![[
            &*w.kyber.key_pair.public_key.serialize(),
            w.kyber.key_pair.secret_key.serialize().as_slice(),
        ]
        .concat()],
        "service_id_binary" => SERVICE_IDS.iter().map(ServiceId::binary).collect(),
        "service_id_fixed_width" => SERVICE_IDS
            .iter()
            .map(|id| id.fixed_width_binary().to_vec())
            .collect(),
        "service_id_string" => SERVICE_IDS
            .iter()
            .map(|id| id.service_id_string().into_bytes())
            .collect(),
        "scannable_fingerprint" => vec![w.fingerprint.serialize(), w.their_fingerprint.clone()],
        "pre_key_message" => w.pre_key_messages.clone(),
        "ratchet_message" => w.ratchet_messages.clone(),
        "decryption_error_message" => vec![w.decryption_error.clone()],
        "plaintext_content" => vec![w.plaintext_content.clone()],
        "session_record" => w.session_records.clone(),
        "pre_key_record" => vec![w.pre_key.clone()],
        "signed_pre_key_record" => vec![w.signed_pre_key.clone()],
        "kyber_pre_key_record" => vec![w.kyber.serialize()],
        #[allow(unused_mut, unused_variables)]
        name => {
            let mut seeds = Vec::new();
            #[cfg(feature = "sealed-sender")]
            seeds.extend(sealed::seeds(name));
            #[cfg(feature = "sender-keys")]
            seeds.extend(groups::seeds(name));
            #[cfg(feature = "message-backup")]
            seeds.extend(backup::seeds(name));
            #[cfg(feature = "zkgroup")]
            seeds.extend(zk::seeds(name));
            seeds
        }
    }
}

/// Both public `serialize` halves of a round trip, compared as bytes: a value that parses must
/// serialize to bytes that parse to a value with the same serialization.
fn round_trip<T, E: std::fmt::Debug, S: AsRef<[u8]>>(
    what: &str,
    value: &T,
    parse: impl Fn(&[u8]) -> std::result::Result<T, E>,
    serialize: impl Fn(&T) -> S,
) {
    let bytes = serialize(value);
    let again = parse(bytes.as_ref())
        .unwrap_or_else(|err| panic!("{what}: its own serialization is refused: {err:?}"));
    assert_eq!(
        serialize(&again).as_ref(),
        bytes.as_ref(),
        "{what}: a second round trip changes the bytes"
    );
}

fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

const SERVICE_IDS: [ServiceId; 2] = [
    ServiceId::Aci(BOB),
    ServiceId::Pni(rusty_ratchet::Pni::from_uuid_bytes([0x22; 16])),
];

const NOW_MILLIS: u64 = 1_700_000_000_000;

pub const BOB: Aci = Aci::from_uuid_bytes([0x11; 16]);

#[derive(Clone, Default)]
pub struct MemStore {
    identity_pair: Vec<u8>,
    registration_id: u32,
    identities: HashMap<String, Vec<u8>>,
    sessions: HashMap<String, Vec<u8>>,
    pre_keys: HashMap<u32, Vec<u8>>,
    signed_pre_keys: HashMap<u32, Vec<u8>>,
    kyber_pre_keys: HashMap<u32, Vec<u8>>,
    #[cfg(feature = "sender-keys")]
    sender_keys: HashMap<(String, [u8; 16]), Vec<u8>>,
}

fn missing(what: &str) -> rusty_ratchet::Error {
    rusty_ratchet::Error::store(what.to_string())
}

impl CryptoStore for MemStore {
    fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
        IdentityKeyPair::try_from(self.identity_pair.as_slice())
    }

    fn get_local_registration_id(&self) -> Result<u32> {
        Ok(self.registration_id)
    }

    fn save_identity(&mut self, address: &ProtocolAddress, identity: &IdentityKey) -> Result<bool> {
        let new = identity.serialize().to_vec();
        Ok(self
            .identities
            .insert(address.to_string(), new.clone())
            .is_some_and(|old| old != new))
    }

    fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<bool> {
        Ok(self
            .identities
            .get(&address.to_string())
            .is_none_or(|stored| *stored == identity.serialize()))
    }

    fn load_session(&self, address: &ProtocolAddress) -> Result<Option<SessionRecord>> {
        self.sessions
            .get(&address.to_string())
            .map(|bytes| SessionRecord::deserialize(bytes))
            .transpose()
    }

    fn store_session(&mut self, address: &ProtocolAddress, record: &SessionRecord) -> Result<()> {
        self.sessions
            .insert(address.to_string(), record.serialize());
        Ok(())
    }

    fn get_pre_key(&self, id: PreKeyId) -> Result<PreKeyRecord> {
        let bytes = self
            .pre_keys
            .get(&id.into())
            .ok_or_else(|| missing("pre key"))?;
        PreKeyRecord::deserialize(bytes)
    }

    fn save_pre_key(&mut self, record: &PreKeyRecord) -> Result<()> {
        self.pre_keys.insert(record.id.into(), record.serialize());
        Ok(())
    }

    fn remove_pre_key(&mut self, id: PreKeyId) -> Result<()> {
        self.pre_keys.remove(&id.into());
        Ok(())
    }

    fn get_signed_pre_key(&self, id: SignedPreKeyId) -> Result<SignedPreKeyRecord> {
        let bytes = self
            .signed_pre_keys
            .get(&id.into())
            .ok_or_else(|| missing("signed pre key"))?;
        SignedPreKeyRecord::deserialize(bytes)
    }

    fn save_signed_pre_key(&mut self, record: &SignedPreKeyRecord) -> Result<()> {
        self.signed_pre_keys
            .insert(record.id.into(), record.serialize());
        Ok(())
    }

    fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> Result<KyberPreKeyRecord> {
        let bytes = self
            .kyber_pre_keys
            .get(&id.into())
            .ok_or_else(|| missing("kyber pre key"))?;
        KyberPreKeyRecord::deserialize(bytes)
    }

    fn save_kyber_pre_key(
        &mut self,
        record: &KyberPreKeyRecord,
        _kind: KyberPreKeyKind,
    ) -> Result<()> {
        self.kyber_pre_keys
            .insert(record.id.into(), record.serialize());
        Ok(())
    }

    fn mark_kyber_pre_key_used(
        &mut self,
        _id: KyberPreKeyId,
        _signed_pre_key_id: SignedPreKeyId,
        _base_key: &PublicKey,
    ) -> Result<()> {
        Ok(())
    }
}

/// The ACI and identity serve the sealed sender targets only.
#[cfg_attr(not(feature = "sealed-sender"), allow(dead_code))]
pub struct Peer {
    pub aci: Aci,
    pub identity: IdentityKeyPair,
    pub address: ProtocolAddress,
    pub policy: ProtocolPolicy,
}

fn aci_address(aci: Aci, device: u32) -> ProtocolAddress {
    ProtocolAddress::new(
        ServiceId::from(aci).service_id_string(),
        DeviceId::from(device),
    )
}

struct Pending {
    peer: usize,
    /// Created more than 30 days before `now()`.
    expired: bool,
    record: Vec<u8>,
}

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(NOW_MILLIS)
}

pub struct World {
    bob_identity: IdentityKeyPair,
    bob_address: ProtocolAddress,
    kyber: KyberPreKeyRecord,
    pre_key: Vec<u8>,
    signed_pre_key: Vec<u8>,
    fingerprint: ScannableFingerprint,
    their_fingerprint: Vec<u8>,
    /// Bob before any session: pre key messages are processed from scratch.
    bob_fresh: MemStore,
    /// Bob with a v3 session with `peers[0]` and a v4 one with `peers[1]`, both acknowledged.
    bob: MemStore,
    peers: [Peer; 2],
    /// Each peer before it starts its session with Bob.
    initiators: [MemStore; 2],
    /// Each peer's record right after it processed Bob's bundle, before any reply.
    pending_records: Vec<Pending>,
    /// The next message of each peer to Bob, decryptable by `bob`.
    next_messages: [CiphertextMessage; 2],
    pre_key_messages: Vec<Vec<u8>>,
    ratchet_messages: Vec<Vec<u8>>,
    session_records: Vec<Vec<u8>>,
    decryption_error: Vec<u8>,
    plaintext_content: Vec<u8>,
}

pub fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(build_world)
}

fn party(rng: &mut StdRng, registration_id: u32) -> (MemStore, IdentityKeyPair) {
    let identity = IdentityKeyPair::generate(rng);
    let store = MemStore {
        identity_pair: identity.serialize().to_vec(),
        registration_id,
        ..MemStore::default()
    };
    (store, identity)
}

fn build_world() -> World {
    let mut rng = rng(0x5eed);
    let (mut bob, bob_identity) = party(&mut rng, 7);
    let bob_address = aci_address(BOB, 1);
    for id in [1, 2] {
        bob.save_pre_key(&PreKeyRecord {
            id: id.into(),
            key_pair: KeyPair::generate(&mut rng),
        })
        .unwrap();
    }
    let signed = SignedPreKeyRecord::generate(1.into(), 0, &bob_identity, &mut rng);
    bob.save_signed_pre_key(&signed).unwrap();
    let kyber = KyberPreKeyRecord::generate(
        kem::KeyType::Kyber1024,
        1.into(),
        0,
        &bob_identity,
        &mut rng,
    );
    bob.save_kyber_pre_key(&kyber, KyberPreKeyKind::LastResort)
        .unwrap();
    let other_signed = SignedPreKeyRecord::generate(2.into(), 0, &bob_identity, &mut rng);
    bob.save_signed_pre_key(&other_signed).unwrap();
    let other_kyber = KyberPreKeyRecord::generate(
        kem::KeyType::MlKem1024,
        2.into(),
        0,
        &bob_identity,
        &mut rng,
    );
    bob.save_kyber_pre_key(&other_kyber, KyberPreKeyKind::OneTime)
        .unwrap();
    let bob_fresh = bob.clone();

    let parties = [party(&mut rng, 100), party(&mut rng, 101)];
    let peer = |index: usize, device: u32, policy: ProtocolPolicy| {
        let aci = Aci::from_uuid_bytes([0x33 + index as u8; 16]);
        Peer {
            aci,
            identity: parties[index].1.clone(),
            address: aci_address(aci, device),
            policy,
        }
    };
    let peers = [
        peer(0, 1, ProtocolPolicy::V3Only),
        peer(1, 2, ProtocolPolicy::PqRequired),
    ];
    let mut pre_key_messages = Vec::new();
    let mut ratchet_messages = Vec::new();
    let mut session_records = Vec::new();
    let mut next_messages = Vec::new();
    let mut fingerprints = None;
    let mut initiators = Vec::new();
    let mut pending_records = Vec::new();
    for (index, peer) in peers.iter().enumerate() {
        let (mut them, them_identity) = parties[index].clone();
        initiators.push(them.clone());
        let one_time = bob.get_pre_key((index as u32 + 1).into()).unwrap();
        let one_time = Some((one_time.id, one_time.key_pair.public_key));
        // `other` names the second signed and Kyber pre keys, so pending fields vary in seeds.
        let start = |them: &mut MemStore,
                     now: SystemTime,
                     with_pre_key: bool,
                     other: bool,
                     rng: &mut StdRng| {
            let pre_key = one_time.filter(|_| with_pre_key);
            let (signed, kyber) = if other {
                (&other_signed, &other_kyber)
            } else {
                (&signed, &kyber)
            };
            match peer.policy {
                ProtocolPolicy::V3Only => process_prekey_bundle_at(
                    &bob_address,
                    them,
                    &PreKeyBundle {
                        pre_key,
                        signed_pre_key_id: signed.id,
                        signed_pre_key_public: signed.key_pair.public_key,
                        signed_pre_key_signature: signed.signature.clone(),
                        identity_key: *bob_identity.identity_key(),
                    },
                    now,
                    rng,
                ),
                ProtocolPolicy::PqRequired => process_pq_prekey_bundle_at(
                    &bob_address,
                    them,
                    &PqPreKeyBundle {
                        registration_id: 7,
                        pre_key,
                        signed_pre_key_id: signed.id,
                        signed_pre_key_public: signed.key_pair.public_key,
                        signed_pre_key_signature: signed.signature.clone(),
                        kyber_pre_key_id: kyber.id,
                        kyber_pre_key_public: kyber.key_pair.public_key.clone(),
                        kyber_pre_key_signature: kyber.signature.clone(),
                        identity_key: *bob_identity.identity_key(),
                    },
                    now,
                    rng,
                ),
            }
        };
        for (age_days, with_pre_key, other) in [
            (31, true, false),
            (1, true, false),
            (1, false, false),
            (2, false, true),
        ] {
            let mut pending = them.clone();
            let created = now() - Duration::from_secs(age_days * 86_400);
            start(&mut pending, created, with_pre_key, other, &mut rng).unwrap();
            pending_records.push(Pending {
                peer: index,
                expired: age_days > 30,
                record: pending.sessions[&bob_address.to_string()].clone(),
            });
        }
        start(&mut them, now(), true, false, &mut rng).unwrap();
        let send = |from: &mut MemStore, to: &ProtocolAddress, rng: &mut StdRng| {
            message_encrypt_with_rng(b"hello", to, from, peer.policy, rng).unwrap()
        };
        let first = send(&mut them, &bob_address, &mut rng);
        pre_key_messages.push(first.serialized().to_vec());
        message_decrypt_with_policy(&first, &peer.address, &mut bob, peer.policy, &mut rng)
            .unwrap();
        let reply = send(&mut bob, &peer.address, &mut rng);
        ratchet_messages.push(reply.serialized().to_vec());
        message_decrypt_with_policy(&reply, &bob_address, &mut them, peer.policy, &mut rng)
            .unwrap();
        let next = send(&mut them, &bob_address, &mut rng);
        ratchet_messages.push(next.serialized().to_vec());
        next_messages.push(next);
        session_records.push(bob.sessions[&peer.address.to_string()].clone());
        session_records.push(them.sessions[&bob_address.to_string()].clone());
        if index == 0 {
            let fingerprint = Fingerprint::from_aci(
                &[1; 16],
                bob_identity.identity_key(),
                &[2; 16],
                &them_identity.identity_key().clone(),
            );
            let theirs = Fingerprint::from_aci(
                &[2; 16],
                &them_identity.identity_key().clone(),
                &[1; 16],
                bob_identity.identity_key(),
            );
            fingerprints = Some((
                fingerprint.scannable().clone(),
                theirs.scannable().serialize(),
            ));
        }
    }
    let (fingerprint, their_fingerprint) = fingerprints.unwrap();
    session_records.extend(pending_records.iter().map(|pending| pending.record.clone()));

    let decryption_error = DecryptionErrorMessage::for_original(
        &ratchet_messages[0],
        rusty_ratchet::CiphertextMessageType::Whisper,
        NOW_MILLIS,
        DeviceId::from(1),
    )
    .unwrap();
    let plaintext_content = PlaintextContent::from(decryption_error.clone());

    World {
        bob_identity,
        bob_address,
        pre_key: bob_fresh.pre_keys[&1].clone(),
        signed_pre_key: signed.serialize(),
        kyber,
        fingerprint,
        their_fingerprint,
        bob_fresh,
        bob,
        peers,
        next_messages: next_messages.try_into().unwrap(),
        initiators: initiators.try_into().unwrap_or_else(|_| unreachable!()),
        pending_records,
        pre_key_messages,
        ratchet_messages,
        session_records,
        decryption_error: decryption_error.serialized().to_vec(),
        plaintext_content: plaintext_content.serialized().to_vec(),
    }
}

fn message_version(message: &CiphertextMessage) -> u8 {
    match message {
        CiphertextMessage::RatchetMessage(m) => m.message_version(),
        CiphertextMessage::PreKeyMessage(m) => m.message_version(),
    }
}

fn check_message(message: &CiphertextMessage, data: &[u8]) {
    let again = CiphertextMessage::parse(message.is_prekey(), message.serialized())
        .expect("a parsed message parses again");
    assert_eq!(again.serialized(), message.serialized());
    let (ratchet, kind) = match message {
        CiphertextMessage::RatchetMessage(m) => (m, rusty_ratchet::CiphertextMessageType::Whisper),
        CiphertextMessage::PreKeyMessage(m) => {
            let _ = (m.registration_id(), m.pre_key_id(), m.signed_pre_key_id());
            let _ = (m.kyber().is_some(), m.base_key(), m.identity_key());
            (m.message(), rusty_ratchet::CiphertextMessageType::PreKey)
        }
    };
    let _ = (ratchet.counter(), ratchet.body(), ratchet.pq_ratchet());
    let _ = ratchet.addresses();
    let retry = DecryptionErrorMessage::for_original(data, kind, NOW_MILLIS, DeviceId::from(1))
        .expect("a retry request can name any message that parses");
    assert_eq!(retry.ratchet_key(), Some(ratchet.sender_ratchet_key()));
}

/// As Bob, under the policy and from the peer the message's version names.
fn decrypt_as_bob(message: &CiphertextMessage, bob: &mut MemStore) -> bool {
    let w = world();
    let peer = &w.peers[usize::from(message_version(message) != 3)];
    message_decrypt_with_policy(message, &peer.address, bob, peer.policy, &mut rng(1)).is_ok()
}

/// The seeds of the targets that run a protocol step get through it, so that their mutations
/// reach the code behind the checks.
pub fn assert_seeds_reach_the_protocol_steps() {
    let w = world();
    for bytes in &w.pre_key_messages {
        let message = CiphertextMessage::parse(true, bytes).unwrap();
        assert!(decrypt_as_bob(&message, &mut w.bob_fresh.clone()));
    }
    for message in &w.next_messages {
        assert!(decrypt_as_bob(message, &mut w.bob.clone()));
    }
    for pending in &w.pending_records {
        let record = SessionRecord::deserialize(&pending.record).unwrap();
        let state = record.session_state().unwrap();
        assert!(state
            .unacknowledged_pre_key_message_items()
            .unwrap()
            .is_some());
        match encrypt_as_initiator(pending.peer, &pending.record) {
            Err(err) if pending.expired => assert!(err.is_missing_session(), "{err}"),
            Ok(message) if !pending.expired => assert!(message.is_prekey()),
            other => panic!("expired={}: {other:?}", pending.expired),
        }
    }
    #[cfg(feature = "sealed-sender")]
    sealed::assert_seeds_decrypt();
}

/// The record stands in for the peer's own session with Bob, which then sends at `now()`:
/// unacknowledged for over 30 days it expires, otherwise it yields a pre key message.
fn encrypt_as_initiator(peer: usize, record: &[u8]) -> Result<CiphertextMessage> {
    let w = world();
    let peer_address = &w.peers[peer].address;
    let mut them = w.initiators[peer].clone();
    them.sessions
        .insert(w.bob_address.to_string(), record.to_vec());
    message_encrypt_at(
        b"hello",
        &w.bob_address,
        Some(peer_address),
        &mut them,
        w.peers[peer].policy,
        now(),
        &mut rng(9),
    )
}

pub fn public_key(data: &[u8]) {
    if let Ok(key) = PublicKey::deserialize(data) {
        assert_eq!(
            key.serialize().as_slice(),
            data,
            "public keys are canonical"
        );
        let _ = key.is_canonical();
        let _ = key.verify_signature(b"message", &[0; 64]);
    }
    if let Ok(raw) = <&[u8; 32]>::try_from(data) {
        let typed = [&[0x05], &raw[..]].concat();
        match PublicKey::from_djb_bytes(raw) {
            Ok(key) => {
                assert_eq!(key.djb_bytes(), raw);
                assert_eq!(PublicKey::deserialize(&typed).ok(), Some(key));
            }
            Err(_) => assert!(PublicKey::deserialize(&typed).is_err()),
        }
    }
}

pub fn private_key(data: &[u8]) {
    if let Ok(key) = PrivateKey::deserialize(data) {
        assert_eq!(key.serialize(), data);
        let _ = key.calculate_agreement(world().bob_identity.public_key());
    }
}

pub fn identity_key(data: &[u8]) {
    if let Ok(key) = IdentityKey::decode(data) {
        assert_eq!(key.serialize().as_slice(), data);
    }
}

pub fn identity_key_pair(data: &[u8]) {
    if let Ok(pair) = IdentityKeyPair::try_from(data) {
        round_trip(
            "identity key pair",
            &pair,
            |bytes| IdentityKeyPair::try_from(bytes),
            IdentityKeyPair::serialize,
        );
    }
}

pub fn kem_public_key(data: &[u8]) {
    if let Ok(key) = kem::PublicKey::deserialize(data) {
        assert_eq!(&*key.serialize(), data);
        let _ = key.encapsulate(&mut rng(2));
    }
}

/// The public key, then the secret key; the split point is the public key's length, so that
/// mutations that change it move bytes from one key to the other.
pub fn kem_key_pair(data: &[u8]) {
    let split = data.len().min(1569);
    let (public, secret) = data.split_at(split);
    if let Ok(pair) = kem::KeyPair::from_public_and_secret(public, secret) {
        assert_eq!(&*pair.public_key.serialize(), public);
        assert_eq!(pair.secret_key.serialize().as_slice(), secret);
        assert_eq!(pair.public_key.key_type(), pair.secret_key.key_type());
    }
}

pub fn kem_secret_key(data: &[u8]) {
    if let Ok(key) = kem::SecretKey::deserialize(data) {
        assert_eq!(key.serialize().as_slice(), data);
        let _ = key.decapsulate(&[0; 1568]);
    }
}

pub fn service_id_binary(data: &[u8]) {
    if let Some(id) = ServiceId::parse_binary(data) {
        assert_eq!(id.binary(), data);
        assert_eq!(
            ServiceId::parse_service_id_string(&id.service_id_string()),
            Some(id)
        );
    }
}

pub fn service_id_fixed_width(data: &[u8]) {
    if let Some(id) = ServiceId::parse_fixed_width_binary(data) {
        assert_eq!(id.fixed_width_binary().as_slice(), data);
    }
}

pub fn service_id_string(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(id) = ServiceId::parse_service_id_string(text) {
        assert_eq!(
            ServiceId::parse_service_id_string(&id.service_id_string()),
            Some(id)
        );
    }
}

pub fn scannable_fingerprint(data: &[u8]) {
    if let Ok(fingerprint) = ScannableFingerprint::deserialize(data) {
        round_trip(
            "scannable fingerprint",
            &fingerprint,
            ScannableFingerprint::deserialize,
            ScannableFingerprint::serialize,
        );
    }
    let _ = world().fingerprint.compare(data);
}

pub fn pre_key_message(data: &[u8]) {
    if let Ok(message) = CiphertextMessage::parse(true, data) {
        check_message(&message, data);
        decrypt_as_bob(&message, &mut world().bob_fresh.clone());
    }
}

pub fn ratchet_message(data: &[u8]) {
    if let Ok(message) = CiphertextMessage::parse(false, data) {
        check_message(&message, data);
        decrypt_as_bob(&message, &mut world().bob.clone());
    }
}

pub fn decryption_error_message(data: &[u8]) {
    if let Ok(message) = DecryptionErrorMessage::try_from(data) {
        let _ = (
            message.ratchet_key(),
            message.timestamp(),
            message.device_id(),
        );
        check_retry_request_wraps(&message);
    }
}

/// Wrapping in plaintext content re-encodes the retry request; unwrapped, it must say the same.
fn check_retry_request_wraps(message: &DecryptionErrorMessage) {
    let unwrapped = PlaintextContent::from(message.clone())
        .decryption_error_message()
        .expect("a wrapped retry request unwraps");
    assert_eq!(unwrapped.ratchet_key(), message.ratchet_key());
    assert_eq!(unwrapped.timestamp(), message.timestamp());
    assert_eq!(unwrapped.device_id(), message.device_id());
}

pub fn plaintext_content(data: &[u8]) {
    if let Ok(content) = PlaintextContent::try_from(data) {
        let _ = content.body();
        if let Ok(message) = content.decryption_error_message() {
            check_retry_request_wraps(&message);
        }
    }
}

/// The record stands in for the peer's session with Bob, which then sends at a fixed time,
/// and for Bob's session with the peer, which then receives the peer's next message and replies.
pub fn session_record(data: &[u8]) {
    let Ok(record) = SessionRecord::deserialize(data) else {
        return;
    };
    round_trip(
        "session record",
        &record,
        SessionRecord::deserialize,
        SessionRecord::serialize,
    );
    if let Some(state) = record.session_state() {
        let _ = (state.session_version(), state.alice_base_key());
        let _ = (state.local_identity_key(), state.remote_identity_key());
        let _ = (state.root_key(), state.previous_counter());
        let _ = (state.has_sender_chain(), state.sender_ratchet_key());
        let _ = state.unacknowledged_pre_key_message_items();
    }
    for state in record.previous_session_states() {
        let _ = state.map(|state| state.session_version());
    }
    // The peer whose policy matches the record's version, as a real store would hold it.
    let version = record.session_state().map(|state| state.session_version());
    let index = usize::from(version == Some(4));
    let _ = encrypt_as_initiator(index, data);
    let w = world();
    let (peer, next) = (&w.peers[index], &w.next_messages[index]);
    let mut bob = w.bob.clone();
    bob.sessions.insert(peer.address.to_string(), data.to_vec());
    let _ = message_decrypt_with_policy(next, &peer.address, &mut bob, peer.policy, &mut rng(3));
    let _ = message_encrypt_with_rng(b"reply", &peer.address, &mut bob, peer.policy, &mut rng(4));
}

pub fn pre_key_record(data: &[u8]) {
    if let Ok(record) = PreKeyRecord::deserialize(data) {
        round_trip(
            "pre key record",
            &record,
            PreKeyRecord::deserialize,
            PreKeyRecord::serialize,
        );
    }
}

pub fn signed_pre_key_record(data: &[u8]) {
    if let Ok(record) = SignedPreKeyRecord::deserialize(data) {
        round_trip(
            "signed pre key record",
            &record,
            SignedPreKeyRecord::deserialize,
            SignedPreKeyRecord::serialize,
        );
    }
}

pub fn kyber_pre_key_record(data: &[u8]) {
    if let Ok(record) = KyberPreKeyRecord::deserialize(data) {
        round_trip(
            "kyber pre key record",
            &record,
            KyberPreKeyRecord::deserialize,
            KyberPreKeyRecord::serialize,
        );
    }
}

#[cfg(feature = "sealed-sender")]
pub use sealed::{
    sealed_sender_decrypt, sealed_sender_message, sealed_sender_service_id,
    sealed_sender_v2_sent_message, sender_certificate, server_certificate,
    unidentified_sender_message_content,
};

#[cfg(feature = "sealed-sender")]
mod sealed {
    use rusty_ratchet::sealed_sender::{
        sealed_sender_decrypt_to_usmc, sealed_sender_decrypt_with_policy,
        sealed_sender_encrypt_from_usmc, sealed_sender_multi_recipient_encrypt, ContentHint,
        ContentType, LocalAddress, MultiRecipient, SealedSenderV2SentMessage, SenderCertificate,
        ServerCertificate, ServiceId, TrustRoots, UnidentifiedSenderMessageContent,
    };
    use rusty_ratchet::{DeviceId, KeyPair};

    use super::{rng, round_trip, world, Peer, BOB, NOW_MILLIS};

    struct Sealed {
        trust_roots: TrustRoots,
        server_certificate: Vec<u8>,
        sender_certificates: Vec<Vec<u8>>,
        /// From each peer, carrying its next message to Bob.
        contents: Vec<Vec<u8>>,
        v1: Vec<u8>,
        v2_sent: Vec<u8>,
        v2_received: Vec<u8>,
    }

    fn sealed() -> &'static Sealed {
        static SEALED: std::sync::OnceLock<Sealed> = std::sync::OnceLock::new();
        SEALED.get_or_init(|| {
            let w = world();
            let mut rng = rng(0x5ea1);
            let root = KeyPair::generate(&mut rng);
            let server = KeyPair::generate(&mut rng);
            let server_certificate =
                ServerCertificate::new(1, server.public_key, &root.private_key, &mut rng);
            let contents: Vec<UnidentifiedSenderMessageContent> = w
                .peers
                .iter()
                .zip(&w.next_messages)
                .map(|(peer, next)| {
                    let certificate = SenderCertificate::issue(
                        peer.aci,
                        Some("+14155550100".to_string()),
                        *peer.identity.public_key(),
                        peer.address.device_id(),
                        NOW_MILLIS + 1,
                        server_certificate.clone(),
                        &server.private_key,
                        &mut rng,
                    )
                    .unwrap();
                    UnidentifiedSenderMessageContent::new(
                        ContentType::Message,
                        certificate,
                        next.serialized().to_vec(),
                        ContentHint::Resendable,
                        Some(vec![7; 32]),
                    )
                })
                .collect();
            let v1 = sealed_sender_encrypt_from_usmc(
                w.bob_identity.identity_key(),
                &contents[0],
                &w.peers[0].identity,
                &mut rng,
            )
            .unwrap();
            let v2_sent = sealed_sender_multi_recipient_encrypt(
                &[MultiRecipient {
                    service_id: ServiceId::aci(BOB.uuid_bytes()),
                    identity_key: *w.bob_identity.identity_key(),
                    devices: vec![(DeviceId::from(1), 7), (DeviceId::from(2), 8)],
                }],
                &[ServiceId::pni([0x22; 16])],
                &contents[1],
                &w.peers[1].identity,
                &mut rng,
            )
            .unwrap();
            let parsed = SealedSenderV2SentMessage::parse(&v2_sent).unwrap();
            let (_, recipient) = parsed.recipients().next().unwrap();
            let v2_received = parsed.received_message(recipient).unwrap();
            Sealed {
                trust_roots: TrustRoots::new(vec![root.public_key]),
                server_certificate: server_certificate.serialized().to_vec(),
                sender_certificates: contents
                    .iter()
                    .map(|content| content.sender().serialized().to_vec())
                    .collect(),
                contents: contents
                    .iter()
                    .map(|content| content.serialized().to_vec())
                    .collect(),
                v1,
                v2_received,
                v2_sent,
            }
        })
    }

    /// The peer the certificate names once validated, else the first one.
    fn sender_of(content: &UnidentifiedSenderMessageContent) -> &'static Peer {
        let w = world();
        let aci = content
            .sender()
            .validated(&sealed().trust_roots, NOW_MILLIS)
            .map(|sender| sender.sender_aci())
            .ok();
        w.peers
            .iter()
            .find(|peer| aci == Some(peer.aci))
            .unwrap_or(&w.peers[0])
    }

    pub fn assert_seeds_decrypt() {
        let s = sealed();
        for ciphertext in [&s.v1, &s.v2_received] {
            let content = sealed_sender_decrypt_to_usmc(ciphertext, &world().bob_identity).unwrap();
            assert!(decrypt_as_bob(ciphertext, sender_of(&content)));
        }
    }

    /// Bob opens the envelope, validates its sender and decrypts the message inside, on his
    /// established sessions.
    fn decrypt_as_bob(ciphertext: &[u8], peer: &Peer) -> bool {
        let w = world();
        let local = LocalAddress::new(BOB, None, w.bob_address.device_id());
        sealed_sender_decrypt_with_policy(
            ciphertext,
            &sealed().trust_roots,
            NOW_MILLIS,
            &local,
            peer.policy,
            &mut w.bob.clone(),
            &mut rng(7),
        )
        .is_ok()
    }

    pub fn seeds(target: &str) -> Vec<Vec<u8>> {
        let s = sealed();
        match target {
            "server_certificate" => vec![s.server_certificate.clone()],
            "sender_certificate" => s.sender_certificates.clone(),
            "unidentified_sender_message_content" | "sealed_sender_decrypt" => s.contents.clone(),
            "sealed_sender_message" => vec![s.v1.clone(), s.v2_received.clone()],
            "sealed_sender_v2_sent_message" => vec![s.v2_sent.clone()],
            "sealed_sender_service_id" => [ServiceId::aci([0x11; 16]), ServiceId::pni([0x22; 16])]
                .iter()
                .flat_map(|id| {
                    [
                        id.to_string().into_bytes(),
                        id.fixed_width_binary().to_vec(),
                    ]
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    pub fn server_certificate(data: &[u8]) {
        if let Ok(certificate) = ServerCertificate::deserialize(data) {
            let _ = (certificate.key_id(), certificate.public_key());
            round_trip(
                "server certificate",
                &certificate,
                ServerCertificate::deserialize,
                |c| c.serialized().to_vec(),
            );
            let roots = TrustRoots::new(Vec::new()).with_known_server_certificate(certificate);
            let _ = SenderCertificate::deserialize(&sealed().sender_certificates[0])
                .unwrap()
                .validated(&roots, NOW_MILLIS);
        }
    }

    pub fn sender_certificate(data: &[u8]) {
        if let Ok(certificate) = SenderCertificate::deserialize(data) {
            round_trip(
                "sender certificate",
                &certificate,
                SenderCertificate::deserialize,
                |c| c.serialized().to_vec(),
            );
            let _ = (certificate.signer(), certificate.expiration());
            if let Ok(sender) = certificate.validated(&sealed().trust_roots, NOW_MILLIS) {
                let _ = (sender.sender_uuid(), sender.sender_e164(), sender.key());
                let _ = (sender.sender_device_id(), sender.sender_aci());
                let w = world();
                for peer in &w.peers {
                    let local = LocalAddress::new(
                        peer.aci,
                        Some("+14155550100".to_string()),
                        peer.address.device_id(),
                    );
                    let _ = local.is_sender(&sender);
                }
                let _ = LocalAddress::new(BOB, None, w.bob_address.device_id()).is_sender(&sender);
            }
        }
    }

    fn check_content(content: &UnidentifiedSenderMessageContent) {
        round_trip(
            "unidentified sender message content",
            content,
            UnidentifiedSenderMessageContent::deserialize,
            |c| c.serialized().to_vec(),
        );
        let _ = (
            content.content_type(),
            content.contents(),
            content.content_hint(),
        );
        let _ = content.group_id();
        let _ = content
            .sender()
            .validated(&sealed().trust_roots, NOW_MILLIS);
    }

    pub fn unidentified_sender_message_content(data: &[u8]) {
        if let Ok(content) = UnidentifiedSenderMessageContent::deserialize(data) {
            check_content(&content);
        }
    }

    pub fn sealed_sender_message(data: &[u8]) {
        if let Ok(content) = sealed_sender_decrypt_to_usmc(data, &world().bob_identity) {
            check_content(&content);
            decrypt_as_bob(data, sender_of(&content));
        }
    }

    /// The content is sealed to Bob by the peer its certificate names, then received in full.
    pub fn sealed_sender_decrypt(data: &[u8]) {
        if let Ok(content) = UnidentifiedSenderMessageContent::deserialize(data) {
            let peer = sender_of(&content);
            let w = world();
            let ciphertext = sealed_sender_encrypt_from_usmc(
                w.bob_identity.identity_key(),
                &content,
                &peer.identity,
                &mut rng(8),
            )
            .expect("any content can be sealed");
            decrypt_as_bob(&ciphertext, peer);
        }
    }

    pub fn sealed_sender_v2_sent_message(data: &[u8]) {
        if let Ok(message) = SealedSenderV2SentMessage::parse(data) {
            for (id, recipient) in message.recipients() {
                let _ = (id.fixed_width_binary(), &recipient.devices);
                if let Some(received) = message.received_message(recipient) {
                    let _ = sealed_sender_decrypt_to_usmc(&received, &world().bob_identity);
                }
            }
        }
    }

    /// The bytes are tried both as text and, when 17 long, in the fixed width binary form.
    pub fn sealed_sender_service_id(data: &[u8]) {
        if let Ok(binary) = <&[u8; 17]>::try_from(data) {
            if let Some(id) = ServiceId::from_fixed_width_binary(binary) {
                assert_eq!(&id.fixed_width_binary(), binary);
                assert_eq!(ServiceId::parse(&id.to_string()), Some(id));
            }
        }
        let Ok(text) = std::str::from_utf8(data) else {
            return;
        };
        if let Some(id) = ServiceId::parse(text) {
            assert_eq!(ServiceId::parse(&id.to_string()), Some(id));
            assert_eq!(
                ServiceId::from_fixed_width_binary(&id.fixed_width_binary()),
                Some(id)
            );
        }
    }
}

#[cfg(feature = "sender-keys")]
pub use groups::{sender_key_distribution_message, sender_key_message, sender_key_record};

#[cfg(feature = "sender-keys")]
mod groups {
    use rusty_ratchet::{
        create_sender_key_distribution_message, group_decrypt, group_encrypt,
        process_sender_key_distribution_message, DeviceId, DistributionId, ProtocolAddress, Result,
        SenderKeyDistributionMessage, SenderKeyMessage, SenderKeyRecord, SenderKeyStore,
    };

    use super::{rng, round_trip, MemStore};

    impl SenderKeyStore for MemStore {
        fn store_sender_key(
            &mut self,
            sender: &ProtocolAddress,
            distribution_id: DistributionId,
            record: &SenderKeyRecord,
        ) -> Result<()> {
            self.sender_keys.insert(
                (sender.to_string(), distribution_id.into()),
                record.serialize(),
            );
            Ok(())
        }

        fn load_sender_key(
            &self,
            sender: &ProtocolAddress,
            distribution_id: DistributionId,
        ) -> Result<Option<SenderKeyRecord>> {
            self.sender_keys
                .get(&(sender.to_string(), distribution_id.into()))
                .map(|bytes| SenderKeyRecord::deserialize(bytes))
                .transpose()
        }
    }

    const DISTRIBUTION: [u8; 16] = [0xd1; 16];

    struct Group {
        sender: ProtocolAddress,
        /// A member that processed the sender's distribution and one message, and missed one.
        member: MemStore,
        distribution: Vec<u8>,
        messages: Vec<Vec<u8>>,
        records: Vec<Vec<u8>>,
    }

    fn group() -> &'static Group {
        static GROUP: std::sync::OnceLock<Group> = std::sync::OnceLock::new();
        GROUP.get_or_init(|| {
            let mut rng = rng(0x9e0);
            let sender = ProtocolAddress::new("dave".to_string(), DeviceId::from(1));
            let id = DistributionId::from(DISTRIBUTION);
            let mut ours = MemStore::default();
            let mut member = MemStore::default();
            let distribution =
                create_sender_key_distribution_message(&sender, id, &mut ours, &mut rng).unwrap();
            process_sender_key_distribution_message(&sender, &distribution, &mut member).unwrap();
            let messages: Vec<Vec<u8>> = (0..3)
                .map(|_| {
                    group_encrypt(b"to the group", &sender, id, &mut ours, &mut rng)
                        .unwrap()
                        .serialized()
                        .to_vec()
                })
                .collect();
            let first = SenderKeyMessage::try_from(messages[0].as_slice()).unwrap();
            group_decrypt(&first, &sender, &mut member).unwrap();
            let key = (sender.to_string(), DISTRIBUTION);
            let records = vec![
                ours.sender_keys[&key].clone(),
                member.sender_keys[&key].clone(),
            ];
            Group {
                sender,
                member,
                distribution: distribution.serialized().to_vec(),
                messages,
                records,
            }
        })
    }

    pub fn seeds(target: &str) -> Vec<Vec<u8>> {
        let g = group();
        match target {
            "sender_key_message" => g.messages.clone(),
            "sender_key_distribution_message" => vec![g.distribution.clone()],
            "sender_key_record" => g.records.clone(),
            _ => Vec::new(),
        }
    }

    pub fn sender_key_message(data: &[u8]) {
        if let Ok(message) = SenderKeyMessage::try_from(data) {
            let _ = (message.message_version(), message.distribution_id());
            let _ = (
                message.chain_id(),
                message.iteration(),
                message.ciphertext(),
            );
            let again = SenderKeyMessage::try_from(message.serialized())
                .expect("a parsed sender key message parses again");
            assert_eq!(again.serialized(), message.serialized());
            let g = group();
            let _ = group_decrypt(&message, &g.sender, &mut g.member.clone());
        }
    }

    pub fn sender_key_distribution_message(data: &[u8]) {
        if let Ok(message) = SenderKeyDistributionMessage::try_from(data) {
            let _ = (message.message_version(), message.distribution_id());
            let _ = (message.chain_id(), message.iteration(), message.chain_key());
            let _ = message.signing_key();
            let again = SenderKeyDistributionMessage::try_from(message.serialized())
                .expect("a parsed distribution message parses again");
            assert_eq!(again.serialized(), message.serialized());
            let g = group();
            let mut member = g.member.clone();
            if process_sender_key_distribution_message(&g.sender, &message, &mut member).is_ok() {
                for bytes in &g.messages {
                    let message = SenderKeyMessage::try_from(bytes.as_slice()).unwrap();
                    let _ = group_decrypt(&message, &g.sender, &mut member);
                }
            }
        }
    }

    /// The record stands in for the member's, which then receives the sender's next messages,
    /// and for the sender's, which then encrypts.
    pub fn sender_key_record(data: &[u8]) {
        let Ok(record) = SenderKeyRecord::deserialize(data) else {
            return;
        };
        round_trip(
            "sender key record",
            &record,
            SenderKeyRecord::deserialize,
            SenderKeyRecord::serialize,
        );
        let g = group();
        let mut store = g.member.clone();
        store
            .sender_keys
            .insert((g.sender.to_string(), DISTRIBUTION), data.to_vec());
        for bytes in &g.messages {
            let message = SenderKeyMessage::try_from(bytes.as_slice()).unwrap();
            let _ = group_decrypt(&message, &g.sender, &mut store.clone());
        }
        let id = DistributionId::from(DISTRIBUTION);
        let _ = group_encrypt(b"again", &g.sender, id, &mut store.clone(), &mut rng(5));
        let _ = create_sender_key_distribution_message(&g.sender, id, &mut store, &mut rng(6));
    }
}

#[cfg(feature = "message-backup")]
pub use backup::{backup_archive, backup_plaintext};

#[cfg(feature = "message-backup")]
mod backup {
    use std::io::{Cursor, Read};

    use rusty_ratchet::{authenticate, seal, Aci, BackupKey, Decryptor, MessageBackupKey};

    fn key() -> MessageBackupKey {
        let backup_key = BackupKey::from_bytes([0xbb; 32]);
        let id = backup_key.backup_id(&Aci::from_uuid_bytes([0x11; 16]));
        MessageBackupKey::derive(&backup_key, &id)
    }

    fn sealed(plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        seal(&key(), &[0x1b; 16], plaintext, &mut out).expect("sealing into memory works");
        out
    }

    pub fn seeds(target: &str) -> Vec<Vec<u8>> {
        let plaintexts: [&[u8]; 3] = [b"", b"one frame", &[0x42; 100]];
        match target {
            "backup_archive" => plaintexts.iter().map(|p| sealed(p)).collect(),
            "backup_plaintext" => plaintexts.iter().map(|p| p.to_vec()).collect(),
            _ => Vec::new(),
        }
    }

    fn open(archive: &[u8]) -> Option<Vec<u8>> {
        let authenticated = authenticate(&key(), Cursor::new(archive)).ok()?;
        let mut decryptor = Decryptor::new(authenticated);
        let mut plaintext = Vec::new();
        decryptor.read_to_end(&mut plaintext).ok()?;
        decryptor.finish().ok()?;
        Some(plaintext)
    }

    pub fn backup_archive(data: &[u8]) {
        let _ = open(data);
        let key = BackupKey::from_slice(data);
        assert_eq!(key.is_some(), data.len() == BackupKey::LEN);
        if let Some(key) = key {
            let _ = key.backup_id(&Aci::from_uuid_bytes([0x11; 16]));
        }
    }

    pub fn backup_plaintext(data: &[u8]) {
        assert_eq!(open(&sealed(data)).as_deref(), Some(data));
    }
}

#[cfg(feature = "zkgroup")]
pub use zk::*;

#[cfg(feature = "zkgroup")]
mod zk {
    use rusty_ratchet::zkgroup::{
        AuthCredentialPresentation, AuthCredentialWithPni, AuthCredentialWithPniResponse,
        EndorsementRootKeyPair, ExpiringProfileKeyCredential,
        ExpiringProfileKeyCredentialPresentation, ExpiringProfileKeyCredentialResponse,
        GroupMasterKey, GroupPublicParams, GroupSecretParams, GroupSendDerivedKeyPair,
        GroupSendEndorsement, GroupSendEndorsementsResponse, GroupSendFullToken, GroupSendToken,
        ProfileKey, ProfileKeyCiphertext, ProfileKeyCommitment, ProfileKeyCredentialRequest,
        ProfileKeyCredentialRequestContext, ProfileKeyVersion, ServerPublicParams,
        ServerSecretParams, Timestamp, SECONDS_PER_DAY,
    };
    use rusty_ratchet::{Aci, Pni, ServiceId};

    const ACI: Aci = Aci::from_uuid_bytes([0x11; 16]);
    const PNI: Pni = Pni::from_uuid_bytes([0x22; 16]);
    const MEMBERS: [ServiceId; 2] = [ServiceId::Aci(ACI), ServiceId::Pni(PNI)];
    const REDEMPTION: Timestamp = Timestamp::from_epoch_seconds(1_700_006_400 / 86_400 * 86_400);

    struct Zk {
        server: ServerSecretParams,
        public: ServerPublicParams,
        group: GroupSecretParams,
        profile_key: ProfileKey,
        context: ProfileKeyCredentialRequestContext,
        expiration: Timestamp,
        derived: GroupSendDerivedKeyPair,
        seeds: Vec<(&'static str, Vec<u8>)>,
    }

    fn day(n: u64) -> Timestamp {
        REDEMPTION.checked_add_seconds(n * SECONDS_PER_DAY).unwrap()
    }

    fn zk() -> &'static Zk {
        static ZK: std::sync::OnceLock<Zk> = std::sync::OnceLock::new();
        ZK.get_or_init(|| {
            let server = ServerSecretParams::generate([1; 32]);
            let public = server.public_params();
            let group = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([2; 32]));
            let profile_key = ProfileKey::create([3; 32]);

            let auth_response =
                server.issue_auth_credential_with_pni([4; 32], ACI, PNI, REDEMPTION);
            let auth = auth_response
                .clone()
                .receive(&public, ACI, PNI, REDEMPTION)
                .unwrap();
            let auth_presentation = auth.present(&public, &group, [5; 32]);

            let context =
                public.create_profile_key_credential_request_context([6; 32], ACI, &profile_key);
            let request = context.request();
            let expiration = day(2);
            let profile_response = server
                .issue_expiring_profile_key_credential(
                    [7; 32],
                    &request,
                    ACI,
                    &profile_key.commitment(ACI),
                    expiration,
                )
                .unwrap();
            let profile_credential = public
                .receive_expiring_profile_key_credential(&context, &profile_response, REDEMPTION)
                .unwrap();
            let profile_presentation = public.create_expiring_profile_key_credential_presentation(
                [8; 32],
                &group,
                &profile_credential,
            );

            let root = server.endorsement_root_key_pair();
            let derived = GroupSendDerivedKeyPair::for_expiration(expiration, &root);
            let ciphertexts: Vec<_> = MEMBERS
                .iter()
                .map(|member| group.encrypt_service_id(*member))
                .collect();
            let endorsements_response =
                GroupSendEndorsementsResponse::issue(&ciphertexts, &derived, [9; 32]).unwrap();
            let endorsements = endorsements_response
                .receive_with_service_ids(
                    &MEMBERS,
                    REDEMPTION,
                    &group,
                    public.endorsement_public_key(),
                )
                .unwrap();
            let combined = GroupSendEndorsement::combine(endorsements.iter().copied());
            let token = combined.to_token(&group);
            let full_token = combined.to_full_token(&group, expiration);

            let seeds = vec![
                ("zk_server_public_params", public.serialize()),
                ("zk_server_secret_params", server.serialize()),
                ("zk_group_secret_params", group.serialize()),
                ("zk_group_public_params", group.public_params().serialize()),
                ("zk_uuid_ciphertext", ciphertexts[0].serialize()),
                ("zk_uuid_ciphertext", ciphertexts[1].serialize()),
                (
                    "zk_profile_key_ciphertext",
                    group.encrypt_profile_key(&profile_key, ACI).serialize(),
                ),
                (
                    "zk_group_blob",
                    group.encrypt_blob([10; 32], b"group title"),
                ),
                (
                    "zk_group_blob",
                    group.encrypt_blob_with_padding([11; 32], b"group title", 16),
                ),
                (
                    "zk_profile_key_commitment",
                    profile_key.commitment(ACI).serialize(),
                ),
                (
                    "zk_profile_key_version_hex",
                    profile_key.version(ACI).hex().into_bytes(),
                ),
                (
                    "zk_profile_key_version_hex",
                    profile_key.version(ACI).hex().to_uppercase().into_bytes(),
                ),
                // `u8::from_str_radix` takes a sign: a parser built on it accepts this.
                ("zk_profile_key_version_hex", "+f".repeat(32).into_bytes()),
                ("zk_auth_credential_response", auth_response.serialize()),
                ("zk_auth_credential", auth.serialize()),
                (
                    "zk_auth_credential_presentation",
                    auth_presentation.serialize(),
                ),
                (
                    "zk_profile_key_credential_request_context",
                    context.serialize(),
                ),
                ("zk_profile_key_credential_request", request.serialize()),
                (
                    "zk_expiring_profile_key_credential_response",
                    profile_response.serialize(),
                ),
                (
                    "zk_expiring_profile_key_credential",
                    profile_credential.serialize(),
                ),
                (
                    "zk_expiring_profile_key_credential_presentation",
                    profile_presentation.serialize(),
                ),
                ("zk_endorsement_root_key_pair", root.serialize()),
                ("zk_group_send_derived_key_pair", derived.serialize()),
                (
                    "zk_group_send_endorsements_response",
                    endorsements_response.serialize(),
                ),
                ("zk_group_send_endorsement", combined.serialize()),
                ("zk_group_send_token", token.serialize()),
                ("zk_group_send_full_token", full_token.serialize()),
            ];
            Zk {
                server,
                public,
                group,
                profile_key,
                context,
                expiration,
                derived,
                seeds,
            }
        })
    }

    pub fn seeds(target: &str) -> Vec<Vec<u8>> {
        zk().seeds
            .iter()
            .filter(|(name, _)| *name == target)
            .map(|(_, bytes)| bytes.clone())
            .collect()
    }

    /// zkgroup's encoding is canonical (fixed widths, canonical scalars and points, no
    /// trailing bytes), so what parses serializes back to the very same bytes.
    macro_rules! canonical {
        ($ty:ty, $data:expr) => {{
            let value = <$ty>::deserialize($data).ok();
            if let Some(value) = &value {
                assert_eq!(
                    value.serialize(),
                    $data,
                    concat!(stringify!($ty), " is not canonical")
                );
            }
            value
        }};
    }

    pub fn zk_server_public_params(data: &[u8]) {
        if let Some(params) = canonical!(ServerPublicParams, data) {
            let _ = params.verify_signature(b"message", &[0; 64]);
        }
    }

    pub fn zk_server_secret_params(data: &[u8]) {
        if let Some(params) = canonical!(ServerSecretParams, data) {
            let _ = params.public_params();
        }
    }

    pub fn zk_group_secret_params(data: &[u8]) {
        if let Some(group) = canonical!(GroupSecretParams, data) {
            let _ = (group.master_key(), group.public_params());
        }
    }

    pub fn zk_group_public_params(data: &[u8]) {
        if let Some(group) = canonical!(GroupPublicParams, data) {
            let _ = group.group_identifier();
        }
    }

    pub fn zk_uuid_ciphertext(data: &[u8]) {
        if let Some(ciphertext) = canonical!(rusty_ratchet::zkgroup::UuidCiphertext, data) {
            let _ = zk().group.decrypt_service_id(ciphertext);
        }
    }

    pub fn zk_profile_key_ciphertext(data: &[u8]) {
        if let Some(ciphertext) = canonical!(ProfileKeyCiphertext, data) {
            let _ = zk().group.decrypt_profile_key(ciphertext, ACI);
        }
    }

    pub fn zk_group_blob(data: &[u8]) {
        let _ = zk().group.decrypt_blob(data);
        let _ = zk().group.decrypt_blob_with_padding(data);
    }

    /// Hex digits of either case parse, as in libsignal; nothing else does, so the input is
    /// the value's hex up to case.
    pub fn zk_profile_key_version_hex(data: &[u8]) {
        let Ok(text) = std::str::from_utf8(data) else {
            return;
        };
        if let Ok(version) = ProfileKeyVersion::from_hex(text) {
            assert_eq!(
                version.hex(),
                text.to_ascii_lowercase(),
                "non-canonical hex"
            );
        }
    }

    pub fn zk_profile_key_commitment(data: &[u8]) {
        let _ = canonical!(ProfileKeyCommitment, data);
    }

    pub fn zk_auth_credential_response(data: &[u8]) {
        if let Some(response) = canonical!(AuthCredentialWithPniResponse, data) {
            let _ = response.receive(&zk().public, ACI, PNI, REDEMPTION);
        }
    }

    pub fn zk_auth_credential(data: &[u8]) {
        if let Some(credential) = canonical!(AuthCredentialWithPni, data) {
            let _ = credential.redemption_time();
        }
    }

    pub fn zk_auth_credential_presentation(data: &[u8]) {
        if let Some(presentation) = canonical!(AuthCredentialPresentation, data) {
            let _ = (presentation.aci_ciphertext(), presentation.pni_ciphertext());
            let _ = presentation.redemption_time();
            let z = zk();
            let _ = z.server.verify_auth_credential_presentation(
                &z.group.public_params(),
                &presentation,
                REDEMPTION,
            );
        }
    }

    pub fn zk_profile_key_credential_request_context(data: &[u8]) {
        if let Some(context) = canonical!(ProfileKeyCredentialRequestContext, data) {
            let _ = (context.request(), context.aci(), context.profile_key());
        }
    }

    pub fn zk_profile_key_credential_request(data: &[u8]) {
        if let Some(request) = canonical!(ProfileKeyCredentialRequest, data) {
            let z = zk();
            let _ = z.server.issue_expiring_profile_key_credential(
                [12; 32],
                &request,
                ACI,
                &z.profile_key.commitment(ACI),
                z.expiration,
            );
        }
    }

    pub fn zk_expiring_profile_key_credential_response(data: &[u8]) {
        if let Some(response) = canonical!(ExpiringProfileKeyCredentialResponse, data) {
            let z = zk();
            let _ = z
                .public
                .receive_expiring_profile_key_credential(&z.context, &response, REDEMPTION);
        }
    }

    pub fn zk_expiring_profile_key_credential(data: &[u8]) {
        if let Some(credential) = canonical!(ExpiringProfileKeyCredential, data) {
            let _ = (credential.aci(), credential.expiration_time());
        }
    }

    pub fn zk_expiring_profile_key_credential_presentation(data: &[u8]) {
        if let Some(presentation) = canonical!(ExpiringProfileKeyCredentialPresentation, data) {
            let _ = (
                presentation.uuid_ciphertext(),
                presentation.profile_key_ciphertext(),
            );
            let _ = presentation.expiration_time();
            let z = zk();
            let _ = z
                .server
                .verify_expiring_profile_key_credential_presentation(
                    &z.group.public_params(),
                    &presentation,
                    REDEMPTION,
                );
        }
    }

    pub fn zk_endorsement_root_key_pair(data: &[u8]) {
        if let Some(root) = canonical!(EndorsementRootKeyPair, data) {
            let _ = root.public_key();
        }
    }

    pub fn zk_group_send_derived_key_pair(data: &[u8]) {
        if let Some(key) = canonical!(GroupSendDerivedKeyPair, data) {
            let _ = key.expiration();
        }
    }

    pub fn zk_group_send_endorsements_response(data: &[u8]) {
        if let Some(response) = canonical!(GroupSendEndorsementsResponse, data) {
            let z = zk();
            let _ = response.expiration();
            let _ = response.receive(
                &MEMBERS,
                REDEMPTION,
                &z.group,
                z.public.endorsement_public_key(),
            );
        }
    }

    pub fn zk_group_send_endorsement(data: &[u8]) {
        if let Some(endorsement) = canonical!(GroupSendEndorsement, data) {
            let z = zk();
            let token = endorsement.to_full_token(&z.group, z.expiration);
            let _ = token.verify(&MEMBERS, REDEMPTION, &z.derived);
        }
    }

    pub fn zk_group_send_token(data: &[u8]) {
        if let Some(token) = canonical!(GroupSendToken, data) {
            let z = zk();
            let _ = token
                .into_full_token(z.expiration)
                .verify(&MEMBERS, REDEMPTION, &z.derived);
        }
    }

    pub fn zk_group_send_full_token(data: &[u8]) {
        if let Some(token) = canonical!(GroupSendFullToken, data) {
            let _ = token.expiration();
            let _ = token.verify(&MEMBERS, REDEMPTION, &zk().derived);
        }
    }
}
