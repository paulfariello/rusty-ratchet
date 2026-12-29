use std::convert::TryInto;
use std::time::{Duration, SystemTime};

use prost::Message;
use rand::{CryptoRng, Rng};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::address::{KyberPreKeyId, PreKeyId, SignedPreKeyId};
use super::curve::{KeyPair, PrivateKey, PublicKey};
use super::error::{Error, Result};
use super::identity::{IdentityKey, IdentityKeyPair};
use super::kem;
use super::message::KYBER_VERSION;
use super::proto;
use super::ratchet::{ChainKey, MessageKeys, RootKey};

pub(super) const MAX_FORWARD_JUMPS: u32 = 25_000;
pub(super) const MAX_MESSAGE_KEYS: usize = 2000;
const MAX_RECEIVER_CHAINS: usize = 5;
const ARCHIVED_STATES_MAX_LENGTH: usize = 3;

fn array<const N: usize>(bytes: &[u8], what: &'static str) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| Error::InvalidState(what))
}

fn chain_key_of(chain: &proto::Chain) -> Result<ChainKey> {
    let stored = chain
        .chain_key
        .as_ref()
        .ok_or(Error::InvalidState("missing chain key"))?;
    Ok(ChainKey {
        key: Zeroizing::new(array(&stored.key, "bad chain key length")?),
        index: stored.index,
    })
}

fn stored_chain_key(chain_key: &ChainKey) -> proto::ChainKey {
    proto::ChainKey {
        index: chain_key.index,
        key: chain_key.key.to_vec(),
    }
}

/// A message's keys: complete in v3 sessions, a seed waiting for the message's
/// SPQR key in v4 sessions.
pub enum PendingKeys {
    Keys(MessageKeys),
    Seed(Zeroizing<[u8; 32]>),
}

impl PendingKeys {
    pub fn complete(self, spqr_key: Option<&[u8]>) -> Result<MessageKeys> {
        match (self, spqr_key) {
            (Self::Keys(keys), None) => Ok(keys),
            (Self::Keys(_), Some(_)) => Err(Error::InvalidMessage(
                "SPQR key for a message skipped before SPQR",
            )),
            (Self::Seed(seed), spqr_key) => Ok(MessageKeys::derive(&seed, spqr_key)),
        }
    }
}

fn pending_keys_of(stored: &proto::MessageKey) -> Result<PendingKeys> {
    if !stored.seed.is_empty() {
        return Ok(PendingKeys::Seed(Zeroizing::new(array(
            &stored.seed,
            "bad message key seed length",
        )?)));
    }
    Ok(PendingKeys::Keys(MessageKeys {
        cipher_key: Zeroizing::new(array(&stored.cipher_key, "bad cipher key length")?),
        mac_key: Zeroizing::new(array(&stored.mac_key, "bad mac key length")?),
        iv: Zeroizing::new(array(&stored.iv, "bad iv length")?),
    }))
}

pub struct UnacknowledgedPreKeyMessageItems {
    pub pre_key_id: Option<PreKeyId>,
    pub signed_pre_key_id: SignedPreKeyId,
    pub base_key: PublicKey,
    pub kyber: Option<(KyberPreKeyId, Box<[u8]>)>,
    /// Since the epoch, whole seconds as the record keeps it.
    pub created: Duration,
}

/// Its keys and SPQR state wipe themselves on drop (ADR 0027).
#[derive(Clone)]
pub struct SessionState {
    session: proto::SessionStructure,
}

impl ZeroizeOnDrop for SessionState {}

impl SessionState {
    pub fn new_initial(
        version: u8,
        local_identity: &IdentityKey,
        remote_identity: &IdentityKey,
        root_key: &RootKey,
        alice_base_key: &PublicKey,
        local_registration_id: u32,
        remote_registration_id: u32,
    ) -> Self {
        let mut session = proto::SessionStructure::default();
        session.session_version = version.into();
        session.local_identity_public = local_identity.serialize().to_vec();
        session.remote_identity_public = remote_identity.serialize().to_vec();
        session.root_key = root_key.key.to_vec();
        session.alice_base_key = alice_base_key.serialize().to_vec();
        session.local_registration_id = local_registration_id;
        session.remote_registration_id = remote_registration_id;
        Self { session }
    }

    pub fn session_version(&self) -> u32 {
        match self.session.session_version {
            0 => 2,
            version => version,
        }
    }

    pub fn alice_base_key(&self) -> &[u8] {
        &self.session.alice_base_key
    }

    pub fn local_identity_key(&self) -> Result<IdentityKey> {
        IdentityKey::decode(&self.session.local_identity_public)
    }

    pub fn remote_identity_key(&self) -> Result<IdentityKey> {
        IdentityKey::decode(&self.session.remote_identity_public)
    }

    pub fn previous_counter(&self) -> u32 {
        self.session.previous_counter
    }

    pub(crate) fn set_previous_counter(&mut self, counter: u32) {
        self.session.previous_counter = counter;
    }

    pub fn root_key(&self) -> Result<RootKey> {
        Ok(RootKey {
            key: Zeroizing::new(array(&self.session.root_key, "bad root key length")?),
        })
    }

    pub(crate) fn set_root_key(&mut self, root_key: &RootKey) {
        self.session.root_key.zeroize();
        self.session.root_key.extend_from_slice(&*root_key.key);
    }

    pub fn local_registration_id(&self) -> u32 {
        self.session.local_registration_id
    }

    pub fn has_sender_chain(&self) -> bool {
        self.session.sender_chain.is_some()
    }

    fn sender_chain(&self) -> Result<&proto::Chain> {
        self.session
            .sender_chain
            .as_ref()
            .ok_or(Error::InvalidState("missing sender chain"))
    }

    pub fn sender_ratchet_key(&self) -> Result<PublicKey> {
        PublicKey::deserialize(&self.sender_chain()?.sender_ratchet_key)
    }

    pub fn sender_ratchet_key_pair(&self) -> Result<KeyPair> {
        let chain = self.sender_chain()?;
        Ok(KeyPair::new(
            PublicKey::deserialize(&chain.sender_ratchet_key)?,
            PrivateKey::deserialize(&chain.sender_ratchet_key_private)?,
        ))
    }

    pub fn sender_chain_key(&self) -> Result<ChainKey> {
        chain_key_of(self.sender_chain()?)
    }

    pub(crate) fn set_sender_chain_key(&mut self, chain_key: &ChainKey) -> Result<()> {
        self.session
            .sender_chain
            .as_mut()
            .ok_or(Error::InvalidState("missing sender chain"))?
            .chain_key = Some(stored_chain_key(chain_key));
        Ok(())
    }

    pub(crate) fn set_sender_chain(&mut self, ratchet_key: &KeyPair, chain_key: &ChainKey) {
        self.session.sender_chain = Some(proto::Chain {
            sender_ratchet_key: ratchet_key.public_key.serialize().to_vec(),
            sender_ratchet_key_private: ratchet_key.private_key.serialize(),
            chain_key: Some(stored_chain_key(chain_key)),
            message_keys: Vec::new(),
        });
    }

    fn receiver_chain_index(&self, sender: &PublicKey) -> Option<usize> {
        let wanted = sender.serialize();
        self.session
            .receiver_chains
            .iter()
            .position(|chain| bool::from(chain.sender_ratchet_key.ct_eq(&wanted[..])))
    }

    pub fn get_receiver_chain_key(&self, sender: &PublicKey) -> Result<Option<ChainKey>> {
        self.receiver_chain_index(sender)
            .map(|index| chain_key_of(&self.session.receiver_chains[index]))
            .transpose()
    }

    pub(crate) fn add_receiver_chain(&mut self, sender: &PublicKey, chain_key: &ChainKey) {
        self.session.receiver_chains.push(proto::Chain {
            sender_ratchet_key: sender.serialize().to_vec(),
            sender_ratchet_key_private: Vec::new(),
            chain_key: Some(stored_chain_key(chain_key)),
            message_keys: Vec::new(),
        });
        if self.session.receiver_chains.len() > MAX_RECEIVER_CHAINS {
            self.session.receiver_chains.remove(0);
        }
    }

    pub(crate) fn set_receiver_chain_key(
        &mut self,
        sender: &PublicKey,
        chain_key: &ChainKey,
    ) -> Result<()> {
        let index = self
            .receiver_chain_index(sender)
            .ok_or(Error::InvalidState("missing receiver chain"))?;
        self.session.receiver_chains[index].chain_key = Some(stored_chain_key(chain_key));
        Ok(())
    }

    fn stored_message_key_position(
        &self,
        sender: &PublicKey,
        counter: u32,
    ) -> Option<(usize, usize)> {
        let chain = self.receiver_chain_index(sender)?;
        let position = self.session.receiver_chains[chain]
            .message_keys
            .iter()
            .position(|k| k.index == counter)?;
        Some((chain, position))
    }

    pub fn peek_message_keys(
        &self,
        sender: &PublicKey,
        counter: u32,
    ) -> Result<Option<PendingKeys>> {
        self.stored_message_key_position(sender, counter)
            .map(|(chain, position)| {
                pending_keys_of(&self.session.receiver_chains[chain].message_keys[position])
            })
            .transpose()
    }

    pub(crate) fn discard_message_keys(&mut self, sender: &PublicKey, counter: u32) {
        if let Some((chain, position)) = self.stored_message_key_position(sender, counter) {
            self.session.receiver_chains[chain]
                .message_keys
                .remove(position);
        }
    }

    /// Stores the keys of counters `from.index..until`, newest first like libsignal,
    /// keeping at most MAX_MESSAGE_KEYS per chain by dropping the oldest.
    pub(crate) fn store_skipped_message_keys(
        &mut self,
        sender: &PublicKey,
        from: ChainKey,
        until: u32,
    ) -> Result<()> {
        let index = self
            .receiver_chain_index(sender)
            .ok_or(Error::InvalidState("missing receiver chain"))?;
        let seeds_only = self.uses_spqr_derivation();
        let mut keys = Vec::with_capacity(MAX_MESSAGE_KEYS);
        let mut chain = from;
        while chain.index < until {
            keys.push(if seeds_only {
                let mut key = proto::MessageKey::default();
                key.index = chain.index;
                key.seed = chain.message_key_seed().to_vec();
                key
            } else {
                let derived = chain.message_keys();
                proto::MessageKey {
                    index: chain.index,
                    cipher_key: derived.cipher_key.to_vec(),
                    mac_key: derived.mac_key.to_vec(),
                    iv: derived.iv.to_vec(),
                    seed: Vec::new(),
                }
            });
            chain = chain.next_chain_key()?;
        }
        keys.reverse();
        let stored = &mut self.session.receiver_chains[index].message_keys;
        let room = MAX_MESSAGE_KEYS.saturating_sub(keys.len());
        keys.extend(stored.drain(..).take(room));
        keys.truncate(MAX_MESSAGE_KEYS);
        *stored = keys;
        Ok(())
    }

    /// v4 sessions derive message keys with the SPQR key, even once SPQR was
    /// negotiated away (it is then absent); v3 sessions never touch SPQR.
    pub fn uses_spqr_derivation(&self) -> bool {
        self.session_version() >= u32::from(KYBER_VERSION)
    }

    pub fn pq_ratchet_state(&self) -> &[u8] {
        &self.session.pq_ratchet_state
    }

    pub(crate) fn set_pq_ratchet_state(&mut self, mut state: Zeroizing<Vec<u8>>) {
        self.session.pq_ratchet_state.zeroize();
        self.session.pq_ratchet_state = std::mem::take(&mut *state);
    }

    pub(crate) fn set_unacknowledged_pre_key_message_at(
        &mut self,
        pre_key_id: Option<PreKeyId>,
        signed_pre_key_id: SignedPreKeyId,
        base_key: &PublicKey,
        created: SystemTime,
    ) {
        self.session.pending_pre_key = Some(proto::PendingPreKey {
            pre_key_id: pre_key_id.map(u32::from),
            signed_pre_key_id: u32::from(signed_pre_key_id) as i32,
            base_key: base_key.serialize().to_vec(),
            timestamp: created
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        });
    }

    pub fn unacknowledged_pre_key_message_items(
        &self,
    ) -> Result<Option<UnacknowledgedPreKeyMessageItems>> {
        self.session
            .pending_pre_key
            .as_ref()
            .map(|pending| {
                Ok(UnacknowledgedPreKeyMessageItems {
                    pre_key_id: pending.pre_key_id.map(PreKeyId::from),
                    signed_pre_key_id: (pending.signed_pre_key_id as u32).into(),
                    base_key: PublicKey::deserialize(&pending.base_key)?,
                    kyber: self
                        .session
                        .pending_kyber_pre_key
                        .as_ref()
                        .map(|kyber| (kyber.pre_key_id.into(), kyber.ciphertext.clone().into())),
                    created: Duration::from_secs(pending.timestamp),
                })
            })
            .transpose()
    }

    pub(crate) fn set_unacknowledged_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        ciphertext: &[u8],
    ) {
        self.session.pending_kyber_pre_key = Some(proto::PendingKyberPreKey {
            pre_key_id: id.into(),
            ciphertext: ciphertext.to_vec(),
        });
    }

    pub(crate) fn clear_unacknowledged_pre_key_message(&mut self) {
        self.session.pending_pre_key = None;
        self.session.pending_kyber_pre_key = None;
    }
}

/// Wiped on drop, archived sessions included; what [`serialize`](Self::serialize) returns is the
/// caller's to wipe (ADR 0027).
#[derive(Clone, Default)]
pub struct SessionRecord {
    current_session: Option<SessionState>,
    previous_sessions: Vec<Zeroizing<Vec<u8>>>,
    tahini: Option<proto::TahiniSessionManagementState>,
}

impl ZeroizeOnDrop for SessionRecord {}

impl SessionRecord {
    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let mut record = proto::RecordStructure::decode(bytes)
            .map_err(|_| Error::InvalidState("bad session record encoding"))?;
        let mut previous_sessions: Vec<Zeroizing<Vec<u8>>> =
            std::mem::take(&mut record.previous_sessions)
                .into_iter()
                .map(Zeroizing::new)
                .collect();
        // Records from older versions keep up to 40, and every one is tried on each message.
        previous_sessions.truncate(ARCHIVED_STATES_MAX_LENGTH);
        Ok(Self {
            current_session: record
                .current_session
                .take()
                .map(|session| SessionState { session }),
            previous_sessions,
            tahini: record.tahini.take(),
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        proto::RecordStructure {
            current_session: self.current_session.as_ref().map(|s| s.session.clone()),
            previous_sessions: self.previous_sessions.iter().map(|s| s.to_vec()).collect(),
            tahini: self.tahini.clone(),
        }
        .encode_to_vec()
    }

    /// Compares keys, not bytes: an undecodable base key, given or stored, matches nothing, and
    /// undecodable archived sessions are skipped.
    pub fn has_session_state(&self, version: u32, alice_base_key: &[u8]) -> bool {
        let Ok(alice_base_key) = PublicKey::deserialize(alice_base_key) else {
            return false;
        };
        let matches = |state: &SessionState| {
            state.session_version() == version
                && PublicKey::deserialize(state.alice_base_key()).is_ok_and(|stored| {
                    bool::from(stored.djb_bytes().ct_eq(alice_base_key.djb_bytes()))
                })
        };
        self.current_session.as_ref().is_some_and(matches)
            || self
                .previous_session_states()
                .any(|previous| previous.is_ok_and(|state| matches(&state)))
    }

    pub fn session_state(&self) -> Option<&SessionState> {
        self.current_session.as_ref()
    }

    pub fn session_state_mut(&mut self) -> Option<&mut SessionState> {
        self.current_session.as_mut()
    }

    pub fn previous_session_states(&self) -> impl Iterator<Item = Result<SessionState>> + '_ {
        self.previous_sessions.iter().map(|bytes| {
            proto::SessionStructure::decode(bytes.as_slice())
                .map(|session| SessionState { session })
                .map_err(|_| Error::InvalidState("bad archived session encoding"))
        })
    }

    /// Replaces the archived session at `old_session`, an index into
    /// [`previous_session_states`](Self::previous_session_states), with `updated` and makes it
    /// current. An index out of range is refused with [`Error::InvalidArgument`] and leaves the
    /// record unchanged: `updated` was not saved, so the caller must not keep what it decrypted
    /// with it.
    pub fn promote_old_session(&mut self, old_session: usize, updated: SessionState) -> Result<()> {
        if old_session >= self.previous_sessions.len() {
            return Err(Error::InvalidArgument(
                "archived session index out of range",
            ));
        }
        self.previous_sessions.remove(old_session);
        self.promote_state(updated);
        Ok(())
    }

    pub fn promote_state(&mut self, state: SessionState) {
        // libsignal resets its session management state with every new active session; absent,
        // it reads as that state's defaults, which do not count changes made before.
        self.tahini = None;
        if let Some(current) = self.current_session.take() {
            self.previous_sessions
                .truncate(ARCHIVED_STATES_MAX_LENGTH - 1);
            self.previous_sessions
                .insert(0, Zeroizing::new(current.session.encode_to_vec()));
        }
        self.current_session = Some(state);
    }
}

#[derive(Clone, Debug)]
pub struct PreKeyRecord {
    pub id: PreKeyId,
    pub key_pair: KeyPair,
}

impl PreKeyRecord {
    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let record = proto::PreKeyRecordStructure::decode(bytes)
            .map_err(|_| Error::InvalidState("bad pre key encoding"))?;
        Ok(Self {
            id: record.id.into(),
            key_pair: KeyPair::new(
                PublicKey::deserialize(&record.public_key)?,
                PrivateKey::deserialize(&record.private_key)?,
            ),
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        proto::PreKeyRecordStructure {
            id: self.id.into(),
            public_key: self.key_pair.public_key.serialize().to_vec(),
            private_key: self.key_pair.private_key.serialize(),
        }
        .encode_to_vec()
    }
}

#[derive(Clone, Debug)]
pub struct SignedPreKeyRecord {
    pub id: SignedPreKeyId,
    pub timestamp: u64,
    pub key_pair: KeyPair,
    pub signature: Vec<u8>,
}

impl SignedPreKeyRecord {
    pub fn generate<R: CryptoRng + Rng>(
        id: SignedPreKeyId,
        timestamp: u64,
        identity: &IdentityKeyPair,
        csprng: &mut R,
    ) -> Self {
        let key_pair = KeyPair::generate(csprng);
        let signature = identity
            .private_key()
            .calculate_signature(&key_pair.public_key.serialize(), csprng)
            .to_vec();
        Self {
            id,
            timestamp,
            key_pair,
            signature,
        }
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let mut record = proto::SignedPreKeyRecordStructure::decode(bytes)
            .map_err(|_| Error::InvalidState("bad signed pre key encoding"))?;
        Ok(Self {
            id: record.id.into(),
            timestamp: record.timestamp,
            key_pair: KeyPair::new(
                PublicKey::deserialize(&record.public_key)?,
                PrivateKey::deserialize(&record.private_key)?,
            ),
            signature: std::mem::take(&mut record.signature),
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        proto::SignedPreKeyRecordStructure {
            id: self.id.into(),
            public_key: self.key_pair.public_key.serialize().to_vec(),
            private_key: self.key_pair.private_key.serialize(),
            signature: self.signature.clone(),
            timestamp: self.timestamp,
        }
        .encode_to_vec()
    }
}

/// Stored like libsignal: a signed pre key record whose keys are KEM keys.
#[derive(Clone, Debug)]
pub struct KyberPreKeyRecord {
    pub id: KyberPreKeyId,
    pub timestamp: u64,
    pub key_pair: kem::KeyPair,
    pub signature: Vec<u8>,
}

impl KyberPreKeyRecord {
    /// The identity signs the type prefixed public key, as PQXDH bundles carry it.
    pub fn generate<R: CryptoRng + Rng>(
        key_type: kem::KeyType,
        id: KyberPreKeyId,
        timestamp: u64,
        identity: &IdentityKeyPair,
        csprng: &mut R,
    ) -> Self {
        let key_pair = kem::KeyPair::generate(key_type, csprng);
        let signature = identity
            .private_key()
            .calculate_signature(&key_pair.public_key.serialize(), csprng)
            .to_vec();
        Self {
            id,
            timestamp,
            key_pair,
            signature,
        }
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let mut record = proto::SignedPreKeyRecordStructure::decode(bytes)
            .map_err(|_| Error::InvalidState("bad kyber pre key encoding"))?;
        Ok(Self {
            id: record.id.into(),
            timestamp: record.timestamp,
            key_pair: kem::KeyPair::from_public_and_secret(
                &record.public_key,
                &record.private_key,
            )?,
            signature: std::mem::take(&mut record.signature),
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        proto::SignedPreKeyRecordStructure {
            id: self.id.into(),
            public_key: self.key_pair.public_key.serialize().to_vec(),
            private_key: self.key_pair.secret_key.serialize().to_vec(),
            signature: self.signature.clone(),
            timestamp: self.timestamp,
        }
        .encode_to_vec()
    }
}

/// How the store must treat a Kyber pre key once a session used it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KyberPreKeyKind {
    /// Deleted on first use.
    OneTime,
    /// Kept for when one time keys run out; each use must be unique (see
    /// [`CryptoStore::mark_kyber_pre_key_used`](crate::CryptoStore::mark_kyber_pre_key_used)).
    LastResort,
}

/// A bundle for PQXDH: the X3DH bundle plus the signed Kyber pre key.
#[derive(Clone, Debug)]
pub struct PqPreKeyBundle {
    pub registration_id: u32,
    pub pre_key: Option<(PreKeyId, PublicKey)>,
    pub signed_pre_key_id: SignedPreKeyId,
    pub signed_pre_key_public: PublicKey,
    pub signed_pre_key_signature: Vec<u8>,
    pub kyber_pre_key_id: KyberPreKeyId,
    pub kyber_pre_key_public: kem::PublicKey,
    pub kyber_pre_key_signature: Vec<u8>,
    pub identity_key: IdentityKey,
}

#[derive(Clone, Debug)]
pub struct PreKeyBundle {
    pub pre_key: Option<(PreKeyId, PublicKey)>,
    pub signed_pre_key_id: SignedPreKeyId,
    pub signed_pre_key_public: PublicKey,
    pub signed_pre_key_signature: Vec<u8>,
    pub identity_key: IdentityKey,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(version: u32) -> SessionState {
        let mut session = proto::SessionStructure::default();
        session.session_version = version;
        SessionState { session }
    }

    fn record_with_one_archived_session() -> SessionRecord {
        let mut record = SessionRecord::default();
        record.promote_state(state(3));
        record.promote_state(state(4));
        record
    }

    #[test]
    fn an_out_of_range_promotion_is_refused_and_leaves_the_record_unchanged() {
        let mut record = record_with_one_archived_session();
        let before = record.serialize();

        for index in [1, usize::MAX] {
            let refused = record.promote_old_session(index, state(2));
            assert!(matches!(refused, Err(Error::InvalidArgument(_))), "{index}");
        }

        assert_eq!(record.serialize(), before);
    }

    #[test]
    fn a_session_record_wipes_on_drop_and_serializes_in_one_allocation() {
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        wiped_on_drop::<SessionRecord>();
        wiped_on_drop::<SessionState>();

        let bytes = record_with_one_archived_session().serialize();

        assert_eq!(bytes.capacity(), bytes.len());
    }

    #[test]
    fn an_in_range_promotion_archives_the_current_session() {
        let mut record = record_with_one_archived_session();

        record.promote_old_session(0, state(2)).unwrap();

        assert_eq!(
            record.session_state().map(SessionState::session_version),
            Some(2)
        );
        let archived: Vec<u32> = record
            .previous_session_states()
            .map(|state| state.unwrap().session_version())
            .collect();
        assert_eq!(archived, [4]);
    }
}

// Callers reach the current state through `SessionRecord::session_state_mut`: a setter there
// would let them break the ratchet's invariants (ADR 0022). Stable rustdoc does not check the
// error code of a `compile_fail` test, so the first, `no_run`, test compiles the same getters:
// a renamed getter fails it instead of passing the others for the wrong reason.
/// ```no_run
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// let _ = state.root_key().unwrap();
/// let _ = state.sender_ratchet_key_pair().unwrap();
/// let _ = state.sender_ratchet_key().unwrap();
/// let _ = state.sender_chain_key().unwrap();
/// let _ = rusty_ratchet::SignedPreKeyId::from(1);
/// let _ = rusty_ratchet::KyberPreKeyId::from(1);
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// state.set_previous_counter(7);
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// let root = state.root_key().unwrap();
/// state.set_root_key(&root);
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// let chain = state.sender_chain_key().unwrap();
/// state.set_sender_chain_key(&chain).unwrap();
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// let pair = state.sender_ratchet_key_pair().unwrap();
/// let chain = state.sender_chain_key().unwrap();
/// state.set_sender_chain(&pair, &chain);
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// let key = state.sender_ratchet_key().unwrap();
/// let chain = state.sender_chain_key().unwrap();
/// state.add_receiver_chain(&key, &chain);
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// let key = state.sender_ratchet_key().unwrap();
/// let chain = state.sender_chain_key().unwrap();
/// state.set_receiver_chain_key(&key, &chain).unwrap();
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// let key = state.sender_ratchet_key().unwrap();
/// state.discard_message_keys(&key, 0);
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// let key = state.sender_ratchet_key().unwrap();
/// let chain = state.sender_chain_key().unwrap();
/// state.store_skipped_message_keys(&key, chain, 3).unwrap();
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// state.set_pq_ratchet_state(Default::default());
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// let key = state.sender_ratchet_key().unwrap();
/// let id = rusty_ratchet::SignedPreKeyId::from(1);
/// state.set_unacknowledged_pre_key_message_at(None, id, &key, std::time::SystemTime::now());
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// state.set_unacknowledged_kyber_pre_key(rusty_ratchet::KyberPreKeyId::from(1), &[]);
/// ```
/// ```compile_fail,E0624
/// let mut record = rusty_ratchet::SessionRecord::default();
/// let state = record.session_state_mut().unwrap();
/// state.clear_unacknowledged_pre_key_message();
/// ```
#[cfg(doctest)]
struct SessionStateSettersAreCrateInternal;
