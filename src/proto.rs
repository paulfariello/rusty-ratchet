//! Field numbers and declaration order mirror the libsignal schemas (v0.20 for
//! v3, v0.91 for the PQXDH additions, v0.109 for SPQR) so that stored records and wire messages
//! stay byte compatible.
//!
//! The structs that hold secrets wipe them on drop (ADR 0027). prost fields cannot be
//! `Zeroizing`, so each such struct implements `Zeroize` for its secret fields and a `Drop` that
//! calls it; code that takes a field out of one uses `std::mem::take`.

use zeroize::Zeroize;

/// Wipes and frees the buffer, so a later wipe of the same field (the struct's own drop after
/// an explicit `zeroize`) finds nothing left to clear.
pub(crate) fn wipe(bytes: &mut Vec<u8>) {
    bytes.zeroize();
    *bytes = Vec::new();
}

macro_rules! wipe_on_drop {
    ($($t:ty),+ $(,)?) => {$(
        impl Drop for $t {
            fn drop(&mut self) {
                zeroize::Zeroize::zeroize(self);
            }
        }

        impl zeroize::ZeroizeOnDrop for $t {}
    )+};
}
pub(crate) use wipe_on_drop;

#[derive(Clone, PartialEq, prost::Message)]
pub struct SessionStructure {
    #[prost(uint32, tag = "1")]
    pub session_version: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub local_identity_public: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub remote_identity_public: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub root_key: Vec<u8>,
    #[prost(uint32, tag = "5")]
    pub previous_counter: u32,
    #[prost(message, optional, tag = "6")]
    pub sender_chain: Option<Chain>,
    #[prost(message, repeated, tag = "7")]
    pub receiver_chains: Vec<Chain>,
    #[prost(message, optional, tag = "9")]
    pub pending_pre_key: Option<PendingPreKey>,
    #[prost(uint32, tag = "10")]
    pub remote_registration_id: u32,
    #[prost(uint32, tag = "11")]
    pub local_registration_id: u32,
    #[prost(bytes = "vec", tag = "13")]
    pub alice_base_key: Vec<u8>,
    #[prost(message, optional, tag = "14")]
    pub pending_kyber_pre_key: Option<PendingKyberPreKey>,
    #[prost(bytes = "vec", tag = "15")]
    pub pq_ratchet_state: Vec<u8>,
    /// libsignal's session management ("Tahini"), not implemented here: kept as read.
    #[prost(int32, tag = "16")]
    pub origin: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PendingKyberPreKey {
    #[prost(uint32, tag = "1")]
    pub pre_key_id: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Chain {
    #[prost(bytes = "vec", tag = "1")]
    pub sender_ratchet_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub sender_ratchet_key_private: Vec<u8>,
    #[prost(message, optional, tag = "3")]
    pub chain_key: Option<ChainKey>,
    #[prost(message, repeated, tag = "4")]
    pub message_keys: Vec<MessageKey>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ChainKey {
    #[prost(uint32, tag = "1")]
    pub index: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MessageKey {
    #[prost(uint32, tag = "1")]
    pub index: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub cipher_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub mac_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub iv: Vec<u8>,
    /// Set instead of the keys in v4 sessions, whose keys also need the SPQR key.
    #[prost(bytes = "vec", tag = "5")]
    pub seed: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PendingPreKey {
    /// Keeps presence, as current libsignal does, so id 0 is a pre key. Older schemas wrote no
    /// field for "none" (and lost id 0), so their records read the same.
    #[prost(uint32, optional, tag = "1")]
    pub pre_key_id: Option<u32>,
    #[prost(int32, tag = "3")]
    pub signed_pre_key_id: i32,
    #[prost(bytes = "vec", tag = "2")]
    pub base_key: Vec<u8>,
    /// Seconds since the epoch when the session was created.
    #[prost(uint64, tag = "4")]
    pub timestamp: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RecordStructure {
    #[prost(message, optional, tag = "1")]
    pub current_session: Option<SessionStructure>,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub previous_sessions: Vec<Vec<u8>>,
    /// The only member of libsignal's `session_management_state` oneof, kept as read.
    #[prost(message, optional, tag = "3")]
    pub tahini: Option<TahiniSessionManagementState>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TahiniSessionManagementState {
    #[prost(int32, tag = "1")]
    pub last_act: i32,
    #[prost(uint32, tag = "2")]
    pub direction_change_ctr: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PreKeyRecordStructure {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub public_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub private_key: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SignedPreKeyRecordStructure {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub public_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub private_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub signature: Vec<u8>,
    #[prost(fixed64, tag = "5")]
    pub timestamp: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct IdentityKeyPairStructure {
    #[prost(bytes = "vec", tag = "1")]
    pub public_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub private_key: Vec<u8>,
}

impl Zeroize for SessionStructure {
    fn zeroize(&mut self) {
        wipe(&mut self.root_key);
        wipe(&mut self.pq_ratchet_state);
        self.sender_chain.iter_mut().for_each(Zeroize::zeroize);
        self.receiver_chains.iter_mut().for_each(Zeroize::zeroize);
    }
}

impl Zeroize for Chain {
    fn zeroize(&mut self) {
        wipe(&mut self.sender_ratchet_key_private);
        self.chain_key.iter_mut().for_each(Zeroize::zeroize);
        self.message_keys.iter_mut().for_each(Zeroize::zeroize);
    }
}

impl Zeroize for ChainKey {
    fn zeroize(&mut self) {
        wipe(&mut self.key);
    }
}

impl Zeroize for MessageKey {
    fn zeroize(&mut self) {
        wipe(&mut self.cipher_key);
        wipe(&mut self.mac_key);
        wipe(&mut self.iv);
        wipe(&mut self.seed);
    }
}

/// Archived sessions are whole encoded `SessionStructure`s.
impl Zeroize for RecordStructure {
    fn zeroize(&mut self) {
        self.current_session.iter_mut().for_each(Zeroize::zeroize);
        self.previous_sessions.iter_mut().for_each(wipe);
    }
}

impl Zeroize for PreKeyRecordStructure {
    fn zeroize(&mut self) {
        wipe(&mut self.private_key);
    }
}

/// Also the Kyber pre key record, whose `private_key` is the KEM secret key.
impl Zeroize for SignedPreKeyRecordStructure {
    fn zeroize(&mut self) {
        wipe(&mut self.private_key);
    }
}

impl Zeroize for IdentityKeyPairStructure {
    fn zeroize(&mut self) {
        wipe(&mut self.private_key);
    }
}

wipe_on_drop!(
    SessionStructure,
    Chain,
    ChainKey,
    MessageKey,
    RecordStructure,
    PreKeyRecordStructure,
    SignedPreKeyRecordStructure,
    IdentityKeyPairStructure,
);

#[derive(Clone, PartialEq, prost::Message)]
pub struct RatchetMessageStructure {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub ratchet_key: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "2")]
    pub counter: Option<u32>,
    #[prost(uint32, optional, tag = "3")]
    pub previous_counter: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub ciphertext: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "5")]
    pub pq_ratchet: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub addresses: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PreKeyMessageStructure {
    #[prost(uint32, optional, tag = "5")]
    pub registration_id: Option<u32>,
    #[prost(uint32, optional, tag = "1")]
    pub pre_key_id: Option<u32>,
    #[prost(uint32, optional, tag = "6")]
    pub signed_pre_key_id: Option<u32>,
    #[prost(uint32, optional, tag = "7")]
    pub kyber_pre_key_id: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "8")]
    pub kyber_ciphertext: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub base_key: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub identity_key: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub message: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct LogicalFingerprint {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub content: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct CombinedFingerprints {
    #[prost(uint32, optional, tag = "1")]
    pub version: Option<u32>,
    #[prost(message, optional, tag = "2")]
    pub local_fingerprint: Option<LogicalFingerprint>,
    #[prost(message, optional, tag = "3")]
    pub remote_fingerprint: Option<LogicalFingerprint>,
}

/// Signal's service `Content`, reduced to the one field plaintext content may carry.
#[derive(Clone, PartialEq, prost::Message)]
pub struct PlaintextContentStructure {
    #[prost(bytes = "vec", optional, tag = "8")]
    pub decryption_error_message: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DecryptionErrorMessageStructure {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub ratchet_key: Option<Vec<u8>>,
    #[prost(uint64, optional, tag = "2")]
    pub timestamp: Option<u64>,
    #[prost(uint32, optional, tag = "3")]
    pub device_id: Option<u32>,
}

#[cfg(feature = "sender-keys")]
pub use sender_keys::*;

#[cfg(feature = "sender-keys")]
mod sender_keys {
    use zeroize::Zeroize;

    use super::wipe;

    fn wipe_option(bytes: &mut Option<Vec<u8>>) {
        if let Some(bytes) = bytes.as_mut() {
            wipe(bytes);
        }
        *bytes = None;
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SenderKeyMessageStructure {
        #[prost(bytes = "vec", optional, tag = "1")]
        pub distribution_uuid: Option<Vec<u8>>,
        #[prost(uint32, optional, tag = "2")]
        pub chain_id: Option<u32>,
        #[prost(uint32, optional, tag = "3")]
        pub iteration: Option<u32>,
        #[prost(bytes = "vec", optional, tag = "4")]
        pub ciphertext: Option<Vec<u8>>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SenderKeyDistributionMessageStructure {
        #[prost(bytes = "vec", optional, tag = "1")]
        pub distribution_uuid: Option<Vec<u8>>,
        #[prost(uint32, optional, tag = "2")]
        pub chain_id: Option<u32>,
        #[prost(uint32, optional, tag = "3")]
        pub iteration: Option<u32>,
        #[prost(bytes = "vec", optional, tag = "4")]
        pub chain_key: Option<Vec<u8>>,
        #[prost(bytes = "vec", optional, tag = "5")]
        pub signing_key: Option<Vec<u8>>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SenderKeyStateStructure {
        #[prost(uint32, tag = "5")]
        pub message_version: u32,
        #[prost(uint32, tag = "1")]
        pub chain_id: u32,
        #[prost(message, optional, tag = "2")]
        pub sender_chain_key: Option<SenderChainKey>,
        #[prost(message, optional, tag = "3")]
        pub sender_signing_key: Option<SenderSigningKey>,
        #[prost(message, repeated, tag = "4")]
        pub sender_message_keys: Vec<SenderMessageKey>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SenderChainKey {
        #[prost(uint32, tag = "1")]
        pub iteration: u32,
        #[prost(bytes = "vec", tag = "2")]
        pub seed: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SenderMessageKey {
        #[prost(uint32, tag = "1")]
        pub iteration: u32,
        #[prost(bytes = "vec", tag = "2")]
        pub seed: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SenderSigningKey {
        #[prost(bytes = "vec", tag = "1")]
        pub public: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub private: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SenderKeyRecordStructure {
        #[prost(message, repeated, tag = "1")]
        pub sender_key_states: Vec<SenderKeyStateStructure>,
    }

    impl Zeroize for SenderKeyDistributionMessageStructure {
        fn zeroize(&mut self) {
            wipe_option(&mut self.chain_key);
        }
    }

    impl Zeroize for SenderChainKey {
        fn zeroize(&mut self) {
            wipe(&mut self.seed);
        }
    }

    impl Zeroize for SenderMessageKey {
        fn zeroize(&mut self) {
            wipe(&mut self.seed);
        }
    }

    impl Zeroize for SenderSigningKey {
        fn zeroize(&mut self) {
            wipe(&mut self.private);
        }
    }

    wipe_on_drop!(
        SenderKeyDistributionMessageStructure,
        SenderChainKey,
        SenderMessageKey,
        SenderSigningKey,
    );
}

#[cfg(test)]
mod tests {
    use prost::Message;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    use super::*;

    const SECRET: [u8; 4] = [0xA5; 4];
    const PUBLIC: [u8; 4] = [0x05; 4];

    fn wiped_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn every_struct_holding_a_secret_wipes_it_on_drop() {
        wiped_on_drop::<SessionStructure>();
        wiped_on_drop::<Chain>();
        wiped_on_drop::<ChainKey>();
        wiped_on_drop::<MessageKey>();
        wiped_on_drop::<RecordStructure>();
        wiped_on_drop::<PreKeyRecordStructure>();
        wiped_on_drop::<SignedPreKeyRecordStructure>();
        wiped_on_drop::<IdentityKeyPairStructure>();
    }

    fn chain(private: &[u8]) -> Chain {
        Chain {
            sender_ratchet_key: PUBLIC.to_vec(),
            sender_ratchet_key_private: private.to_vec(),
            chain_key: Some(ChainKey {
                index: 7,
                key: SECRET.to_vec(),
            }),
            message_keys: vec![
                MessageKey {
                    index: 3,
                    cipher_key: SECRET.to_vec(),
                    mac_key: SECRET.to_vec(),
                    iv: SECRET.to_vec(),
                    seed: Vec::new(),
                },
                MessageKey {
                    index: 4,
                    cipher_key: Vec::new(),
                    mac_key: Vec::new(),
                    iv: Vec::new(),
                    seed: SECRET.to_vec(),
                },
            ],
        }
    }

    fn assert_chain_wiped(chain: &Chain) {
        assert_eq!(chain.sender_ratchet_key, PUBLIC);
        assert!(chain.sender_ratchet_key_private.is_empty());
        let chain_key = chain.chain_key.as_ref().unwrap();
        assert_eq!(chain_key.index, 7);
        assert!(chain_key.key.is_empty());
        assert_eq!(chain.message_keys.len(), 2);
        for key in &chain.message_keys {
            assert!(key.cipher_key.is_empty() && key.mac_key.is_empty());
            assert!(key.iv.is_empty() && key.seed.is_empty());
        }
    }

    fn session() -> SessionStructure {
        let mut session = SessionStructure::default();
        session.session_version = 4;
        session.local_identity_public = PUBLIC.to_vec();
        session.remote_identity_public = PUBLIC.to_vec();
        session.root_key = SECRET.to_vec();
        session.sender_chain = Some(chain(&SECRET));
        session.receiver_chains = vec![chain(&[]), chain(&[])];
        session.alice_base_key = PUBLIC.to_vec();
        session.pq_ratchet_state = SECRET.to_vec();
        session
    }

    #[test]
    fn zeroize_clears_every_secret_of_a_session_and_keeps_the_rest() {
        let mut session = session();

        session.zeroize();

        assert!(session.root_key.is_empty());
        assert!(session.pq_ratchet_state.is_empty());
        assert_chain_wiped(session.sender_chain.as_ref().unwrap());
        assert_eq!(session.receiver_chains.len(), 2);
        session.receiver_chains.iter().for_each(assert_chain_wiped);
        assert_eq!(session.session_version, 4);
        assert_eq!(session.local_identity_public, PUBLIC);
        assert_eq!(session.remote_identity_public, PUBLIC);
        assert_eq!(session.alice_base_key, PUBLIC);
    }

    #[test]
    fn zeroize_clears_the_current_and_archived_sessions_of_a_record() {
        let mut record = RecordStructure {
            current_session: Some(session()),
            previous_sessions: vec![session().encode_to_vec(), session().encode_to_vec()],
            tahini: None,
        };

        record.zeroize();

        assert!(record.current_session.as_ref().unwrap().root_key.is_empty());
        assert!(record.previous_sessions.iter().all(Vec::is_empty));
    }

    #[test]
    fn zeroize_clears_the_private_key_of_every_key_record() {
        let mut pre_key = PreKeyRecordStructure {
            id: 1,
            public_key: PUBLIC.to_vec(),
            private_key: SECRET.to_vec(),
        };
        let mut signed = SignedPreKeyRecordStructure {
            id: 2,
            public_key: PUBLIC.to_vec(),
            private_key: SECRET.to_vec(),
            signature: PUBLIC.to_vec(),
            timestamp: 9,
        };
        let mut identity = IdentityKeyPairStructure {
            public_key: PUBLIC.to_vec(),
            private_key: SECRET.to_vec(),
        };

        pre_key.zeroize();
        signed.zeroize();
        identity.zeroize();

        assert!(pre_key.private_key.is_empty());
        assert_eq!((pre_key.id, &pre_key.public_key[..]), (1, &PUBLIC[..]));
        assert!(signed.private_key.is_empty());
        assert_eq!(signed.public_key, PUBLIC);
        assert_eq!(signed.signature, PUBLIC);
        assert!(identity.private_key.is_empty());
        assert_eq!(identity.public_key, PUBLIC);
    }

    #[cfg(feature = "sender-keys")]
    #[test]
    fn zeroize_clears_every_secret_of_a_sender_key_state() {
        wiped_on_drop::<SenderChainKey>();
        wiped_on_drop::<SenderMessageKey>();
        wiped_on_drop::<SenderSigningKey>();
        wiped_on_drop::<SenderKeyDistributionMessageStructure>();
        let mut chain = SenderChainKey {
            iteration: 5,
            seed: SECRET.to_vec(),
        };
        let mut message_key = SenderMessageKey {
            iteration: 6,
            seed: SECRET.to_vec(),
        };
        let mut signing = SenderSigningKey {
            public: PUBLIC.to_vec(),
            private: SECRET.to_vec(),
        };
        let mut distribution = SenderKeyDistributionMessageStructure::default();
        distribution.chain_id = Some(1);
        distribution.chain_key = Some(SECRET.to_vec());
        distribution.signing_key = Some(PUBLIC.to_vec());

        chain.zeroize();
        message_key.zeroize();
        signing.zeroize();
        distribution.zeroize();

        assert!(chain.seed.is_empty());
        assert_eq!(chain.iteration, 5);
        assert!(message_key.seed.is_empty());
        assert_eq!(message_key.iteration, 6);
        assert!(signing.private.is_empty());
        assert_eq!(signing.public, PUBLIC);
        assert_eq!(distribution.chain_key, None);
        assert_eq!(distribution.signing_key.as_deref(), Some(&PUBLIC[..]));
    }
}
