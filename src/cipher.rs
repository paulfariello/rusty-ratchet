use std::convert::TryFrom;
use std::time::{Duration, SystemTime};

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes::Aes256;
use rand::{CryptoRng, Rng};

use super::address::{KyberPreKeyId, PreKeyId, ProtocolAddress};
use super::curve::{KeyPair, PublicKey};
use super::error::{Error, Result};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::message::{
    encode_addresses, CiphertextMessage, KyberPayload, PreKeyMessage, RatchetMessage,
    KYBER_VERSION, PRE_KYBER_VERSION,
};
use super::policy::ProtocolPolicy;
use super::ratchet::{ChainKey, MessageKeys, RootKey};
use super::session::{process_prekey, ConsumedPreKeys};
use super::spqr::{self, Reach};
use super::state::{PendingKeys, SessionRecord, SessionState, MAX_FORWARD_JUMPS, MAX_MESSAGE_KEYS};
use super::store::CryptoStore;

pub(crate) fn aes_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    cbc::Encryptor::<Aes256>::new(key.into(), iv.into()).encrypt_padded_vec::<Pkcs7>(plaintext)
}

pub(crate) fn aes_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>> {
    cbc::Decryptor::<Aes256>::new(key.into(), iv.into())
        .decrypt_padded_vec::<Pkcs7>(ciphertext)
        .map_err(|_| Error::InvalidMessage("bad padding"))
}

fn session_not_found(address: &ProtocolAddress) -> Error {
    Error::SessionNotFound(address.to_string())
}

/// libsignal's `MAX_UNACKNOWLEDGED_SESSION_AGE`.
const MAX_UNACKNOWLEDGED_SESSION_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Encrypts on a v3 session, as OMEMO 0.3 does.
pub fn message_encrypt<S: CryptoStore>(
    plaintext: &[u8],
    remote_address: &ProtocolAddress,
    store: &mut S,
) -> Result<CiphertextMessage> {
    message_encrypt_with_policy(plaintext, remote_address, store, ProtocolPolicy::V3Only)
}

/// SPQR, in v4 sessions, draws its randomness from the thread RNG; v3 never draws any.
pub fn message_encrypt_with_policy<S: CryptoStore>(
    plaintext: &[u8],
    remote_address: &ProtocolAddress,
    store: &mut S,
    policy: ProtocolPolicy,
) -> Result<CiphertextMessage> {
    message_encrypt_with_rng(plaintext, remote_address, store, policy, &mut rand::rng())
}

/// Binds no addresses, so libsignal accepts the message as from an older client.
pub fn message_encrypt_with_rng<S: CryptoStore, R: CryptoRng + Rng>(
    plaintext: &[u8],
    remote_address: &ProtocolAddress,
    store: &mut S,
    policy: ProtocolPolicy,
    csprng: &mut R,
) -> Result<CiphertextMessage> {
    message_encrypt_with_local_address(plaintext, remote_address, None, store, policy, csprng)
}

/// With this device's address, a v4 pre key message binds both ends into its MAC (the
/// `addresses` field), as libsignal does, so it cannot be redirected to or as another device.
/// Later messages, v3 sessions and names that are not Signal service ids bind nothing.
/// Never expires a session: see [`message_encrypt_at`].
pub fn message_encrypt_with_local_address<S: CryptoStore, R: CryptoRng + Rng>(
    plaintext: &[u8],
    remote_address: &ProtocolAddress,
    local_address: Option<&ProtocolAddress>,
    store: &mut S,
    policy: ProtocolPolicy,
    csprng: &mut R,
) -> Result<CiphertextMessage> {
    encrypt(
        plaintext,
        remote_address,
        local_address,
        store,
        policy,
        None,
        csprng,
    )
}

/// As [`message_encrypt_with_local_address`], but fails with `SessionNotFound`, as libsignal
/// does, on a session the peer has left unanswered for more than 30 days at `now`: its pre key
/// messages likely name pre keys the peer has since rotated out, so the caller should start a
/// new session from a fresh bundle. A session recorded without its creation time, as 0.1.0
/// recorded them, counts as created at the epoch.
pub fn message_encrypt_at<S: CryptoStore, R: CryptoRng + Rng>(
    plaintext: &[u8],
    remote_address: &ProtocolAddress,
    local_address: Option<&ProtocolAddress>,
    store: &mut S,
    policy: ProtocolPolicy,
    now: SystemTime,
    csprng: &mut R,
) -> Result<CiphertextMessage> {
    encrypt(
        plaintext,
        remote_address,
        local_address,
        store,
        policy,
        Some(now),
        csprng,
    )
}

fn encrypt<S: CryptoStore, R: CryptoRng + Rng>(
    plaintext: &[u8],
    remote_address: &ProtocolAddress,
    local_address: Option<&ProtocolAddress>,
    store: &mut S,
    policy: ProtocolPolicy,
    now: Option<SystemTime>,
    csprng: &mut R,
) -> Result<CiphertextMessage> {
    let mut record = store
        .load_session(remote_address)?
        .ok_or_else(|| session_not_found(remote_address))?;
    let state = record
        .session_state_mut()
        .ok_or_else(|| session_not_found(remote_address))?;

    policy.check(state.session_version())?;
    let pre_key_items = state.unacknowledged_pre_key_message_items()?;
    if let (Some(items), Some(now)) = (&pre_key_items, now) {
        let age = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .saturating_sub(items.created);
        if age > MAX_UNACKNOWLEDGED_SESSION_AGE {
            log::warn!(
                "Unacknowledged session expired address={remote_address} created={}",
                items.created.as_secs()
            );
            return Err(session_not_found(remote_address));
        }
    }
    let chain_key = state.sender_chain_key()?;
    let (message_keys, spqr_sent) = if state.uses_spqr_derivation() {
        let sent = spqr::send(state.pq_ratchet_state(), csprng)?;
        let keys = MessageKeys::derive(
            &chain_key.message_key_seed(),
            sent.key.as_ref().map(|key| key.as_slice()),
        );
        (keys, Some(sent))
    } else {
        (chain_key.message_keys(), None)
    };
    let sender_ratchet_key = state.sender_ratchet_key()?;
    let previous_counter = state.previous_counter();
    let version = u8::try_from(state.session_version())
        .map_err(|_| Error::InvalidState("bad session version"))?;
    let local_identity = state.local_identity_key()?;
    let their_identity = state.remote_identity_key()?;
    let addresses = local_address
        .filter(|_| version == KYBER_VERSION && pre_key_items.is_some())
        .and_then(|local| encode_addresses(local, remote_address));

    let ciphertext = aes_cbc_encrypt(&message_keys.cipher_key, &message_keys.iv, plaintext);
    let message = RatchetMessage::new(
        version,
        &*message_keys.mac_key,
        sender_ratchet_key,
        chain_key.index,
        previous_counter,
        &ciphertext,
        &local_identity,
        &their_identity,
        spqr_sent.as_ref().map_or(&[][..], |sent| &sent.message),
        addresses.as_deref(),
    );

    let outgoing = match pre_key_items {
        Some(items) => CiphertextMessage::PreKeyMessage(PreKeyMessage::new(
            version,
            state.local_registration_id(),
            items.pre_key_id,
            items.signed_pre_key_id,
            items.kyber.map(|(pre_key_id, ciphertext)| KyberPayload {
                pre_key_id,
                ciphertext,
            }),
            items.base_key,
            local_identity,
            message,
        )),
        None => CiphertextMessage::RatchetMessage(message),
    };

    state.set_sender_chain_key(&chain_key.next_chain_key()?)?;
    if let Some(sent) = spqr_sent {
        state.set_pq_ratchet_state(sent.state);
    }

    commit(store, remote_address, &record)?;
    Ok(outgoing)
}

/// Decrypts a v3 message, as OMEMO 0.3 does. Also returns the consumed one time
/// pre key id so the caller can republish its bundle.
pub fn message_decrypt<S: CryptoStore, R: CryptoRng + Rng>(
    message: &CiphertextMessage,
    remote_address: &ProtocolAddress,
    store: &mut S,
    csprng: &mut R,
) -> Result<(Vec<u8>, Option<PreKeyId>)> {
    message_decrypt_with_policy(
        message,
        remote_address,
        store,
        ProtocolPolicy::V3Only,
        csprng,
    )
    .map(|decrypted| (decrypted.plaintext, decrypted.pre_key_id))
}

/// The pre key ids a new session consumed, so the caller can replenish them.
/// `Debug` prints the plaintext's length only.
pub struct Decrypted {
    pub plaintext: Vec<u8>,
    pub pre_key_id: Option<PreKeyId>,
    pub kyber_pre_key_id: Option<KyberPreKeyId>,
}

impl std::fmt::Debug for Decrypted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decrypted")
            .field(
                "plaintext",
                &format_args!("[{} bytes]", self.plaintext.len()),
            )
            .field("pre_key_id", &self.pre_key_id)
            .field("kyber_pre_key_id", &self.kyber_pre_key_id)
            .finish()
    }
}

/// Checks no addresses: see [`message_decrypt_with_local_address`].
pub fn message_decrypt_with_policy<S: CryptoStore, R: CryptoRng + Rng>(
    message: &CiphertextMessage,
    remote_address: &ProtocolAddress,
    store: &mut S,
    policy: ProtocolPolicy,
    csprng: &mut R,
) -> Result<Decrypted> {
    message_decrypt_with_local_address(message, remote_address, None, store, policy, csprng)
}

/// With this device's address, a v4 message that binds its ends must name `remote_address`
/// as sender and this device as recipient, or it fails like a bad MAC. A message binding
/// none is accepted, as libsignal does: only pre key messages bind them.
pub fn message_decrypt_with_local_address<S: CryptoStore, R: CryptoRng + Rng>(
    message: &CiphertextMessage,
    remote_address: &ProtocolAddress,
    local_address: Option<&ProtocolAddress>,
    store: &mut S,
    policy: ProtocolPolicy,
    csprng: &mut R,
) -> Result<Decrypted> {
    let addresses = Addresses {
        local: local_address,
        remote: remote_address,
    };
    match message {
        CiphertextMessage::RatchetMessage(message) => {
            policy.check(message.message_version().into())?;
            let mut record = store
                .load_session(remote_address)?
                .ok_or_else(|| session_not_found(remote_address))?;
            let plaintext = decrypt_with_record(&mut record, message, &addresses, csprng)?;
            commit(store, remote_address, &record)?;
            Ok(Decrypted {
                plaintext,
                pre_key_id: None,
                kyber_pre_key_id: None,
            })
        }
        CiphertextMessage::PreKeyMessage(message) => {
            policy.check(message.message().message_version().into())?;
            let mut record = store.load_session_or_default(remote_address)?;
            let consumed = process_prekey(message, remote_address, &mut record, store, policy)?;
            let plaintext =
                decrypt_with_record(&mut record, message.message(), &addresses, csprng)?;
            let ConsumedPreKeys { one_time, kyber } = consumed;
            if let Some((id, signed_pre_key_id, base_key)) = &kyber {
                store.mark_kyber_pre_key_used(*id, *signed_pre_key_id, base_key)?;
            }
            commit(store, remote_address, &record)?;
            if let Some(id) = one_time {
                store.remove_pre_key(id)?;
            }
            Ok(Decrypted {
                plaintext,
                pre_key_id: one_time,
                kyber_pre_key_id: kyber.map(|(id, _, _)| id),
            })
        }
    }
}

/// Persists a session after a successful encrypt or decrypt: trust is checked and the
/// remote identity saved only now, never on the strength of an unverified message.
fn commit<S: CryptoStore>(
    store: &mut S,
    remote_address: &ProtocolAddress,
    record: &SessionRecord,
) -> Result<()> {
    let their_identity = record
        .session_state()
        .ok_or(Error::InvalidState("missing session to commit"))?
        .remote_identity_key()?;
    if !store.save_identity_if_trusted(remote_address, &their_identity)? {
        return Err(Error::UntrustedIdentity(remote_address.to_string()));
    }
    store.store_session(remote_address, record)
}

/// Tries the current session then archived ones. Nothing is mutated until the
/// MAC and padding verified, so failed attempts need no copy of the state.
fn decrypt_with_record<R: CryptoRng + Rng>(
    record: &mut SessionRecord,
    message: &RatchetMessage,
    addresses: &Addresses,
    csprng: &mut R,
) -> Result<Vec<u8>> {
    let remote_address = addresses.remote;
    if let Some(current) = record.session_state_mut() {
        if let Some(plaintext) = attempt(current, message, addresses, None, csprng)? {
            return Ok(plaintext);
        }
    }

    let mut promoted = None;
    for (index, candidate) in record.previous_session_states().enumerate() {
        let mut candidate = match candidate {
            Ok(candidate) => candidate,
            Err(err) => {
                log::warn!(
                    "Archived session skipped address={remote_address} index={index} error={err}"
                );
                continue;
            }
        };
        if let Some(plaintext) = attempt(&mut candidate, message, addresses, Some(index), csprng)? {
            promoted = Some((index, candidate, plaintext));
            break;
        }
    }

    match promoted {
        Some((index, state, plaintext)) => {
            log::info!("Archived session promoted address={remote_address} index={index}");
            record.promote_old_session(index, state)?;
            Ok(plaintext)
        }
        None => Err(Error::NoMatchingSession(remote_address.to_string())),
    }
}

/// Broken local state must stay visible in the logs instead of passing for a forged message.
fn failure_level(err: &Error) -> log::Level {
    match err {
        Error::InvalidState(_) | Error::Store(_) => log::Level::Warn,
        _ => log::Level::Debug,
    }
}

/// A duplicate is final for every session, any other failure just moves on to the next one.
fn attempt<R: CryptoRng + Rng>(
    state: &mut SessionState,
    message: &RatchetMessage,
    addresses: &Addresses,
    archived_index: Option<usize>,
    csprng: &mut R,
) -> Result<Option<Vec<u8>>> {
    let remote_address = addresses.remote;
    let reach = match archived_index {
        None => Reach::MaxJump,
        Some(_) => Reach::StoredKeys,
    };
    match authenticate(state, message, addresses, reach, csprng) {
        Ok(verified) => apply(state, message, verified).map(Some),
        Err(err @ Error::DuplicateMessage { .. }) => Err(err),
        Err(err) => {
            log::log!(
                failure_level(&err),
                "Session failed address={remote_address} archived_index={archived_index:?} error={err}"
            );
            Ok(None)
        }
    }
}

struct Addresses<'a> {
    local: Option<&'a ProtocolAddress>,
    remote: &'a ProtocolAddress,
}

impl Addresses<'_> {
    /// Run only once the MAC verified: what the field holds is otherwise unauthenticated.
    fn check(&self, message: &RatchetMessage) -> Result<()> {
        let (Some(received), Some(local)) = (message.addresses(), self.local) else {
            return Ok(());
        };
        if message.message_version() != KYBER_VERSION {
            return Ok(());
        }
        match encode_addresses(self.remote, local) {
            Some(expected) if bool::from(expected.as_slice().ct_eq(received)) => Ok(()),
            _ => Err(Error::InvalidMessage("addresses do not match")),
        }
    }
}

struct RatchetStep {
    root_key: RootKey,
    receiver_chain: ChainKey,
    previous_counter: u32,
    sender_ratchet_key: KeyPair,
    sender_chain: ChainKey,
}

enum ReceiverUpdate {
    ConsumeStoredKey,
    Advance {
        first_retained: Option<ChainKey>,
        next: ChainKey,
    },
}

struct Verified {
    ratchet_step: Option<RatchetStep>,
    receiver_update: ReceiverUpdate,
    pq_ratchet_state: Option<Zeroizing<Vec<u8>>>,
    plaintext: Vec<u8>,
}

/// Read only: the expensive part an unauthenticated sender can trigger is one
/// HMAC per skipped counter; skipped message keys are derived only after the MAC verified.
/// Every archived session is tried too, so on those it walks no further than the skipped
/// keys they keep: a genuine late message there rarely follows thousands of lost ones.
fn authenticate<R: CryptoRng + Rng>(
    state: &SessionState,
    message: &RatchetMessage,
    addresses: &Addresses,
    reach: Reach,
    csprng: &mut R,
) -> Result<Verified> {
    if !state.has_sender_chain() {
        return Err(Error::InvalidState("session without sender chain"));
    }
    let version = state.session_version();
    if u32::from(message.message_version()) != version
        || !(version == u32::from(PRE_KYBER_VERSION) || version == u32::from(KYBER_VERSION))
    {
        return Err(Error::InvalidMessage("message version mismatch"));
    }

    let their_ratchet_key = message.sender_ratchet_key();
    let counter = message.counter();
    let max_jump = match reach {
        Reach::MaxJump => MAX_FORWARD_JUMPS,
        Reach::StoredKeys => MAX_MESSAGE_KEYS as u32,
    };
    let (chain_key, ratchet_step) = match state.get_receiver_chain_key(their_ratchet_key)? {
        Some(chain_key) => (chain_key, None),
        None if counter > max_jump => {
            return Err(Error::TooFarAhead {
                chain_index: 0,
                counter,
            })
        }
        None => {
            let step = ratchet_step(state, their_ratchet_key, csprng)?;
            (step.receiver_chain.clone(), Some(step))
        }
    };

    let (pending, receiver_update) = if chain_key.index > counter {
        let keys = state.peek_message_keys(their_ratchet_key, counter)?.ok_or(
            Error::DuplicateMessage {
                chain_index: chain_key.index,
                counter,
            },
        )?;
        (keys, ReceiverUpdate::ConsumeStoredKey)
    } else {
        let (target, first_retained) = advance_to(chain_key, counter, max_jump)?;
        let next = target.next_chain_key()?;
        let keys = if state.uses_spqr_derivation() {
            PendingKeys::Seed(target.message_key_seed())
        } else {
            PendingKeys::Keys(target.message_keys())
        };
        (
            keys,
            ReceiverUpdate::Advance {
                first_retained,
                next,
            },
        )
    };

    // As in libsignal, SPQR runs before the MAC check since the message key depends on it.
    let spqr_received = state
        .uses_spqr_derivation()
        .then(|| spqr::recv(state.pq_ratchet_state(), message.pq_ratchet(), reach))
        .transpose()?;
    let message_keys = pending.complete(
        spqr_received
            .as_ref()
            .and_then(|received| received.key.as_ref())
            .map(|key| key.as_slice()),
    )?;

    let their_identity = state.remote_identity_key()?;
    let our_identity = state.local_identity_key()?;
    if !message.verify_mac(&their_identity, &our_identity, &*message_keys.mac_key) {
        return Err(Error::BadMac);
    }
    addresses.check(message)?;
    let plaintext = aes_cbc_decrypt(&message_keys.cipher_key, &message_keys.iv, message.body())?;

    Ok(Verified {
        ratchet_step,
        receiver_update,
        pq_ratchet_state: spqr_received.map(|received| received.state),
        plaintext,
    })
}

fn ratchet_step<R: CryptoRng + Rng>(
    state: &SessionState,
    their_ratchet_key: &PublicKey,
    csprng: &mut R,
) -> Result<RatchetStep> {
    let root_key = state.root_key()?;
    let our_ratchet_key = state.sender_ratchet_key_pair()?;
    let (receiver_root, receiver_chain) =
        root_key.create_chain(their_ratchet_key, &our_ratchet_key)?;

    let sender_ratchet_key = KeyPair::generate(csprng);
    let (root_key, sender_chain) =
        receiver_root.create_chain(their_ratchet_key, &sender_ratchet_key)?;

    Ok(RatchetStep {
        root_key,
        receiver_chain,
        previous_counter: state.sender_chain_key()?.index.saturating_sub(1),
        sender_ratchet_key,
        sender_chain,
    })
}

/// Returns the chain key at `counter` and, when keys get skipped, the chain key
/// of the oldest skipped counter that survives the per chain cap.
fn advance_to(
    chain_key: ChainKey,
    counter: u32,
    max_jump: u32,
) -> Result<(ChainKey, Option<ChainKey>)> {
    let chain_index = chain_key.index;
    if counter - chain_index > max_jump {
        return Err(Error::TooFarAhead {
            chain_index,
            counter,
        });
    }
    let first_retained_index = counter
        .saturating_sub(MAX_MESSAGE_KEYS as u32)
        .max(chain_index);
    let mut chain = chain_key;
    let mut first_retained = None;
    while chain.index < counter {
        if chain.index == first_retained_index {
            first_retained = Some(chain.clone());
        }
        chain = chain.next_chain_key()?;
    }
    Ok((chain, first_retained))
}

/// Same mutation order as libsignal v0.20 so records stay byte identical. It only
/// fails on invariants `authenticate` already established, hence never on input.
fn apply(
    state: &mut SessionState,
    message: &RatchetMessage,
    verified: Verified,
) -> Result<Vec<u8>> {
    let their_ratchet_key = message.sender_ratchet_key();
    if let Some(step) = verified.ratchet_step {
        state.set_root_key(&step.root_key);
        state.add_receiver_chain(their_ratchet_key, &step.receiver_chain);
        state.set_previous_counter(step.previous_counter);
        state.set_sender_chain(&step.sender_ratchet_key, &step.sender_chain);
    }
    match verified.receiver_update {
        ReceiverUpdate::ConsumeStoredKey => {
            state.discard_message_keys(their_ratchet_key, message.counter());
        }
        ReceiverUpdate::Advance {
            first_retained,
            next,
        } => {
            if let Some(first) = first_retained {
                state.store_skipped_message_keys(their_ratchet_key, first, message.counter())?;
            }
            state.set_receiver_chain_key(their_ratchet_key, &next)?;
        }
    }
    if let Some(pq_ratchet_state) = verified.pq_ratchet_state {
        state.set_pq_ratchet_state(pq_ratchet_state);
    }
    state.clear_unacknowledged_pre_key_message();
    Ok(verified.plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_faults_are_logged_louder_than_rejected_input() {
        assert_eq!(failure_level(&Error::InvalidState("x")), log::Level::Warn);
        assert_eq!(failure_level(&Error::store("x")), log::Level::Warn);
        assert_eq!(failure_level(&Error::BadMac), log::Level::Debug);
        assert_eq!(
            failure_level(&Error::InvalidMessage("bad padding")),
            log::Level::Debug
        );
    }

    #[test]
    fn decrypted_prints_no_plaintext() {
        let decrypted = Decrypted {
            plaintext: b"the secret plaintext".to_vec(),
            pre_key_id: Some(5.into()),
            kyber_pre_key_id: None,
        };
        let printed = format!("{decrypted:?}");
        assert!(!printed.contains("secret"), "{printed}");
        assert!(!printed.contains("116, 104, 101"), "{printed}");
        assert!(printed.contains("[20 bytes]"), "{printed}");
        assert!(printed.contains("pre_key_id: Some("), "{printed}");
    }
}
