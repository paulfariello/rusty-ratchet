use std::time::SystemTime;

use rand::{CryptoRng, Rng};

use super::address::{KyberPreKeyId, PreKeyId, ProtocolAddress, SignedPreKeyId};
use super::curve::{KeyPair, PublicKey};
use super::error::{Error, Result};
use super::identity::IdentityKey;
use super::kem;
use super::message::{KyberPayload, PreKeyMessage, KYBER_VERSION, PRE_KYBER_VERSION};
use super::policy::ProtocolPolicy;
use super::ratchet::{derive_alice_keys, derive_bob_keys, InitialKeys};
use super::spqr::{self, Direction};
use super::state::{PqPreKeyBundle, PreKeyBundle, SessionRecord, SessionState};
use super::store::CryptoStore;

struct Initiation<'a> {
    pre_key: Option<(PreKeyId, PublicKey)>,
    signed_pre_key_id: SignedPreKeyId,
    signed_pre_key_public: &'a PublicKey,
    signed_pre_key_signature: &'a [u8],
    kyber: Option<(KyberPreKeyId, &'a kem::PublicKey, &'a [u8])>,
    identity_key: &'a IdentityKey,
    remote_registration_id: u32,
}

/// Starts a v3 session over X3DH, as OMEMO 0.3 does. The session is created now, by the
/// system clock: see [`process_prekey_bundle_at`].
pub fn process_prekey_bundle<S: CryptoStore, R: CryptoRng + Rng>(
    remote_address: &ProtocolAddress,
    store: &mut S,
    bundle: &PreKeyBundle,
    csprng: &mut R,
) -> Result<()> {
    process_prekey_bundle_at(remote_address, store, bundle, SystemTime::now(), csprng)
}

/// Starts a v3 session created at `now`, which
/// [`message_encrypt_at`](crate::message_encrypt_at) expires 30 days later if the peer
/// never answered.
pub fn process_prekey_bundle_at<S: CryptoStore, R: CryptoRng + Rng>(
    remote_address: &ProtocolAddress,
    store: &mut S,
    bundle: &PreKeyBundle,
    now: SystemTime,
    csprng: &mut R,
) -> Result<()> {
    initiate(
        remote_address,
        store,
        Initiation {
            pre_key: bundle.pre_key,
            signed_pre_key_id: bundle.signed_pre_key_id,
            signed_pre_key_public: &bundle.signed_pre_key_public,
            signed_pre_key_signature: &bundle.signed_pre_key_signature,
            kyber: None,
            identity_key: &bundle.identity_key,
            // libsignal v0.20 leaves the initiator's remote registration id unset
            remote_registration_id: 0,
        },
        now,
        csprng,
    )
}

/// Starts a v4 session over PQXDH. The session is created now, by the system clock: see
/// [`process_pq_prekey_bundle_at`].
pub fn process_pq_prekey_bundle<S: CryptoStore, R: CryptoRng + Rng>(
    remote_address: &ProtocolAddress,
    store: &mut S,
    bundle: &PqPreKeyBundle,
    csprng: &mut R,
) -> Result<()> {
    process_pq_prekey_bundle_at(remote_address, store, bundle, SystemTime::now(), csprng)
}

/// Starts a v4 session created at `now`, which
/// [`message_encrypt_at`](crate::message_encrypt_at) expires 30 days later if the peer
/// never answered.
pub fn process_pq_prekey_bundle_at<S: CryptoStore, R: CryptoRng + Rng>(
    remote_address: &ProtocolAddress,
    store: &mut S,
    bundle: &PqPreKeyBundle,
    now: SystemTime,
    csprng: &mut R,
) -> Result<()> {
    initiate(
        remote_address,
        store,
        Initiation {
            pre_key: bundle.pre_key,
            signed_pre_key_id: bundle.signed_pre_key_id,
            signed_pre_key_public: &bundle.signed_pre_key_public,
            signed_pre_key_signature: &bundle.signed_pre_key_signature,
            kyber: Some((
                bundle.kyber_pre_key_id,
                &bundle.kyber_pre_key_public,
                &bundle.kyber_pre_key_signature,
            )),
            identity_key: &bundle.identity_key,
            remote_registration_id: bundle.registration_id,
        },
        now,
        csprng,
    )
}

fn initiate<S: CryptoStore, R: CryptoRng + Rng>(
    remote_address: &ProtocolAddress,
    store: &mut S,
    bundle: Initiation<'_>,
    now: SystemTime,
    csprng: &mut R,
) -> Result<()> {
    let their_identity = bundle.identity_key;
    store.ensure_trusted(remote_address, their_identity)?;

    let signs = |message: &[u8], signature: &[u8]| {
        their_identity
            .public_key()
            .verify_signature(message, signature)
    };
    if !signs(
        &bundle.signed_pre_key_public.serialize(),
        bundle.signed_pre_key_signature,
    ) {
        return Err(Error::InvalidSignature);
    }
    if let Some((_, kyber_public, kyber_signature)) = bundle.kyber {
        if !signs(&kyber_public.serialize(), kyber_signature) {
            return Err(Error::InvalidSignature);
        }
    }

    let mut record = store.load_session_or_default(remote_address)?;

    let (our_identity, our_registration_id) = store.get_identity_key_pair_and_registration_id()?;
    let our_base_key = KeyPair::generate(csprng);
    let their_signed_pre_key = bundle.signed_pre_key_public;
    let their_one_time_pre_key = bundle.pre_key.as_ref().map(|(_, key)| key);
    let encapsulated = bundle
        .kyber
        .map(|(id, public, _)| {
            public
                .encapsulate(csprng)
                .map(|(secret, ciphertext)| (id, secret, ciphertext))
        })
        .transpose()?;
    let version = match encapsulated {
        Some(_) => KYBER_VERSION,
        None => PRE_KYBER_VERSION,
    };

    let InitialKeys {
        root_key,
        chain_key,
        spqr_key,
    } = derive_alice_keys(
        &our_identity,
        &our_base_key,
        their_identity,
        their_signed_pre_key,
        their_one_time_pre_key,
        encapsulated.as_ref().map(|(_, secret, _)| &**secret),
    )?;

    let sending_ratchet_key = KeyPair::generate(csprng);
    let (sending_root_key, sending_chain_key) =
        root_key.create_chain(their_signed_pre_key, &sending_ratchet_key)?;

    let mut state = SessionState::new_initial(
        version,
        our_identity.identity_key(),
        their_identity,
        &sending_root_key,
        &our_base_key.public_key,
        our_registration_id,
        bundle.remote_registration_id,
    );
    state.add_receiver_chain(their_signed_pre_key, &chain_key);
    state.set_sender_chain(&sending_ratchet_key, &sending_chain_key);
    state.set_unacknowledged_pre_key_message_at(
        bundle.pre_key.map(|(id, _)| id),
        bundle.signed_pre_key_id,
        &our_base_key.public_key,
        now,
    );
    if let Some((id, _, ciphertext)) = &encapsulated {
        state.set_unacknowledged_kyber_pre_key(*id, ciphertext);
    }
    if let Some(spqr_key) = &spqr_key {
        state.set_pq_ratchet_state(spqr::session_initial_state(&**spqr_key, Direction::A2B));
    }

    record.promote_state(state);

    store.save_identity(remote_address, their_identity)?;
    store.store_session(remote_address, &record)?;
    log::debug!(
        "Session initiated address={remote_address} version={version} signed_pre_key_id={} pre_key_used={}",
        bundle.signed_pre_key_id,
        their_one_time_pre_key.is_some()
    );
    Ok(())
}

/// Pre keys a new session consumed; the caller deletes or marks them once the message decrypted.
#[derive(Clone, Debug, Default)]
pub(super) struct ConsumedPreKeys {
    pub one_time: Option<PreKeyId>,
    pub kyber: Option<(KyberPreKeyId, SignedPreKeyId, PublicKey)>,
}

pub(super) fn process_prekey<S: CryptoStore>(
    message: &PreKeyMessage,
    remote_address: &ProtocolAddress,
    record: &mut SessionRecord,
    store: &mut S,
    policy: ProtocolPolicy,
) -> Result<ConsumedPreKeys> {
    let version = u32::from(message.message_version());
    policy.check(version)?;

    let their_identity: &IdentityKey = message.identity_key();
    store.ensure_trusted(remote_address, their_identity)?;

    let base_key = message.base_key();
    // The PreKeyMessage's base key is outside its MAC and X25519 ignores a torsion component: a
    // replay with base + T would derive the same keys yet miss the session it duplicates.
    // libsignal checks it only for PQXDH, after its duplicate check.
    if !base_key.is_canonical() {
        return Err(Error::InvalidMessage("non canonical base key"));
    }
    if record.has_session_state(version, &base_key.serialize()) {
        log::debug!("Pre key message for known session address={remote_address}");
        return Ok(ConsumedPreKeys::default());
    }

    let kem_secret = message
        .kyber()
        .map(|kyber| decapsulate(store, kyber))
        .transpose()?;

    let our_signed_pre_key = store
        .get_signed_pre_key(message.signed_pre_key_id())?
        .key_pair;
    let our_one_time_pre_key = message
        .pre_key_id()
        .map(|id| store.get_pre_key(id).map(|record| record.key_pair))
        .transpose()?;

    let (our_identity, our_registration_id) = store.get_identity_key_pair_and_registration_id()?;
    let InitialKeys {
        root_key,
        chain_key,
        spqr_key,
    } = derive_bob_keys(
        &our_identity,
        &our_signed_pre_key,
        our_one_time_pre_key.as_ref(),
        their_identity,
        base_key,
        kem_secret.as_deref(),
    )?;

    let mut state = SessionState::new_initial(
        message.message_version(),
        our_identity.identity_key(),
        their_identity,
        &root_key,
        base_key,
        our_registration_id,
        message.registration_id(),
    );
    state.set_sender_chain(&our_signed_pre_key, &chain_key);
    if let Some(spqr_key) = &spqr_key {
        state.set_pq_ratchet_state(spqr::session_initial_state(&**spqr_key, Direction::B2A));
    }

    record.promote_state(state);
    log::debug!(
        "Session accepted address={remote_address} version={version} signed_pre_key_id={} pre_key_id={:?}",
        message.signed_pre_key_id(),
        message.pre_key_id()
    );
    Ok(ConsumedPreKeys {
        one_time: message.pre_key_id(),
        kyber: message
            .kyber()
            .map(|kyber| (kyber.pre_key_id, message.signed_pre_key_id(), *base_key)),
    })
}

fn decapsulate<S: CryptoStore>(store: &S, kyber: &KyberPayload) -> Result<kem::SharedSecret> {
    store
        .get_kyber_pre_key(kyber.pre_key_id)?
        .key_pair
        .secret_key
        .decapsulate(&kyber.ciphertext)
}
