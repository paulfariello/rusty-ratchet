use rand::{CryptoRng, Rng};
use zeroize::Zeroizing;

use super::super::address::ProtocolAddress;
use super::super::cipher::{aes_cbc_decrypt, aes_cbc_encrypt};
use super::super::curve::KeyPair;
use super::super::error::{Error, Result};
use super::message::{SenderKeyDistributionMessage, SenderKeyMessage, SENDER_KEY_VERSION};
use super::state::{SenderChainKey, SenderKeyRecord};
use super::store::SenderKeyStore;
use super::DistributionId;

fn no_sender_key(sender: &ProtocolAddress, distribution_id: DistributionId) -> Error {
    Error::NoSenderKeyState {
        sender: sender.to_string(),
        distribution_id,
    }
}

/// Creates our own chain for `distribution_id` on first use; later calls describe
/// it at its current iteration, for members joining after messages were sent.
pub fn create_sender_key_distribution_message<S, R>(
    sender: &ProtocolAddress,
    distribution_id: DistributionId,
    store: &mut S,
    csprng: &mut R,
) -> Result<SenderKeyDistributionMessage>
where
    S: SenderKeyStore + ?Sized,
    R: CryptoRng + Rng,
{
    let record = match store.load_sender_key(sender, distribution_id)? {
        Some(record) if record.current_state().is_some() => record,
        _ => {
            let record = new_own_record(csprng);
            log::info!(
                "Sender key created sender={sender} distribution_id={distribution_id} chain_ids={:?}",
                record.chain_ids()
            );
            store.store_sender_key(sender, distribution_id, &record)?;
            record
        }
    };
    let state = record
        .current_state()
        .ok_or(Error::InvalidState("empty sender key record"))?;
    let chain_key = state.chain_key()?;
    Ok(SenderKeyDistributionMessage::new(
        distribution_id,
        state.chain_id(),
        chain_key.iteration,
        *chain_key.seed,
        state.signing_public()?,
    ))
}

fn new_own_record<R: CryptoRng + Rng>(csprng: &mut R) -> SenderKeyRecord {
    // Java clients read chain ids as signed 31 bit integers.
    let chain_id = csprng.next_u32() >> 1;
    let mut seed = Zeroizing::new([0u8; 32]);
    csprng.fill_bytes(&mut *seed);
    let signing_key = KeyPair::generate(csprng);
    let mut record = SenderKeyRecord::default();
    record.add_state(
        SENDER_KEY_VERSION,
        chain_id,
        &SenderChainKey { iteration: 0, seed },
        &signing_key.public_key,
        Some(&signing_key.private_key),
    );
    record
}

pub fn process_sender_key_distribution_message<S>(
    sender: &ProtocolAddress,
    message: &SenderKeyDistributionMessage,
    store: &mut S,
) -> Result<()>
where
    S: SenderKeyStore + ?Sized,
{
    let distribution_id = message.distribution_id();
    let mut record = store.load_sender_key_or_default(sender, distribution_id)?;
    let seed: [u8; 32] = message
        .chain_key()
        .try_into()
        .map_err(|_| Error::InvalidMessage("bad chain key length"))?;
    record.add_state(
        message.message_version(),
        message.chain_id(),
        &SenderChainKey {
            iteration: message.iteration(),
            seed: Zeroizing::new(seed),
        },
        message.signing_key(),
        None,
    );
    log::info!(
        "Sender key distribution processed sender={sender} distribution_id={distribution_id} chain_id={}",
        message.chain_id()
    );
    store.store_sender_key(sender, distribution_id, &record)
}

pub fn group_encrypt<S, R>(
    plaintext: &[u8],
    sender: &ProtocolAddress,
    distribution_id: DistributionId,
    store: &mut S,
    csprng: &mut R,
) -> Result<SenderKeyMessage>
where
    S: SenderKeyStore + ?Sized,
    R: CryptoRng + Rng,
{
    let mut record = store
        .load_sender_key(sender, distribution_id)?
        .ok_or_else(|| no_sender_key(sender, distribution_id))?;
    let state = record
        .current_state_mut()
        .ok_or_else(|| no_sender_key(sender, distribution_id))?;
    if state.message_version() != u32::from(SENDER_KEY_VERSION) {
        return Err(Error::InvalidState("unsupported sender key version"));
    }
    let signing_key = state.signing_private()?;
    let chain_key = state.chain_key()?;
    let message_key = chain_key.message_key();
    let ciphertext = aes_cbc_encrypt(&message_key.cipher_key, &message_key.iv, plaintext);
    let message = SenderKeyMessage::new(
        distribution_id,
        state.chain_id(),
        chain_key.iteration,
        &ciphertext,
        &signing_key,
        csprng,
    );
    state.set_chain_key(&chain_key.next()?);
    store.store_sender_key(sender, distribution_id, &record)?;
    Ok(message)
}

/// Nothing is stored unless the signature and the padding verify, so forged or
/// corrupted messages cannot consume iterations or evict skipped keys.
pub fn group_decrypt<S>(
    message: &SenderKeyMessage,
    sender: &ProtocolAddress,
    store: &mut S,
) -> Result<Vec<u8>>
where
    S: SenderKeyStore + ?Sized,
{
    let distribution_id = message.distribution_id();
    let mut record = store
        .load_sender_key(sender, distribution_id)?
        .ok_or_else(|| no_sender_key(sender, distribution_id))?;
    let known_chains = record.chain_ids();
    let state = record
        .state_for_chain_id_mut(message.chain_id())
        .ok_or_else(|| {
            log::debug!(
                "Sender key chain unknown sender={sender} distribution_id={distribution_id} chain_id={} known={known_chains:?}",
                message.chain_id()
            );
            no_sender_key(sender, distribution_id)
        })?;
    if state.message_version() != u32::from(message.message_version()) {
        return Err(Error::InvalidMessage("sender key version mismatch"));
    }
    if !message.verify_signature(&state.signing_public()?) {
        return Err(Error::InvalidSignature);
    }
    let message_key = state.message_key_for(message.iteration())?;
    let plaintext = aes_cbc_decrypt(
        &message_key.cipher_key,
        &message_key.iv,
        message.ciphertext(),
    )?;
    store.store_sender_key(sender, distribution_id, &record)?;
    Ok(plaintext)
}
