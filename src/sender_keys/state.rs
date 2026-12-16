use std::collections::VecDeque;
use std::convert::TryInto;

use prost::Message;
use zeroize::{Zeroize, Zeroizing};

use super::super::curve::{PrivateKey, PublicKey};
use super::super::error::{Error, Result};
use super::super::proto;
#[cfg(test)]
use super::super::ratchet::work;
use super::super::ratchet::{hkdf, hmac};
use super::super::state::{MAX_FORWARD_JUMPS, MAX_MESSAGE_KEYS};
use super::message::SENDER_KEY_VERSION;

const MAX_SENDER_KEY_STATES: usize = 5;
const MESSAGE_KEY_SEED: u8 = 0x01;
const CHAIN_KEY_SEED: u8 = 0x02;

#[derive(Clone)]
pub(crate) struct SenderChainKey {
    pub(crate) iteration: u32,
    pub(crate) seed: Zeroizing<[u8; 32]>,
}

impl SenderChainKey {
    pub(crate) fn next(&self) -> Result<Self> {
        let iteration = self
            .iteration
            .checked_add(1)
            .ok_or(Error::InvalidState("sender chain index overflow"))?;
        #[cfg(test)]
        work::count(&work::CHAIN_STEPS);
        Ok(Self {
            iteration,
            seed: hmac(&*self.seed, CHAIN_KEY_SEED),
        })
    }

    fn message_key_seed(&self) -> Zeroizing<[u8; 32]> {
        #[cfg(test)]
        work::count(&work::MESSAGE_KEYS);
        hmac(&*self.seed, MESSAGE_KEY_SEED)
    }

    pub(crate) fn message_key(&self) -> SenderMessageKey {
        SenderMessageKey::from_seed(&*self.message_key_seed())
    }
}

pub(crate) struct SenderMessageKey {
    pub(crate) cipher_key: Zeroizing<[u8; 32]>,
    pub(crate) iv: Zeroizing<[u8; 16]>,
}

impl SenderMessageKey {
    fn from_seed(seed: &[u8]) -> Self {
        let okm = hkdf::<48>(None, seed, b"WhisperGroup");
        Self {
            iv: Zeroizing::new(okm[..16].try_into().expect("16 byte slice")),
            cipher_key: Zeroizing::new(okm[16..].try_into().expect("32 byte slice")),
        }
    }
}

pub(crate) struct SenderKeyState(proto::SenderKeyStateStructure);

impl Drop for SenderKeyState {
    fn drop(&mut self) {
        if let Some(chain) = self.0.sender_chain_key.as_mut() {
            chain.seed.zeroize();
        }
        if let Some(signing) = self.0.sender_signing_key.as_mut() {
            signing.private.zeroize();
        }
        for key in &mut self.0.sender_message_keys {
            key.seed.zeroize();
        }
    }
}

impl SenderKeyState {
    fn new(
        message_version: u8,
        chain_id: u32,
        chain_key: &SenderChainKey,
        signing_public: &PublicKey,
        signing_private: Option<&PrivateKey>,
    ) -> Self {
        Self(proto::SenderKeyStateStructure {
            message_version: message_version.into(),
            chain_id,
            sender_chain_key: Some(proto::SenderChainKey {
                iteration: chain_key.iteration,
                seed: chain_key.seed.to_vec(),
            }),
            sender_signing_key: Some(proto::SenderSigningKey {
                public: signing_public.serialize().to_vec(),
                private: signing_private
                    .map(PrivateKey::serialize)
                    .unwrap_or_default(),
            }),
            sender_message_keys: Vec::new(),
        })
    }

    /// Records written before the field existed hold the first sender key version.
    pub(crate) fn message_version(&self) -> u32 {
        match self.0.message_version {
            0 => SENDER_KEY_VERSION.into(),
            version => version,
        }
    }

    pub(crate) fn chain_id(&self) -> u32 {
        self.0.chain_id
    }

    pub(crate) fn chain_key(&self) -> Result<SenderChainKey> {
        let chain = self
            .0
            .sender_chain_key
            .as_ref()
            .ok_or(Error::InvalidState("missing sender chain key"))?;
        let seed: [u8; 32] = chain
            .seed
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidState("bad sender chain key length"))?;
        Ok(SenderChainKey {
            iteration: chain.iteration,
            seed: Zeroizing::new(seed),
        })
    }

    pub(crate) fn set_chain_key(&mut self, chain_key: &SenderChainKey) {
        let chain = self.0.sender_chain_key.get_or_insert_with(Default::default);
        chain.iteration = chain_key.iteration;
        chain.seed.zeroize();
        chain.seed = chain_key.seed.to_vec();
    }

    fn signing_key(&self) -> Result<&proto::SenderSigningKey> {
        self.0
            .sender_signing_key
            .as_ref()
            .ok_or(Error::InvalidState("missing sender signing key"))
    }

    pub(crate) fn signing_public(&self) -> Result<PublicKey> {
        PublicKey::deserialize(&self.signing_key()?.public)
            .map_err(|_| Error::InvalidState("bad sender signing key"))
    }

    pub(crate) fn signing_private(&self) -> Result<PrivateKey> {
        PrivateKey::deserialize(&self.signing_key()?.private)
            .map_err(|_| Error::InvalidState("no private sender signing key"))
    }

    fn push_message_key(&mut self, iteration: u32, seed: &[u8; 32]) {
        let keys = &mut self.0.sender_message_keys;
        keys.push(proto::SenderMessageKey {
            iteration,
            seed: seed.to_vec(),
        });
        if keys.len() > MAX_MESSAGE_KEYS {
            let excess = keys.len() - MAX_MESSAGE_KEYS;
            keys.drain(..excess).for_each(|mut key| key.seed.zeroize());
        }
    }

    fn take_message_key(&mut self, iteration: u32) -> Option<SenderMessageKey> {
        let keys = &mut self.0.sender_message_keys;
        let index = keys.iter().position(|key| key.iteration == iteration)?;
        let mut key = keys.remove(index);
        let message_key = SenderMessageKey::from_seed(&key.seed);
        key.seed.zeroize();
        Some(message_key)
    }

    /// Advances past skipped iterations, keeping their keys for late messages. Only
    /// the newest `MAX_MESSAGE_KEYS` can survive eviction, so older skipped keys are
    /// never derived. Callers persist the state only once the message decrypted.
    pub(crate) fn message_key_for(&mut self, iteration: u32) -> Result<SenderMessageKey> {
        let mut chain = self.chain_key()?;
        if iteration < chain.iteration {
            return self
                .take_message_key(iteration)
                .ok_or(Error::DuplicateMessage {
                    chain_index: chain.iteration,
                    counter: iteration,
                });
        }
        if iteration - chain.iteration > MAX_FORWARD_JUMPS {
            return Err(Error::TooFarAhead {
                chain_index: chain.iteration,
                counter: iteration,
            });
        }
        let keep_from = iteration
            .saturating_sub(MAX_MESSAGE_KEYS as u32)
            .max(chain.iteration);
        while chain.iteration < iteration {
            if chain.iteration >= keep_from {
                self.push_message_key(chain.iteration, &chain.message_key_seed());
            }
            chain = chain.next()?;
        }
        let message_key = chain.message_key();
        self.set_chain_key(&chain.next()?);
        Ok(message_key)
    }
}

/// Every chain known for one sender and distribution id, newest first.
#[derive(Default)]
pub struct SenderKeyRecord {
    states: VecDeque<SenderKeyState>,
}

impl std::fmt::Debug for SenderKeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SenderKeyRecord")
            .field(
                "chain_ids",
                &self
                    .states
                    .iter()
                    .map(SenderKeyState::chain_id)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl SenderKeyRecord {
    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let structure = proto::SenderKeyRecordStructure::decode(bytes)
            .map_err(|_| Error::InvalidState("bad sender key record encoding"))?;
        Ok(Self {
            states: structure
                .sender_key_states
                .into_iter()
                .map(SenderKeyState)
                .collect(),
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for state in &self.states {
            prost::encoding::message::encode(1, &state.0, &mut out);
        }
        out
    }

    pub(crate) fn current_state(&self) -> Option<&SenderKeyState> {
        self.states.front()
    }

    pub(crate) fn current_state_mut(&mut self) -> Option<&mut SenderKeyState> {
        self.states.front_mut()
    }

    pub(crate) fn state_for_chain_id_mut(&mut self, chain_id: u32) -> Option<&mut SenderKeyState> {
        self.states
            .iter_mut()
            .find(|state| state.chain_id() == chain_id)
    }

    pub(crate) fn chain_ids(&self) -> Vec<u32> {
        self.states.iter().map(SenderKeyState::chain_id).collect()
    }

    /// A chain already known with the same signing key keeps its progress, so a
    /// replayed distribution cannot reopen consumed iterations. A chain id reused
    /// with another signing key replaces the old chain.
    pub(crate) fn add_state(
        &mut self,
        message_version: u8,
        chain_id: u32,
        chain_key: &SenderChainKey,
        signing_public: &PublicKey,
        signing_private: Option<&PrivateKey>,
    ) {
        let existing = self
            .states
            .iter()
            .position(|state| {
                state.chain_id() == chain_id
                    && state.signing_public().ok().as_ref() == Some(signing_public)
            })
            .and_then(|index| self.states.remove(index));
        let before = self.states.len();
        self.states.retain(|state| state.chain_id() != chain_id);
        if self.states.len() != before {
            log::warn!(
                "Sender key chain replaced by one with another signing key chain_id={chain_id}"
            );
        }
        let state = existing.unwrap_or_else(|| {
            SenderKeyState::new(
                message_version,
                chain_id,
                chain_key,
                signing_public,
                signing_private,
            )
        });
        self.states.truncate(MAX_SENDER_KEY_STATES - 1);
        self.states.push_front(state);
    }
}
