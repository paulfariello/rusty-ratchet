use std::convert::TryFrom;

use prost::Message;
use rand::{CryptoRng, Rng};
use zeroize::Zeroizing;

use super::super::curve::{PrivateKey, PublicKey};
use super::super::error::{Error, Result};
use super::super::proto;
use super::DistributionId;

pub(crate) const SENDER_KEY_VERSION: u8 = 3;
const SIGNATURE_LEN: usize = 64;
const CHAIN_KEY_LEN: usize = 32;
const SERIALIZED_PUBLIC_KEY_LEN: usize = 33;

fn version_byte() -> u8 {
    (SENDER_KEY_VERSION << 4) | SENDER_KEY_VERSION
}

/// Only the high nibble carries the version; the low one is ignored on receipt.
fn check_version(byte: u8) -> Result<u8> {
    match byte >> 4 {
        SENDER_KEY_VERSION => Ok(SENDER_KEY_VERSION),
        _ => Err(Error::InvalidMessage("unsupported sender key version")),
    }
}

fn distribution_id(bytes: Option<Vec<u8>>) -> Result<DistributionId> {
    bytes
        .and_then(|bytes| <[u8; 16]>::try_from(bytes.as_slice()).ok())
        .map(DistributionId::from)
        .ok_or(Error::InvalidMessage("bad distribution id"))
}

fn required<T>(field: Option<T>, what: &'static str) -> Result<T> {
    field.ok_or(Error::InvalidMessage(what))
}

#[derive(Clone, Debug)]
pub struct SenderKeyMessage {
    message_version: u8,
    distribution_id: DistributionId,
    chain_id: u32,
    iteration: u32,
    ciphertext: Box<[u8]>,
    serialized: Box<[u8]>,
}

impl SenderKeyMessage {
    pub(crate) fn new<R: CryptoRng + Rng>(
        distribution_id: DistributionId,
        chain_id: u32,
        iteration: u32,
        ciphertext: &[u8],
        signing_key: &PrivateKey,
        csprng: &mut R,
    ) -> Self {
        let structure = proto::SenderKeyMessageStructure {
            distribution_uuid: Some(distribution_id.as_bytes().to_vec()),
            chain_id: Some(chain_id),
            iteration: Some(iteration),
            ciphertext: Some(ciphertext.to_vec()),
        };
        let mut serialized = Vec::with_capacity(1 + structure.encoded_len() + SIGNATURE_LEN);
        serialized.push(version_byte());
        structure
            .encode(&mut serialized)
            .expect("Vec grows as needed");
        let signature = signing_key.calculate_signature(&serialized, csprng);
        serialized.extend_from_slice(&signature);
        Self {
            message_version: SENDER_KEY_VERSION,
            distribution_id,
            chain_id,
            iteration,
            ciphertext: ciphertext.into(),
            serialized: serialized.into_boxed_slice(),
        }
    }

    pub fn verify_signature(&self, signing_key: &PublicKey) -> bool {
        let (content, signature) = self
            .serialized
            .split_at(self.serialized.len() - SIGNATURE_LEN);
        signing_key.verify_signature(content, signature)
    }

    pub fn message_version(&self) -> u8 {
        self.message_version
    }

    pub fn distribution_id(&self) -> DistributionId {
        self.distribution_id
    }

    pub fn chain_id(&self) -> u32 {
        self.chain_id
    }

    pub fn iteration(&self) -> u32 {
        self.iteration
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    pub fn serialized(&self) -> &[u8] {
        &self.serialized
    }
}

impl TryFrom<&[u8]> for SenderKeyMessage {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 1 + SIGNATURE_LEN {
            return Err(Error::InvalidMessage("sender key message too short"));
        }
        let message_version = check_version(bytes[0])?;
        let structure =
            proto::SenderKeyMessageStructure::decode(&bytes[1..bytes.len() - SIGNATURE_LEN])
                .map_err(|_| Error::InvalidMessage("bad protobuf"))?;
        Ok(Self {
            message_version,
            distribution_id: distribution_id(structure.distribution_uuid)?,
            chain_id: required(structure.chain_id, "missing chain id")?,
            iteration: required(structure.iteration, "missing iteration")?,
            ciphertext: required(structure.ciphertext, "missing ciphertext")?.into(),
            serialized: bytes.into(),
        })
    }
}

#[derive(Clone)]
pub struct SenderKeyDistributionMessage {
    message_version: u8,
    distribution_id: DistributionId,
    chain_id: u32,
    iteration: u32,
    chain_key: Zeroizing<[u8; CHAIN_KEY_LEN]>,
    signing_key: PublicKey,
    serialized: Zeroizing<Box<[u8]>>,
}

impl std::fmt::Debug for SenderKeyDistributionMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SenderKeyDistributionMessage")
            .field("distribution_id", &self.distribution_id)
            .field("chain_id", &self.chain_id)
            .field("iteration", &self.iteration)
            .finish_non_exhaustive()
    }
}

impl SenderKeyDistributionMessage {
    pub(crate) fn new(
        distribution_id: DistributionId,
        chain_id: u32,
        iteration: u32,
        chain_key: &[u8; CHAIN_KEY_LEN],
        signing_key: PublicKey,
    ) -> Self {
        let chain_key = Zeroizing::new(*chain_key);
        let structure = proto::SenderKeyDistributionMessageStructure {
            distribution_uuid: Some(distribution_id.as_bytes().to_vec()),
            chain_id: Some(chain_id),
            iteration: Some(iteration),
            chain_key: Some(chain_key.to_vec()),
            signing_key: Some(signing_key.serialize().to_vec()),
        };
        let mut serialized = Vec::with_capacity(1 + structure.encoded_len());
        serialized.push(version_byte());
        structure
            .encode(&mut serialized)
            .expect("Vec grows as needed");
        Self {
            message_version: SENDER_KEY_VERSION,
            distribution_id,
            chain_id,
            iteration,
            chain_key,
            signing_key,
            serialized: Zeroizing::new(serialized.into_boxed_slice()),
        }
    }

    pub fn message_version(&self) -> u8 {
        self.message_version
    }

    pub fn distribution_id(&self) -> DistributionId {
        self.distribution_id
    }

    pub fn chain_id(&self) -> u32 {
        self.chain_id
    }

    pub fn iteration(&self) -> u32 {
        self.iteration
    }

    pub fn chain_key(&self) -> &[u8] {
        &self.chain_key[..]
    }

    pub fn signing_key(&self) -> &PublicKey {
        &self.signing_key
    }

    pub fn serialized(&self) -> &[u8] {
        &self.serialized
    }
}

impl TryFrom<&[u8]> for SenderKeyDistributionMessage {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 1 + CHAIN_KEY_LEN + CHAIN_KEY_LEN {
            return Err(Error::InvalidMessage("distribution message too short"));
        }
        let message_version = check_version(bytes[0])?;
        let mut structure = proto::SenderKeyDistributionMessageStructure::decode(&bytes[1..])
            .map_err(|_| Error::InvalidMessage("bad protobuf"))?;
        let distribution_id = distribution_id(structure.distribution_uuid.take())?;
        let chain_id = required(structure.chain_id, "missing chain id")?;
        let iteration = required(structure.iteration, "missing iteration")?;
        let stored_chain_key = structure
            .chain_key
            .as_deref()
            .ok_or(Error::InvalidMessage("missing chain key"))?;
        let signing_key = required(structure.signing_key.take(), "missing signing key")?;
        if stored_chain_key.len() != CHAIN_KEY_LEN {
            return Err(Error::InvalidMessage("bad chain key length"));
        }
        let mut chain_key = Zeroizing::new([0u8; CHAIN_KEY_LEN]);
        chain_key.copy_from_slice(stored_chain_key);
        if signing_key.len() != SERIALIZED_PUBLIC_KEY_LEN {
            return Err(Error::InvalidMessage("bad signing key length"));
        }
        Ok(Self {
            message_version,
            distribution_id,
            chain_id,
            iteration,
            chain_key,
            signing_key: PublicKey::deserialize(&signing_key)?,
            serialized: Zeroizing::new(bytes.into()),
        })
    }
}
