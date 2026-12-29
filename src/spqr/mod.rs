//! SPQR, the Sparse Post-Quantum Ratchet that Signal v4 sessions run next to the
//! Double Ratchet ("triple ratchet"). Every message carries a small SPQR message
//! and the message key is derived from both ratchets.
//!
//! Written from Signal's published ML-KEM Braid and triple ratchet specifications;
//! the wire messages and the stored state are byte compatible with libsignal's
//! `spqr` crate, which the interop tests use as an oracle.

mod auth;
mod braid;
mod chain;
mod erasure;
mod gf16;
mod kem768;
mod proto;

use prost::Message;
use rand::{CryptoRng, Rng};
use zeroize::Zeroizing;

use braid::{decode_varint, encode_varint, Braid, Payload};
use chain::Chain;
pub(crate) use chain::{ChainParams, Reach};

pub(crate) type Epoch = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    StateDecode,
    MessageDecode,
    BadMac,
    EpochOutOfRange,
    VersionMismatch,
    MinimumVersion,
    KeyJump,
    KeyTrimmed,
    KeyAlreadyUsed,
    ErroneousData,
    Encoding,
    ChainNotAvailable,
}

impl From<Error> for crate::error::Error {
    fn from(err: Error) -> Self {
        if err.is_local() {
            Self::InvalidState(err.describe())
        } else {
            Self::InvalidMessage(err.describe())
        }
    }
}

impl Error {
    pub fn describe(self) -> &'static str {
        match self {
            Self::StateDecode => "corrupt SPQR state",
            Self::MessageDecode => "malformed SPQR message",
            Self::BadMac => "SPQR authentication failed",
            Self::EpochOutOfRange => "SPQR epoch out of range",
            Self::VersionMismatch => "SPQR version mismatch",
            Self::MinimumVersion => "peer does not speak SPQR",
            Self::KeyJump => "SPQR message too far ahead",
            Self::KeyTrimmed => "SPQR key too old",
            Self::KeyAlreadyUsed => "SPQR key already used",
            Self::ErroneousData => "SPQR peer sent inconsistent keys",
            Self::Encoding => "SPQR encoding error",
            Self::ChainNotAvailable => "SPQR chain unavailable",
        }
    }

    /// A broken local record, as opposed to a bad message.
    pub fn is_local(self) -> bool {
        matches!(self, Self::StateDecode | Self::ChainNotAvailable)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Version {
    /// No post-quantum ratchet.
    V0 = 0,
    V1 = 1,
}

/// A to B is the session initiator's direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    A2B = 0,
    B2A = 1,
}

impl Direction {
    fn other(self) -> Self {
        match self {
            Self::A2B => Self::B2A,
            Self::B2A => Self::A2B,
        }
    }

    fn from_proto(value: i32) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::A2B),
            1 => Ok(Self::B2A),
            _ => Err(Error::StateDecode),
        }
    }
}

pub(crate) struct Params<'a> {
    pub direction: Direction,
    pub version: Version,
    /// The lowest version a peer may negotiate down to.
    pub min_version: Version,
    pub auth_key: &'a [u8],
    pub chain_params: ChainParams,
}

/// The output of a send: the new state, the SPQR message to embed and the key
/// to mix into the message key (none before negotiation settled on a version).
pub(crate) struct Sent {
    pub state: Zeroizing<Vec<u8>>,
    pub message: Vec<u8>,
    pub key: Option<Zeroizing<Vec<u8>>>,
}

pub(crate) struct Received {
    pub state: Zeroizing<Vec<u8>>,
    pub key: Option<Zeroizing<Vec<u8>>>,
}

fn decode_state(state: &[u8]) -> Result<proto::PqRatchetState, Error> {
    proto::PqRatchetState::decode(state).map_err(|_| Error::StateDecode)
}

fn initial_braid(
    version: Version,
    direction: Direction,
    auth_key: &[u8],
) -> Option<proto::V1State> {
    match version {
        Version::V0 => None,
        Version::V1 => Some(Braid::initial(auth_key, direction == Direction::A2B).to_proto()),
    }
}

/// An empty state is version 0 and stays so; anything else may still be
/// negotiated down to `min_version` by the first message received.
pub(crate) fn initial_state(params: Params) -> Zeroizing<Vec<u8>> {
    if params.version == Version::V0 {
        return Zeroizing::new(Vec::new());
    }
    proto::PqRatchetState {
        version_negotiation: Some(proto::VersionNegotiation {
            auth_key: params.auth_key.to_vec(),
            direction: params.direction as i32,
            min_version: params.min_version as i32,
            chain_params: Some(params.chain_params.to_proto()),
        }),
        chain: None,
        v1: initial_braid(params.version, params.direction, params.auth_key),
    }
    .encode_to_vec()
    .into()
}

/// The state a new PQXDH session starts with. SPQR is required, as libsignal
/// requires it: a peer without it cannot negotiate it away.
pub(crate) fn session_initial_state(auth_key: &[u8], direction: Direction) -> Zeroizing<Vec<u8>> {
    initial_state(Params {
        direction,
        version: Version::V1,
        min_version: Version::V1,
        auth_key,
        chain_params: ChainParams::DEFAULT,
    })
}

/// Until the first message arrives, the chain is still implied by the negotiation.
fn chain_from(
    chain: Option<&proto::Chain>,
    negotiation: Option<&proto::VersionNegotiation>,
) -> Result<Chain, Error> {
    match (chain, negotiation) {
        (Some(chain), _) => Chain::from_proto(chain),
        (None, Some(negotiation)) => Ok(Chain::new(
            &negotiation.auth_key,
            Direction::from_proto(negotiation.direction)?,
            ChainParams::from_proto(
                negotiation
                    .chain_params
                    .as_ref()
                    .ok_or(Error::ChainNotAvailable)?,
            )?,
        )),
        (None, None) => Err(Error::ChainNotAvailable),
    }
}

fn non_empty(key: Zeroizing<Vec<u8>>) -> Option<Zeroizing<Vec<u8>>> {
    (!key.is_empty()).then_some(key)
}

pub(crate) fn send<R: CryptoRng + Rng>(state: &[u8], csprng: &mut R) -> Result<Sent, Error> {
    let stored = decode_state(state)?;
    let Some(v1) = &stored.v1 else {
        return Ok(Sent {
            state: Zeroizing::new(Vec::new()),
            message: Vec::new(),
            key: None,
        });
    };
    let braid = Braid::from_proto(v1)?;
    let epoch = braid.epoch();
    let (braid, payload, epoch_secret) = braid.send(csprng)?;
    let chain = match (&stored.chain, &stored.version_negotiation) {
        (Some(chain), _) => Some(Chain::from_proto(chain)?),
        (None, Some(negotiation)) if negotiation.min_version > Version::V0 as i32 => {
            Some(chain_from(None, Some(negotiation))?)
        }
        (None, Some(_)) => None,
        (None, None) => return Err(Error::ChainNotAvailable),
    };
    let (counter, key, chain) = match chain {
        None if epoch_secret.is_some() => return Err(Error::ChainNotAvailable),
        None => (0, Zeroizing::new(Vec::new()), None),
        Some(mut chain) => {
            if let Some(secret) = epoch_secret {
                chain.add_epoch(secret.epoch, &secret.secret)?;
            }
            let key_epoch = epoch.checked_sub(1).ok_or(Error::StateDecode)?;
            let (counter, key) = chain.send_key(key_epoch)?;
            (counter, key, Some(chain.to_proto()))
        }
    };
    let mut message = vec![Version::V1 as u8];
    encode_varint(epoch, &mut message);
    encode_varint(counter.into(), &mut message);
    payload.encode(&mut message);
    Ok(Sent {
        state: proto::PqRatchetState {
            version_negotiation: stored.version_negotiation,
            chain,
            v1: Some(braid.to_proto()),
        }
        .encode_to_vec()
        .into(),
        message,
        key: non_empty(key),
    })
}

struct Preamble<'a> {
    version: u8,
    epoch: Epoch,
    counter: u32,
    rest: &'a [u8],
}

/// `version || varint epoch || varint counter || payload`; an empty message is version 0.
fn preamble(message: &[u8]) -> Result<Preamble<'_>, Error> {
    let Some(&version) = message.first() else {
        return Ok(Preamble {
            version: 0,
            epoch: 0,
            counter: 0,
            rest: &[],
        });
    };
    let mut at = 1;
    let epoch = decode_varint(message, &mut at)?;
    if epoch == 0 {
        return Err(Error::MessageDecode);
    }
    let counter =
        u32::try_from(decode_varint(message, &mut at)?).map_err(|_| Error::MessageDecode)?;
    Ok(Preamble {
        version,
        epoch,
        counter,
        rest: &message[at..],
    })
}

/// The first message received settles the version: a lower one (not below the
/// minimum) downgrades the session, an unknown higher one leaves it negotiable.
pub(crate) fn recv(state: &[u8], message: &[u8], reach: Reach) -> Result<Received, Error> {
    let message = preamble(message)?;
    let stored = decode_state(state)?;
    let ours = if stored.v1.is_some() { 1 } else { 0 };
    let (min_version, negotiating) = match &stored.version_negotiation {
        Some(negotiation) => (negotiation.min_version, true),
        None => (ours, ours == 0),
    };
    if i32::from(message.version) < min_version {
        return Err(Error::MinimumVersion);
    }
    if i32::from(message.version) != ours && !negotiating {
        return Err(Error::VersionMismatch);
    }
    if ours == 0 {
        return Ok(Received {
            state: Zeroizing::new(Vec::new()),
            key: None,
        });
    }

    let stored = match i32::from(message.version).cmp(&ours) {
        std::cmp::Ordering::Greater => {
            // No epoch can have completed with a peer of another version, so its key comes from epoch 0.
            let mut chain = chain_from(stored.chain.as_ref(), stored.version_negotiation.as_ref())?;
            let key = non_empty(chain.recv_key(0, message.counter, reach)?);
            let negotiation = stored.version_negotiation.map(|mut negotiation| {
                negotiation.min_version = ours;
                negotiation
            });
            return Ok(Received {
                state: proto::PqRatchetState {
                    version_negotiation: negotiation,
                    chain: Some(chain.to_proto()),
                    v1: stored.v1,
                }
                .encode_to_vec()
                .into(),
                key,
            });
        }
        std::cmp::Ordering::Equal => stored,
        std::cmp::Ordering::Less => {
            let negotiation = stored
                .version_negotiation
                .as_ref()
                .ok_or(Error::StateDecode)?;
            let chain = chain_from(stored.chain.as_ref(), Some(negotiation))?;
            proto::PqRatchetState {
                version_negotiation: None,
                chain: Some(chain.to_proto()),
                v1: initial_braid(
                    Version::V0,
                    Direction::from_proto(negotiation.direction)?,
                    &negotiation.auth_key,
                ),
            }
        }
    };

    let Some(v1) = &stored.v1 else {
        return Ok(Received {
            state: Zeroizing::new(Vec::new()),
            key: None,
        });
    };
    let payload = Payload::decode(message.rest)?;
    let (braid, epoch_secret) = Braid::from_proto(v1)?.recv(message.epoch, &payload)?;
    let mut chain = chain_from(stored.chain.as_ref(), stored.version_negotiation.as_ref())?;
    if let Some(secret) = epoch_secret {
        chain.add_epoch(secret.epoch, &secret.secret)?;
    }
    let key = chain.recv_key(message.epoch - 1, message.counter, reach)?;
    Ok(Received {
        state: proto::PqRatchetState {
            version_negotiation: None,
            chain: Some(chain.to_proto()),
            v1: Some(braid.to_proto()),
        }
        .encode_to_vec()
        .into(),
        key: non_empty(key),
    })
}

/// The latest epoch the symmetric chain reached, for tests that check the braid moves.
#[cfg(test)]
pub(crate) fn current_epoch(state: &[u8]) -> Option<Epoch> {
    decode_state(state)
        .ok()?
        .chain
        .map(|chain| chain.current_epoch)
}

#[cfg(test)]
mod tests;
