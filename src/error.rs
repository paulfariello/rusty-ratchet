use std::fmt;

use super::policy::ProtocolPolicy;
#[cfg(feature = "sender-keys")]
use super::sender_keys::DistributionId;

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    InvalidKey(&'static str),
    InvalidMessage(&'static str),
    InvalidState(&'static str),
    InvalidSignature,
    BadMac,
    DuplicateMessage {
        chain_index: u32,
        counter: u32,
    },
    TooFarAhead {
        chain_index: u32,
        counter: u32,
    },
    /// No session record, or one without a current state, for this address.
    SessionNotFound(String),
    /// The address has sessions, but none of their ratchets could authenticate the message.
    NoMatchingSession(String),
    #[cfg(feature = "sender-keys")]
    NoSenderKeyState {
        sender: String,
        distribution_id: DistributionId,
    },
    UntrustedIdentity(String),
    PolicyViolation {
        policy: ProtocolPolicy,
        version: u32,
    },
    Store(String),
    InvalidFingerprint(&'static str),
    FingerprintVersionMismatch {
        theirs: u32,
        ours: u32,
    },
    InvalidArgument(&'static str),
    InvalidCertificate(&'static str),
    InvalidSealedSender(&'static str),
    UnknownSealedSenderVersion(u8),
    SealedSenderSelfSend,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// The pairwise failures Signal clients answer with a retry request and a session reset.
    pub fn is_missing_session(&self) -> bool {
        matches!(self, Self::SessionNotFound(_) | Self::NoMatchingSession(_))
    }

    /// The distribution a group message could not be decrypted for, for lack of its sender key.
    #[cfg(feature = "sender-keys")]
    pub fn missing_sender_key(&self) -> Option<DistributionId> {
        match self {
            Self::NoSenderKeyState {
                distribution_id, ..
            } => Some(*distribution_id),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(why) => write!(f, "invalid key: {why}"),
            Self::InvalidMessage(why) => write!(f, "invalid message: {why}"),
            Self::InvalidState(why) => write!(f, "invalid session state: {why}"),
            Self::InvalidSignature => write!(f, "signature verification failed"),
            Self::BadMac => write!(f, "message authentication failed"),
            Self::DuplicateMessage {
                chain_index,
                counter,
            } => write!(
                f,
                "message with old counter {chain_index} > {counter} (duplicate or too old)"
            ),
            Self::TooFarAhead {
                chain_index,
                counter,
            } => write!(
                f,
                "message counter {counter} too far ahead of chain index {chain_index}"
            ),
            Self::SessionNotFound(address) => write!(f, "no session for {address}"),
            Self::NoMatchingSession(address) => {
                write!(f, "no session with {address} could decrypt the message")
            }
            #[cfg(feature = "sender-keys")]
            Self::NoSenderKeyState {
                sender,
                distribution_id,
            } => write!(f, "no sender key from {sender} for {distribution_id}"),
            Self::UntrustedIdentity(address) => write!(f, "untrusted identity for {address}"),
            Self::PolicyViolation { policy, version } => {
                write!(f, "protocol version {version} refused by policy {policy:?}")
            }
            Self::Store(why) => write!(f, "store failure: {why}"),
            Self::InvalidFingerprint(why) => write!(f, "invalid fingerprint: {why}"),
            Self::FingerprintVersionMismatch { theirs, ours } => {
                write!(
                    f,
                    "fingerprint version mismatch: theirs {theirs}, ours {ours}"
                )
            }
            Self::InvalidArgument(why) => write!(f, "invalid argument: {why}"),
            Self::InvalidCertificate(why) => write!(f, "invalid sender certificate: {why}"),
            Self::InvalidSealedSender(why) => write!(f, "invalid sealed sender message: {why}"),
            Self::UnknownSealedSenderVersion(version) => {
                write!(f, "unknown sealed sender version {version}")
            }
            Self::SealedSenderSelfSend => write!(f, "sealed sender message sent by this device"),
        }
    }
}

impl std::error::Error for Error {}

impl From<anyhow::Error> for Error {
    /// Keeps decode errors raised under the storage layer distinguishable from I/O failures.
    fn from(err: anyhow::Error) -> Self {
        err.downcast::<Self>()
            .unwrap_or_else(|err| Self::Store(format!("{err:#}")))
    }
}
