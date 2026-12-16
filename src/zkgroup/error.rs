use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A proof, signature or ciphertext did not verify.
    Verification,
    /// Bytes are not a valid encoding of the named type.
    Deserialization(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verification => write!(f, "zkgroup verification failed"),
            Self::Deserialization(what) => write!(f, "invalid serialized {what}"),
        }
    }
}

impl std::error::Error for Error {}
