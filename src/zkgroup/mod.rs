//! zkgroup: Signal's zero-knowledge group credentials, byte-compatible with libsignal.

mod error;
pub mod poksho;
pub mod sho;

pub use error::{Error, Result};

#[cfg(test)]
mod oracle;
#[cfg(test)]
mod test_util;
