use super::error::{Error, Result};

/// Which Signal protocol version a caller accepts. It is checked on every
/// operation, so a session is never upgraded or downgraded behind its back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolPolicy {
    /// X3DH and Signal v3 messages only, as OMEMO 0.3 peers speak.
    V3Only,
    /// PQXDH with SPQR and Signal v4 messages only, as the Signal service requires.
    PqRequired,
}

impl ProtocolPolicy {
    pub(crate) fn version(self) -> u8 {
        match self {
            Self::V3Only => 3,
            Self::PqRequired => 4,
        }
    }

    pub(crate) fn check(self, version: u32) -> Result<()> {
        if version == u32::from(self.version()) {
            Ok(())
        } else {
            Err(Error::PolicyViolation {
                policy: self,
                version,
            })
        }
    }
}
