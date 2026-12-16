use super::super::address::ProtocolAddress;
use super::super::error::{Error, Result};
use super::state::SenderKeyRecord;
use super::DistributionId;

/// Separate from `CryptoStore` so callers without groups implement nothing new;
/// like it, it runs inside the caller's transaction and never commits.
pub trait SenderKeyStore {
    fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: DistributionId,
        record: &SenderKeyRecord,
    ) -> Result<()>;

    fn load_sender_key(
        &self,
        sender: &ProtocolAddress,
        distribution_id: DistributionId,
    ) -> Result<Option<SenderKeyRecord>>;

    /// A record that no longer decodes cannot be repaired; a fresh distribution
    /// replaces it instead of failing every later one.
    fn load_sender_key_or_default(
        &self,
        sender: &ProtocolAddress,
        distribution_id: DistributionId,
    ) -> Result<SenderKeyRecord> {
        match self.load_sender_key(sender, distribution_id) {
            Ok(record) => Ok(record.unwrap_or_default()),
            Err(Error::InvalidState(why)) => {
                log::warn!(
                    "Undecodable sender key record replaced sender={sender} distribution_id={distribution_id} error={why}"
                );
                Ok(SenderKeyRecord::default())
            }
            Err(err) => Err(err),
        }
    }
}
