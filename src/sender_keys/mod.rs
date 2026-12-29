//! Sender keys: each member of a group signs and encrypts with its own symmetric
//! chain, handed to the other members once through their pairwise sessions.

mod cipher;
mod message;
mod state;
mod store;

use std::fmt;

pub use cipher::{
    create_sender_key_distribution_message, group_decrypt, group_encrypt,
    process_sender_key_distribution_message,
};
pub use message::{SenderKeyDistributionMessage, SenderKeyMessage};
pub use state::SenderKeyRecord;
pub use store::SenderKeyStore;

/// The UUID naming one sender key chain, kept as raw bytes so the crate needs no UUID library.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct DistributionId([u8; 16]);

impl DistributionId {
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl From<[u8; 16]> for DistributionId {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl From<DistributionId> for [u8; 16] {
    fn from(id: DistributionId) -> Self {
        id.0
    }
}

impl fmt::Display for DistributionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rand::rng;

    use super::state::SenderChainKey;
    use super::{DistributionId, SenderKeyRecord};
    use crate::curve::KeyPair;

    #[test]
    fn a_sender_key_record_wipes_on_drop_and_serializes_in_one_allocation() {
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        wiped_on_drop::<SenderKeyRecord>();
        let mut record = SenderKeyRecord::default();
        for chain_id in 0..3 {
            let signing = KeyPair::generate(&mut rng());
            let chain_key = SenderChainKey {
                iteration: 0,
                seed: zeroize::Zeroizing::new([7; 32]),
            };
            record.add_state(
                3,
                chain_id,
                &chain_key,
                &signing.public_key,
                Some(&signing.private_key),
            );
        }

        let bytes = record.serialize();

        assert_eq!(bytes.capacity(), bytes.len());
        assert_eq!(
            SenderKeyRecord::deserialize(&bytes).unwrap().serialize(),
            bytes
        );
    }

    #[test]
    fn distribution_id_displays_as_a_hyphenated_uuid() {
        let id = DistributionId::from(
            *b"\x12\x34\x56\x78\x9a\xbc\xde\xf0\x01\x23\x45\x67\x89\xab\xcd\xef",
        );
        assert_eq!(id.to_string(), "12345678-9abc-def0-0123-456789abcdef");
    }
}
