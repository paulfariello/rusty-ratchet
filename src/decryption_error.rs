//! Retry requests: a receiver that cannot decrypt a message tells its sender which one, in
//! a `DecryptionErrorMessage` carried unencrypted in a `PlaintextContent`.

use std::convert::TryFrom;

use prost::Message;

use super::address::DeviceId;
use super::curve::PublicKey;
use super::error::{Error, Result};
use super::message::{PreKeyMessage, RatchetMessage};
use super::proto;

/// The wire types of the messages a retry request can be about, numbered like Signal envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CiphertextMessageType {
    Whisper = 2,
    PreKey = 3,
    #[cfg(feature = "sender-keys")]
    SenderKey = 7,
    Plaintext = 8,
}

#[derive(Clone, Debug)]
pub struct DecryptionErrorMessage {
    ratchet_key: Option<PublicKey>,
    timestamp: u64,
    device_id: DeviceId,
    serialized: Box<[u8]>,
}

impl DecryptionErrorMessage {
    /// The ratchet key lets the sender tell whether its current session is the one that failed.
    /// Group messages carry none, so only the timestamp and device name them.
    pub fn for_original(
        original: &[u8],
        original_type: CiphertextMessageType,
        original_timestamp: u64,
        original_sender_device_id: DeviceId,
    ) -> Result<Self> {
        let ratchet_key = match original_type {
            CiphertextMessageType::Whisper => {
                Some(*RatchetMessage::try_from(original)?.sender_ratchet_key())
            }
            CiphertextMessageType::PreKey => Some(
                *PreKeyMessage::try_from(original)?
                    .message()
                    .sender_ratchet_key(),
            ),
            #[cfg(feature = "sender-keys")]
            CiphertextMessageType::SenderKey => None,
            CiphertextMessageType::Plaintext => {
                return Err(Error::InvalidArgument(
                    "plaintext content was never encrypted",
                ))
            }
        };
        let structure = proto::DecryptionErrorMessageStructure {
            ratchet_key: ratchet_key.map(|key| key.serialize().to_vec()),
            timestamp: Some(original_timestamp),
            device_id: Some(original_sender_device_id.into()),
        };
        Ok(Self {
            ratchet_key,
            timestamp: original_timestamp,
            device_id: original_sender_device_id,
            serialized: structure.encode_to_vec().into_boxed_slice(),
        })
    }

    pub fn ratchet_key(&self) -> Option<&PublicKey> {
        self.ratchet_key.as_ref()
    }

    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn serialized(&self) -> &[u8] {
        &self.serialized
    }
}

impl TryFrom<&[u8]> for DecryptionErrorMessage {
    type Error = Error;

    /// A missing device id reads as 0, as Signal clients read it.
    fn try_from(bytes: &[u8]) -> Result<Self> {
        let structure = proto::DecryptionErrorMessageStructure::decode(bytes)
            .map_err(|_| Error::InvalidMessage("bad decryption error message encoding"))?;
        Ok(Self {
            ratchet_key: structure
                .ratchet_key
                .as_deref()
                .map(PublicKey::deserialize)
                .transpose()?,
            timestamp: structure
                .timestamp
                .ok_or(Error::InvalidMessage("decryption error without timestamp"))?,
            device_id: structure.device_id.unwrap_or_default().into(),
            serialized: bytes.into(),
        })
    }
}

/// Content sent without encryption, which only retry requests may be.
#[derive(Clone, Debug)]
pub struct PlaintextContent {
    serialized: Box<[u8]>,
}

impl PlaintextContent {
    /// Keeps an arbitrary `Content` from passing for plaintext content.
    const MARKER: u8 = 0xC0;
    /// Signal's padding boundary; retry requests are short and fixed in shape, so nothing follows.
    const PADDING_BOUNDARY: u8 = 0x80;

    /// The padded `Content`.
    pub fn body(&self) -> &[u8] {
        &self.serialized[1..]
    }

    pub fn serialized(&self) -> &[u8] {
        &self.serialized
    }

    /// Accepts zero padding after the boundary byte, as Signal clients unpad any content.
    pub fn decryption_error_message(&self) -> Result<DecryptionErrorMessage> {
        let unpadded = self.body();
        let end = unpadded
            .iter()
            .rposition(|&byte| byte != 0)
            .filter(|&index| unpadded[index] == Self::PADDING_BOUNDARY)
            .ok_or(Error::InvalidMessage("bad plaintext content padding"))?;
        let content = proto::PlaintextContentStructure::decode(&unpadded[..end])
            .map_err(|_| Error::InvalidMessage("bad plaintext content encoding"))?;
        let message = content
            .decryption_error_message
            .ok_or(Error::InvalidMessage(
                "plaintext content without decryption error",
            ))?;
        DecryptionErrorMessage::try_from(message.as_slice())
    }
}

impl From<DecryptionErrorMessage> for PlaintextContent {
    fn from(message: DecryptionErrorMessage) -> Self {
        let content = proto::PlaintextContentStructure {
            decryption_error_message: Some(message.serialized.into_vec()),
        };
        let mut serialized = Vec::with_capacity(content.encoded_len() + 2);
        serialized.push(Self::MARKER);
        content
            .encode(&mut serialized)
            .expect("Vec grows as needed");
        serialized.push(Self::PADDING_BOUNDARY);
        Self {
            serialized: serialized.into_boxed_slice(),
        }
    }
}

impl TryFrom<&[u8]> for PlaintextContent {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        match bytes.first() {
            None => Err(Error::InvalidMessage("empty plaintext content")),
            Some(&Self::MARKER) => Ok(Self {
                serialized: bytes.into(),
            }),
            Some(_) => Err(Error::InvalidMessage("not plaintext content")),
        }
    }
}

#[cfg(test)]
mod tests {
    use rand::rng;

    use super::super::curve::KeyPair;
    use super::super::identity::IdentityKeyPair;
    use super::*;

    const TIMESTAMP: u64 = 1_700_000_000_123;

    fn ratchet_message(ratchet_key: PublicKey) -> RatchetMessage {
        let identity = *IdentityKeyPair::generate(&mut rng()).identity_key();
        RatchetMessage::new(
            3,
            &[7; 32],
            ratchet_key,
            4,
            2,
            &[1; 16],
            &identity,
            &identity,
            &[],
            None,
        )
    }

    fn retry_request() -> DecryptionErrorMessage {
        let ratchet_key = KeyPair::generate(&mut rng()).public_key;
        DecryptionErrorMessage::for_original(
            ratchet_message(ratchet_key).serialized(),
            CiphertextMessageType::Whisper,
            TIMESTAMP,
            3.into(),
        )
        .unwrap()
    }

    #[test]
    fn a_retry_request_names_the_failed_message_and_its_ratchet() {
        let ratchet_key = KeyPair::generate(&mut rng()).public_key;
        let original = ratchet_message(ratchet_key);

        let message = DecryptionErrorMessage::for_original(
            original.serialized(),
            CiphertextMessageType::Whisper,
            TIMESTAMP,
            3.into(),
        )
        .unwrap();

        assert_eq!(message.ratchet_key(), Some(&ratchet_key));
        assert_eq!(message.timestamp(), TIMESTAMP);
        assert_eq!(message.device_id(), 3.into());
        let parsed = DecryptionErrorMessage::try_from(message.serialized()).unwrap();
        assert_eq!(parsed.ratchet_key(), Some(&ratchet_key));
        assert_eq!(parsed.timestamp(), TIMESTAMP);
        assert_eq!(parsed.device_id(), 3.into());
    }

    #[test]
    fn plaintext_content_is_refused_as_an_original() {
        let err = DecryptionErrorMessage::for_original(
            &[0xC0],
            CiphertextMessageType::Plaintext,
            1,
            1.into(),
        )
        .unwrap_err();

        assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
    }

    #[test]
    fn an_unparsable_original_gives_no_retry_request() {
        for message_type in [
            CiphertextMessageType::Whisper,
            CiphertextMessageType::PreKey,
        ] {
            for original in [&[][..], &[0x33][..], &[0x23; 40][..], &[0x33; 40][..]] {
                assert!(
                    DecryptionErrorMessage::for_original(original, message_type, 1, 1.into())
                        .is_err(),
                    "{message_type:?} {original:?}"
                );
            }
        }
    }

    #[cfg(feature = "sender-keys")]
    #[test]
    fn a_group_message_has_no_ratchet_key_and_is_not_parsed() {
        let message = DecryptionErrorMessage::for_original(
            b"anything",
            CiphertextMessageType::SenderKey,
            TIMESTAMP,
            2.into(),
        )
        .unwrap();

        assert_eq!(message.ratchet_key(), None);
        let parsed = DecryptionErrorMessage::try_from(message.serialized()).unwrap();
        assert_eq!(parsed.ratchet_key(), None);
        assert_eq!(parsed.device_id(), 2.into());
    }

    #[test]
    fn plaintext_content_carries_the_retry_request_and_round_trips() {
        let message = retry_request();
        let content = PlaintextContent::from(message.clone());

        assert_eq!(content.serialized()[0], 0xC0);
        assert_eq!(content.serialized().last(), Some(&0x80));
        let parsed = PlaintextContent::try_from(content.serialized()).unwrap();
        assert_eq!(parsed.body(), &content.serialized()[1..]);
        assert_eq!(
            parsed.decryption_error_message().unwrap().serialized(),
            message.serialized()
        );
    }

    #[test]
    fn zero_padding_after_the_boundary_is_accepted() {
        let message = retry_request();
        let mut padded = PlaintextContent::from(message.clone())
            .serialized()
            .to_vec();
        padded.extend_from_slice(&[0; 13]);

        let parsed = PlaintextContent::try_from(padded.as_slice()).unwrap();

        assert_eq!(
            parsed.decryption_error_message().unwrap().serialized(),
            message.serialized()
        );
    }

    #[test]
    fn content_without_the_marker_byte_is_not_plaintext_content() {
        let content = PlaintextContent::from(retry_request());
        let mut other = content.serialized().to_vec();
        other[0] = 0x0a;

        assert!(PlaintextContent::try_from(&[][..]).is_err());
        assert!(PlaintextContent::try_from(other.as_slice()).is_err());
    }

    #[test]
    fn plaintext_content_without_a_retry_request_is_refused() {
        let mut data_message = vec![0xC0, 0x0a, 0x02, 0x08, 0x01, 0x80];
        assert!(PlaintextContent::try_from(data_message.as_slice())
            .unwrap()
            .decryption_error_message()
            .is_err());

        data_message.truncate(5);
        assert!(PlaintextContent::try_from(data_message.as_slice())
            .unwrap()
            .decryption_error_message()
            .is_err());

        for unpadded in [&[0xC0][..], &[0xC0, 0x80][..], &[0xC0, 0, 0][..]] {
            assert!(PlaintextContent::try_from(unpadded)
                .unwrap()
                .decryption_error_message()
                .is_err());
        }
    }

    #[test]
    fn a_retry_request_needs_a_timestamp_and_a_valid_ratchet_key() {
        let without_timestamp = proto::DecryptionErrorMessageStructure {
            device_id: Some(1),
            ..Default::default()
        };
        assert!(
            DecryptionErrorMessage::try_from(without_timestamp.encode_to_vec().as_slice()).is_err()
        );

        for ratchet_key in [vec![], vec![0x05; 32], vec![0x06; 33], vec![0x05; 34]] {
            let bad_key = proto::DecryptionErrorMessageStructure {
                ratchet_key: Some(ratchet_key.clone()),
                timestamp: Some(1),
                device_id: Some(1),
            };
            assert!(
                DecryptionErrorMessage::try_from(bad_key.encode_to_vec().as_slice()).is_err(),
                "{ratchet_key:?}"
            );
        }
    }

    #[test]
    fn a_missing_device_id_reads_as_zero() {
        let structure = proto::DecryptionErrorMessageStructure {
            timestamp: Some(TIMESTAMP),
            ..Default::default()
        };

        let parsed =
            DecryptionErrorMessage::try_from(structure.encode_to_vec().as_slice()).unwrap();

        assert_eq!(parsed.device_id(), 0.into());
        assert_eq!(parsed.ratchet_key(), None);
    }

    #[test]
    fn every_truncation_and_bit_flip_is_handled_without_panicking() {
        let content = PlaintextContent::from(retry_request());
        let bytes = content.serialized();
        for end in 0..bytes.len() {
            let truncated = &bytes[..end];
            if let Ok(content) = PlaintextContent::try_from(truncated) {
                assert!(content.decryption_error_message().is_err(), "prefix {end}");
            }
        }
        for index in 0..bytes.len() {
            for bit in 0..8 {
                let mut flipped = bytes.to_vec();
                flipped[index] ^= 1 << bit;
                if let Ok(content) = PlaintextContent::try_from(flipped.as_slice()) {
                    let _ = content.decryption_error_message();
                }
            }
        }
    }
}
