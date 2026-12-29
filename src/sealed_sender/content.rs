use std::fmt;

use prost::Message;

use super::certificate::SenderCertificate;
use super::proto;
use super::Redacted;
use crate::error::{Error, Result};

/// What the sealed payload holds; values follow Signal's envelope types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType {
    PreKeyMessage = 1,
    Message = 2,
    SenderKeyMessage = 7,
    PlaintextContent = 8,
}

impl ContentType {
    fn from_wire(value: i32) -> Option<Self> {
        Some(match value {
            1 => Self::PreKeyMessage,
            2 => Self::Message,
            7 => Self::SenderKeyMessage,
            8 => Self::PlaintextContent,
            _ => return None,
        })
    }
}

/// How the recipient should react when decryption fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentHint {
    /// The sender will not resend: show an error right away.
    Default,
    /// The sender will resend: delay any error.
    Resendable,
    /// Sent implicitly (receipts, typing): show no error at all.
    Implicit,
    Unknown(u32),
}

impl From<u32> for ContentHint {
    fn from(value: u32) -> Self {
        match value {
            0 => Self::Default,
            1 => Self::Resendable,
            2 => Self::Implicit,
            other => Self::Unknown(other),
        }
    }
}

impl From<ContentHint> for u32 {
    fn from(hint: ContentHint) -> Self {
        match hint {
            ContentHint::Default => 0,
            ContentHint::Resendable => 1,
            ContentHint::Implicit => 2,
            ContentHint::Unknown(value) => value,
        }
    }
}

/// The plaintext inside a sealed sender envelope: who sent it and the sealed payload.
/// `Debug` prints neither the sender's account, the group id nor the payload.
#[derive(Clone)]
pub struct UnidentifiedSenderMessageContent {
    content_type: ContentType,
    sender: SenderCertificate,
    contents: Vec<u8>,
    content_hint: ContentHint,
    group_id: Option<Vec<u8>>,
    serialized: Vec<u8>,
}

impl fmt::Debug for UnidentifiedSenderMessageContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnidentifiedSenderMessageContent")
            .field("content_type", &self.content_type)
            .field("sender", &self.sender)
            .field("contents", &Redacted(&self.contents))
            .field("content_hint", &self.content_hint)
            .field("group_id", &self.group_id.as_deref().map(Redacted))
            .finish_non_exhaustive()
    }
}

impl UnidentifiedSenderMessageContent {
    /// An empty group id is the same as none.
    pub fn new(
        content_type: ContentType,
        sender: SenderCertificate,
        contents: Vec<u8>,
        content_hint: ContentHint,
        group_id: Option<Vec<u8>>,
    ) -> Self {
        let group_id = group_id.filter(|id| !id.is_empty());
        let serialized = proto::UnidentifiedSenderMessageContent {
            r#type: Some(content_type as i32),
            sender_certificate: Some(sender.serialized().to_vec()),
            content: Some(contents.clone()),
            content_hint: match content_hint {
                ContentHint::Default => None,
                hint => Some(u32::from(hint) as i32),
            },
            group_id: group_id.clone(),
        }
        .encode_to_vec();
        Self {
            content_type,
            sender,
            contents,
            content_hint,
            group_id,
            serialized,
        }
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let malformed = Error::InvalidSealedSender;
        let message = proto::UnidentifiedSenderMessageContent::decode(bytes)
            .map_err(|_| malformed("bad content encoding"))?;
        let content_type = message
            .r#type
            .and_then(ContentType::from_wire)
            .ok_or(malformed("missing or unknown content type"))?;
        let sender = SenderCertificate::deserialize(
            message
                .sender_certificate
                .as_deref()
                .ok_or(malformed("missing sender certificate"))?,
        )?;
        let contents = message.content.ok_or(malformed("missing content"))?;
        Ok(Self {
            content_type,
            sender,
            contents,
            content_hint: message
                .content_hint
                .map_or(ContentHint::Default, |raw| ContentHint::from(raw as u32)),
            group_id: message.group_id,
            serialized: bytes.to_vec(),
        })
    }

    pub fn content_type(&self) -> ContentType {
        self.content_type
    }

    pub fn sender(&self) -> &SenderCertificate {
        &self.sender
    }

    pub fn contents(&self) -> &[u8] {
        &self.contents
    }

    pub fn content_hint(&self) -> ContentHint {
        self.content_hint
    }

    pub fn group_id(&self) -> Option<&[u8]> {
        self.group_id.as_deref()
    }

    pub fn serialized(&self) -> &[u8] {
        &self.serialized
    }
}

#[cfg(test)]
mod tests {
    use rand::rng;

    use super::super::certificate::tests::Authority;
    use super::*;
    use crate::curve::KeyPair;

    fn certificate() -> SenderCertificate {
        Authority::new(1).issue(KeyPair::generate(&mut rng()).public_key, 1)
    }

    #[test]
    fn content_round_trips_with_hint_and_group() {
        let content = UnidentifiedSenderMessageContent::new(
            ContentType::SenderKeyMessage,
            certificate(),
            b"payload".to_vec(),
            ContentHint::Resendable,
            Some(vec![9; 32]),
        );
        let parsed = UnidentifiedSenderMessageContent::deserialize(content.serialized()).unwrap();
        assert_eq!(parsed.content_type(), ContentType::SenderKeyMessage);
        assert_eq!(parsed.contents(), b"payload");
        assert_eq!(parsed.content_hint(), ContentHint::Resendable);
        assert_eq!(parsed.group_id(), Some(&[9u8; 32][..]));
        assert_eq!(parsed.sender().serialized(), content.sender().serialized());
    }

    #[test]
    fn default_hint_and_empty_group_are_left_off_the_wire() {
        let content = UnidentifiedSenderMessageContent::new(
            ContentType::Message,
            certificate(),
            vec![1],
            ContentHint::Default,
            Some(vec![]),
        );
        let raw = proto::UnidentifiedSenderMessageContent::decode(content.serialized()).unwrap();
        assert_eq!(raw.content_hint, None);
        assert_eq!(raw.group_id, None);
        assert_eq!(content.group_id(), None);
    }

    #[test]
    fn unknown_hints_survive_and_unknown_types_are_rejected() {
        let content = UnidentifiedSenderMessageContent::new(
            ContentType::Message,
            certificate(),
            vec![1],
            ContentHint::Unknown(42),
            None,
        );
        let parsed = UnidentifiedSenderMessageContent::deserialize(content.serialized()).unwrap();
        assert_eq!(parsed.content_hint(), ContentHint::Unknown(42));

        let mut raw =
            proto::UnidentifiedSenderMessageContent::decode(content.serialized()).unwrap();
        for bad_type in [None, Some(0), Some(3), Some(9)] {
            raw.r#type = bad_type;
            assert!(UnidentifiedSenderMessageContent::deserialize(&raw.encode_to_vec()).is_err());
        }
    }

    #[test]
    fn missing_fields_are_rejected() {
        let content = UnidentifiedSenderMessageContent::new(
            ContentType::Message,
            certificate(),
            vec![1],
            ContentHint::Default,
            None,
        );
        let raw = proto::UnidentifiedSenderMessageContent::decode(content.serialized()).unwrap();
        let mut no_sender = raw.clone();
        no_sender.sender_certificate = None;
        let mut no_content = raw;
        no_content.content = None;
        for bad in [no_sender, no_content] {
            assert!(UnidentifiedSenderMessageContent::deserialize(&bad.encode_to_vec()).is_err());
        }
    }
}
