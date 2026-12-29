//! Field numbers follow Signal's `sealed_sender.proto`, so certificates and
//! messages are byte compatible with every Signal client and server.

#[derive(Clone, PartialEq, prost::Message)]
pub struct ServerCertificate {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub certificate: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub signature: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ServerCertificateData {
    #[prost(uint32, optional, tag = "1")]
    pub id: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub key: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SenderCertificate {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub certificate: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub signature: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SenderCertificateData {
    #[prost(string, optional, tag = "1")]
    pub sender_e164: Option<String>,
    #[prost(oneof = "SenderUuid", tags = "6, 7")]
    pub sender_uuid: Option<SenderUuid>,
    #[prost(uint32, optional, tag = "2")]
    pub sender_device: Option<u32>,
    #[prost(fixed64, optional, tag = "3")]
    pub expires: Option<u64>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub identity_key: Option<Vec<u8>>,
    #[prost(oneof = "Signer", tags = "5, 8")]
    pub signer: Option<Signer>,
}

/// Every occurrence of `SenderCertificateData`'s oneof members: prost keeps only the last one,
/// so a certificate naming two senders or two signers would read differently elsewhere.
#[derive(Clone, PartialEq, prost::Message)]
pub struct SenderCertificateOneofs {
    #[prost(bytes = "vec", repeated, tag = "5")]
    pub signer_certificates: Vec<Vec<u8>>,
    #[prost(string, repeated, tag = "6")]
    pub uuid_strings: Vec<String>,
    #[prost(bytes = "vec", repeated, tag = "7")]
    pub uuid_bytes: Vec<Vec<u8>>,
    #[prost(uint32, repeated, packed = "false", tag = "8")]
    pub signer_ids: Vec<u32>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum SenderUuid {
    #[prost(string, tag = "6")]
    UuidString(String),
    #[prost(bytes = "vec", tag = "7")]
    UuidBytes(Vec<u8>),
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum Signer {
    #[prost(bytes = "vec", tag = "5")]
    Certificate(Vec<u8>),
    #[prost(uint32, tag = "8")]
    Id(u32),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct UnidentifiedSenderMessage {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub ephemeral_public: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub encrypted_static: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub encrypted_message: Option<Vec<u8>>,
}

/// `UnidentifiedSenderMessage.Message`. Enums stay raw integers so unknown
/// content hints survive decoding.
#[derive(Clone, PartialEq, prost::Message)]
pub struct UnidentifiedSenderMessageContent {
    #[prost(int32, optional, tag = "1")]
    pub r#type: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub sender_certificate: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub content: Option<Vec<u8>>,
    #[prost(int32, optional, tag = "4")]
    pub content_hint: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "5")]
    pub group_id: Option<Vec<u8>>,
}
