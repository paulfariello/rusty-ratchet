//! SPQR state as libsignal stores it in `SessionStructure.pq_ratchet_state`:
//! field numbers follow its `PqRatchetState` schema, so records stay byte compatible.

#[derive(Clone, PartialEq, prost::Message)]
pub struct PqRatchetState {
    #[prost(message, optional, tag = "1")]
    pub version_negotiation: Option<VersionNegotiation>,
    #[prost(message, optional, tag = "2")]
    pub chain: Option<Chain>,
    #[prost(message, optional, tag = "3")]
    pub v1: Option<V1State>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct VersionNegotiation {
    #[prost(bytes = "vec", tag = "1")]
    pub auth_key: Vec<u8>,
    #[prost(int32, tag = "2")]
    pub direction: i32,
    #[prost(int32, tag = "3")]
    pub min_version: i32,
    #[prost(message, optional, tag = "4")]
    pub chain_params: Option<ChainParams>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ChainParams {
    #[prost(uint32, tag = "1")]
    pub max_jump: u32,
    #[prost(uint32, tag = "2")]
    pub max_ooo_keys: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Chain {
    #[prost(int32, tag = "1")]
    pub direction: i32,
    #[prost(uint64, tag = "2")]
    pub current_epoch: u64,
    #[prost(message, repeated, tag = "3")]
    pub links: Vec<Epoch>,
    #[prost(bytes = "vec", tag = "4")]
    pub next_root: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub send_epoch: u64,
    #[prost(message, optional, tag = "6")]
    pub params: Option<ChainParams>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Epoch {
    #[prost(message, optional, tag = "1")]
    pub send: Option<EpochDirection>,
    #[prost(message, optional, tag = "2")]
    pub recv: Option<EpochDirection>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct EpochDirection {
    #[prost(uint32, tag = "1")]
    pub ctr: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub next: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub prev: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PolynomialEncoder {
    #[prost(uint32, tag = "1")]
    pub idx: u32,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub pts: Vec<Vec<u8>>,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub polys: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PolynomialDecoder {
    #[prost(uint32, tag = "1")]
    pub pts_needed: u32,
    #[prost(uint32, tag = "2")]
    pub polys: u32,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub pts: Vec<Vec<u8>>,
    #[prost(bool, tag = "4")]
    pub is_complete: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Authenticator {
    #[prost(bytes = "vec", tag = "1")]
    pub root_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub mac_key: Vec<u8>,
}

/// The cryptographic part of a braid state; which fields are set depends on the
/// state. libsignal uses one message per state with the same field numbers for
/// the same values, so one superset message encodes all of them identically.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Unchunked {
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    #[prost(message, optional, tag = "2")]
    pub auth: Option<Authenticator>,
    #[prost(bytes = "vec", tag = "3")]
    pub field3: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub field4: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub field5: Vec<u8>,
}

/// A braid state: `uc` plus the encoder and decoder in flight, under the field
/// numbers libsignal's per state messages give them.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Chunked {
    #[prost(message, optional, tag = "1")]
    pub uc: Option<Unchunked>,
    #[prost(message, optional, tag = "2")]
    pub encoder: Option<PolynomialEncoder>,
    #[prost(message, optional, tag = "3")]
    pub decoder: Option<PolynomialDecoder>,
}

/// The states that only receive keep their decoder in field 2.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Receiving {
    #[prost(message, optional, tag = "1")]
    pub uc: Option<Unchunked>,
    #[prost(message, optional, tag = "2")]
    pub decoder: Option<PolynomialDecoder>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct V1State {
    #[prost(oneof = "V1Inner", tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11")]
    pub inner: Option<V1Inner>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum V1Inner {
    #[prost(message, tag = "1")]
    KeysUnsampled(Chunked),
    #[prost(message, tag = "2")]
    KeysSampled(Chunked),
    #[prost(message, tag = "3")]
    HeaderSent(Chunked),
    #[prost(message, tag = "4")]
    Ct1Received(Chunked),
    #[prost(message, tag = "5")]
    EkSentCt1Received(Chunked),
    #[prost(message, tag = "6")]
    NoHeaderReceived(Receiving),
    #[prost(message, tag = "7")]
    HeaderReceived(Receiving),
    #[prost(message, tag = "8")]
    Ct1Sampled(Chunked),
    #[prost(message, tag = "9")]
    EkReceivedCt1Sampled(Chunked),
    #[prost(message, tag = "10")]
    Ct1Acknowledged(Receiving),
    #[prost(message, tag = "11")]
    Ct2Sampled(Chunked),
}
