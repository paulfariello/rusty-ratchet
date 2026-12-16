//! The ML-KEM Braid (SPQR v1): the two parties take turns. The one sending keys
//! streams a fresh ML-KEM-768 header and encapsulation key; the other streams the
//! two ciphertext parts back. Each completed exchange yields one epoch secret,
//! then the roles swap. Every value travels as erasure coded chunks, one per message.

use rand::{CryptoRng, Rng};
use zeroize::Zeroizing;

use super::auth::{epoch_secret, Authenticator, MAC_LEN};
use super::erasure::{Chunk, Decoder, Encoder, CHUNK_SIZE};
use super::kem768::{self, CT1_LEN, CT2_LEN, DK_LEN, EK_LEN, HEADER_LEN};
use super::{proto, Epoch, Error};

const HEADER_AND_MAC: usize = HEADER_LEN + MAC_LEN;
const CT2_AND_MAC: usize = CT2_LEN + MAC_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Payload {
    None,
    Header(Chunk),
    Ek(Chunk),
    EkCt1Ack(Chunk),
    Ct1Ack,
    Ct1(Chunk),
    Ct2(Chunk),
}

impl Payload {
    fn tag(&self) -> u8 {
        match self {
            Self::None => 0,
            Self::Header(_) => 1,
            Self::Ek(_) => 2,
            Self::EkCt1Ack(_) => 3,
            Self::Ct1Ack => 4,
            Self::Ct1(_) => 5,
            Self::Ct2(_) => 6,
        }
    }

    fn chunk(&self) -> Option<&Chunk> {
        match self {
            Self::Header(c) | Self::Ek(c) | Self::EkCt1Ack(c) | Self::Ct1(c) | Self::Ct2(c) => {
                Some(c)
            }
            Self::None | Self::Ct1Ack => None,
        }
    }

    pub fn encode(&self, into: &mut Vec<u8>) {
        into.push(self.tag());
        if let Some(chunk) = self.chunk() {
            encode_varint(chunk.index.into(), into);
            into.extend_from_slice(&chunk.data);
        }
    }

    /// Trailing bytes are ignored so later versions can extend the message.
    pub fn decode(from: &[u8]) -> Result<Self, Error> {
        let (&tag, rest) = from.split_first().ok_or(Error::MessageDecode)?;
        let chunk = || -> Result<Chunk, Error> {
            let mut at = 0;
            let index = decode_varint(rest, &mut at)?;
            let index = u16::try_from(index).map_err(|_| Error::MessageDecode)?;
            let data = rest
                .get(at..at + CHUNK_SIZE)
                .ok_or(Error::MessageDecode)?
                .try_into()
                .expect("slice of chunk size");
            Ok(Chunk { index, data })
        };
        Ok(match tag {
            0 => Self::None,
            1 => Self::Header(chunk()?),
            2 => Self::Ek(chunk()?),
            3 => Self::EkCt1Ack(chunk()?),
            4 => Self::Ct1Ack,
            5 => Self::Ct1(chunk()?),
            6 => Self::Ct2(chunk()?),
            _ => return Err(Error::MessageDecode),
        })
    }
}

pub(super) fn encode_varint(mut value: u64, into: &mut Vec<u8>) {
    while value >= 0x80 {
        into.push(0x80 | (value as u8 & 0x7f));
        value >>= 7;
    }
    into.push(value as u8);
}

/// Strict: at most 10 bytes and no bits past 64.
pub(super) fn decode_varint(from: &[u8], at: &mut usize) -> Result<u64, Error> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *from.get(*at + i).ok_or(Error::MessageDecode)?;
        if i == 9 && byte > 1 {
            return Err(Error::MessageDecode);
        }
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            *at += i + 1;
            return Ok(value);
        }
    }
    Err(Error::MessageDecode)
}

/// What every state carries: the epoch being negotiated and the authenticator.
#[derive(Clone, Debug)]
pub(super) struct Base {
    epoch: Epoch,
    auth: Authenticator,
}

/// States are named as in libsignal; the first five belong to the party sending
/// keys this epoch, the others to the party sending ciphertexts.
#[derive(Clone)]
pub(super) enum Braid {
    KeysUnsampled {
        base: Base,
    },
    KeysSampled {
        base: Base,
        ek: Vec<u8>,
        dk: Zeroizing<Vec<u8>>,
        sending_header: Encoder,
    },
    HeaderSent {
        base: Base,
        dk: Zeroizing<Vec<u8>>,
        sending_ek: Encoder,
        receiving_ct1: Decoder,
    },
    Ct1Received {
        base: Base,
        dk: Zeroizing<Vec<u8>>,
        ct1: Vec<u8>,
        sending_ek: Encoder,
    },
    EkSentCt1Received {
        base: Base,
        dk: Zeroizing<Vec<u8>>,
        ct1: Vec<u8>,
        receiving_ct2: Decoder,
    },
    NoHeaderReceived {
        base: Base,
        receiving_header: Decoder,
    },
    HeaderReceived {
        base: Base,
        header: Vec<u8>,
        receiving_ek: Decoder,
    },
    Ct1Sampled {
        base: Base,
        header: Vec<u8>,
        encaps_state: Zeroizing<Vec<u8>>,
        ct1: Vec<u8>,
        sending_ct1: Encoder,
        receiving_ek: Decoder,
    },
    EkReceivedCt1Sampled {
        base: Base,
        encaps_state: Zeroizing<Vec<u8>>,
        ek: Vec<u8>,
        ct1: Vec<u8>,
        sending_ct1: Encoder,
    },
    Ct1Acknowledged {
        base: Base,
        header: Vec<u8>,
        encaps_state: Zeroizing<Vec<u8>>,
        ct1: Vec<u8>,
        receiving_ek: Decoder,
    },
    Ct2Sampled {
        base: Base,
        sending_ct2: Encoder,
    },
}

pub(super) struct EpochSecret {
    pub epoch: Epoch,
    pub secret: Zeroizing<Vec<u8>>,
}

fn decoder(len: usize) -> Decoder {
    Decoder::new(len).expect("braid value lengths are even and in range")
}

fn encoder(value: &[u8]) -> Encoder {
    Encoder::new(value).expect("braid value lengths are even and in range")
}

/// The second ciphertext part goes out with the MAC over both parts.
fn ct2_encoder(base: &Base, ek: &[u8], encaps_state: &[u8], ct1: &[u8]) -> Result<Encoder, Error> {
    let ct2 = kem768::encapsulate2(ek, encaps_state)?;
    let mac = base.auth.mac_ciphertext(base.epoch, &[ct1, &ct2].concat());
    Ok(encoder(&[ct2, mac].concat()))
}

impl std::fmt::Debug for Braid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = match self {
            Self::KeysUnsampled { .. } => "KeysUnsampled",
            Self::KeysSampled { .. } => "KeysSampled",
            Self::HeaderSent { .. } => "HeaderSent",
            Self::Ct1Received { .. } => "Ct1Received",
            Self::EkSentCt1Received { .. } => "EkSentCt1Received",
            Self::NoHeaderReceived { .. } => "NoHeaderReceived",
            Self::HeaderReceived { .. } => "HeaderReceived",
            Self::Ct1Sampled { .. } => "Ct1Sampled",
            Self::EkReceivedCt1Sampled { .. } => "EkReceivedCt1Sampled",
            Self::Ct1Acknowledged { .. } => "Ct1Acknowledged",
            Self::Ct2Sampled { .. } => "Ct2Sampled",
        };
        f.debug_struct("Braid")
            .field("state", &state)
            .field("epoch", &self.epoch())
            .finish_non_exhaustive()
    }
}

impl Braid {
    /// The party that started the session (A) sends keys first.
    pub fn initial(auth_key: &[u8], sends_keys_first: bool) -> Self {
        let base = Base {
            epoch: 1,
            auth: Authenticator::new(auth_key, 1),
        };
        if sends_keys_first {
            Self::KeysUnsampled { base }
        } else {
            Self::NoHeaderReceived {
                base,
                receiving_header: decoder(HEADER_AND_MAC),
            }
        }
    }

    fn base(&self) -> &Base {
        match self {
            Self::KeysUnsampled { base }
            | Self::KeysSampled { base, .. }
            | Self::HeaderSent { base, .. }
            | Self::Ct1Received { base, .. }
            | Self::EkSentCt1Received { base, .. }
            | Self::NoHeaderReceived { base, .. }
            | Self::HeaderReceived { base, .. }
            | Self::Ct1Sampled { base, .. }
            | Self::EkReceivedCt1Sampled { base, .. }
            | Self::Ct1Acknowledged { base, .. }
            | Self::Ct2Sampled { base, .. } => base,
        }
    }

    pub fn epoch(&self) -> Epoch {
        self.base().epoch
    }

    /// Returns the payload for the next message and, when this message starts
    /// a new epoch, its secret.
    pub fn send<R: CryptoRng + Rng>(
        self,
        csprng: &mut R,
    ) -> Result<(Self, Payload, Option<EpochSecret>), Error> {
        Ok(match self {
            Self::KeysUnsampled { base } => {
                let keys = kem768::generate(csprng);
                let mac = base.auth.mac_header(base.epoch, &keys.header);
                let mut sending_header = encoder(&[keys.header, mac].concat());
                let chunk = sending_header.next_chunk();
                let next = Self::KeysSampled {
                    base,
                    ek: keys.ek,
                    dk: keys.dk,
                    sending_header,
                };
                (next, Payload::Header(chunk), None)
            }
            Self::KeysSampled {
                base,
                ek,
                dk,
                mut sending_header,
            } => {
                let chunk = sending_header.next_chunk();
                let next = Self::KeysSampled {
                    base,
                    ek,
                    dk,
                    sending_header,
                };
                (next, Payload::Header(chunk), None)
            }
            Self::HeaderSent {
                base,
                dk,
                mut sending_ek,
                receiving_ct1,
            } => {
                let chunk = sending_ek.next_chunk();
                let next = Self::HeaderSent {
                    base,
                    dk,
                    sending_ek,
                    receiving_ct1,
                };
                (next, Payload::Ek(chunk), None)
            }
            Self::Ct1Received {
                base,
                dk,
                ct1,
                mut sending_ek,
            } => {
                let chunk = sending_ek.next_chunk();
                let next = Self::Ct1Received {
                    base,
                    dk,
                    ct1,
                    sending_ek,
                };
                (next, Payload::EkCt1Ack(chunk), None)
            }
            state @ Self::EkSentCt1Received { .. } => (state, Payload::Ct1Ack, None),
            state @ (Self::NoHeaderReceived { .. } | Self::Ct1Acknowledged { .. }) => {
                (state, Payload::None, None)
            }
            Self::HeaderReceived {
                mut base,
                header,
                receiving_ek,
            } => {
                let kem768::Encapsulated {
                    ct1,
                    state: encaps_state,
                    secret: kem_secret,
                } = kem768::encapsulate1(&header, csprng)?;
                let secret = epoch_secret(&kem_secret, base.epoch);
                base.auth.update(base.epoch, &secret);
                let mut sending_ct1 = encoder(&ct1);
                let chunk = sending_ct1.next_chunk();
                let epoch = base.epoch;
                let next = Self::Ct1Sampled {
                    base,
                    header,
                    encaps_state,
                    ct1,
                    sending_ct1,
                    receiving_ek,
                };
                let secret = EpochSecret { epoch, secret };
                (next, Payload::Ct1(chunk), Some(secret))
            }
            Self::Ct1Sampled {
                base,
                header,
                encaps_state,
                ct1,
                mut sending_ct1,
                receiving_ek,
            } => {
                let chunk = sending_ct1.next_chunk();
                let next = Self::Ct1Sampled {
                    base,
                    header,
                    encaps_state,
                    ct1,
                    sending_ct1,
                    receiving_ek,
                };
                (next, Payload::Ct1(chunk), None)
            }
            Self::EkReceivedCt1Sampled {
                base,
                encaps_state,
                ek,
                ct1,
                mut sending_ct1,
            } => {
                let chunk = sending_ct1.next_chunk();
                let next = Self::EkReceivedCt1Sampled {
                    base,
                    encaps_state,
                    ek,
                    ct1,
                    sending_ct1,
                };
                (next, Payload::Ct1(chunk), None)
            }
            Self::Ct2Sampled {
                base,
                mut sending_ct2,
            } => {
                let chunk = sending_ct2.next_chunk();
                (
                    Self::Ct2Sampled { base, sending_ct2 },
                    Payload::Ct2(chunk),
                    None,
                )
            }
        })
    }

    /// Messages of past epochs are ignored and future ones refused, except the
    /// first message of the next epoch, which tells the ciphertext sender that
    /// its last ciphertext arrived.
    pub fn recv(
        self,
        epoch: Epoch,
        payload: &Payload,
    ) -> Result<(Self, Option<EpochSecret>), Error> {
        let current = self.epoch();
        if epoch > current {
            return match self {
                Self::Ct2Sampled { base, .. } if Some(epoch) == current.checked_add(1) => Ok((
                    Self::KeysUnsampled {
                        base: Base {
                            epoch,
                            auth: base.auth,
                        },
                    },
                    None,
                )),
                _ => Err(Error::EpochOutOfRange),
            };
        }
        if epoch < current {
            return Ok((self, None));
        }
        let mut secret = None;
        let next = match (self, payload) {
            (Self::KeysSampled { base, ek, dk, .. }, Payload::Ct1(chunk)) => {
                let mut receiving_ct1 = decoder(CT1_LEN);
                receiving_ct1.add_chunk(chunk);
                Self::HeaderSent {
                    base,
                    dk,
                    sending_ek: encoder(&ek),
                    receiving_ct1,
                }
            }
            (
                Self::HeaderSent {
                    base,
                    dk,
                    sending_ek,
                    mut receiving_ct1,
                },
                Payload::Ct1(chunk),
            ) => {
                receiving_ct1.add_chunk(chunk);
                match receiving_ct1.decoded() {
                    Some(ct1) => Self::Ct1Received {
                        base,
                        dk,
                        ct1,
                        sending_ek,
                    },
                    None => Self::HeaderSent {
                        base,
                        dk,
                        sending_ek,
                        receiving_ct1,
                    },
                }
            }
            (Self::Ct1Received { base, dk, ct1, .. }, Payload::Ct2(chunk)) => {
                let mut receiving_ct2 = decoder(CT2_AND_MAC);
                receiving_ct2.add_chunk(chunk);
                Self::EkSentCt1Received {
                    base,
                    dk,
                    ct1,
                    receiving_ct2,
                }
            }
            (
                Self::EkSentCt1Received {
                    mut base,
                    dk,
                    ct1,
                    mut receiving_ct2,
                },
                Payload::Ct2(chunk),
            ) => {
                receiving_ct2.add_chunk(chunk);
                match receiving_ct2.decoded() {
                    Some(ct2_and_mac) => {
                        let (ct2, mac) = ct2_and_mac
                            .split_at_checked(CT2_LEN)
                            .ok_or(Error::StateDecode)?;
                        let kem_secret = kem768::decapsulate(&dk, &ct1, ct2)?;
                        let epoch_secret = epoch_secret(&kem_secret, base.epoch);
                        base.auth.update(base.epoch, &epoch_secret);
                        base.auth.verify_ciphertext(
                            base.epoch,
                            &[ct1.as_slice(), ct2].concat(),
                            mac,
                        )?;
                        secret = Some(EpochSecret {
                            epoch: base.epoch,
                            secret: epoch_secret,
                        });
                        Self::NoHeaderReceived {
                            base: Base {
                                epoch: base.epoch.checked_add(1).ok_or(Error::EpochOutOfRange)?,
                                auth: base.auth,
                            },
                            receiving_header: decoder(HEADER_AND_MAC),
                        }
                    }
                    None => Self::EkSentCt1Received {
                        base,
                        dk,
                        ct1,
                        receiving_ct2,
                    },
                }
            }
            (
                Self::NoHeaderReceived {
                    base,
                    mut receiving_header,
                },
                Payload::Header(chunk),
            ) => {
                receiving_header.add_chunk(chunk);
                match receiving_header.decoded() {
                    Some(header_and_mac) => {
                        let (header, mac) = header_and_mac
                            .split_at_checked(HEADER_LEN)
                            .ok_or(Error::StateDecode)?;
                        base.auth.verify_header(base.epoch, header, mac)?;
                        Self::HeaderReceived {
                            base,
                            header: header.to_vec(),
                            receiving_ek: decoder(EK_LEN),
                        }
                    }
                    None => Self::NoHeaderReceived {
                        base,
                        receiving_header,
                    },
                }
            }
            (
                Self::Ct1Sampled {
                    base,
                    header,
                    encaps_state,
                    ct1,
                    sending_ct1,
                    mut receiving_ek,
                },
                Payload::Ek(chunk) | Payload::EkCt1Ack(chunk),
            ) => {
                let acknowledged = matches!(payload, Payload::EkCt1Ack(_));
                receiving_ek.add_chunk(chunk);
                match (receiving_ek.decoded(), acknowledged) {
                    (Some(ek), true) => {
                        check_ek(&ek, &header)?;
                        Self::Ct2Sampled {
                            sending_ct2: ct2_encoder(&base, &ek, &encaps_state, &ct1)?,
                            base,
                        }
                    }
                    (Some(ek), false) => {
                        check_ek(&ek, &header)?;
                        Self::EkReceivedCt1Sampled {
                            base,
                            encaps_state,
                            ek,
                            ct1,
                            sending_ct1,
                        }
                    }
                    (None, true) => Self::Ct1Acknowledged {
                        base,
                        header,
                        encaps_state,
                        ct1,
                        receiving_ek,
                    },
                    (None, false) => Self::Ct1Sampled {
                        base,
                        header,
                        encaps_state,
                        ct1,
                        sending_ct1,
                        receiving_ek,
                    },
                }
            }
            (
                Self::EkReceivedCt1Sampled {
                    base,
                    encaps_state,
                    ek,
                    ct1,
                    ..
                },
                Payload::Ct1Ack | Payload::EkCt1Ack(_),
            ) => Self::Ct2Sampled {
                sending_ct2: ct2_encoder(&base, &ek, &encaps_state, &ct1)?,
                base,
            },
            (
                Self::Ct1Acknowledged {
                    base,
                    header,
                    encaps_state,
                    ct1,
                    mut receiving_ek,
                },
                Payload::Ek(chunk) | Payload::EkCt1Ack(chunk),
            ) => {
                receiving_ek.add_chunk(chunk);
                match receiving_ek.decoded() {
                    Some(ek) => {
                        check_ek(&ek, &header)?;
                        Self::Ct2Sampled {
                            sending_ct2: ct2_encoder(&base, &ek, &encaps_state, &ct1)?,
                            base,
                        }
                    }
                    None => Self::Ct1Acknowledged {
                        base,
                        header,
                        encaps_state,
                        ct1,
                        receiving_ek,
                    },
                }
            }
            (state, _) => state,
        };
        Ok((next, secret))
    }
}

fn check_ek(ek: &[u8], header: &[u8]) -> Result<(), Error> {
    if kem768::ek_matches_header(ek, header) {
        Ok(())
    } else {
        Err(Error::ErroneousData)
    }
}

fn unchunked(base: &Base, fields: [&[u8]; 3]) -> proto::Unchunked {
    proto::Unchunked {
        epoch: base.epoch,
        auth: Some(base.auth.to_proto()),
        field3: fields[0].to_vec(),
        field4: fields[1].to_vec(),
        field5: fields[2].to_vec(),
    }
}

fn chunked(
    uc: proto::Unchunked,
    encoder: Option<&Encoder>,
    decoder: Option<&Decoder>,
) -> proto::Chunked {
    proto::Chunked {
        uc: Some(uc),
        encoder: encoder.map(Encoder::to_proto),
        decoder: decoder.map(Decoder::to_proto),
    }
}

fn receiving(uc: proto::Unchunked, decoder: &Decoder) -> proto::Receiving {
    proto::Receiving {
        uc: Some(uc),
        decoder: Some(decoder.to_proto()),
    }
}

const NONE: &[u8] = &[];

fn encaps_state_of(value: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if kem768::encaps_state_is_usable(value) {
        Ok(Zeroizing::new(value.to_vec()))
    } else {
        Err(Error::StateDecode)
    }
}

/// Checks the stored sizes so a corrupt record fails here rather than in the KEM.
fn sized(value: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    if value.len() == len {
        Ok(value.to_vec())
    } else {
        Err(Error::StateDecode)
    }
}

fn base_of(uc: &Option<proto::Unchunked>) -> Result<(Base, &proto::Unchunked), Error> {
    let uc = uc.as_ref().ok_or(Error::StateDecode)?;
    Ok((
        Base {
            epoch: uc.epoch,
            auth: Authenticator::from_proto(uc.auth.as_ref())?,
        },
        uc,
    ))
}

fn encoder_of(stored: &Option<proto::PolynomialEncoder>) -> Result<Encoder, Error> {
    Encoder::from_proto(stored.as_ref().ok_or(Error::StateDecode)?)
}

/// The decoder must expect exactly the value its state receives, or `decoded`
/// would hand back a value of the wrong length.
fn decoder_of(stored: &Option<proto::PolynomialDecoder>, len: usize) -> Result<Decoder, Error> {
    let decoder = Decoder::from_proto(stored.as_ref().ok_or(Error::StateDecode)?)?;
    if decoder.expected_len() != len {
        return Err(Error::StateDecode);
    }
    Ok(decoder)
}

impl Braid {
    pub fn to_proto(&self) -> proto::V1State {
        use proto::V1Inner as P;
        let inner = match self {
            Self::KeysUnsampled { base } => {
                P::KeysUnsampled(chunked(unchunked(base, [NONE; 3]), None, None))
            }
            Self::KeysSampled {
                base,
                ek,
                dk,
                sending_header,
            } => P::KeysSampled(chunked(
                unchunked(base, [ek, dk, NONE]),
                Some(sending_header),
                None,
            )),
            Self::HeaderSent {
                base,
                dk,
                sending_ek,
                receiving_ct1,
            } => P::HeaderSent(chunked(
                unchunked(base, [dk, NONE, NONE]),
                Some(sending_ek),
                Some(receiving_ct1),
            )),
            Self::Ct1Received {
                base,
                dk,
                ct1,
                sending_ek,
            } => P::Ct1Received(chunked(
                unchunked(base, [dk, ct1, NONE]),
                Some(sending_ek),
                None,
            )),
            Self::EkSentCt1Received {
                base,
                dk,
                ct1,
                receiving_ct2,
            } => P::EkSentCt1Received(chunked(
                unchunked(base, [dk, ct1, NONE]),
                None,
                Some(receiving_ct2),
            )),
            Self::NoHeaderReceived {
                base,
                receiving_header,
            } => P::NoHeaderReceived(receiving(unchunked(base, [NONE; 3]), receiving_header)),
            Self::HeaderReceived {
                base,
                header,
                receiving_ek,
            } => P::HeaderReceived(receiving(
                unchunked(base, [header, NONE, NONE]),
                receiving_ek,
            )),
            Self::Ct1Sampled {
                base,
                header,
                encaps_state,
                ct1,
                sending_ct1,
                receiving_ek,
            } => P::Ct1Sampled(chunked(
                unchunked(base, [header, encaps_state, ct1]),
                Some(sending_ct1),
                Some(receiving_ek),
            )),
            Self::EkReceivedCt1Sampled {
                base,
                encaps_state,
                ek,
                ct1,
                sending_ct1,
            } => P::EkReceivedCt1Sampled(chunked(
                unchunked(base, [encaps_state, ek, ct1]),
                Some(sending_ct1),
                None,
            )),
            Self::Ct1Acknowledged {
                base,
                header,
                encaps_state,
                ct1,
                receiving_ek,
            } => P::Ct1Acknowledged(receiving(
                unchunked(base, [header, encaps_state, ct1]),
                receiving_ek,
            )),
            Self::Ct2Sampled { base, sending_ct2 } => {
                P::Ct2Sampled(chunked(unchunked(base, [NONE; 3]), Some(sending_ct2), None))
            }
        };
        proto::V1State { inner: Some(inner) }
    }

    pub fn from_proto(stored: &proto::V1State) -> Result<Self, Error> {
        use proto::V1Inner as P;
        Ok(match stored.inner.as_ref().ok_or(Error::StateDecode)? {
            P::KeysUnsampled(s) => Self::KeysUnsampled {
                base: base_of(&s.uc)?.0,
            },
            P::KeysSampled(s) => {
                let (base, uc) = base_of(&s.uc)?;
                Self::KeysSampled {
                    ek: sized(&uc.field3, EK_LEN)?,
                    dk: Zeroizing::new(sized(&uc.field4, DK_LEN)?),
                    sending_header: encoder_of(&s.encoder)?,
                    base,
                }
            }
            P::HeaderSent(s) => {
                let (base, uc) = base_of(&s.uc)?;
                Self::HeaderSent {
                    dk: Zeroizing::new(sized(&uc.field3, DK_LEN)?),
                    sending_ek: encoder_of(&s.encoder)?,
                    receiving_ct1: decoder_of(&s.decoder, CT1_LEN)?,
                    base,
                }
            }
            P::Ct1Received(s) => {
                let (base, uc) = base_of(&s.uc)?;
                Self::Ct1Received {
                    dk: Zeroizing::new(sized(&uc.field3, DK_LEN)?),
                    ct1: sized(&uc.field4, CT1_LEN)?,
                    sending_ek: encoder_of(&s.encoder)?,
                    base,
                }
            }
            P::EkSentCt1Received(s) => {
                let (base, uc) = base_of(&s.uc)?;
                Self::EkSentCt1Received {
                    dk: Zeroizing::new(sized(&uc.field3, DK_LEN)?),
                    ct1: sized(&uc.field4, CT1_LEN)?,
                    receiving_ct2: decoder_of(&s.decoder, CT2_AND_MAC)?,
                    base,
                }
            }
            P::NoHeaderReceived(s) => Self::NoHeaderReceived {
                base: base_of(&s.uc)?.0,
                receiving_header: decoder_of(&s.decoder, HEADER_AND_MAC)?,
            },
            P::HeaderReceived(s) => {
                let (base, uc) = base_of(&s.uc)?;
                Self::HeaderReceived {
                    header: sized(&uc.field3, HEADER_LEN)?,
                    receiving_ek: decoder_of(&s.decoder, EK_LEN)?,
                    base,
                }
            }
            P::Ct1Sampled(s) => {
                let (base, uc) = base_of(&s.uc)?;
                Self::Ct1Sampled {
                    header: sized(&uc.field3, HEADER_LEN)?,
                    encaps_state: encaps_state_of(&uc.field4)?,
                    ct1: sized(&uc.field5, CT1_LEN)?,
                    sending_ct1: encoder_of(&s.encoder)?,
                    receiving_ek: decoder_of(&s.decoder, EK_LEN)?,
                    base,
                }
            }
            P::EkReceivedCt1Sampled(s) => {
                let (base, uc) = base_of(&s.uc)?;
                Self::EkReceivedCt1Sampled {
                    encaps_state: encaps_state_of(&uc.field3)?,
                    ek: sized(&uc.field4, EK_LEN)?,
                    ct1: sized(&uc.field5, CT1_LEN)?,
                    sending_ct1: encoder_of(&s.encoder)?,
                    base,
                }
            }
            P::Ct1Acknowledged(s) => {
                let (base, uc) = base_of(&s.uc)?;
                Self::Ct1Acknowledged {
                    header: sized(&uc.field3, HEADER_LEN)?,
                    encaps_state: encaps_state_of(&uc.field4)?,
                    ct1: sized(&uc.field5, CT1_LEN)?,
                    receiving_ek: decoder_of(&s.decoder, EK_LEN)?,
                    base,
                }
            }
            P::Ct2Sampled(s) => Self::Ct2Sampled {
                base: base_of(&s.uc)?.0,
                sending_ct2: encoder_of(&s.encoder)?,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use rand::rng;

    use super::*;

    #[test]
    fn varints_are_strict() {
        let mut out = Vec::new();
        encode_varint(0x012c, &mut out);
        assert_eq!(out, [0xac, 0x02]);
        let mut at = 0;
        assert_eq!(
            decode_varint(
                &[0xff; 9].iter().copied().chain([1]).collect::<Vec<_>>(),
                &mut at
            )
            .unwrap(),
            u64::MAX
        );
        assert!(decode_varint(
            &[0xff; 9].iter().copied().chain([2]).collect::<Vec<_>>(),
            &mut 0
        )
        .is_err());
        assert!(decode_varint(&[0x80], &mut 0).is_err());
    }

    #[test]
    fn payloads_round_trip() {
        let chunk = Chunk {
            index: 300,
            data: [9; CHUNK_SIZE],
        };
        for payload in [
            Payload::None,
            Payload::Ct1Ack,
            Payload::Header(chunk),
            Payload::Ek(chunk),
            Payload::EkCt1Ack(chunk),
            Payload::Ct1(chunk),
            Payload::Ct2(chunk),
        ] {
            let mut bytes = Vec::new();
            payload.encode(&mut bytes);
            bytes.push(0xee);
            assert_eq!(Payload::decode(&bytes).unwrap(), payload);
        }
        assert!(Payload::decode(&[7]).is_err());
        assert!(Payload::decode(&[1, 0, 1, 2]).is_err());
        assert!(Payload::decode(&[1, 0x80, 0x80, 0x04]).is_err());
    }

    /// Both sides send on every turn: the epochs advance and both sides agree on every secret.
    #[test]
    fn lockstep_exchange_agrees_on_every_epoch_secret() {
        let mut a = Braid::initial(&[3; 32], true);
        let mut b = Braid::initial(&[3; 32], false);
        let (mut a_secrets, mut b_secrets) = (Vec::new(), Vec::new());
        type Secrets = Vec<(Epoch, Vec<u8>)>;
        fn step(
            from: &mut Braid,
            to: &mut Braid,
            from_secrets: &mut Secrets,
            to_secrets: &mut Secrets,
        ) {
            let (next, payload, secret) = from.clone().send(&mut rng()).unwrap();
            let epoch = from.epoch();
            *from = Braid::from_proto(&next.to_proto()).unwrap();
            from_secrets.extend(secret.map(|s| (s.epoch, s.secret.to_vec())));
            let (next, secret) = to.clone().recv(epoch, &payload).unwrap();
            *to = Braid::from_proto(&next.to_proto()).unwrap();
            to_secrets.extend(secret.map(|s| (s.epoch, s.secret.to_vec())));
        }
        for _ in 0..200 {
            step(&mut a, &mut b, &mut a_secrets, &mut b_secrets);
            step(&mut b, &mut a, &mut b_secrets, &mut a_secrets);
        }
        assert!(a_secrets.len() >= 3, "only {} epochs", a_secrets.len());
        let common = a_secrets.len().min(b_secrets.len());
        assert_eq!(a_secrets[..common], b_secrets[..common]);
        assert!(a_secrets.iter().zip(1..).all(|((epoch, _), n)| *epoch == n));
    }
}
