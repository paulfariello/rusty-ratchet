//! The byte layout libsignal gets from bincode 1 (fixed-width little-endian integers, no
//! trailing bytes) over its serde types, written out by hand so we need neither serde nor bincode.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;

use super::error::{Error, Result};

pub trait Wire: Sized {
    fn write(&self, out: &mut Vec<u8>);
    fn read(reader: &mut Reader<'_>) -> Option<Self>;
}

pub struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    pub fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if len > self.bytes.len() {
            return None;
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Some(head)
    }

    pub fn take_array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len()
    }
}

pub fn serialize<T: Wire>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    value.write(&mut out);
    out
}

pub fn deserialize<T: Wire>(bytes: &[u8], what: &'static str) -> Result<T> {
    let mut reader = Reader::new(bytes);
    match T::read(&mut reader) {
        Some(value) if reader.remaining() == 0 => Ok(value),
        _ => Err(Error::Deserialization(what)),
    }
}

impl Wire for u8 {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(*self);
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        Some(reader.take_array::<1>()?[0])
    }
}

impl Wire for u64 {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        Some(Self::from_le_bytes(reader.take_array()?))
    }
}

impl<T: Wire, const N: usize> Wire for [T; N] {
    fn write(&self, out: &mut Vec<u8>) {
        self.iter().for_each(|item| item.write(out));
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let items = (0..N)
            .map(|_| T::read(reader))
            .collect::<Option<Vec<T>>>()?;
        items.try_into().ok()
    }
}

/// A u64 length prefix, then the items.
impl<T: Wire> Wire for Vec<T> {
    fn write(&self, out: &mut Vec<u8>) {
        (self.len() as u64).write(out);
        self.iter().for_each(|item| item.write(out));
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let len = usize::try_from(u64::read(reader)?).ok()?;
        if len > reader.remaining() {
            return None;
        }
        (0..len).map(|_| T::read(reader)).collect()
    }
}

impl Wire for RistrettoPoint {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.compress().as_bytes());
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        CompressedRistretto(reader.take_array()?).decompress()
    }
}

impl Wire for Scalar {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        Scalar::from_canonical_bytes(reader.take_array()?).into()
    }
}

/// A leading byte that must hold `V`: zkgroup's "reserved" byte (0) or a format version.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VersionByte<const V: u8>;

pub type Reserved = VersionByte<0>;

impl<const V: u8> Wire for VersionByte<V> {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(V);
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        (u8::read(reader)? == V).then_some(Self)
    }
}

macro_rules! wire_struct {
    ($ty:ty { $($field:ident),+ $(,)? }) => {
        impl $crate::zkgroup::wire::Wire for $ty {
            fn write(&self, out: &mut Vec<u8>) {
                $( $crate::zkgroup::wire::Wire::write(&self.$field, out); )+
            }
            fn read(reader: &mut $crate::zkgroup::wire::Reader<'_>) -> Option<Self> {
                Some(Self { $( $field: $crate::zkgroup::wire::Wire::read(reader)?, )+ })
            }
        }
    };
}
pub(crate) use wire_struct;

/// The public `serialize`/`deserialize` pair libsignal exposes for its zkgroup types.
macro_rules! public_bytes {
    ($ty:ident) => {
        impl $ty {
            pub fn serialize(&self) -> Vec<u8> {
                $crate::zkgroup::wire::serialize(self)
            }

            pub fn deserialize(bytes: &[u8]) -> $crate::zkgroup::Result<Self> {
                $crate::zkgroup::wire::deserialize(bytes, stringify!($ty))
            }
        }
    };
}
pub(crate) use public_bytes;

#[cfg(test)]
mod tests {
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;

    use super::*;

    #[derive(Debug, PartialEq)]
    struct Sample {
        reserved: Reserved,
        point: RistrettoPoint,
        count: u64,
        proof: Vec<u8>,
    }
    wire_struct!(Sample {
        reserved,
        point,
        count,
        proof
    });

    fn sample() -> Sample {
        Sample {
            reserved: Reserved::default(),
            point: RISTRETTO_BASEPOINT_POINT,
            count: 0x0102,
            proof: vec![7, 8, 9],
        }
    }

    #[test]
    fn layout_is_bincode_fixint_little_endian() {
        let bytes = serialize(&sample());
        assert_eq!(bytes[0], 0);
        assert_eq!(
            &bytes[1..33],
            RISTRETTO_BASEPOINT_POINT.compress().as_bytes()
        );
        assert_eq!(&bytes[33..41], &[2, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&bytes[41..49], &[3, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&bytes[49..], &[7, 8, 9]);
        assert_eq!(deserialize::<Sample>(&bytes, "sample"), Ok(sample()));
    }

    #[test]
    fn rejects_trailing_short_and_wrong_version() {
        let mut bytes = serialize(&sample());
        bytes.push(0);
        assert!(deserialize::<Sample>(&bytes, "sample").is_err());
        bytes.truncate(bytes.len() - 2);
        assert!(deserialize::<Sample>(&bytes, "sample").is_err());
        let mut bytes = serialize(&sample());
        bytes[0] = 1;
        assert!(deserialize::<Sample>(&bytes, "sample").is_err());
    }

    #[test]
    fn rejects_non_canonical_scalars_and_points() {
        assert!(deserialize::<Scalar>(&[0xff; 32], "scalar").is_err());
        assert!(deserialize::<RistrettoPoint>(&[0xff; 32], "point").is_err());
    }

    #[test]
    fn rejects_vector_lengths_beyond_the_input() {
        let mut bytes = vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
        bytes.extend_from_slice(&[1, 2, 3]);
        assert!(deserialize::<Vec<u8>>(&bytes, "vec").is_err());
    }
}
