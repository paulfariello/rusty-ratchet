//! The systematic Reed-Solomon erasure code SPQR uses to spread a KEM value over
//! 32 byte chunks, one per message: any `ceil(len / 32)` distinct chunks rebuild it.
//!
//! Byte pair `j` of the value is the point `(j / 16, y)` of polynomial `j % 16`.
//! Chunk `i` carries the value of each of the 16 polynomials at `x = i`, so the
//! first chunks are the value itself and later ones are evaluations past the data.

use super::gf16::Gf16;
use super::proto;
use super::Error;

pub(super) const CHUNK_SIZE: usize = 32;
const POLYS: usize = CHUNK_SIZE / 2;
/// The longest value SPQR v1 encodes is the 1152 byte ML-KEM-768 encapsulation key.
const MAX_POINTS: usize = 576;
const MAX_INTERPOLATED_COEFFICIENTS: usize = 37;
/// Points per polynomial of the values SPQR v1 sends; `spqr` refuses a stored encoder
/// holding any other count, so a state we accept must not hold one either.
const STORED_POINT_COUNTS: [usize; 7] = [0, 1, 3, 5, 30, 34, 36];
/// A decoder keeps at most the data points plus as many again while short of
/// them; anything longer in a stored state is corrupt.
const MAX_HELD_POINTS: usize = 2 * MAX_POINTS.div_ceil(POLYS);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Chunk {
    pub index: u16,
    pub data: [u8; CHUNK_SIZE],
}

/// Little endian coefficients, constant term first.
type Poly = Vec<Gf16>;

/// The unique polynomial of degree < n through `points` (distinct x), by Lagrange:
/// each basis polynomial is `prod(x - xj)` divided by its own `(x - xi)`.
fn interpolate(points: &[(Gf16, Gf16)]) -> Poly {
    let n = points.len();
    let mut product = vec![Gf16::ONE];
    for &(xj, _) in points {
        let mut next = vec![Gf16::ZERO; product.len() + 1];
        for (k, &c) in product.iter().enumerate() {
            next[k + 1] = next[k + 1] + c;
            next[k] = next[k] - c * xj;
        }
        product = next;
    }
    let mut result = vec![Gf16::ZERO; n];
    for &(xi, yi) in points {
        let mut basis = vec![Gf16::ZERO; n];
        let mut carry = Gf16::ZERO;
        for k in (0..n).rev() {
            carry = product[k + 1] + carry * xi;
            basis[k] = carry;
        }
        let scale = yi / evaluate(&basis, xi);
        for (r, c) in result.iter_mut().zip(basis) {
            *r = *r + c * scale;
        }
    }
    result
}

fn evaluate(poly: &[Gf16], x: Gf16) -> Gf16 {
    poly.iter().rev().fold(Gf16::ZERO, |acc, &c| acc * x + c)
}

fn pair(bytes: &[u8]) -> Gf16 {
    Gf16(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn encode_values(values: &[Gf16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.0.to_be_bytes()).collect()
}

fn decode_values(bytes: &[u8]) -> Vec<Gf16> {
    bytes.as_chunks::<2>().0.iter().map(|b| pair(b)).collect()
}

fn check_length(len: usize) -> Result<(), Error> {
    if !len.is_multiple_of(2) || len > 2 * MAX_POINTS {
        return Err(Error::Encoding);
    }
    Ok(())
}

/// Before any evaluation past the data, the encoder keeps the data points; it
/// switches to the interpolated polynomials once, as libsignal does, so the
/// stored state matches.
#[derive(Clone, Debug)]
enum EncoderState {
    Points([Vec<Gf16>; POLYS]),
    Polys([Poly; POLYS]),
}

#[derive(Clone, Debug)]
pub(super) struct Encoder {
    next: u32,
    state: EncoderState,
}

impl Encoder {
    pub fn new(message: &[u8]) -> Result<Self, Error> {
        check_length(message.len())?;
        let mut points: [Vec<Gf16>; POLYS] = Default::default();
        for (j, bytes) in message.as_chunks::<2>().0.iter().enumerate() {
            points[j % POLYS].push(pair(bytes));
        }
        Ok(Self {
            next: 0,
            state: EncoderState::Points(points),
        })
    }

    pub fn next_chunk(&mut self) -> Chunk {
        let chunk = self.chunk_at(self.next as u16);
        self.next = self.next.wrapping_add(1);
        chunk
    }

    fn chunk_at(&mut self, index: u16) -> Chunk {
        let mut data = [0u8; CHUNK_SIZE];
        for poly in 0..POLYS {
            let value = self.value_at(poly, index);
            data[2 * poly..2 * poly + 2].copy_from_slice(&value.0.to_be_bytes());
        }
        Chunk { index, data }
    }

    fn value_at(&mut self, poly: usize, x: u16) -> Gf16 {
        if let EncoderState::Points(points) = &self.state {
            if let Some(&value) = points[poly].get(usize::from(x)) {
                return value;
            }
            let polys = points.clone().map(|ys| {
                let points: Vec<_> = ys
                    .into_iter()
                    .enumerate()
                    .map(|(x, y)| (Gf16(x as u16), y))
                    .collect();
                interpolate(&points)
            });
            self.state = EncoderState::Polys(polys);
        }
        match &self.state {
            EncoderState::Polys(polys) => evaluate(&polys[poly], Gf16(x)),
            EncoderState::Points(_) => unreachable!("switched to polynomials above"),
        }
    }

    pub fn to_proto(&self) -> proto::PolynomialEncoder {
        let (pts, polys) = match &self.state {
            EncoderState::Points(points) => {
                (points.iter().map(|p| encode_values(p)).collect(), vec![])
            }
            EncoderState::Polys(polys) => {
                (vec![], polys.iter().map(|p| encode_values(p)).collect())
            }
        };
        proto::PolynomialEncoder {
            idx: self.next,
            pts,
            polys,
        }
    }

    pub fn from_proto(stored: &proto::PolynomialEncoder) -> Result<Self, Error> {
        let well_formed = |values: &Vec<u8>, max: usize| {
            values.len().is_multiple_of(2) && values.len() / 2 <= max
        };
        let state = match (stored.pts.len(), stored.polys.len()) {
            (POLYS, 0)
                if stored.pts.iter().all(|p| {
                    well_formed(p, MAX_INTERPOLATED_COEFFICIENTS - 1)
                        && STORED_POINT_COUNTS.contains(&(p.len() / 2))
                }) =>
            {
                EncoderState::Points(std::array::from_fn(|i| decode_values(&stored.pts[i])))
            }
            (0, POLYS)
                if stored
                    .polys
                    .iter()
                    .all(|p| !p.is_empty() && well_formed(p, MAX_INTERPOLATED_COEFFICIENTS)) =>
            {
                EncoderState::Polys(std::array::from_fn(|i| decode_values(&stored.polys[i])))
            }
            _ => return Err(Error::StateDecode),
        };
        Ok(Self {
            next: stored.idx,
            state,
        })
    }
}

#[derive(Clone, Debug)]
pub(super) struct Decoder {
    points_needed: usize,
    /// Per polynomial, sorted by x, one point per x.
    points: [Vec<(Gf16, Gf16)>; POLYS],
    complete: bool,
}

impl Decoder {
    pub fn new(len: usize) -> Result<Self, Error> {
        check_length(len)?;
        Ok(Self {
            points_needed: len / 2,
            points: Default::default(),
            complete: false,
        })
    }

    pub fn expected_len(&self) -> usize {
        2 * self.points_needed
    }

    fn needed(&self, poly: usize) -> usize {
        self.points_needed / POLYS + usize::from(poly < self.points_needed % POLYS)
    }

    /// Beyond the data points, a point is kept only while too few are held: the
    /// set stays bounded and the cheap systematic path wins whenever possible.
    pub fn add_chunk(&mut self, chunk: &Chunk) {
        let x = Gf16(chunk.index);
        for poly in 0..POLYS {
            let needed = self.needed(poly);
            let held = &mut self.points[poly];
            if usize::from(chunk.index) < needed || held.len() < needed {
                let y = pair(&chunk.data[2 * poly..]);
                match held.binary_search_by_key(&x.0, |(px, _)| px.0) {
                    Ok(at) => held[at] = (x, y),
                    Err(at) => held.insert(at, (x, y)),
                }
            }
        }
    }

    pub fn decoded(&self) -> Option<Vec<u8>> {
        if self.complete || (0..POLYS).any(|poly| self.points[poly].len() < self.needed(poly)) {
            return None;
        }
        let mut polys: [Option<Poly>; POLYS] = Default::default();
        let mut out = Vec::with_capacity(2 * self.points_needed);
        for j in 0..self.points_needed {
            let (poly, x) = (j % POLYS, Gf16((j / POLYS) as u16));
            let held = &self.points[poly];
            let y = match held.binary_search_by_key(&x.0, |(px, _)| px.0) {
                Ok(at) => held[at].1,
                Err(_) => {
                    let interpolated =
                        polys[poly].get_or_insert_with(|| interpolate(&held[..self.needed(poly)]));
                    evaluate(interpolated, x)
                }
            };
            out.extend_from_slice(&y.0.to_be_bytes());
        }
        Some(out)
    }

    pub fn to_proto(&self) -> proto::PolynomialDecoder {
        proto::PolynomialDecoder {
            pts_needed: self.points_needed as u32,
            polys: POLYS as u32,
            pts: self
                .points
                .iter()
                .map(|held| {
                    held.iter()
                        .flat_map(|(x, y)| x.0.to_be_bytes().into_iter().chain(y.0.to_be_bytes()))
                        .collect()
                })
                .collect(),
            is_complete: self.complete,
        }
    }

    pub fn from_proto(stored: &proto::PolynomialDecoder) -> Result<Self, Error> {
        if stored.pts.len() != POLYS
            || stored.pts_needed as usize > MAX_POINTS
            || stored
                .pts
                .iter()
                .any(|held| !held.len().is_multiple_of(4) || held.len() / 4 > MAX_HELD_POINTS)
        {
            return Err(Error::StateDecode);
        }
        let points = std::array::from_fn(|poly| {
            let mut held: Vec<(Gf16, Gf16)> = Vec::new();
            for point in stored.pts[poly].as_chunks::<4>().0 {
                let (x, y) = (pair(point), pair(&point[2..]));
                match held.binary_search_by_key(&x.0, |(px, _)| px.0) {
                    Ok(at) => held[at] = (x, y),
                    Err(at) => held.insert(at, (x, y)),
                }
            }
            held
        });
        Ok(Self {
            points_needed: stored.pts_needed as usize,
            points,
            complete: stored.is_complete,
        })
    }
}

#[cfg(test)]
mod tests {
    use rand::seq::SliceRandom;
    use rand::{rng, Rng};

    use super::*;

    fn random_message(len: usize) -> Vec<u8> {
        let mut message = vec![0u8; len];
        rng().fill_bytes(&mut message);
        message
    }

    #[test]
    fn first_chunks_are_the_message_itself() {
        let message = random_message(96);
        let mut encoder = Encoder::new(&message).unwrap();
        for (i, expected) in message.chunks(CHUNK_SIZE).enumerate() {
            let chunk = encoder.next_chunk();
            assert_eq!(usize::from(chunk.index), i);
            assert_eq!(&chunk.data[..], expected);
        }
    }

    #[test]
    fn any_large_enough_subset_of_chunks_rebuilds_the_message() {
        let mut rng = rng();
        for len in [96, 160, 960, 1152] {
            let message = random_message(len);
            let needed = len.div_ceil(CHUNK_SIZE);
            let mut encoder = Encoder::new(&message).unwrap();
            let mut chunks: Vec<Chunk> = (0..needed * 3).map(|_| encoder.next_chunk()).collect();
            chunks.shuffle(&mut rng);
            let mut decoder = Decoder::new(len).unwrap();
            for (received, chunk) in chunks.iter().enumerate() {
                assert!(received >= needed || decoder.decoded().is_none());
                decoder.add_chunk(chunk);
            }
            for chunk in &chunks[..needed] {
                let mut fresh = Decoder::new(len).unwrap();
                fresh.add_chunk(chunk);
                assert!(needed == 1 || fresh.decoded().is_none());
            }
            let mut decoder = Decoder::new(len).unwrap();
            chunks[..needed].iter().for_each(|c| decoder.add_chunk(c));
            assert_eq!(decoder.decoded().unwrap(), message, "len {len}");
        }
    }

    #[test]
    fn state_survives_serialization_at_every_step() {
        let message = random_message(160);
        let mut encoder = Encoder::new(&message).unwrap();
        let mut decoder = Decoder::new(160).unwrap();
        for _ in 0..3 {
            encoder.next_chunk();
        }
        for _ in 0..5 {
            encoder = Encoder::from_proto(&encoder.to_proto()).unwrap();
            decoder.add_chunk(&encoder.next_chunk());
            decoder = Decoder::from_proto(&decoder.to_proto()).unwrap();
        }
        assert!(!encoder.to_proto().polys.is_empty());
        assert_eq!(decoder.decoded().unwrap(), message);
    }

    #[test]
    fn odd_or_oversized_lengths_are_refused() {
        assert!(Encoder::new(&[0u8; 3]).is_err());
        assert!(Encoder::new(&vec![0u8; 1154]).is_err());
        assert!(Decoder::new(1153).is_err());
    }

    #[test]
    fn stored_points_come_from_a_message_size_signal_uses() {
        for len in [32, 96, 160, 960, 1088, 1152] {
            let encoder = Encoder::new(&random_message(len)).unwrap();
            assert!(
                Encoder::from_proto(&encoder.to_proto()).is_ok(),
                "len {len}"
            );
        }
        for len in [64, 128, 1120] {
            let encoder = Encoder::new(&random_message(len)).unwrap();
            assert!(
                Encoder::from_proto(&encoder.to_proto()).is_err(),
                "len {len}"
            );
        }
        let mut stored = Encoder::new(&random_message(160)).unwrap().to_proto();
        stored.pts[15].truncate(8);
        assert!(Encoder::from_proto(&stored).is_err());
    }
}
