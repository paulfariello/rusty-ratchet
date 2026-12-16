//! SPQR checked against libsignal's `spqr` crate: from the same state, message
//! and random bytes, both implementations must produce the same state, message
//! and key, byte for byte, through lossy and reordered conversations.

use std::collections::VecDeque;
use std::convert::Infallible;

use rand::{rng, Rng, RngExt};

use super::*;

/// A reproducible byte stream handed to both implementations, so even the
/// randomized steps (key generation, encapsulation) must agree.
#[derive(Clone)]
struct Replay(u64);

impl Replay {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes()[..chunk.len()]);
        }
    }
}

impl rand::TryRng for Replay {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.next() as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.next())
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.fill(dst);
        Ok(())
    }
}

impl rand::TryCryptoRng for Replay {}

impl rand09::RngCore for Replay {
    fn next_u32(&mut self) -> u32 {
        self.next() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.next()
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.fill(dst)
    }
}

impl rand09::CryptoRng for Replay {}

fn oracle_version(version: Version) -> spqr::Version {
    match version {
        Version::V0 => spqr::Version::V0,
        Version::V1 => spqr::Version::V1,
    }
}

fn states(
    direction: Direction,
    version: Version,
    min_version: Version,
    params: ChainParams,
) -> Vec<u8> {
    let auth_key = [41u8; 32];
    let ours = initial_state(Params {
        direction,
        version,
        min_version,
        auth_key: &auth_key,
        chain_params: params,
    });
    let theirs = spqr::initial_state(spqr::Params {
        direction: match direction {
            Direction::A2B => spqr::Direction::A2B,
            Direction::B2A => spqr::Direction::B2A,
        },
        version: oracle_version(version),
        min_version: oracle_version(min_version),
        auth_key: &auth_key,
        chain_params: spqr::ChainParams {
            max_jump: params.max_jump,
            max_ooo_keys: params.max_ooo_keys,
        },
    })
    .unwrap();
    assert_eq!(ours, theirs, "initial state");
    ours
}

/// Sends with both implementations and returns the agreed result.
fn send_both(state: &[u8], seed: u64) -> std::result::Result<Sent, Error> {
    let ours = send(state, &mut Replay(seed));
    let theirs = spqr::send(&state.to_vec(), &mut Replay(seed));
    match (ours, theirs) {
        (Ok(ours), Ok(theirs)) => {
            assert_eq!(ours.message, theirs.msg, "message");
            assert_eq!(ours.key, theirs.key, "send key");
            assert_eq!(ours.state, theirs.state, "state after send");
            Ok(ours)
        }
        (Err(ours), Err(_)) => Err(ours),
        (ours, theirs) => panic!(
            "send disagrees: ours ok={} theirs ok={}",
            ours.is_ok(),
            theirs.is_ok()
        ),
    }
}

fn recv_both(state: &[u8], message: &[u8]) -> std::result::Result<Received, Error> {
    let ours = recv(state, message);
    let theirs = spqr::recv(&state.to_vec(), &message.to_vec());
    match (ours, theirs) {
        (Ok(ours), Ok(theirs)) => {
            assert_eq!(ours.key, theirs.key, "recv key");
            assert_eq!(ours.state, theirs.state, "state after recv");
            Ok(ours)
        }
        (Err(ours), Err(_)) => Err(ours),
        (ours, theirs) => panic!(
            "recv disagrees: ours {:?} theirs {:?}",
            ours.err(),
            theirs.err()
        ),
    }
}

struct Side {
    state: Vec<u8>,
    /// In flight towards this side: (message, key the sender used).
    inbox: VecDeque<(Vec<u8>, Option<Vec<u8>>)>,
}

/// Each step one side sends; messages get delayed, reordered or dropped. Every
/// delivered message must yield the sender's key, unless both implementations
/// refuse it (a key that fell out of the out-of-order window).
fn conversation(steps: usize, loss: f64, reorder: f64, params: ChainParams) -> u64 {
    let mut rng = rng();
    let mut sides = [
        Side {
            state: states(Direction::A2B, Version::V1, Version::V1, params),
            inbox: VecDeque::new(),
        },
        Side {
            state: states(Direction::B2A, Version::V1, Version::V1, params),
            inbox: VecDeque::new(),
        },
    ];
    let mut epochs = 0;
    for _ in 0..steps {
        let from = usize::from(rng.random_bool(0.5));
        let to = 1 - from;
        let sent = send_both(&sides[from].state, rng.random()).expect("send");
        sides[from].state = sent.state;
        if !rng.random_bool(loss) {
            sides[to].inbox.push_back((sent.message, sent.key));
        }
        let side = &mut sides[to];
        while !side.inbox.is_empty() && rng.random_bool(0.6) {
            let pick = if rng.random_bool(reorder) {
                rng.random_range(0..side.inbox.len())
            } else {
                0
            };
            let (message, key) = side.inbox.remove(pick).unwrap();
            match recv_both(&side.state, &message) {
                Ok(received) => {
                    assert_eq!(received.key, key, "receiver key");
                    side.state = received.state;
                }
                Err(Error::KeyTrimmed | Error::EpochOutOfRange) => {}
                Err(other) => panic!("unexpected refusal {other:?}"),
            }
        }
        let stored = decode_state(&sides[0].state).unwrap();
        epochs = stored.chain.map_or(0, |c| c.current_epoch);
    }
    epochs
}

#[test]
fn in_order_conversation_matches_the_oracle_and_advances_epochs() {
    assert!(conversation(400, 0.0, 0.0, ChainParams::DEFAULT) >= 2);
}

#[test]
fn lossy_reordered_conversation_matches_the_oracle() {
    for _ in 0..3 {
        conversation(600, 0.2, 0.5, ChainParams::DEFAULT);
    }
}

#[test]
fn small_out_of_order_window_matches_the_oracle() {
    let params = ChainParams {
        max_jump: 40,
        max_ooo_keys: 5,
    };
    conversation(400, 0.3, 0.8, params);
}

#[test]
fn self_session_params_match_the_oracle() {
    let params = ChainParams {
        max_jump: u32::MAX,
        ..ChainParams::DEFAULT
    };
    conversation(200, 0.1, 0.3, params);
}

#[test]
fn every_state_round_trips_through_the_oracle_format() {
    let mut a = states(
        Direction::A2B,
        Version::V1,
        Version::V1,
        ChainParams::DEFAULT,
    );
    let mut b = states(
        Direction::B2A,
        Version::V1,
        Version::V1,
        ChainParams::DEFAULT,
    );
    let mut seen = std::collections::HashSet::new();
    for step in 0..300u64 {
        for flip in [false, true] {
            let (from, to) = if flip {
                (&mut b, &mut a)
            } else {
                (&mut a, &mut b)
            };
            let sent = send_both(from, step).unwrap();
            *from = sent.state;
            *to = recv_both(to, &sent.message).unwrap().state;
            let v1 = decode_state(to).unwrap().v1.unwrap();
            let braid = Braid::from_proto(&v1).unwrap();
            assert_eq!(braid.to_proto(), v1);
            seen.insert(std::mem::discriminant(&v1.inner.unwrap()));
        }
    }
    assert!(seen.len() >= 8, "visited only {} states", seen.len());
}

#[test]
fn a_peer_without_spqr_is_refused_when_spqr_is_required() {
    let ours = states(
        Direction::B2A,
        Version::V1,
        Version::V1,
        ChainParams::DEFAULT,
    );
    assert_eq!(recv_both(&ours, &[]).err(), Some(Error::MinimumVersion));

    let theirs = states(
        Direction::A2B,
        Version::V0,
        Version::V0,
        ChainParams::DEFAULT,
    );
    assert!(theirs.is_empty());
    let sent = send_both(&theirs, 1).unwrap();
    assert!(sent.message.is_empty() && sent.key.is_none());
}

#[test]
fn negotiation_downgrades_once_when_the_minimum_allows_it() {
    let mut a = states(
        Direction::A2B,
        Version::V1,
        Version::V0,
        ChainParams::DEFAULT,
    );
    let first = send_both(&a, 3).unwrap();
    assert!(first.key.is_none(), "no chain before negotiation settles");
    a = first.state;
    let downgraded = recv_both(&a, &[]).unwrap();
    assert!(downgraded.state.is_empty() && downgraded.key.is_none());

    let v0 = states(
        Direction::B2A,
        Version::V0,
        Version::V0,
        ChainParams::DEFAULT,
    );
    let ignored = recv_both(&v0, &first.message).unwrap();
    assert!(ignored.state.is_empty() && ignored.key.is_none());
}

#[test]
fn an_unknown_higher_version_keys_from_epoch_zero_and_pins_the_minimum() {
    let a = states(
        Direction::A2B,
        Version::V1,
        Version::V1,
        ChainParams::DEFAULT,
    );
    let b = states(
        Direction::B2A,
        Version::V1,
        Version::V1,
        ChainParams::DEFAULT,
    );
    let sent = send_both(&a, 5).unwrap();
    let mut future = sent.message.clone();
    future[0] = 2;
    let received = recv_both(&b, &future).unwrap();
    assert_eq!(received.key, sent.key);
    let negotiation = decode_state(&received.state)
        .unwrap()
        .version_negotiation
        .unwrap();
    assert_eq!(negotiation.min_version, 1);
}

#[test]
fn hostile_messages_are_refused_like_the_oracle() {
    let a = states(
        Direction::A2B,
        Version::V1,
        Version::V1,
        ChainParams::DEFAULT,
    );
    let b = states(
        Direction::B2A,
        Version::V1,
        Version::V1,
        ChainParams::DEFAULT,
    );
    let sent = send_both(&a, 9).unwrap();
    let mut rng = rng();
    let mut candidates: Vec<Vec<u8>> = (0..sent.message.len())
        .map(|len| sent.message[..len].to_vec())
        .collect();
    for _ in 0..300 {
        let mut mutated = sent.message.clone();
        let at = rng.random_range(0..mutated.len());
        mutated[at] = rng.random();
        candidates.push(mutated);
        let mut garbage = vec![0u8; rng.random_range(0..60)];
        rng.fill_bytes(&mut garbage);
        candidates.push(garbage);
    }
    candidates.push(vec![
        1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, 1, 0,
    ]);
    candidates.push(vec![1, 9, 1, 0]);
    candidates.push(vec![1, 1, 0xff, 0xff, 0xff, 0xff, 0x10, 0]);
    for message in candidates {
        let _ = recv_both(&b, &message);
    }
}

#[test]
fn corrupt_states_are_refused_like_the_oracle() {
    let a = states(
        Direction::A2B,
        Version::V1,
        Version::V1,
        ChainParams::DEFAULT,
    );
    let sent = send_both(&a, 2).unwrap();
    let mut rng = rng();
    for _ in 0..300 {
        let mut state = sent.state.clone();
        let at = rng.random_range(0..state.len());
        state[at] ^= 1 << rng.random_range(0..8);
        let _ = send_both(&state, 4);
    }
}
