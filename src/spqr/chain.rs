//! The symmetric half of SPQR: one send and one receive chain per epoch, each new
//! epoch secret from the braid seeding the next pair.

use std::collections::VecDeque;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{proto, Direction, Epoch, Error};

pub(super) fn hkdf(salt: &[u8], ikm: &[u8], info: &[&[u8]], okm: &mut [u8]) {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand_multi_info(info, okm)
        .expect("SPQR outputs stay far below the HKDF limit");
}

const ZERO_SALT: [u8; 32] = [0; 32];
/// A message key; empty means none.
pub(super) type Key = Zeroizing<Vec<u8>>;
const KEY_LEN: usize = 32;
/// A stored skipped key: the big endian counter then the key.
const RECORD_LEN: usize = 4 + KEY_LEN;
/// Bounds the skipped key buffer so its size arithmetic never overflows.
const MAX_OOO_KEYS_LIMIT: u32 = 1 << 24;
/// Epochs only pile up while this side does not send; a handful is already a lot.
const MAX_STORED_EPOCHS: usize = 16;
/// libsignal keeps the epoch before the one it sends on, for late messages.
const EPOCHS_KEPT_BEFORE_SEND_EPOCH: usize = 1;

/// How far ahead of a receiving chain an unauthenticated message may move it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    MaxJump,
    /// Only as far as the chain keeps keys for the messages skipped.
    StoredKeys,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainParams {
    pub max_jump: u32,
    pub max_ooo_keys: u32,
}

impl ChainParams {
    pub const DEFAULT: Self = Self {
        max_jump: 25_000,
        max_ooo_keys: 2_000,
    };

    /// Defaults are stored as zero, like libsignal, so records stay identical.
    pub fn to_proto(self) -> proto::ChainParams {
        let or_zero = |value, default| if value == default { 0 } else { value };
        proto::ChainParams {
            max_jump: or_zero(self.max_jump, Self::DEFAULT.max_jump),
            max_ooo_keys: or_zero(self.max_ooo_keys, Self::DEFAULT.max_ooo_keys),
        }
    }

    pub fn from_proto(stored: &proto::ChainParams) -> Result<Self, Error> {
        let or_default = |value, default| if value == 0 { default } else { value };
        let params = Self {
            max_jump: or_default(stored.max_jump, Self::DEFAULT.max_jump),
            max_ooo_keys: or_default(stored.max_ooo_keys, Self::DEFAULT.max_ooo_keys),
        };
        // Lifting the jump limit (libsignal does for self sessions) would let an
        // unauthenticated message cost billions of derivations.
        if params.max_ooo_keys > MAX_OOO_KEYS_LIMIT || params.max_jump > Self::DEFAULT.max_jump {
            return Err(Error::StateDecode);
        }
        Ok(params)
    }

    fn trim_threshold(self) -> usize {
        self.max_ooo_keys as usize * 11 / 10 + 1
    }
}

#[derive(Clone)]
struct HalfChain {
    counter: u32,
    /// Empty once a send chain is retired.
    next: Zeroizing<Vec<u8>>,
    /// Skipped keys, unordered.
    skipped: Zeroizing<Vec<u8>>,
}

impl HalfChain {
    fn new(seed: &[u8]) -> Self {
        Self {
            counter: 0,
            next: Zeroizing::new(seed.to_vec()),
            skipped: Zeroizing::new(Vec::new()),
        }
    }

    fn step(next: &mut [u8], counter: &mut u32) -> (u32, Key) {
        #[cfg(test)]
        crate::ratchet::work::count(&crate::ratchet::work::SPQR_STEPS);
        *counter += 1;
        let mut okm = Zeroizing::new([0u8; 2 * KEY_LEN]);
        hkdf(
            &ZERO_SALT,
            next,
            &[&counter.to_be_bytes(), b"Signal PQ Ratchet V1 Chain Next"],
            &mut *okm,
        );
        next.copy_from_slice(&okm[..KEY_LEN]);
        (*counter, Zeroizing::new(okm[KEY_LEN..].to_vec()))
    }

    fn next_key(&mut self) -> Result<(u32, Key), Error> {
        if self.next.len() != KEY_LEN {
            return Err(Error::StateDecode);
        }
        if self.counter == u32::MAX {
            return Err(Error::KeyJump);
        }
        let (counter, key) = Self::step(&mut self.next, &mut self.counter);
        Ok((counter, key))
    }

    fn remove_record(&mut self, at: usize) {
        let last = self.skipped.len() - RECORD_LEN;
        if at != last {
            self.skipped.copy_within(last.., at);
        }
        self.skipped.truncate(last);
    }

    fn take_skipped(&mut self, at: u32, params: ChainParams) -> Result<Key, Error> {
        if at.saturating_add(params.max_ooo_keys) < self.counter {
            return Err(Error::KeyTrimmed);
        }
        let wanted = at.to_be_bytes();
        let position = (0..self.skipped.len())
            .step_by(RECORD_LEN)
            .find(|&i| self.skipped[i..i + 4] == wanted)
            .ok_or(Error::KeyAlreadyUsed)?;
        let key = Zeroizing::new(self.skipped[position + 4..position + RECORD_LEN].to_vec());
        self.remove_record(position);
        Ok(key)
    }

    fn trim(&mut self, params: ChainParams) {
        if self.skipped.len() < params.trim_threshold() * RECORD_LEN {
            return;
        }
        let horizon = self
            .counter
            .saturating_sub(params.max_ooo_keys)
            .to_be_bytes();
        let mut i = 0;
        while i < self.skipped.len() {
            if self.skipped[i..i + 4] < horizon[..] {
                self.remove_record(i);
            } else {
                i += RECORD_LEN;
            }
        }
    }

    fn key(&mut self, at: u32, params: ChainParams) -> Result<Key, Error> {
        if at < self.counter {
            return self.take_skipped(at, params);
        }
        if at == self.counter {
            return Err(Error::KeyAlreadyUsed);
        }
        if at - self.counter > params.max_jump {
            return Err(Error::KeyJump);
        }
        if self.next.len() != KEY_LEN {
            return Err(Error::StateDecode);
        }
        if at > self.counter.saturating_add(params.max_ooo_keys) {
            self.skipped.clear();
        }
        // Growing in place would leave unzeroized copies of the keys behind.
        let skipping = (at - self.counter - 1).min(params.max_ooo_keys) as usize;
        if self.skipped.capacity() < self.skipped.len() + skipping * RECORD_LEN {
            let mut grown = Zeroizing::new(Vec::with_capacity(
                self.skipped.len() + skipping * RECORD_LEN,
            ));
            grown.extend_from_slice(&self.skipped);
            self.skipped = grown;
        }
        while at > self.counter + 1 {
            let (counter, key) = Self::step(&mut self.next, &mut self.counter);
            if counter.saturating_add(params.max_ooo_keys) >= at {
                self.skipped.extend_from_slice(&counter.to_be_bytes());
                self.skipped.extend_from_slice(&key);
            }
        }
        self.trim(params);
        Ok(Self::step(&mut self.next, &mut self.counter).1)
    }

    fn to_proto(&self) -> proto::EpochDirection {
        proto::EpochDirection {
            ctr: self.counter,
            next: self.next.to_vec(),
            prev: self.skipped.to_vec(),
        }
    }

    fn from_proto(stored: &proto::EpochDirection) -> Result<Self, Error> {
        if !(stored.next.is_empty() || stored.next.len() == KEY_LEN)
            || !stored.prev.len().is_multiple_of(RECORD_LEN)
        {
            return Err(Error::StateDecode);
        }
        Ok(Self {
            counter: stored.ctr,
            next: Zeroizing::new(stored.next.clone()),
            skipped: Zeroizing::new(stored.prev.clone()),
        })
    }
}

#[derive(Clone)]
struct EpochChains {
    send: HalfChain,
    recv: HalfChain,
}

impl EpochChains {
    /// The 96 byte KDF output is `next root || A to B seed || B to A seed`.
    fn from_kdf(okm: &[u8; 96], direction: Direction) -> Self {
        let seed = |d: Direction| match d {
            Direction::A2B => &okm[32..64],
            Direction::B2A => &okm[64..96],
        };
        Self {
            send: HalfChain::new(seed(direction)),
            recv: HalfChain::new(seed(direction.other())),
        }
    }
}

#[derive(Clone)]
pub(super) struct Chain {
    direction: Direction,
    current_epoch: Epoch,
    send_epoch: Epoch,
    /// Oldest first; the last one is `current_epoch`.
    epochs: VecDeque<EpochChains>,
    next_root: Zeroizing<Vec<u8>>,
    params: ChainParams,
}

impl Chain {
    pub fn new(initial_key: &[u8], direction: Direction, params: ChainParams) -> Self {
        let mut okm = Zeroizing::new([0u8; 96]);
        hkdf(
            &ZERO_SALT,
            initial_key,
            &[b"Signal PQ Ratchet V1 Chain  Start"],
            &mut *okm,
        );
        Self {
            direction,
            current_epoch: 0,
            send_epoch: 0,
            epochs: VecDeque::from([EpochChains::from_kdf(&okm, direction)]),
            next_root: Zeroizing::new(okm[..32].to_vec()),
            params,
        }
    }

    pub fn add_epoch(&mut self, epoch: Epoch, secret: &[u8]) -> Result<(), Error> {
        let next = self
            .current_epoch
            .checked_add(1)
            .ok_or(Error::EpochOutOfRange)?;
        if epoch != next {
            return Err(Error::EpochOutOfRange);
        }
        let mut okm = Zeroizing::new([0u8; 96]);
        hkdf(
            &self.next_root,
            secret,
            &[b"Signal PQ Ratchet V1 Chain Add Epoch"],
            &mut *okm,
        );
        self.current_epoch = epoch;
        self.next_root = Zeroizing::new(okm[..32].to_vec());
        self.epochs
            .push_back(EpochChains::from_kdf(&okm, self.direction));
        Ok(())
    }

    fn position(&self, epoch: Epoch) -> Result<usize, Error> {
        let back = self
            .current_epoch
            .checked_sub(epoch)
            .ok_or(Error::EpochOutOfRange)?;
        usize::try_from(back)
            .ok()
            .and_then(|back| self.epochs.len().checked_sub(back + 1))
            .ok_or(Error::EpochOutOfRange)
    }

    /// Moving to a newer send epoch retires the older send chains and drops all
    /// but one epoch before it.
    pub fn send_key(&mut self, epoch: Epoch) -> Result<(u32, Key), Error> {
        if epoch < self.send_epoch {
            return Err(Error::EpochOutOfRange);
        }
        let mut position = self.position(epoch)?;
        if epoch != self.send_epoch {
            self.send_epoch = epoch;
            while position > EPOCHS_KEPT_BEFORE_SEND_EPOCH {
                self.epochs.pop_front();
                position -= 1;
            }
            for older in self.epochs.iter_mut().take(position) {
                older.send.next.clear();
            }
        }
        self.epochs[position].send.next_key()
    }

    /// Counter 0 of epoch 0 is what a peer on a newer SPQR version sends before
    /// any epoch completed: it yields no key, but only while few keys were used.
    pub fn recv_key(&mut self, epoch: Epoch, counter: u32, reach: Reach) -> Result<Key, Error> {
        let position = self.position(epoch)?;
        if epoch == 0 && counter == 0 {
            let used = self
                .epochs
                .iter()
                .fold(0u32, |sum, e| sum.saturating_add(e.recv.counter));
            return if used >= self.params.max_ooo_keys {
                Err(Error::KeyTrimmed)
            } else {
                Ok(Zeroizing::new(Vec::new()))
            };
        }
        let params = match reach {
            Reach::MaxJump => self.params,
            Reach::StoredKeys => ChainParams {
                max_jump: self
                    .params
                    .max_ooo_keys
                    .saturating_add(1)
                    .min(self.params.max_jump),
                ..self.params
            },
        };
        self.epochs[position].recv.key(counter, params)
    }

    pub fn to_proto(&self) -> proto::Chain {
        proto::Chain {
            direction: self.direction as i32,
            current_epoch: self.current_epoch,
            links: self
                .epochs
                .iter()
                .map(|e| proto::Epoch {
                    send: Some(e.send.to_proto()),
                    recv: Some(e.recv.to_proto()),
                })
                .collect(),
            next_root: self.next_root.to_vec(),
            send_epoch: self.send_epoch,
            params: Some(self.params.to_proto()),
        }
    }

    pub fn from_proto(stored: &proto::Chain) -> Result<Self, Error> {
        let half = |h: &Option<proto::EpochDirection>| {
            h.as_ref()
                .ok_or(Error::StateDecode)
                .and_then(HalfChain::from_proto)
        };
        if stored.links.len() > MAX_STORED_EPOCHS || stored.next_root.len() != KEY_LEN {
            return Err(Error::StateDecode);
        }
        Ok(Self {
            direction: Direction::from_proto(stored.direction)?,
            current_epoch: stored.current_epoch,
            send_epoch: stored.send_epoch,
            epochs: stored
                .links
                .iter()
                .map(|e| {
                    Ok(EpochChains {
                        send: half(&e.send)?,
                        recv: half(&e.recv)?,
                    })
                })
                .collect::<Result<_, Error>>()?,
            next_root: Zeroizing::new(stored.next_root.clone()),
            params: ChainParams::from_proto(stored.params.as_ref().ok_or(Error::StateDecode)?)?,
        })
    }
}

impl std::fmt::Debug for HalfChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HalfChain")
            .field("counter", &self.counter)
            .field("skipped", &(self.skipped.len() / RECORD_LEN))
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Chain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chain")
            .field("direction", &self.direction)
            .field("current_epoch", &self.current_epoch)
            .field("send_epoch", &self.send_epoch)
            .field("epochs", &self.epochs.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Chain, Chain) {
        (
            Chain::new(b"1", Direction::A2B, ChainParams::DEFAULT),
            Chain::new(b"1", Direction::B2A, ChainParams::DEFAULT),
        )
    }

    #[test]
    fn each_side_receives_what_the_other_sends() {
        let (mut a, mut b) = pair();
        let (counter, key) = a.send_key(0).unwrap();
        assert_eq!(counter, 1);
        assert_eq!(b.recv_key(0, 1, Reach::MaxJump).unwrap(), key);
        a.add_epoch(1, &[2]).unwrap();
        b.add_epoch(1, &[2]).unwrap();
        let sent: Vec<_> = (0..10).map(|_| a.send_key(1).unwrap()).collect();
        assert_eq!(sent[9].0, 10);
        assert_eq!(b.recv_key(1, 10, Reach::MaxJump).unwrap(), sent[9].1);
        assert_eq!(b.recv_key(1, 3, Reach::MaxJump).unwrap(), sent[2].1);
        assert!(matches!(
            b.recv_key(1, 3, Reach::MaxJump),
            Err(Error::KeyAlreadyUsed)
        ));
        assert!(matches!(
            b.recv_key(1, 10, Reach::MaxJump),
            Err(Error::KeyAlreadyUsed)
        ));
        let (counter, key) = b.send_key(1).unwrap();
        assert_eq!(a.recv_key(1, counter, Reach::MaxJump).unwrap(), key);
    }

    #[test]
    fn epochs_must_follow_each_other() {
        let (mut a, _) = pair();
        assert!(a.add_epoch(2, &[1]).is_err());
        a.add_epoch(1, &[1]).unwrap();
        assert!(a.add_epoch(1, &[1]).is_err());
    }

    #[test]
    fn jumps_and_old_keys_are_bounded() {
        let params = ChainParams {
            max_jump: 10,
            max_ooo_keys: 4,
        };
        let mut b = Chain::new(b"k", Direction::B2A, params);
        assert!(matches!(
            b.recv_key(0, 11, Reach::MaxJump),
            Err(Error::KeyJump)
        ));
        b.recv_key(0, 10, Reach::MaxJump).unwrap();
        assert!(matches!(
            b.recv_key(0, 5, Reach::MaxJump),
            Err(Error::KeyTrimmed)
        ));
        b.recv_key(0, 6, Reach::MaxJump).unwrap();
    }

    #[test]
    fn stored_keys_reach_skips_no_more_keys_than_the_chain_keeps() {
        let params = ChainParams {
            max_jump: 10,
            max_ooo_keys: 4,
        };
        let mut b = Chain::new(b"k", Direction::B2A, params);
        let reach = Reach::StoredKeys;
        assert!(matches!(b.recv_key(0, 6, reach), Err(Error::KeyJump)));
        b.recv_key(0, 5, reach).unwrap();
        b.recv_key(0, 1, reach).unwrap();
        assert!(matches!(b.recv_key(0, 11, reach), Err(Error::KeyJump)));
        b.recv_key(0, 11, Reach::MaxJump).unwrap();
    }

    #[test]
    fn sending_on_a_new_epoch_retires_the_old_ones() {
        let (mut a, _) = pair();
        for epoch in 1..=3 {
            a.add_epoch(epoch, &[epoch as u8]).unwrap();
        }
        a.send_key(3).unwrap();
        assert!(a.send_key(2).is_err());
        let stored = a.to_proto();
        assert_eq!(stored.links.len(), 2);
        assert!(stored.links[0].send.as_ref().unwrap().next.is_empty());
        let mut restored = Chain::from_proto(&stored).unwrap();
        assert!(restored.recv_key(1, 1, Reach::MaxJump).is_err());
        restored.recv_key(2, 1, Reach::MaxJump).unwrap();
    }

    #[test]
    fn default_params_are_stored_as_zero() {
        assert_eq!(
            ChainParams::DEFAULT.to_proto(),
            proto::ChainParams::default()
        );
        let tighter = ChainParams {
            max_jump: 100,
            max_ooo_keys: 10,
        };
        assert_eq!(
            ChainParams::from_proto(&tighter.to_proto()).unwrap(),
            tighter
        );
    }

    #[test]
    fn stored_limits_beyond_the_defaults_are_refused() {
        let unbounded = ChainParams {
            max_jump: u32::MAX,
            ..ChainParams::DEFAULT
        };
        assert!(ChainParams::from_proto(&unbounded.to_proto()).is_err());
        let (a, _) = pair();
        let mut stored = a.to_proto();
        stored.next_root.pop();
        assert!(Chain::from_proto(&stored).is_err());
        let mut stored = a.to_proto();
        stored.links = vec![stored.links[0].clone(); MAX_STORED_EPOCHS + 1];
        assert!(Chain::from_proto(&stored).is_err());
    }
}
