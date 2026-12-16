//! zkgroup times: whole seconds since the Unix epoch, serialized as a little-endian `u64`.

use curve25519_dalek::scalar::Scalar;

use super::sho::{sho, ShoApi, ShoExt};
use super::wire::{Reader, Wire};
use super::zkcredential::attributes::ClearAttribute;

pub const SECONDS_PER_DAY: u64 = 24 * SECONDS_PER_HOUR;
const SECONDS_PER_HOUR: u64 = 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    pub const fn from_epoch_seconds(seconds: u64) -> Self {
        Self(seconds)
    }

    pub const fn epoch_seconds(self) -> u64 {
        self.0
    }

    pub const fn is_day_aligned(self) -> bool {
        self.0.is_multiple_of(SECONDS_PER_DAY)
    }

    pub fn checked_add_seconds(self, seconds: u64) -> Option<Self> {
        self.0.checked_add(seconds).map(Self)
    }

    pub fn checked_sub_seconds(self, seconds: u64) -> Option<Self> {
        self.0.checked_sub(seconds).map(Self)
    }

    /// The scalar that encodes this time as a legacy credential attribute.
    pub(crate) fn to_scalar(self) -> Scalar {
        sho(
            b"Signal_ZKGroup_20220524_Timestamp_Calc_m",
            &self.0.to_be_bytes(),
        )
        .get_scalar()
    }

    pub(crate) fn to_be_bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }

    /// Seconds from `before` to `self`, or zero when `self` is not later.
    pub fn saturating_seconds_since(self, before: Self) -> u64 {
        self.0.saturating_sub(before.0)
    }
}

impl From<std::time::SystemTime> for Timestamp {
    fn from(time: std::time::SystemTime) -> Self {
        Self(
            time.duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        )
    }
}

impl From<Timestamp> for std::time::SystemTime {
    fn from(time: Timestamp) -> Self {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(time.0)
    }
}

impl Wire for Timestamp {
    fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out)
    }
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        u64::read(reader).map(Self)
    }
}

impl ClearAttribute for Timestamp {
    fn absorb_into(&self, sho: &mut dyn ShoApi) {
        self.0.absorb_into(sho)
    }
}

/// The end of the next day, or of the day after when that is less than 25 hours away, so an
/// issued expiration always leaves a full day of use.
pub(crate) fn default_expiration(now: Timestamp) -> Timestamp {
    let start_of_day = now.0 - now.0 % SECONDS_PER_DAY;
    let mut expiration = start_of_day + 2 * SECONDS_PER_DAY;
    if expiration - now.0 < SECONDS_PER_DAY + SECONDS_PER_HOUR {
        expiration += SECONDS_PER_DAY;
    }
    Timestamp(expiration)
}

/// The client-side bounds on a server-chosen expiration: a misaligned or far-future value could
/// fingerprint the client, and two hours absorb clock skew and a wrong summer-time setting.
pub(crate) fn is_acceptable_expiration(expiration: Timestamp, now: Timestamp) -> bool {
    let remaining = expiration.saturating_seconds_since(now);
    expiration.is_day_aligned() && (2 * SECONDS_PER_HOUR..=7 * SECONDS_PER_DAY).contains(&remaining)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2023-04-13 00:00:00 UTC, libsignal's `DAY_ALIGNED_TIMESTAMP`.
    const DAY: Timestamp = Timestamp::from_epoch_seconds(1_681_344_000);

    fn at(offset: u64) -> Timestamp {
        DAY.checked_add_seconds(offset).unwrap()
    }

    #[test]
    fn default_expiration_leaves_at_least_a_day() {
        assert_eq!(default_expiration(DAY), at(2 * SECONDS_PER_DAY));
        assert_eq!(
            default_expiration(at(22 * SECONDS_PER_HOUR)),
            at(2 * SECONDS_PER_DAY)
        );
        assert_eq!(
            default_expiration(at(23 * SECONDS_PER_HOUR + 1)),
            at(3 * SECONDS_PER_DAY)
        );
    }

    #[test]
    fn expirations_must_be_aligned_and_between_two_hours_and_a_week_away() {
        assert!(is_acceptable_expiration(at(SECONDS_PER_DAY), DAY));
        assert!(is_acceptable_expiration(at(7 * SECONDS_PER_DAY), DAY));
        assert!(is_acceptable_expiration(
            at(SECONDS_PER_DAY),
            at(22 * SECONDS_PER_HOUR)
        ));
        assert!(!is_acceptable_expiration(
            at(SECONDS_PER_DAY),
            at(22 * SECONDS_PER_HOUR + 1)
        ));
        assert!(!is_acceptable_expiration(DAY, DAY));
        assert!(!is_acceptable_expiration(DAY, at(SECONDS_PER_DAY)));
        assert!(!is_acceptable_expiration(at(1), DAY));
        assert!(!is_acceptable_expiration(at(8 * SECONDS_PER_DAY), DAY));
    }

    #[test]
    fn serializes_as_little_endian_seconds() {
        assert_eq!(
            crate::zkgroup::wire::serialize(&Timestamp(0x0102)),
            [2, 1, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn day_alignment_and_arithmetic() {
        let day = Timestamp::from_epoch_seconds(3 * SECONDS_PER_DAY);
        assert!(day.is_day_aligned());
        assert!(!day.checked_add_seconds(1).unwrap().is_day_aligned());
        assert_eq!(
            Timestamp::from_epoch_seconds(0).checked_sub_seconds(1),
            None
        );
        assert_eq!(
            Timestamp::from_epoch_seconds(u64::MAX).checked_add_seconds(1),
            None
        );
        assert_eq!(
            day.saturating_seconds_since(day.checked_add_seconds(5).unwrap()),
            0
        );
        assert_eq!(
            day.checked_add_seconds(5)
                .unwrap()
                .saturating_seconds_since(day),
            5
        );
    }
}
