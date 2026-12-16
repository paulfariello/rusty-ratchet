//! GF(2^16) with the primitive polynomial x^16 + x^12 + x^3 + x + 1, the field the
//! SPQR erasure code works in. Inputs are public (keys and ciphertexts), but the
//! arithmetic is branch free anyway.

use std::ops::{Add, Div, Mul, Sub};

const POLY: u32 = 0x1100b;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Gf16(pub u16);

impl Gf16 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    fn carryless_mul(a: u16, b: u16) -> u32 {
        let mut acc = 0u32;
        for bit in 0..16 {
            let mask = 0u32.wrapping_sub(u32::from((b >> bit) & 1));
            acc ^= (u32::from(a) << bit) & mask;
        }
        acc
    }

    fn reduce(mut value: u32) -> u16 {
        for bit in (16..32).rev() {
            let mask = 0u32.wrapping_sub((value >> bit) & 1);
            value ^= (POLY << (bit - 16)) & mask;
        }
        value as u16
    }

    /// a^(2^16 - 2), which is a^-1 for a != 0 since the multiplicative group has order 2^16 - 1.
    fn inverse(self) -> Self {
        let mut result = Self::ONE;
        let mut base = self;
        let mut exponent: u32 = 0xfffe;
        while exponent > 0 {
            if exponent & 1 == 1 {
                result = result * base;
            }
            base = base * base;
            exponent >>= 1;
        }
        result
    }
}

impl Add for Gf16 {
    type Output = Self;
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn add(self, other: Self) -> Self {
        Self(self.0 ^ other.0)
    }
}

impl Sub for Gf16 {
    type Output = Self;
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn sub(self, other: Self) -> Self {
        Self(self.0 ^ other.0)
    }
}

impl Mul for Gf16 {
    type Output = Self;
    fn mul(self, other: Self) -> Self {
        Self(Self::reduce(Self::carryless_mul(self.0, other.0)))
    }
}

impl Div for Gf16 {
    type Output = Self;
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn div(self, other: Self) -> Self {
        self * other.inverse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiplication_reduces_by_the_field_polynomial() {
        assert_eq!(Gf16(0x8000) * Gf16(2), Gf16(0x100b));
        assert_eq!(Gf16(3) * Gf16(7), Gf16(9));
        assert_eq!(Gf16(0x1234) * Gf16::ONE, Gf16(0x1234));
        assert_eq!(Gf16(0x1234) * Gf16::ZERO, Gf16::ZERO);
    }

    #[test]
    fn every_nonzero_element_has_an_inverse() {
        for value in (1..=u16::MAX).step_by(97) {
            let a = Gf16(value);
            assert_eq!(a * a.inverse(), Gf16::ONE, "{value:#x}");
            assert_eq!((a * Gf16(0xbeef)) / a, Gf16(0xbeef));
        }
    }

    #[test]
    fn x_generates_the_whole_multiplicative_group() {
        let mut power = Gf16::ONE;
        for step in 1..=0xffffu32 {
            power = power * Gf16(2);
            assert!(power != Gf16::ONE || step == 0xffff, "order {step}");
        }
        assert_eq!(power, Gf16::ONE);
    }
}
