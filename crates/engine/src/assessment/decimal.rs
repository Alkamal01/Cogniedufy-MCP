// SPDX-License-Identifier: MIT

//! Exact decimal arithmetic over the canonical shortest representation of
//! stored `f64` values (Go's `decimal()` helper over `big.Rat`).

use std::cmp::Ordering;

use num_bigint::BigInt;
use num_traits::{One, Zero};

/// `mantissa * 10^exponent`, exact.
#[derive(Clone, Debug)]
pub(crate) struct Decimal {
    mantissa: BigInt,
    exponent: i32,
}

impl Decimal {
    pub(crate) fn zero() -> Self {
        Decimal {
            mantissa: BigInt::zero(),
            exponent: 0,
        }
    }

    /// Exact decimal of the shortest round-trip representation of `v`.
    /// `None` for non-finite values (Go panics there).
    pub(crate) fn from_f64(v: f64) -> Option<Self> {
        if !v.is_finite() {
            return None;
        }
        if v == 0.0 {
            return Some(Self::zero());
        }
        let sci = format!("{:e}", v);
        let (mantissa, exp) = sci.split_once('e')?;
        let exp: i32 = exp.parse().ok()?;
        let negative = mantissa.starts_with('-');
        let digits: String = mantissa.chars().filter(|c| c.is_ascii_digit()).collect();
        let mut m: BigInt = digits.parse().ok()?;
        if negative {
            m = -m;
        }
        Some(Decimal {
            mantissa: m,
            exponent: exp - (digits.len() as i32 - 1),
        })
    }

    fn scaled_to(&self, exponent: i32) -> BigInt {
        debug_assert!(exponent <= self.exponent);
        let shift = (self.exponent - exponent) as u32;
        &self.mantissa * pow10(shift)
    }

    pub(crate) fn add(&self, other: &Decimal) -> Decimal {
        let e = self.exponent.min(other.exponent);
        Decimal {
            mantissa: self.scaled_to(e) + other.scaled_to(e),
            exponent: e,
        }
    }

    /// Multiplies by `num / 10^den_pow10`.
    pub(crate) fn mul_frac10(&self, num: i64, den_pow10: i32) -> Decimal {
        Decimal {
            mantissa: &self.mantissa * BigInt::from(num),
            exponent: self.exponent - den_pow10,
        }
    }

    pub(crate) fn cmp(&self, other: &Decimal) -> Ordering {
        let e = self.exponent.min(other.exponent);
        self.scaled_to(e).cmp(&other.scaled_to(e))
    }

    /// Nearest `f64` (ties to even), like `big.Rat.Float64`.
    pub(crate) fn to_f64(&self) -> f64 {
        if self.mantissa.is_zero() {
            return 0.0;
        }
        format!("{}e{}", self.mantissa, self.exponent)
            .parse()
            .unwrap_or(f64::NAN)
    }
}

fn pow10(n: u32) -> BigInt {
    let mut r = BigInt::one();
    let ten = BigInt::from(10);
    for _ in 0..n {
        r *= &ten;
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_sum_does_not_drift() {
        let mut total = Decimal::zero();
        for _ in 0..10 {
            total = total.add(&Decimal::from_f64(0.1).unwrap());
        }
        assert_eq!(total.cmp(&Decimal::from_f64(1.0).unwrap()), Ordering::Equal);
        assert_eq!(total.to_f64(), 1.0);
    }
}
