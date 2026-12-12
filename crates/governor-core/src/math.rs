//! Exact fixed-point weights (`Weight`) and exact GCD-normalized rational numbers (`Ratio`).
//!
//! Zero floating-point arithmetic is used anywhere in `governor-core`.

use core::fmt;
use serde::{Deserialize, Serialize};

use crate::error::GovernorError;

/// Fixed-point voter/authority weight scaled by `10^6` (`1.0 == Weight(1_000_000)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Weight(pub u64);

impl Weight {
    /// Fixed-point scaling factor (`10^6`).
    pub const SCALE: u64 = 1_000_000;
    /// Zero weight (`0.0`).
    pub const ZERO: Weight = Weight(0);
    /// Unit weight (`1.0`).
    pub const ONE: Weight = Weight(Self::SCALE);
    /// Default constitutional cap (`10.0`).
    pub const DEFAULT_MAX: Weight = Weight(10 * Self::SCALE);

    /// Construct a `Weight` from a whole integer multiplier (`n * 1.0`).
    pub const fn from_int(n: u64) -> Option<Self> {
        match n.checked_mul(Self::SCALE) {
            Some(v) => Some(Weight(v)),
            None => None,
        }
    }

    /// Returns the raw scaled integer (`u64`).
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns the raw scaled integer widened to `u128`.
    #[inline]
    pub const fn as_u128(self) -> u128 {
        self.0 as u128
    }

    /// Strictly parses a non-negative integer or decimal string (up to 6 fractional digits)
    /// into a fixed-point `Weight` without using any floating-point arithmetic.
    pub fn parse_decimal(s: &str) -> Result<Self, GovernorError> {
        let s = s.trim();
        if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
            return Err(GovernorError::InvalidWeight(s.to_owned()));
        }

        let (int_part, frac_part) = match s.split_once('.') {
            Some((i, f)) => {
                if i.is_empty() || f.is_empty() || f.contains('.') {
                    return Err(GovernorError::InvalidWeight(s.to_owned()));
                }
                (i, f)
            }
            None => (s, ""),
        };

        if frac_part.len() > 6
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(GovernorError::InvalidWeight(s.to_owned()));
        }

        let whole: u64 = int_part
            .parse()
            .map_err(|_| GovernorError::InvalidWeight(s.to_owned()))?;
        let whole_scaled = whole
            .checked_mul(Self::SCALE)
            .ok_or_else(|| GovernorError::InvalidWeight(s.to_owned()))?;

        let frac_scaled: u64 = if frac_part.is_empty() {
            0
        } else {
            let mut v: u64 = frac_part
                .parse()
                .map_err(|_| GovernorError::InvalidWeight(s.to_owned()))?;
            for _ in 0..(6 - frac_part.len()) {
                v *= 10;
            }
            v
        };

        whole_scaled
            .checked_add(frac_scaled)
            .map(Weight)
            .ok_or_else(|| GovernorError::InvalidWeight(s.to_owned()))
    }
}

impl fmt::Display for Weight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0 / Self::SCALE;
        let frac = self.0 % Self::SCALE;
        if frac == 0 {
            write!(f, "{whole}")
        } else {
            let mut buf = format!("{frac:06}");
            while buf.ends_with('0') {
                buf.pop();
            }
            write!(f, "{whole}.{buf}")
        }
    }
}

/// Exact GCD-normalized rational threshold/quorum in `[0, 1]`.
///
/// Invariants:
/// - `den > 0`
/// - `num <= den`
/// - `gcd(num, den) == 1` (with `0` canonically normalized to `0/1`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ratio {
    num: u64,
    den: u64,
}

impl Ratio {
    /// `0/1` (used for lazy-consensus Sociocracy quorum or optional `min_support`).
    pub const ZERO: Ratio = Ratio { num: 0, den: 1 };
    /// `1/2` (simple majority; strict `>` comparison).
    pub const HALF: Ratio = Ratio { num: 1, den: 2 };
    /// `1/1` (unanimity).
    pub const ONE: Ratio = Ratio { num: 1, den: 1 };

    /// Construct a GCD-normalized `Ratio` in `[0, 1]`.
    pub fn new(num: u64, den: u64) -> Result<Self, GovernorError> {
        if den == 0 || num > den {
            return Err(GovernorError::InvalidRatio(format!("{num}/{den}")));
        }
        if num == 0 {
            return Ok(Self::ZERO);
        }
        let g = gcd_u64(num, den);
        Ok(Self {
            num: num / g,
            den: den / g,
        })
    }

    /// Numerator (GCD-normalized).
    #[inline]
    pub const fn num(self) -> u64 {
        self.num
    }

    /// Denominator (GCD-normalized, strictly `> 0`).
    #[inline]
    pub const fn den(self) -> u64 {
        self.den
    }

    /// Validates that internal invariants hold (useful after deserialization from untrusted bytes).
    pub fn validate(self) -> Result<(), GovernorError> {
        if self.den == 0 || self.num > self.den {
            return Err(GovernorError::InvalidRatio(format!(
                "{}/{}",
                self.num, self.den
            )));
        }
        if self.num == 0 && self.den != 1 {
            return Err(GovernorError::InvalidRatio(format!(
                "non-canonical zero ratio {}/{}",
                self.num, self.den
            )));
        }
        if self.num > 0 && gcd_u64(self.num, self.den) != 1 {
            return Err(GovernorError::InvalidRatio(format!(
                "non-normalized ratio {}/{}",
                self.num, self.den
            )));
        }
        Ok(())
    }

    /// Returns `true` if `self == 1/2`.
    #[inline]
    pub const fn is_half(self) -> bool {
        self.num == 1 && self.den == 2
    }

    /// Returns `true` if `self >= 1/2` (exact cross-multiplication).
    #[inline]
    pub const fn is_at_least_half(self) -> bool {
        (self.num as u128) * 2 >= (self.den as u128)
    }

    /// Returns `true` if `self > 1/2` (exact cross-multiplication).
    #[inline]
    pub const fn is_strictly_above_half(self) -> bool {
        (self.num as u128) * 2 > (self.den as u128)
    }

    /// Parses either a fraction string (`"3/5"`, `"2/3"`, `"5/7"`) or an exact decimal (`"0.6"`, `"1"`, `"0.75"`)
    /// into a GCD-normalized `Ratio` in `[0, 1]` without floating-point arithmetic.
    pub fn parse(s: &str) -> Result<Self, GovernorError> {
        let s = s.trim();
        if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
            return Err(GovernorError::InvalidRatio(s.to_owned()));
        }

        if let Some((n_str, d_str)) = s.split_once('/') {
            let n_str = n_str.trim();
            let d_str = d_str.trim();
            if n_str.is_empty()
                || d_str.is_empty()
                || !n_str.bytes().all(|b| b.is_ascii_digit())
                || !d_str.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(GovernorError::InvalidRatio(s.to_owned()));
            }
            let num: u64 = n_str
                .parse()
                .map_err(|_| GovernorError::InvalidRatio(s.to_owned()))?;
            let den: u64 = d_str
                .parse()
                .map_err(|_| GovernorError::InvalidRatio(s.to_owned()))?;
            return Self::new(num, den);
        }

        let (int_part, frac_part) = match s.split_once('.') {
            Some((i, f)) => {
                if i.is_empty() || f.is_empty() || f.contains('.') {
                    return Err(GovernorError::InvalidRatio(s.to_owned()));
                }
                (i, f)
            }
            None => (s, ""),
        };

        if frac_part.len() > 18
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(GovernorError::InvalidRatio(s.to_owned()));
        }

        let den = 10u64
            .checked_pow(frac_part.len() as u32)
            .ok_or_else(|| GovernorError::InvalidRatio(s.to_owned()))?;
        let whole: u64 = int_part
            .parse()
            .map_err(|_| GovernorError::InvalidRatio(s.to_owned()))?;
        let frac: u64 = if frac_part.is_empty() {
            0
        } else {
            frac_part
                .parse()
                .map_err(|_| GovernorError::InvalidRatio(s.to_owned()))?
        };
        let num = whole
            .checked_mul(den)
            .and_then(|v| v.checked_add(frac))
            .ok_or_else(|| GovernorError::InvalidRatio(s.to_owned()))?;
        Self::new(num, den)
    }

    /// Checked cross-multiplied comparison: returns `lhs / rhs >= self` (i.e. `lhs * den >= num * rhs`).
    pub fn met_inclusive(self, lhs: u128, rhs: u128) -> Result<bool, GovernorError> {
        let left = lhs
            .checked_mul(self.den as u128)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        let right = (self.num as u128)
            .checked_mul(rhs)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        Ok(left >= right)
    }

    /// Checked cross-multiplied comparison: returns `lhs / rhs > self` (i.e. `lhs * den > num * rhs`).
    pub fn met_strict(self, lhs: u128, rhs: u128) -> Result<bool, GovernorError> {
        let left = lhs
            .checked_mul(self.den as u128)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        let right = (self.num as u128)
            .checked_mul(rhs)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        Ok(left > right)
    }

    /// Enshrined threshold check for relative majority/supermajority:
    /// - When `self == 1/2`: strict `approve > reject` (ties fail).
    /// - When `self > 1/2`: inclusive `approve * (den - num) >= reject * num` (equivalent to `approve / (approve + reject) >= num / den`).
    pub fn relative_threshold_met(
        self,
        approve: u128,
        reject: u128,
    ) -> Result<bool, GovernorError> {
        if approve == 0 && reject == 0 {
            return Ok(false);
        }
        if self.is_half() {
            return Ok(approve > reject);
        }
        let complement = (self.den - self.num) as u128;
        let left = approve
            .checked_mul(complement)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        let right = reject
            .checked_mul(self.num as u128)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        Ok(left >= right)
    }

    /// Enshrined threshold check for absolute threshold:
    /// - When `self == 1/2`: strict `approve * 2 > eligible` (ties fail).
    /// - When `self > 1/2`: inclusive `approve * den >= num * eligible`.
    pub fn absolute_threshold_met(
        self,
        approve: u128,
        eligible: u128,
    ) -> Result<bool, GovernorError> {
        if eligible == 0 {
            return Ok(false);
        }
        if self.is_half() {
            self.met_strict(approve, eligible)
        } else {
            self.met_inclusive(approve, eligible)
        }
    }
}

impl Ord for Ratio {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        let lhs = (self.num as u128) * (other.den as u128);
        let rhs = (other.num as u128) * (self.den as u128);
        lhs.cmp(&rhs)
    }
}

impl PartialOrd for Ratio {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Ratio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.num, self.den)
    }
}

/// Euclidean GCD for `u64`.
pub const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}
