//! Exact fixed-point weights ([`Weight`]) and GCD-normalized rationals ([`Ratio`]).
//!
//! All tally, quorum, and threshold arithmetic uses checked `u64`/`u128` cross-multiplication
//! with zero floating-point operations.

use core::fmt;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::GovernorError;

/// Fixed-point voter/authority weight scaled by `10^6` (`1.0 == Weight(1_000_000)`).
///
/// Serializes compactly as its raw scaled `u64` in Canonical CBOR, and deserializes from
/// either a raw scaled `u64` or an exact decimal string (e.g., `"10.0"`, `"1.5"`).
/// Floating-point inputs are strictly rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Weight(
    /// Raw integer scaled by [`Weight::SCALE`] (`10^6`).
    pub u64,
);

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
        let (whole, frac, frac_len) = parse_unsigned_decimal(s, 6)
            .ok_or_else(|| GovernorError::InvalidWeight(s.trim().to_owned()))?;
        let whole_scaled = whole
            .checked_mul(Self::SCALE)
            .ok_or_else(|| GovernorError::InvalidWeight(s.trim().to_owned()))?;
        let frac_scaled = frac * 10u64.pow((6 - frac_len) as u32);
        whole_scaled
            .checked_add(frac_scaled)
            .map(Weight)
            .ok_or_else(|| GovernorError::InvalidWeight(s.trim().to_owned()))
    }
}

impl<'de> Deserialize<'de> for Weight {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct WeightVisitor;

        impl<'de> Visitor<'de> for WeightVisitor {
            type Value = Weight;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a raw scaled u64 weight or an exact decimal string like \"1.5\"")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(Weight(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u64::try_from(v)
                    .map(Weight)
                    .map_err(|_| E::custom(format!("weight must be non-negative, got {v}")))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Weight::parse_decimal(v).map_err(E::custom)
            }

            fn visit_f32<E: de::Error>(self, _v: f32) -> Result<Self::Value, E> {
                Err(E::custom("floating-point values are forbidden in Weight"))
            }

            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Err(E::custom("floating-point values are forbidden in Weight"))
            }
        }

        deserializer.deserialize_any(WeightVisitor)
    }
}

/// Format a scaled `u128` weight accumulator (scaled by `Weight::SCALE == 10^6`) as an exact decimal string.
pub fn format_scaled_u128(val: u128) -> String {
    let scale = Weight::SCALE as u128;
    let whole = val / scale;
    let frac = val % scale;
    if frac == 0 {
        format!("{whole}")
    } else {
        let s = format!("{frac:06}");
        format!("{whole}.{}", s.trim_end_matches('0'))
    }
}

impl fmt::Display for Weight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_scaled_u128(self.as_u128()))
    }
}

/// Exact GCD-normalized rational threshold/quorum in `[0, 1]`.
///
/// Invariants:
/// - `den > 0`
/// - `num <= den`
/// - `gcd(num, den) == 1` (with `0` canonically normalized to `0/1`)
///
/// Serializes as `{ num, den }` in Canonical CBOR, and deserializes from `{ num, den }`,
/// exact fraction/decimal strings (`"2/3"`, `"0.6"`), or exact integers `0` / `1`.
/// Floating-point inputs are strictly rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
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

    /// Parses either a fraction string (`"3/5"`, `"2/3"`, `"5/7"`) or an exact decimal (`"0.6"`, `"1"`, `"0.75"`)
    /// into a GCD-normalized `Ratio` in `[0, 1]` without floating-point arithmetic.
    pub fn parse(s: &str) -> Result<Self, GovernorError> {
        let s = s.trim();
        let err = || GovernorError::InvalidRatio(s.to_owned());

        if let Some((n_str, d_str)) = s.split_once('/') {
            let (n_str, d_str) = (n_str.trim(), d_str.trim());
            if n_str.is_empty()
                || d_str.is_empty()
                || !n_str.bytes().all(|b| b.is_ascii_digit())
                || !d_str.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(err());
            }
            let num: u64 = n_str.parse().map_err(|_| err())?;
            let den: u64 = d_str.parse().map_err(|_| err())?;
            return Self::new(num, den);
        }

        let (whole, frac, frac_len) = parse_unsigned_decimal(s, 18).ok_or_else(err)?;
        let den = 10u64.checked_pow(frac_len as u32).ok_or_else(err)?;
        let num = whole
            .checked_mul(den)
            .and_then(|v| v.checked_add(frac))
            .ok_or_else(err)?;
        Self::new(num, den)
    }

    fn cmp_ratio(self, lhs: u128, rhs: u128) -> Result<core::cmp::Ordering, GovernorError> {
        let left = lhs
            .checked_mul(self.den as u128)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        let right = (self.num as u128)
            .checked_mul(rhs)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        Ok(left.cmp(&right))
    }

    /// Checked cross-multiplied comparison: returns `lhs / rhs >= self` (i.e. `lhs * den >= num * rhs`).
    pub fn met_inclusive(self, lhs: u128, rhs: u128) -> Result<bool, GovernorError> {
        Ok(self.cmp_ratio(lhs, rhs)?.is_ge())
    }

    /// Checked cross-multiplied comparison: returns `lhs / rhs > self` (i.e. `lhs * den > num * rhs`).
    pub fn met_strict(self, lhs: u128, rhs: u128) -> Result<bool, GovernorError> {
        Ok(self.cmp_ratio(lhs, rhs)?.is_gt())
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

impl<'de> Deserialize<'de> for Ratio {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RatioVisitor;

        impl<'de> Visitor<'de> for RatioVisitor {
            type Value = Ratio;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a ratio string (e.g. \"2/3\" or \"0.6\"), integer 0 or 1, or { num, den } map",
                )
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ratio::parse(v).map_err(E::custom)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                match v {
                    0 => Ok(Ratio::ZERO),
                    1 => Ok(Ratio::ONE),
                    other => Err(E::custom(format!(
                        "ratio integer must be 0 or 1, got {other}"
                    ))),
                }
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                match v {
                    0 => Ok(Ratio::ZERO),
                    1 => Ok(Ratio::ONE),
                    other => Err(E::custom(format!(
                        "ratio integer must be 0 or 1, got {other}"
                    ))),
                }
            }

            fn visit_f32<E: de::Error>(self, _v: f32) -> Result<Self::Value, E> {
                Err(E::custom("floating-point values are forbidden in Ratio"))
            }

            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Err(E::custom("floating-point values are forbidden in Ratio"))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut num: Option<u64> = None;
                let mut den: Option<u64> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "num" => {
                            if num.is_some() {
                                return Err(de::Error::duplicate_field("num"));
                            }
                            num = Some(map.next_value()?);
                        }
                        "den" => {
                            if den.is_some() {
                                return Err(de::Error::duplicate_field("den"));
                            }
                            den = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(other, &["num", "den"]));
                        }
                    }
                }
                let num = num.ok_or_else(|| de::Error::missing_field("num"))?;
                let den = den.ok_or_else(|| de::Error::missing_field("den"))?;
                let ratio = Ratio { num, den };
                ratio.validate().map_err(de::Error::custom)?;
                Ok(ratio)
            }
        }

        deserializer.deserialize_any(RatioVisitor)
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

fn parse_unsigned_decimal(s: &str, max_frac_digits: usize) -> Option<(u64, u64, usize)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) if !i.is_empty() && !f.is_empty() => (i, f),
        Some(_) => return None,
        None => (s, ""),
    };
    if frac_part.len() > max_frac_digits
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let whole = int_part.parse().ok()?;
    let frac = if frac_part.is_empty() {
        0
    } else {
        frac_part.parse().ok()?
    };
    Some((whole, frac, frac_part.len()))
}
