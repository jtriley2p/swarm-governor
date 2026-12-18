//! Deterministic Canonical CBOR (RFC 8949 §4.2) encoding, BLAKE3 hashing,
//! float-free [`CanonicalValue`] AST, and [`PluginSpec`].
//!
//! Guarantees:
//! - Zero floating-point values permitted (`FloatForbidden`).
//! - Map keys are strictly sorted in bytewise lexicographic order of their deterministic CBOR encodings.
//! - Definite-length arrays/maps/strings/bytes and shortest-form integers.

use core::fmt;
use std::collections::BTreeMap;

use ciborium::Value;
use ciborium::value::Integer;
use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::GovernorError;
use crate::types::{CanonicalBytes, Hash};

/// Maximum permitted container/tag nesting depth for CBOR decoding, canonicalization,
/// and `CanonicalValue` conversion. Prevents stack-overflow DoS from deeply nested payloads.
pub const MAX_CBOR_DEPTH: usize = 64;

/// Maximum initial element capacity pre-allocated from untrusted `SeqAccess::size_hint()`.
const MAX_SEQ_PREALLOC: usize = 1024;

/// Float-free canonical data tree that round-trips losslessly with Canonical CBOR.
///
/// Used across plugin configuration compilation, structured ballots, tally summaries,
/// and module state projections without exposing `ciborium::Value` in public APIs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CanonicalValue {
    /// CBOR `null`.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Signed/unsigned integer fitting CBOR's 64-bit major types `0` or `1`.
    Int(i128),
    /// UTF-8 text string.
    String(String),
    /// Raw byte string.
    Bytes(Vec<u8>),
    /// Ordered sequence of canonical values.
    Array(Vec<CanonicalValue>),
    /// String-keyed map with deterministic key ordering.
    Map(BTreeMap<String, CanonicalValue>),
}

impl CanonicalValue {
    /// Encode this value into deterministic RFC 8949 §4.2 Canonical CBOR bytes.
    pub fn to_cbor_bytes(&self) -> Result<CanonicalBytes, GovernorError> {
        let val = self.to_ciborium_value(0)?;
        let canon = canonicalize_value(val, 0)?;
        let mut out = Vec::new();
        ciborium::into_writer(&canon, &mut out)
            .map_err(|e| GovernorError::CanonicalEncoding(e.to_string()))?;
        Ok(CanonicalBytes(out))
    }

    /// Decode a `CanonicalValue` from CBOR bytes, rejecting floating-point values, CBOR tags,
    /// excessive nesting depth, non-string map keys, and trailing bytes.
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, GovernorError> {
        validate_cbor_depth(bytes, MAX_CBOR_DEPTH)?;
        let mut cursor = bytes;
        let val: Value = ciborium::from_reader(&mut cursor)
            .map_err(|e| GovernorError::CanonicalDecoding(e.to_string()))?;
        if !cursor.is_empty() {
            return Err(GovernorError::CanonicalDecoding(
                "unexpected trailing bytes after CBOR value".into(),
            ));
        }
        Self::from_ciborium_value(val, 0)
    }

    /// Convert any `Serialize` value into a float-free `CanonicalValue`.
    pub fn from_serialize<T: Serialize>(value: &T) -> Result<Self, GovernorError> {
        let val = Value::serialized(value)
            .map_err(|e| GovernorError::CanonicalEncoding(e.to_string()))?;
        Self::from_ciborium_value(val, 0)
    }

    /// Deserialize a typed Rust value directly from this `CanonicalValue`.
    pub fn deserialize_into<T: DeserializeOwned>(&self) -> Result<T, GovernorError> {
        let val = self.to_ciborium_value(0)?;
        val.deserialized()
            .map_err(|e| GovernorError::CanonicalDecoding(e.to_string()))
    }

    /// Returns `true` if this value is [`CanonicalValue::Null`].
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Returns the inner `bool` if this is [`CanonicalValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the inner `i128` if this is [`CanonicalValue::Int`].
    pub fn as_i128(&self) -> Option<i128> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns the inner integer narrowed to `u64` if non-negative and in range.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    }

    /// Returns the inner string slice if this is [`CanonicalValue::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the inner byte slice if this is [`CanonicalValue::Bytes`].
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// Returns the inner slice if this is [`CanonicalValue::Array`].
    pub fn as_array(&self) -> Option<&[CanonicalValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    /// Returns the inner map if this is [`CanonicalValue::Map`].
    pub fn as_map(&self) -> Option<&BTreeMap<String, CanonicalValue>> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    fn to_ciborium_value(&self, depth: usize) -> Result<Value, GovernorError> {
        if depth > MAX_CBOR_DEPTH {
            return Err(GovernorError::CanonicalEncoding(format!(
                "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
            )));
        }
        match self {
            Self::Null => Ok(Value::Null),
            Self::Bool(b) => Ok(Value::Bool(*b)),
            Self::Int(n) => {
                let integer = Integer::try_from(*n).map_err(|_| {
                    GovernorError::CanonicalEncoding(format!(
                        "integer {n} out of CBOR 64-bit signed/unsigned range"
                    ))
                })?;
                Ok(Value::Integer(integer))
            }
            Self::String(s) => Ok(Value::Text(s.clone())),
            Self::Bytes(b) => Ok(Value::Bytes(b.clone())),
            Self::Array(items) => {
                if depth + 1 > MAX_CBOR_DEPTH {
                    return Err(GovernorError::CanonicalEncoding(format!(
                        "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
                    )));
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.to_ciborium_value(depth + 1)?);
                }
                Ok(Value::Array(out))
            }
            Self::Map(entries) => {
                if depth + 1 > MAX_CBOR_DEPTH {
                    return Err(GovernorError::CanonicalEncoding(format!(
                        "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
                    )));
                }
                let mut out = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    out.push((Value::Text(k.clone()), v.to_ciborium_value(depth + 1)?));
                }
                Ok(Value::Map(out))
            }
        }
    }

    fn from_ciborium_value(val: Value, depth: usize) -> Result<Self, GovernorError> {
        if depth > MAX_CBOR_DEPTH {
            return Err(GovernorError::CanonicalDecoding(format!(
                "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
            )));
        }
        match val {
            Value::Null => Ok(Self::Null),
            Value::Bool(b) => Ok(Self::Bool(b)),
            Value::Integer(n) => Ok(Self::Int(i128::from(n))),
            Value::Float(_) => Err(GovernorError::FloatForbidden),
            Value::Text(s) => Ok(Self::String(s)),
            Value::Bytes(b) => Ok(Self::Bytes(b)),
            Value::Array(items) => {
                if depth + 1 > MAX_CBOR_DEPTH {
                    return Err(GovernorError::CanonicalDecoding(format!(
                        "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
                    )));
                }
                let mut out = Vec::with_capacity(items.len().min(MAX_SEQ_PREALLOC));
                for item in items {
                    out.push(Self::from_ciborium_value(item, depth + 1)?);
                }
                Ok(Self::Array(out))
            }
            Value::Map(entries) => {
                if depth + 1 > MAX_CBOR_DEPTH {
                    return Err(GovernorError::CanonicalDecoding(format!(
                        "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
                    )));
                }
                let mut map = BTreeMap::new();
                for (k, v) in entries {
                    let key = match k {
                        Value::Text(s) => s,
                        _ => {
                            return Err(GovernorError::CanonicalDecoding(
                                "CanonicalValue map keys must be UTF-8 strings".into(),
                            ));
                        }
                    };
                    let val = Self::from_ciborium_value(v, depth + 1)?;
                    if map.insert(key, val).is_some() {
                        return Err(GovernorError::CanonicalDecoding(
                            "duplicate map key in CanonicalValue".into(),
                        ));
                    }
                }
                Ok(Self::Map(map))
            }
            Value::Tag(tag, _) => Err(GovernorError::CanonicalDecoding(format!(
                "CBOR tag {tag} is not permitted in CanonicalValue"
            ))),
            _ => Err(GovernorError::CanonicalDecoding(
                "unsupported CBOR value variant".into(),
            )),
        }
    }
}

impl Serialize for CanonicalValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Int(n) => {
                if let Ok(u) = u64::try_from(*n) {
                    serializer.serialize_u64(u)
                } else if let Ok(i) = i64::try_from(*n) {
                    serializer.serialize_i64(i)
                } else if Integer::try_from(*n).is_ok() {
                    serializer.serialize_i128(*n)
                } else {
                    Err(serde::ser::Error::custom(format!(
                        "integer {n} out of CBOR 64-bit signed/unsigned range"
                    )))
                }
            }
            Self::String(s) => serializer.serialize_str(s),
            Self::Bytes(b) => serializer.serialize_bytes(b),
            Self::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Self::Map(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

struct CanonicalValueSeed(usize);

impl<'de> DeserializeSeed<'de> for CanonicalValueSeed {
    type Value = CanonicalValue;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        if self.0 > MAX_CBOR_DEPTH {
            return Err(de::Error::custom(format!(
                "nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
            )));
        }
        deserializer.deserialize_any(CanonicalValueVisitor(self.0))
    }
}

struct CanonicalValueVisitor(usize);

impl<'de> Visitor<'de> for CanonicalValueVisitor {
    type Value = CanonicalValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a float-free canonical value (null, bool, integer, string, bytes, array, or string-keyed map)")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(CanonicalValue::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(CanonicalValue::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        CanonicalValueSeed(self.0).deserialize(deserializer)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(CanonicalValue::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(CanonicalValue::Int(i128::from(v)))
    }

    fn visit_i128<E: de::Error>(self, v: i128) -> Result<Self::Value, E> {
        Integer::try_from(v).map_err(|_| {
            E::custom(format!(
                "integer {v} out of CBOR 64-bit signed/unsigned range"
            ))
        })?;
        Ok(CanonicalValue::Int(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(CanonicalValue::Int(i128::from(v)))
    }

    fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
        let i = i128::try_from(v).map_err(|_| {
            E::custom(format!(
                "integer {v} out of CBOR 64-bit signed/unsigned range"
            ))
        })?;
        Integer::try_from(i).map_err(|_| {
            E::custom(format!(
                "integer {v} out of CBOR 64-bit signed/unsigned range"
            ))
        })?;
        Ok(CanonicalValue::Int(i))
    }

    fn visit_f32<E: de::Error>(self, _v: f32) -> Result<Self::Value, E> {
        Err(E::custom(
            "floating-point values are forbidden in CanonicalValue",
        ))
    }

    fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
        Err(E::custom(
            "floating-point values are forbidden in CanonicalValue",
        ))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(CanonicalValue::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(CanonicalValue::String(v))
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        Ok(CanonicalValue::Bytes(v.to_vec()))
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        Ok(CanonicalValue::Bytes(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        if self.0 + 1 > MAX_CBOR_DEPTH {
            return Err(de::Error::custom(format!(
                "nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
            )));
        }
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_SEQ_PREALLOC));
        while let Some(item) = seq.next_element_seed(CanonicalValueSeed(self.0 + 1))? {
            out.push(item);
        }
        Ok(CanonicalValue::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        if self.0 + 1 > MAX_CBOR_DEPTH {
            return Err(de::Error::custom(format!(
                "nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
            )));
        }
        let mut out = BTreeMap::new();
        while let Some(k) = map.next_key::<String>()? {
            let v = map.next_value_seed(CanonicalValueSeed(self.0 + 1))?;
            if out.insert(k, v).is_some() {
                return Err(de::Error::custom("duplicate map key in CanonicalValue"));
            }
        }
        Ok(CanonicalValue::Map(out))
    }
}

impl<'de> Deserialize<'de> for CanonicalValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        CanonicalValueSeed(0).deserialize(deserializer)
    }
}

/// Self-describing plugin invocation stored inside Genesis #0 `Constitution`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSpec {
    /// Registered plugin identifier (e.g. `"std.relative_majority"`, `"std.sanction"`).
    pub kind: String,
    /// Canonical CBOR-encoded plugin configuration owned by `kind`.
    pub config: CanonicalBytes,
}

impl PluginSpec {
    /// Construct a `PluginSpec` from a plugin ID and already-canonicalized CBOR config bytes.
    pub fn new(kind: impl Into<String>, config: CanonicalBytes) -> Self {
        Self {
            kind: kind.into(),
            config,
        }
    }

    /// Construct a `PluginSpec` by encoding any float-free `Serialize` config into canonical CBOR.
    pub fn from_config<T: Serialize>(
        kind: impl Into<String>,
        config: &T,
    ) -> Result<Self, GovernorError> {
        Ok(Self {
            kind: kind.into(),
            config: CanonicalBytes(to_canonical_cbor(config)?),
        })
    }

    /// Construct a `PluginSpec` with an empty (`CanonicalValue::Null`) config payload.
    pub fn empty(kind: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            config: CanonicalBytes(
                to_canonical_cbor(&CanonicalValue::Null).expect("Null always encodes"),
            ),
        }
    }
}

/// Encode any `Serialize` value into RFC 8949 §4.2 Deterministic (Canonical) CBOR bytes.
pub fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, GovernorError> {
    let val =
        Value::serialized(value).map_err(|e| GovernorError::CanonicalEncoding(e.to_string()))?;
    let canon = canonicalize_value(val, 0)?;
    let mut out = Vec::new();
    ciborium::into_writer(&canon, &mut out)
        .map_err(|e| GovernorError::CanonicalEncoding(e.to_string()))?;
    Ok(out)
}

/// Decode a value from CBOR bytes and verify that the bytes are already in canonical form
/// with no trailing bytes and bounded nesting depth.
pub fn from_canonical_cbor<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
) -> Result<T, GovernorError> {
    validate_cbor_depth(bytes, MAX_CBOR_DEPTH)?;
    let mut cursor = bytes;
    let val: Value = ciborium::from_reader(&mut cursor)
        .map_err(|e| GovernorError::CanonicalDecoding(e.to_string()))?;
    if !cursor.is_empty() {
        return Err(GovernorError::CanonicalDecoding(
            "unexpected trailing bytes after CBOR value".into(),
        ));
    }
    reject_floats(&val, 0)?;
    let value: T = val
        .deserialized()
        .map_err(|e| GovernorError::CanonicalDecoding(e.to_string()))?;
    // Verify round-trip canonical byte equality to reject non-canonical encodings.
    let reencoded = to_canonical_cbor(&value)?;
    if reencoded != bytes {
        return Err(GovernorError::CanonicalDecoding(
            "input bytes are not in RFC 8949 canonical CBOR form".to_owned(),
        ));
    }
    Ok(value)
}

/// Decode a CBOR payload without requiring re-encoding roundtrip (for internal deserialization
/// of `CanonicalBytes` already bound by hash/signature, while still forbidding floats,
/// excessive nesting depth, and trailing bytes).
pub fn from_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GovernorError> {
    validate_cbor_depth(bytes, MAX_CBOR_DEPTH)?;
    let mut cursor = bytes;
    let val: Value = ciborium::from_reader(&mut cursor)
        .map_err(|e| GovernorError::CanonicalDecoding(e.to_string()))?;
    if !cursor.is_empty() {
        return Err(GovernorError::CanonicalDecoding(
            "unexpected trailing bytes after CBOR value".into(),
        ));
    }
    reject_floats(&val, 0)?;
    val.deserialized()
        .map_err(|e| GovernorError::CanonicalDecoding(e.to_string()))
}

/// Compute a 32-byte BLAKE3 digest over raw bytes.
#[inline]
pub fn blake3_hash(data: &[u8]) -> Hash {
    *blake3::hash(data).as_bytes()
}

/// Compute `BLAKE3(CanonicalCBOR(value))`.
pub fn canonical_hash<T: Serialize>(value: &T) -> Result<Hash, GovernorError> {
    let bytes = to_canonical_cbor(value)?;
    Ok(blake3_hash(&bytes))
}

enum CborScanFrame {
    Array(u64),
    Map {
        remaining_pairs: u64,
        expecting_value: bool,
    },
    Tag,
    IndefArray,
    IndefMap {
        expecting_value: bool,
    },
    IndefString(u8),
}

fn read_cbor_uint(bytes: &[u8], pos: &mut usize, ai: u8) -> Result<u64, GovernorError> {
    match ai {
        0..=23 => Ok(u64::from(ai)),
        24 => {
            let b = *bytes.get(*pos).ok_or_else(|| {
                GovernorError::CanonicalDecoding("unexpected end of CBOR input".into())
            })?;
            *pos += 1;
            Ok(u64::from(b))
        }
        25 => {
            let end = pos
                .checked_add(2)
                .filter(|&e| e <= bytes.len())
                .ok_or_else(|| {
                    GovernorError::CanonicalDecoding("unexpected end of CBOR input".into())
                })?;
            let val = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]);
            *pos = end;
            Ok(u64::from(val))
        }
        26 => {
            let end = pos
                .checked_add(4)
                .filter(|&e| e <= bytes.len())
                .ok_or_else(|| {
                    GovernorError::CanonicalDecoding("unexpected end of CBOR input".into())
                })?;
            let val = u32::from_be_bytes([
                bytes[*pos],
                bytes[*pos + 1],
                bytes[*pos + 2],
                bytes[*pos + 3],
            ]);
            *pos = end;
            Ok(u64::from(val))
        }
        27 => {
            let end = pos
                .checked_add(8)
                .filter(|&e| e <= bytes.len())
                .ok_or_else(|| {
                    GovernorError::CanonicalDecoding("unexpected end of CBOR input".into())
                })?;
            let val = u64::from_be_bytes([
                bytes[*pos],
                bytes[*pos + 1],
                bytes[*pos + 2],
                bytes[*pos + 3],
                bytes[*pos + 4],
                bytes[*pos + 5],
                bytes[*pos + 6],
                bytes[*pos + 7],
            ]);
            *pos = end;
            Ok(val)
        }
        _ => Err(GovernorError::CanonicalDecoding(format!(
            "invalid CBOR additional info {ai}"
        ))),
    }
}

fn complete_scan_item(stack: &mut Vec<CborScanFrame>, top_done: &mut bool) {
    loop {
        match stack.last_mut() {
            None => {
                *top_done = true;
                break;
            }
            Some(CborScanFrame::Tag) => {
                stack.pop();
            }
            Some(CborScanFrame::Array(rem)) => {
                *rem -= 1;
                if *rem == 0 {
                    stack.pop();
                } else {
                    break;
                }
            }
            Some(CborScanFrame::Map {
                remaining_pairs,
                expecting_value,
            }) => {
                if !*expecting_value {
                    *expecting_value = true;
                    break;
                } else {
                    *expecting_value = false;
                    *remaining_pairs -= 1;
                    if *remaining_pairs == 0 {
                        stack.pop();
                    } else {
                        break;
                    }
                }
            }
            Some(CborScanFrame::IndefArray) => break,
            Some(CborScanFrame::IndefMap { expecting_value }) => {
                *expecting_value = !*expecting_value;
                break;
            }
            Some(CborScanFrame::IndefString(_)) => break,
        }
    }
}

/// Non-recursive RFC 8949 wire pre-validator that bounds container/tag nesting depth
/// before invoking `ciborium::from_reader`, preventing stack-overflow DoS.
fn validate_cbor_depth(bytes: &[u8], max_depth: usize) -> Result<(), GovernorError> {
    let mut pos: usize = 0;
    let mut stack: Vec<CborScanFrame> = Vec::new();
    let mut top_done = false;

    while !top_done {
        let head = *bytes.get(pos).ok_or_else(|| {
            GovernorError::CanonicalDecoding("unexpected end of CBOR input".into())
        })?;
        pos += 1;
        let major = head >> 5;
        let ai = head & 0x1f;

        if head == 0xff {
            match stack.pop() {
                Some(CborScanFrame::IndefArray) | Some(CborScanFrame::IndefString(_)) => {
                    complete_scan_item(&mut stack, &mut top_done);
                    continue;
                }
                Some(CborScanFrame::IndefMap {
                    expecting_value: false,
                }) => {
                    complete_scan_item(&mut stack, &mut top_done);
                    continue;
                }
                _ => {
                    return Err(GovernorError::CanonicalDecoding(
                        "unexpected CBOR break byte".into(),
                    ));
                }
            }
        }

        if let Some(CborScanFrame::IndefString(expected_major)) = stack.last() {
            if major != *expected_major || ai == 31 {
                return Err(GovernorError::CanonicalDecoding(
                    "invalid chunk inside indefinite-length CBOR string".into(),
                ));
            }
            let len = read_cbor_uint(bytes, &mut pos, ai)?;
            let len_usize = usize::try_from(len)
                .map_err(|_| GovernorError::CanonicalDecoding("CBOR length overflow".into()))?;
            pos = pos
                .checked_add(len_usize)
                .filter(|&e| e <= bytes.len())
                .ok_or_else(|| {
                    GovernorError::CanonicalDecoding("unexpected end of CBOR input".into())
                })?;
            continue;
        }

        match major {
            0 | 1 => {
                let _ = read_cbor_uint(bytes, &mut pos, ai)?;
                complete_scan_item(&mut stack, &mut top_done);
            }
            2 | 3 => {
                if ai == 31 {
                    if stack.len() + 1 > max_depth {
                        return Err(GovernorError::CanonicalDecoding(format!(
                            "CBOR nesting depth exceeds maximum of {max_depth}"
                        )));
                    }
                    stack.push(CborScanFrame::IndefString(major));
                } else {
                    let len = read_cbor_uint(bytes, &mut pos, ai)?;
                    let len_usize = usize::try_from(len).map_err(|_| {
                        GovernorError::CanonicalDecoding("CBOR length overflow".into())
                    })?;
                    pos = pos
                        .checked_add(len_usize)
                        .filter(|&e| e <= bytes.len())
                        .ok_or_else(|| {
                            GovernorError::CanonicalDecoding("unexpected end of CBOR input".into())
                        })?;
                    complete_scan_item(&mut stack, &mut top_done);
                }
            }
            4 => {
                if stack.len() + 1 > max_depth {
                    return Err(GovernorError::CanonicalDecoding(format!(
                        "CBOR nesting depth exceeds maximum of {max_depth}"
                    )));
                }
                if ai == 31 {
                    stack.push(CborScanFrame::IndefArray);
                } else {
                    let len = read_cbor_uint(bytes, &mut pos, ai)?;
                    if len == 0 {
                        complete_scan_item(&mut stack, &mut top_done);
                    } else {
                        stack.push(CborScanFrame::Array(len));
                    }
                }
            }
            5 => {
                if stack.len() + 1 > max_depth {
                    return Err(GovernorError::CanonicalDecoding(format!(
                        "CBOR nesting depth exceeds maximum of {max_depth}"
                    )));
                }
                if ai == 31 {
                    stack.push(CborScanFrame::IndefMap {
                        expecting_value: false,
                    });
                } else {
                    let len = read_cbor_uint(bytes, &mut pos, ai)?;
                    if len == 0 {
                        complete_scan_item(&mut stack, &mut top_done);
                    } else {
                        stack.push(CborScanFrame::Map {
                            remaining_pairs: len,
                            expecting_value: false,
                        });
                    }
                }
            }
            6 => {
                if stack.len() + 1 > max_depth {
                    return Err(GovernorError::CanonicalDecoding(format!(
                        "CBOR nesting depth exceeds maximum of {max_depth}"
                    )));
                }
                let _ = read_cbor_uint(bytes, &mut pos, ai)?;
                stack.push(CborScanFrame::Tag);
            }
            7 => {
                let extra = match ai {
                    0..=23 => 0,
                    24 => 1,
                    25 => 2,
                    26 => 4,
                    27 => 8,
                    _ => {
                        return Err(GovernorError::CanonicalDecoding(format!(
                            "invalid CBOR simple/float additional info {ai}"
                        )));
                    }
                };
                pos = pos
                    .checked_add(extra)
                    .filter(|&e| e <= bytes.len())
                    .ok_or_else(|| {
                        GovernorError::CanonicalDecoding("unexpected end of CBOR input".into())
                    })?;
                complete_scan_item(&mut stack, &mut top_done);
            }
            _ => unreachable!("3-bit major type"),
        }
    }

    Ok(())
}

fn reject_floats(val: &Value, depth: usize) -> Result<(), GovernorError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(GovernorError::CanonicalDecoding(format!(
            "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
        )));
    }
    match val {
        Value::Float(_) => Err(GovernorError::FloatForbidden),
        Value::Array(items) => {
            if depth + 1 > MAX_CBOR_DEPTH {
                return Err(GovernorError::CanonicalDecoding(format!(
                    "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
                )));
            }
            for item in items {
                reject_floats(item, depth + 1)?;
            }
            Ok(())
        }
        Value::Map(entries) => {
            if depth + 1 > MAX_CBOR_DEPTH {
                return Err(GovernorError::CanonicalDecoding(format!(
                    "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
                )));
            }
            for (k, v) in entries {
                reject_floats(k, depth + 1)?;
                reject_floats(v, depth + 1)?;
            }
            Ok(())
        }
        Value::Tag(_, inner) => reject_floats(inner, depth + 1),
        _ => Ok(()),
    }
}

fn canonicalize_value(val: Value, depth: usize) -> Result<Value, GovernorError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(GovernorError::CanonicalEncoding(format!(
            "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
        )));
    }
    match val {
        Value::Float(_) => Err(GovernorError::FloatForbidden),
        Value::Array(items) => {
            if depth + 1 > MAX_CBOR_DEPTH {
                return Err(GovernorError::CanonicalEncoding(format!(
                    "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
                )));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            if depth + 1 > MAX_CBOR_DEPTH {
                return Err(GovernorError::CanonicalEncoding(format!(
                    "CBOR nesting depth exceeds maximum of {MAX_CBOR_DEPTH}"
                )));
            }
            let mut encoded_entries: Vec<(Vec<u8>, Value, Value)> =
                Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = canonicalize_value(k, depth + 1)?;
                let cv = canonicalize_value(v, depth + 1)?;
                let mut key_bytes = Vec::new();
                ciborium::into_writer(&ck, &mut key_bytes)
                    .map_err(|e| GovernorError::CanonicalEncoding(e.to_string()))?;
                encoded_entries.push((key_bytes, ck, cv));
            }
            // RFC 8949 §4.2.1: bytewise lexicographic order of deterministic encoded keys.
            encoded_entries.sort_by(|a, b| a.0.cmp(&b.0));
            // Reject duplicate keys after canonicalization.
            for win in encoded_entries.windows(2) {
                if win[0].0 == win[1].0 {
                    return Err(GovernorError::CanonicalEncoding(
                        "duplicate map key in canonical CBOR".to_owned(),
                    ));
                }
            }
            let sorted = encoded_entries
                .into_iter()
                .map(|(_, k, v)| (k, v))
                .collect();
            Ok(Value::Map(sorted))
        }
        Value::Tag(tag, inner) => Ok(Value::Tag(
            tag,
            Box::new(canonicalize_value(*inner, depth + 1)?),
        )),
        other => Ok(other),
    }
}
