//! Deterministic Canonical CBOR (RFC 8949 §4.2) encoding and BLAKE3 hashing.
//!
//! Guarantees:
//! - Zero floating-point values permitted (`FloatForbidden`).
//! - Map keys are strictly sorted in bytewise lexicographic order of their deterministic CBOR encodings.
//! - Definite-length arrays/maps/strings/bytes and shortest-form integers.

use ciborium::Value;
use serde::{Serialize, de::DeserializeOwned};

use crate::error::GovernorError;
use crate::types::Hash;

/// Encode any `Serialize` value into RFC 8949 §4.2 Deterministic (Canonical) CBOR bytes.
pub fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, GovernorError> {
    let val =
        Value::serialized(value).map_err(|e| GovernorError::CanonicalEncoding(e.to_string()))?;
    let canon = canonicalize_value(val)?;
    let mut out = Vec::new();
    ciborium::into_writer(&canon, &mut out)
        .map_err(|e| GovernorError::CanonicalEncoding(e.to_string()))?;
    Ok(out)
}

/// Decode a value from CBOR bytes and verify that the bytes are already in canonical form.
pub fn from_canonical_cbor<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
) -> Result<T, GovernorError> {
    let value: T = ciborium::from_reader(bytes)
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
/// of `CanonicalBytes` already bound by hash/signature, while still forbidding floats).
pub fn from_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GovernorError> {
    let val: Value = ciborium::from_reader(bytes)
        .map_err(|e| GovernorError::CanonicalDecoding(e.to_string()))?;
    reject_floats(&val)?;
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

fn reject_floats(val: &Value) -> Result<(), GovernorError> {
    match val {
        Value::Float(_) => Err(GovernorError::FloatForbidden),
        Value::Array(items) => {
            for item in items {
                reject_floats(item)?;
            }
            Ok(())
        }
        Value::Map(entries) => {
            for (k, v) in entries {
                reject_floats(k)?;
                reject_floats(v)?;
            }
            Ok(())
        }
        Value::Tag(_, inner) => reject_floats(inner),
        _ => Ok(()),
    }
}

fn canonicalize_value(val: Value) -> Result<Value, GovernorError> {
    match val {
        Value::Float(_) => Err(GovernorError::FloatForbidden),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            let mut encoded_entries: Vec<(Vec<u8>, Value, Value)> =
                Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = canonicalize_value(k)?;
                let cv = canonicalize_value(v)?;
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
        Value::Tag(tag, inner) => Ok(Value::Tag(tag, Box::new(canonicalize_value(*inner)?))),
        other => Ok(other),
    }
}
