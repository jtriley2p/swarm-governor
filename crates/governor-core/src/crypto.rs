//! Post-quantum signature verification (`ML-DSA-65` and `SLH-DSA-SHA2-128s`) and canonical command signing input.

use ml_dsa::{
    EncodedVerifyingKey as MlEncodedVk, MlDsa65, Signature as MlSignature, Verifier as MlVerifier,
    VerifyingKey as MlVerifyingKey,
};
use serde::Serialize;
use slh_dsa::{Sha2_128s, Signature as SlhSignature, VerifyingKey as SlhVerifyingKey};

use crate::canonical::{blake3_hash, to_canonical_cbor};
use crate::error::GovernorError;
use crate::types::{EventAuthor, EventKind, Hash, PqcPublicKey, PqcSignature, SignedCommand};

/// Domain separator for all `SignedCommand` signatures.
pub const COMMAND_SIGNING_DOMAIN: &str = "governor.cmd.v1";

#[derive(Serialize)]
struct CommandSigningInput<'a> {
    domain: &'static str,
    author: &'a EventAuthor,
    author_nonce: u64,
    #[serde(with = "crate::types::bytes32")]
    recent_checkpoint: Hash,
    kind: EventKind,
    #[serde(with = "crate::types::bytes32")]
    payload_hash: Hash,
}

/// Build the canonical CBOR signing preimage for a `SignedCommand`:
/// `CanonicalCBOR(domain="governor.cmd.v1", author, author_nonce, recent_checkpoint, kind, BLAKE3(payload))`.
pub fn command_signing_bytes(cmd: &SignedCommand) -> Result<Vec<u8>, GovernorError> {
    let payload_hash = blake3_hash(cmd.payload.as_slice());
    let input = CommandSigningInput {
        domain: COMMAND_SIGNING_DOMAIN,
        author: &cmd.author,
        author_nonce: cmd.author_nonce,
        recent_checkpoint: cmd.recent_checkpoint,
        kind: cmd.kind,
        payload_hash,
    };
    to_canonical_cbor(&input)
}

/// Pluggable post-quantum signature verifier trait.
///
/// `governor-core` holds no private keys; verification is strictly pure and deterministic.
pub trait PqcVerifier: Send + Sync {
    /// Verify an ML-DSA-65 (NIST FIPS 204) signature.
    fn verify_ml_dsa_65(&self, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GovernorError>;

    /// Verify an SLH-DSA (NIST FIPS 205, `SLH-DSA-SHA2-128s`) signature.
    fn verify_slh_dsa(&self, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GovernorError>;
}

/// Verify a `SignedCommand` against an expected `PqcPublicKey`, enforcing strict
/// algorithm-to-key binding (preventing algorithm confusion).
pub fn verify_signed_command(
    cmd: &SignedCommand,
    expected_pubkey: &PqcPublicKey,
    verifier: &dyn PqcVerifier,
) -> Result<(), GovernorError> {
    let msg = command_signing_bytes(cmd)?;
    match (expected_pubkey, &cmd.author_sig) {
        (PqcPublicKey::MlDsa65(pk), PqcSignature::MlDsa65(sig)) => {
            verifier.verify_ml_dsa_65(pk, &msg, sig)
        }
        (PqcPublicKey::SlhDsa(pk), PqcSignature::SlhDsa(sig)) => {
            verifier.verify_slh_dsa(pk, &msg, sig)
        }
        _ => Err(GovernorError::SignatureAlgorithmMismatch),
    }
}

/// Production pure-Rust NIST PQC verifier (`ml-dsa` FIPS 204 + `slh-dsa` FIPS 205).
#[derive(Debug, Default, Clone, Copy)]
pub struct RealPqcVerifier;

impl PqcVerifier for RealPqcVerifier {
    fn verify_ml_dsa_65(&self, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GovernorError> {
        let enc_vk = MlEncodedVk::<MlDsa65>::try_from(pubkey).map_err(|_| {
            GovernorError::InvalidSignature("invalid ML-DSA-65 pubkey length".into())
        })?;
        let vk = MlVerifyingKey::<MlDsa65>::decode(&enc_vk);
        let parsed_sig = MlSignature::<MlDsa65>::try_from(sig)
            .map_err(|_| GovernorError::InvalidSignature("malformed ML-DSA-65 signature".into()))?;
        vk.verify(msg, &parsed_sig)
            .map_err(|_| GovernorError::InvalidSignature("ML-DSA-65 verification failed".into()))
    }

    fn verify_slh_dsa(&self, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GovernorError> {
        let vk = SlhVerifyingKey::<Sha2_128s>::try_from(pubkey)
            .map_err(|_| GovernorError::InvalidSignature("invalid SLH-DSA pubkey length".into()))?;
        let parsed_sig = SlhSignature::<Sha2_128s>::try_from(sig)
            .map_err(|_| GovernorError::InvalidSignature("malformed SLH-DSA signature".into()))?;
        vk.verify(msg, &parsed_sig)
            .map_err(|_| GovernorError::InvalidSignature("SLH-DSA verification failed".into()))
    }
}

/// Deterministic mock verifier for fast unit tests, property tests, and large swarm simulations.
///
/// Binds algorithm, public key bytes, and canonical message bytes via BLAKE3 so forged
/// identities, wrong keys, algorithm confusion, or tampered payloads still fail.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct MockPqcVerifier;

#[cfg(any(test, feature = "test-utils"))]
impl MockPqcVerifier {
    /// Produce a deterministic mock ML-DSA-65 keypair (public key bytes).
    pub fn ml_dsa_pubkey(label: &str) -> PqcPublicKey {
        PqcPublicKey::MlDsa65(blake3_hash(format!("mock-pk-mldsa:{label}").as_bytes()).to_vec())
    }

    /// Produce a deterministic mock SLH-DSA keypair (public key bytes).
    pub fn slh_dsa_pubkey(label: &str) -> PqcPublicKey {
        PqcPublicKey::SlhDsa(blake3_hash(format!("mock-pk-slhdsa:{label}").as_bytes()).to_vec())
    }

    /// Sign a `SignedCommand` in place using the mock scheme for `pubkey`.
    pub fn sign_command(
        cmd: &mut SignedCommand,
        pubkey: &PqcPublicKey,
    ) -> Result<(), GovernorError> {
        let msg = command_signing_bytes(cmd)?;
        cmd.author_sig = match pubkey {
            PqcPublicKey::MlDsa65(pk) => PqcSignature::MlDsa65(Self::mac(b"ml-dsa-65", pk, &msg)),
            PqcPublicKey::SlhDsa(pk) => PqcSignature::SlhDsa(Self::mac(b"slh-dsa", pk, &msg)),
        };
        Ok(())
    }

    fn mac(alg: &[u8], pubkey: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut h = blake3::Hasher::new();
        h.update(b"governor.mock.sig.v1:");
        h.update(alg);
        h.update(b":");
        h.update(pubkey);
        h.update(b":");
        h.update(msg);
        h.finalize().as_bytes().to_vec()
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl PqcVerifier for MockPqcVerifier {
    fn verify_ml_dsa_65(&self, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GovernorError> {
        if sig == Self::mac(b"ml-dsa-65", pubkey, msg).as_slice() {
            Ok(())
        } else {
            Err(GovernorError::InvalidSignature(
                "mock ML-DSA-65 verification failed".into(),
            ))
        }
    }

    fn verify_slh_dsa(&self, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GovernorError> {
        if sig == Self::mac(b"slh-dsa", pubkey, msg).as_slice() {
            Ok(())
        } else {
            Err(GovernorError::InvalidSignature(
                "mock SLH-DSA verification failed".into(),
            ))
        }
    }
}
