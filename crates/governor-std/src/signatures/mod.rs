//! Standard pure-Rust [`SignatureScheme`] plugins for `governor-core`:
//! - `ml-dsa-65` (`MlDsa65Scheme`, NIST FIPS 204, feature `pqc`)
//! - `slh-dsa-sha2-128s` (`SlhDsaScheme`, NIST FIPS 205, feature `pqc`)
//! - `ecdsa-p384` (`EcdsaP384Scheme`, NIST FIPS 186-5, feature `ecdsa-p384`)

use std::sync::Arc;

use governor_core::{EngineBuilder, GovernorError, KeyRole, PublicKey, SignatureScheme};

#[cfg(feature = "pqc")]
use ml_dsa::{
    EncodedVerifyingKey as MlEncodedVk, MlDsa65, Signature as MlSignature, Verifier as _,
    VerifyingKey as MlVerifyingKey,
};
#[cfg(all(feature = "ecdsa-p384", not(feature = "pqc")))]
use p384::ecdsa::signature::Verifier as _;
#[cfg(feature = "ecdsa-p384")]
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
#[cfg(feature = "pqc")]
use slh_dsa::{Sha2_128s, Signature as SlhSignature, VerifyingKey as SlhVerifyingKey};

/// Canonical algorithm identifier for NIST FIPS 204 ML-DSA-65.
pub const ALG_ML_DSA_65: &str = "ml-dsa-65";
/// Canonical algorithm identifier for NIST FIPS 205 SLH-DSA-SHA2-128s.
pub const ALG_SLH_DSA: &str = "slh-dsa-sha2-128s";
/// Canonical algorithm identifier for NIST FIPS 186-5 ECDSA P-384 (`secp384r1` + SHA-384).
pub const ALG_ECDSA_P384: &str = "ecdsa-p384";

/// Expected byte length of a canonical SEC1 compressed NIST P-384 verifying key.
pub const ECDSA_P384_COMPRESSED_PUBKEY_LEN: usize = 49;
/// Expected byte length of a fixed-width `(r || s)` ECDSA P-384 signature.
pub const ECDSA_P384_SIGNATURE_LEN: usize = 96;

/// NIST FIPS 204 ML-DSA-65 signature scheme (permitted for `Agent` and `ServerOperational`).
#[cfg(feature = "pqc")]
#[derive(Debug, Default, Clone, Copy)]
pub struct MlDsa65Scheme;

#[cfg(feature = "pqc")]
impl SignatureScheme for MlDsa65Scheme {
    fn id(&self) -> &'static str {
        ALG_ML_DSA_65
    }

    fn supports_role(&self, role: KeyRole) -> bool {
        matches!(role, KeyRole::Agent | KeyRole::ServerOperational)
    }

    fn validate_pubkey(&self, pubkey: &[u8]) -> Result<(), GovernorError> {
        MlEncodedVk::<MlDsa65>::try_from(pubkey).map_err(|_| {
            GovernorError::InvalidSignature("invalid ML-DSA-65 pubkey length".into())
        })?;
        Ok(())
    }

    fn verify(&self, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GovernorError> {
        let enc_vk = MlEncodedVk::<MlDsa65>::try_from(pubkey).map_err(|_| {
            GovernorError::InvalidSignature("invalid ML-DSA-65 pubkey length".into())
        })?;
        let vk = MlVerifyingKey::<MlDsa65>::decode(&enc_vk);
        let parsed_sig = MlSignature::<MlDsa65>::try_from(sig)
            .map_err(|_| GovernorError::InvalidSignature("malformed ML-DSA-65 signature".into()))?;
        vk.verify(msg, &parsed_sig)
            .map_err(|_| GovernorError::InvalidSignature("ML-DSA-65 verification failed".into()))
    }
}

/// NIST FIPS 205 SLH-DSA-SHA2-128s signature scheme (permitted for `HumanRoot` and `ServerCheckpoint`).
#[cfg(feature = "pqc")]
#[derive(Debug, Default, Clone, Copy)]
pub struct SlhDsaScheme;

#[cfg(feature = "pqc")]
impl SignatureScheme for SlhDsaScheme {
    fn id(&self) -> &'static str {
        ALG_SLH_DSA
    }

    fn supports_role(&self, role: KeyRole) -> bool {
        matches!(role, KeyRole::HumanRoot | KeyRole::ServerCheckpoint)
    }

    fn validate_pubkey(&self, pubkey: &[u8]) -> Result<(), GovernorError> {
        SlhVerifyingKey::<Sha2_128s>::try_from(pubkey)
            .map_err(|_| GovernorError::InvalidSignature("invalid SLH-DSA pubkey length".into()))?;
        Ok(())
    }

    fn verify(&self, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GovernorError> {
        let vk = SlhVerifyingKey::<Sha2_128s>::try_from(pubkey)
            .map_err(|_| GovernorError::InvalidSignature("invalid SLH-DSA pubkey length".into()))?;
        let parsed_sig = SlhSignature::<Sha2_128s>::try_from(sig)
            .map_err(|_| GovernorError::InvalidSignature("malformed SLH-DSA signature".into()))?;
        vk.verify(msg, &parsed_sig)
            .map_err(|_| GovernorError::InvalidSignature("SLH-DSA verification failed".into()))
    }
}

/// NIST FIPS 186-5 ECDSA P-384 (`secp384r1` + SHA-384) signature scheme (permitted for all key roles).
///
/// Enforces canonical 49-byte SEC1 compressed public keys and 96-byte low-S normalized signatures.
#[cfg(feature = "ecdsa-p384")]
#[derive(Debug, Default, Clone, Copy)]
pub struct EcdsaP384Scheme;

#[cfg(feature = "ecdsa-p384")]
impl SignatureScheme for EcdsaP384Scheme {
    fn id(&self) -> &'static str {
        ALG_ECDSA_P384
    }

    fn supports_role(&self, _role: KeyRole) -> bool {
        true
    }

    fn validate_pubkey(&self, pubkey: &[u8]) -> Result<(), GovernorError> {
        if pubkey.len() != ECDSA_P384_COMPRESSED_PUBKEY_LEN
            || !matches!(pubkey[0], 0x02 | 0x03)
        {
            return Err(GovernorError::InvalidSignature(
                "ECDSA P-384 pubkey must be a 49-byte SEC1 compressed point".into(),
            ));
        }
        P384VerifyingKey::from_sec1_bytes(pubkey)
            .map_err(|_| GovernorError::InvalidSignature("invalid ECDSA P-384 pubkey".into()))?;
        Ok(())
    }

    fn verify(&self, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GovernorError> {
        if pubkey.len() != ECDSA_P384_COMPRESSED_PUBKEY_LEN
            || !matches!(pubkey[0], 0x02 | 0x03)
        {
            return Err(GovernorError::InvalidSignature(
                "ECDSA P-384 pubkey must be a 49-byte SEC1 compressed point".into(),
            ));
        }
        let vk = P384VerifyingKey::from_sec1_bytes(pubkey)
            .map_err(|_| GovernorError::InvalidSignature("invalid ECDSA P-384 pubkey".into()))?;
        if sig.len() != ECDSA_P384_SIGNATURE_LEN {
            return Err(GovernorError::InvalidSignature(
                "ECDSA P-384 signature must be 96 bytes".into(),
            ));
        }
        let parsed_sig = P384Signature::from_slice(sig).map_err(|_| {
            GovernorError::InvalidSignature("malformed ECDSA P-384 signature".into())
        })?;
        // Reject high-S signatures to prevent signature malleability in event_hash.
        if parsed_sig.normalize_s() != parsed_sig {
            return Err(GovernorError::InvalidSignature(
                "non-canonical high-S ECDSA P-384 signature".into(),
            ));
        }
        vk.verify(msg, &parsed_sig)
            .map_err(|_| GovernorError::InvalidSignature("ECDSA P-384 verification failed".into()))
    }
}

/// Register all feature-enabled standard [`SignatureScheme`]s onto `builder`.
#[allow(unused_mut)]
pub fn register_std_signatures(mut builder: EngineBuilder) -> EngineBuilder {
    #[cfg(feature = "pqc")]
    {
        builder = builder
            .with_signature_scheme(Arc::new(MlDsa65Scheme))
            .with_signature_scheme(Arc::new(SlhDsaScheme));
    }
    #[cfg(feature = "ecdsa-p384")]
    {
        builder = builder.with_signature_scheme(Arc::new(EcdsaP384Scheme));
    }
    builder
}

/// Look up a feature-enabled standard [`SignatureScheme`] by algorithm identifier.
pub fn std_signature_scheme(alg: &str) -> Option<Arc<dyn SignatureScheme>> {
    match alg {
        #[cfg(feature = "pqc")]
        ALG_ML_DSA_65 => Some(Arc::new(MlDsa65Scheme)),
        #[cfg(feature = "pqc")]
        ALG_SLH_DSA => Some(Arc::new(SlhDsaScheme)),
        #[cfg(feature = "ecdsa-p384")]
        ALG_ECDSA_P384 => Some(Arc::new(EcdsaP384Scheme)),
        _ => None,
    }
}

/// Verify raw signature bytes against `expected_pubkey` for `role` using the matching standard scheme.
pub fn verify_with_std_scheme(
    expected_pubkey: &PublicKey,
    role: KeyRole,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), GovernorError> {
    let scheme = std_signature_scheme(&expected_pubkey.alg)
        .ok_or_else(|| GovernorError::MissingPlugin(expected_pubkey.alg.clone()))?;
    if !scheme.supports_role(role) {
        return Err(GovernorError::SignatureAlgorithmMismatch);
    }
    scheme.verify(&expected_pubkey.bytes, msg, sig)
}
