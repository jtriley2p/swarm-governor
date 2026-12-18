//! Pluggable signature verification ([`SignatureScheme`]), [`KeyRole`], and canonical command signing preimages.
//!
//! `swarm-governor-core` carries no asymmetric cryptography dependencies; concrete schemes (e.g.
//! `ml-dsa-65`, `slh-dsa-sha2-128s`, `ecdsa-p384`) are registered via
//! [`crate::EngineBuilder::with_signature_scheme`]. [`verify_signed_command`] enforces strict
//! algorithm-to-key binding to prevent algorithm-confusion attacks.

use serde::{Deserialize, Serialize};

use crate::canonical::{blake3_hash, to_canonical_cbor};
use crate::error::GovernorError;
#[cfg(any(test, feature = "test-utils"))]
use crate::types::Signature;
use crate::types::{EventAuthor, EventKind, Hash, PublicKey, SignedCommand};

/// Domain separator for all `SignedCommand` signatures.
pub const COMMAND_SIGNING_DOMAIN: &str = "governor.cmd.v1";

/// Principal role for which a public key is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRole {
    /// Offline `1-of-N` human operator trust root (`Constitution.human_root_pubkeys`).
    HumanRoot,
    /// Server operational key (`Constitution.server_pubkey`, dispatch proofs, agent checkpoints).
    ServerOperational,
    /// Server long-lived ledger checkpoint key (`Constitution.server_checkpoint_pubkey`).
    ServerCheckpoint,
    /// Governance agent key (`OrgGraph.agents[*].pubkey`).
    Agent,
}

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

/// Pluggable signature verification scheme registered on [`crate::GovernorEngine`].
///
/// Implementations must be strictly pure, deterministic, and fail-closed.
pub trait SignatureScheme: Send + Sync {
    /// Canonical algorithm identifier (e.g. `"ml-dsa-65"`, `"slh-dsa-sha2-128s"`, `"ecdsa-p384"`).
    fn id(&self) -> &'static str;

    /// Deterministic implementation version pinned inside `Constitution.plugin_manifest`.
    fn version(&self) -> &'static str {
        "1"
    }

    /// Returns `true` if keys of this scheme are permitted for `role`.
    fn supports_role(&self, role: KeyRole) -> bool;

    /// Validate public key encoding/length at Genesis, registration, and key rotation.
    fn validate_pubkey(&self, pubkey: &[u8]) -> Result<(), GovernorError>;

    /// Verify `sig` over `msg` against `pubkey`.
    fn verify(&self, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GovernorError>;
}

/// Verify a `SignedCommand` against an expected `PublicKey` using its matching `SignatureScheme`,
/// enforcing strict algorithm-to-key binding (preventing algorithm confusion).
pub fn verify_signed_command(
    cmd: &SignedCommand,
    expected_pubkey: &PublicKey,
    scheme: &dyn SignatureScheme,
) -> Result<(), GovernorError> {
    if expected_pubkey.alg != cmd.author_sig.alg || expected_pubkey.alg != scheme.id() {
        return Err(GovernorError::SignatureAlgorithmMismatch);
    }
    let msg = command_signing_bytes(cmd)?;
    scheme.verify(&expected_pubkey.bytes, &msg, &cmd.author_sig.bytes)
}

/// Deterministic mock signature scheme for fast unit tests, property tests, and large simulations.
///
/// Binds algorithm ID, public key bytes, and canonical message bytes via BLAKE3 so forged
/// identities, wrong keys, algorithm confusion, or tampered payloads still fail.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, Copy)]
pub struct MockSignatureScheme {
    id: &'static str,
    version: &'static str,
    allow_human_root: bool,
    allow_server_op: bool,
    allow_server_cp: bool,
    allow_agent: bool,
}

#[cfg(any(test, feature = "test-utils"))]
impl MockSignatureScheme {
    /// Construct a custom mock scheme with explicit algorithm ID and allowed roles.
    pub const fn new(
        id: &'static str,
        allow_human_root: bool,
        allow_server_op: bool,
        allow_server_cp: bool,
        allow_agent: bool,
    ) -> Self {
        Self {
            id,
            version: "1",
            allow_human_root,
            allow_server_op,
            allow_server_cp,
            allow_agent,
        }
    }

    /// Override the pinned version string (useful for testing fail-closed manifest mismatches).
    pub const fn with_version(mut self, version: &'static str) -> Self {
        self.version = version;
        self
    }

    /// Mock `"ml-dsa-65"` scheme (permitted for `Agent` and `ServerOperational`).
    pub const fn ml_dsa_65() -> Self {
        Self::new("ml-dsa-65", false, true, false, true)
    }

    /// Mock `"slh-dsa-sha2-128s"` scheme (permitted for `HumanRoot` and `ServerCheckpoint`).
    pub const fn slh_dsa() -> Self {
        Self::new("slh-dsa-sha2-128s", true, false, true, false)
    }

    /// Mock `"ecdsa-p384"` scheme (permitted for all key roles).
    pub const fn ecdsa_p384() -> Self {
        Self::new("ecdsa-p384", true, true, true, true)
    }

    /// Register all three standard mock schemes (`ml-dsa-65`, `slh-dsa-sha2-128s`, `ecdsa-p384`)
    /// onto an [`crate::EngineBuilder`].
    pub fn register_all(builder: crate::EngineBuilder) -> crate::EngineBuilder {
        use std::sync::Arc;
        builder
            .with_signature_scheme(Arc::new(Self::ml_dsa_65()))
            .with_signature_scheme(Arc::new(Self::slh_dsa()))
            .with_signature_scheme(Arc::new(Self::ecdsa_p384()))
    }

    /// Produce a deterministic mock public key for `alg` and `label`.
    pub fn pubkey(alg: &str, label: &str) -> PublicKey {
        PublicKey::new(
            alg,
            blake3_hash(format!("mock-pk:{alg}:{label}").as_bytes()).to_vec(),
        )
    }

    /// Produce a deterministic mock ML-DSA-65 public key.
    pub fn ml_dsa_pubkey(label: &str) -> PublicKey {
        Self::pubkey("ml-dsa-65", label)
    }

    /// Produce a deterministic mock SLH-DSA public key.
    pub fn slh_dsa_pubkey(label: &str) -> PublicKey {
        Self::pubkey("slh-dsa-sha2-128s", label)
    }

    /// Produce a deterministic mock ECDSA P-384 public key.
    pub fn ecdsa_p384_pubkey(label: &str) -> PublicKey {
        Self::pubkey("ecdsa-p384", label)
    }

    /// Sign a `SignedCommand` in place using the mock scheme for `pubkey`.
    pub fn sign_command(cmd: &mut SignedCommand, pubkey: &PublicKey) -> Result<(), GovernorError> {
        let msg = command_signing_bytes(cmd)?;
        cmd.author_sig = Signature::new(
            pubkey.alg.clone(),
            Self::mac(pubkey.alg.as_bytes(), &pubkey.bytes, &msg),
        );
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
impl SignatureScheme for MockSignatureScheme {
    fn id(&self) -> &'static str {
        self.id
    }

    fn version(&self) -> &'static str {
        self.version
    }

    fn supports_role(&self, role: KeyRole) -> bool {
        match role {
            KeyRole::HumanRoot => self.allow_human_root,
            KeyRole::ServerOperational => self.allow_server_op,
            KeyRole::ServerCheckpoint => self.allow_server_cp,
            KeyRole::Agent => self.allow_agent,
        }
    }

    fn validate_pubkey(&self, pubkey: &[u8]) -> Result<(), GovernorError> {
        if pubkey.is_empty() {
            return Err(GovernorError::InvalidSignature(format!(
                "empty mock `{}` public key",
                self.id
            )));
        }
        Ok(())
    }

    fn verify(&self, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GovernorError> {
        if sig == Self::mac(self.id.as_bytes(), pubkey, msg).as_slice() {
            Ok(())
        } else {
            Err(GovernorError::InvalidSignature(format!(
                "mock `{}` verification failed",
                self.id
            )))
        }
    }
}
