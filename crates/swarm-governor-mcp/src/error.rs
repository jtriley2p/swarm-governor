//! Structured error types for `swarm-governor-mcp`.
//!
//! [`McpError`] unifies kernel, storage, key, authentication, configuration, evidence, dispatch,
//! and protocol failures, and maps to HTTP status codes in [`crate::mcp`].

use swarm_governor_core::GovernorError;
use thiserror::Error;

/// Unified runtime, storage, protocol, and CLI error type for `swarm-governor-mcp`.
#[derive(Debug, Error)]
pub enum McpError {
    /// Deterministic transition or validation error from `swarm-governor-core`.
    #[error("governance core error: {0}")]
    Core(#[from] GovernorError),

    /// SQLite persistence, schema, or replay error.
    #[error("storage error: {0}")]
    Storage(String),

    /// Cryptographic key generation, loading, validation, or zeroization error.
    #[error("key management error: {0}")]
    Key(String),

    /// Missing, invalid, expired, or failed authentication credential or signature.
    #[error("authentication error: {0}")]
    Auth(String),

    /// Agent key was rotated; client must perform a fresh challenge-response handshake.
    #[error("session re-handshake required: {0}")]
    RehandshakeRequired(String),

    /// Agent has been permanently expelled from governance.
    #[error("agent permanently expelled: {0}")]
    Expelled(String),

    /// Server checkpoint header failed local cryptographic or monotonicity verification.
    #[error("checkpoint verification failed: {0}")]
    CheckpointInvalid(String),

    /// Request exceeded an authentication or operational rate limit.
    #[error("rate limit exceeded: {0}")]
    RateLimited(String),

    /// Authenticated caller lacks permission for the requested tool, action, or resource.
    #[error("authorization denied: {0}")]
    Forbidden(String),

    /// Invalid constitution YAML, CLI option, or workspace configuration.
    #[error("configuration error: {0}")]
    Config(String),

    /// Evidence retrieval, confinement, size-cap, or digest verification failure.
    #[error("evidence error: {0}")]
    Evidence(String),

    /// Action handler dispatch error.
    #[error("action dispatch error: {0}")]
    Dispatch(String),

    /// Malformed JSON-RPC, CBOR, hex, or HTTP wire payload.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Filesystem or network I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// YAML parsing error.
    #[error("YAML error: {0}")]
    Yaml(#[from] yaml_rust2::ScanError),
}

impl From<rusqlite::Error> for McpError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

/// Convenience result alias using [`McpError`].
pub type McpResult<T> = Result<T, McpError>;
