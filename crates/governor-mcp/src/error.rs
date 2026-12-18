//! Structured error types for `governor-mcp`.

use governor_core::GovernorError;
use thiserror::Error;

/// Unified runtime, storage, protocol, and CLI error type for `governor-mcp`.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("governance core error: {0}")]
    Core(#[from] GovernorError),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("key management error: {0}")]
    Key(String),

    #[error("authentication error: {0}")]
    Auth(String),

    #[error("session re-handshake required: {0}")]
    RehandshakeRequired(String),

    #[error("agent permanently expelled: {0}")]
    Expelled(String),

    #[error("checkpoint verification failed: {0}")]
    CheckpointInvalid(String),

    #[error("rate limit exceeded: {0}")]
    RateLimited(String),

    #[error("authorization denied: {0}")]
    Forbidden(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("evidence error: {0}")]
    Evidence(String),

    #[error("action dispatch error: {0}")]
    Dispatch(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("YAML error: {0}")]
    Yaml(#[from] serde_yaml::Error),
}

impl From<rusqlite::Error> for McpError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

pub type McpResult<T> = Result<T, McpError>;
