//! Pluggable Action Effect Dispatcher (§7.2, §9 #5):
//! - Static deployment-time `HandlerRegistry` (never mutable by agents).
//! - Wraps pure `ActionCommand`s with a `server_pubkey` (ML-DSA-65) signed `DispatchProof`.
//! - Retries transient failures with enshrined bounded exponential backoff (default max 5 attempts).
//! - Built-in idempotent handlers keyed by `command_id`:
//!   - `builtin.escalate` (human escalation log/webhook)
//!   - `builtin.sanction` (agent revocation/termination hook)
//!   - `HttpWebhookHandler` (generic domain HTTP webhook handler)

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use governor_core::{ActionCommand, ActionOutcomeStatus, CommandId};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::keys::DispatchProof;

/// Default enshrined maximum dispatch attempts (§7.2).
pub const DEFAULT_MAX_DISPATCH_ATTEMPTS: u32 = 5;

/// Envelope delivered to external/built-in handlers at dispatch time (§7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedActionDispatch {
    pub command: ActionCommand,
    pub dispatch_proof: DispatchProof,
}

/// Failure classification returned by an [`ActionHandler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchError {
    /// Retryable failure (network timeout, 5xx, 429, temporary downstream unavailability).
    Transient(String),
    /// Non-retryable failure (4xx bad request, unknown target, unrecoverable rejection).
    Permanent(String),
}

impl std::fmt::Display for DispatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient(s) => write!(f, "transient error: {s}"),
            Self::Permanent(s) => write!(f, "permanent error: {s}"),
        }
    }
}

/// Statically registered action handler trait. Implementations MUST be idempotent keyed by `command.command_id`.
#[async_trait]
pub trait ActionHandler: Send + Sync {
    async fn execute(&self, dispatch: &SignedActionDispatch) -> Result<Option<String>, DispatchError>;
}

/// Configuration for enshrined bounded exponential backoff retries.
#[derive(Debug, Clone, Copy)]
pub struct DispatcherConfig {
    pub max_attempts: u32,
    pub initial_backoff: Duration,
}

impl Default for DispatcherConfig {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_MAX_DISPATCH_ATTEMPTS,
            initial_backoff: Duration::from_secs(1),
        }
    }
}

/// Immutable deployment-time registry mapping `handler_id` to idempotent [`ActionHandler`]s.
#[derive(Default, Clone)]
pub struct HandlerRegistry {
    handlers: BTreeMap<String, Arc<dyn ActionHandler>>,
}

impl HandlerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a registry pre-populated with built-in idempotent handlers
    /// (`builtin.escalate`, `builtin.sanction`) plus optional webhook endpoints.
    pub fn with_builtins(
        escalation_webhook: Option<String>,
        sanction_webhook: Option<String>,
    ) -> Self {
        let mut reg = Self::new();
        reg.register(
            "builtin.escalate",
            Arc::new(EscalateHandler::new(escalation_webhook)),
        );
        reg.register(
            "builtin.sanction",
            Arc::new(SanctionHandler::new(sanction_webhook)),
        );
        reg
    }

    pub fn register(&mut self, handler_id: impl Into<String>, handler: Arc<dyn ActionHandler>) {
        self.handlers.insert(handler_id.into(), handler);
    }

    pub fn get(&self, handler_id: &str) -> Option<Arc<dyn ActionHandler>> {
        self.handlers.get(handler_id).cloned()
    }

    pub fn handler_ids(&self) -> Vec<String> {
        self.handlers.keys().cloned().collect()
    }
}

/// Execute a [`SignedActionDispatch`] against `registry` with bounded exponential backoff.
pub async fn dispatch_with_retry(
    registry: &HandlerRegistry,
    dispatch: &SignedActionDispatch,
    cfg: DispatcherConfig,
) -> (ActionOutcomeStatus, Option<String>) {
    let Some(handler) = registry.get(&dispatch.command.handler_id) else {
        return (
            ActionOutcomeStatus::PermanentFailure,
            Some(format!(
                "no statically registered handler for `{}`",
                dispatch.command.handler_id
            )),
        );
    };

    let max_attempts = cfg.max_attempts.max(1);
    let mut last_err = String::new();

    for attempt in 1..=max_attempts {
        match handler.execute(dispatch).await {
            Ok(detail) => {
                return (ActionOutcomeStatus::Succeeded, detail);
            }
            Err(DispatchError::Permanent(msg)) => {
                return (
                    ActionOutcomeStatus::PermanentFailure,
                    Some(format!("attempt {attempt}/{max_attempts}: {msg}")),
                );
            }
            Err(DispatchError::Transient(msg)) => {
                last_err = format!("attempt {attempt}/{max_attempts}: {msg}");
                warn!(
                    command_id = %dispatch.command.command_id,
                    handler_id = %dispatch.command.handler_id,
                    attempt,
                    max_attempts,
                    error = %msg,
                    "transient action dispatch failure"
                );
                if attempt < max_attempts {
                    let mult = 1u32 << (attempt - 1).min(16);
                    let delay = cfg.initial_backoff.saturating_mul(mult);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }
    }

    (
        ActionOutcomeStatus::PermanentFailure,
        Some(format!(
            "exhausted {max_attempts} attempts; last error: {last_err}"
        )),
    )
}

// ---------------------------------------------------------------------------
// Built-in Idempotent Handlers
// ---------------------------------------------------------------------------

struct WebhookActionHandler {
    log_label: Option<&'static str>,
    webhook_url: Option<String>,
    default_detail: &'static str,
    client: reqwest::Client,
    in_flight: Mutex<BTreeSet<CommandId>>,
    processed: Mutex<BTreeSet<CommandId>>,
}

impl WebhookActionHandler {
    fn new(
        log_label: Option<&'static str>,
        webhook_url: Option<String>,
        default_detail: &'static str,
        timeout: Duration,
    ) -> Self {
        Self {
            log_label,
            webhook_url,
            default_detail,
            client: reqwest::Client::builder()
                .timeout(timeout)
                .build()
                .expect("reqwest client"),
            in_flight: Mutex::new(BTreeSet::new()),
            processed: Mutex::new(BTreeSet::new()),
        }
    }
}

struct HandlerFlightGuard<'a> {
    set: &'a Mutex<BTreeSet<CommandId>>,
    cmd_id: CommandId,
}

impl Drop for HandlerFlightGuard<'_> {
    fn drop(&mut self) {
        self.set.lock().unwrap().remove(&self.cmd_id);
    }
}

#[async_trait]
impl ActionHandler for WebhookActionHandler {
    async fn execute(&self, dispatch: &SignedActionDispatch) -> Result<Option<String>, DispatchError> {
        let cmd_id = dispatch.command.command_id;
        {
            let processed = self.processed.lock().unwrap();
            if processed.contains(&cmd_id) {
                return Ok(Some("idempotent_replay_noop".into()));
            }
            let mut in_flight = self.in_flight.lock().unwrap();
            if !in_flight.insert(cmd_id) {
                return Err(DispatchError::Transient(
                    "dispatch already in flight for command_id".into(),
                ));
            }
        }
        let _flight_guard = HandlerFlightGuard {
            set: &self.in_flight,
            cmd_id,
        };

        if let Some(label) = self.log_label {
            info!(
                command_id = %cmd_id,
                action_type = %dispatch.command.action_type,
                proposal_id = ?dispatch.command.proposal_id,
                resolving_seq = dispatch.command.resolving_seq,
                "{label}"
            );
        }

        let detail = if let Some(ref url) = self.webhook_url {
            let status = post_signed_dispatch(&self.client, url, dispatch).await?;
            if self.default_detail.is_empty() {
                status
            } else {
                self.default_detail.to_owned()
            }
        } else {
            self.default_detail.to_owned()
        };

        self.processed.lock().unwrap().insert(cmd_id);
        Ok(Some(detail))
    }
}

/// Built-in idempotent handler for `builtin.escalate` (structured log + optional webhook).
pub struct EscalateHandler(WebhookActionHandler);

impl EscalateHandler {
    pub fn new(webhook_url: Option<String>) -> Self {
        Self(WebhookActionHandler::new(
            Some("HUMAN ESCALATION dispatched"),
            webhook_url,
            "escalation_notified",
            Duration::from_secs(10),
        ))
    }
}

#[async_trait]
impl ActionHandler for EscalateHandler {
    async fn execute(&self, dispatch: &SignedActionDispatch) -> Result<Option<String>, DispatchError> {
        self.0.execute(dispatch).await
    }
}

/// Built-in idempotent handler for `builtin.sanction` (enforcement/revocation hook + optional webhook).
pub struct SanctionHandler(WebhookActionHandler);

impl SanctionHandler {
    pub fn new(webhook_url: Option<String>) -> Self {
        Self(WebhookActionHandler::new(
            Some("SANCTION enforcement hook dispatched"),
            webhook_url,
            "sanction_enforced",
            Duration::from_secs(10),
        ))
    }
}

#[async_trait]
impl ActionHandler for SanctionHandler {
    async fn execute(&self, dispatch: &SignedActionDispatch) -> Result<Option<String>, DispatchError> {
        self.0.execute(dispatch).await
    }
}

/// Generic idempotent HTTP webhook handler for external domain actions (`external.webhook_or_handler`).
pub struct HttpWebhookHandler(WebhookActionHandler);

impl HttpWebhookHandler {
    pub fn new(url: impl Into<String>) -> Self {
        Self(WebhookActionHandler::new(
            None,
            Some(url.into()),
            "",
            Duration::from_secs(15),
        ))
    }
}

#[async_trait]
impl ActionHandler for HttpWebhookHandler {
    async fn execute(&self, dispatch: &SignedActionDispatch) -> Result<Option<String>, DispatchError> {
        self.0.execute(dispatch).await
    }
}

async fn post_signed_dispatch(
    client: &reqwest::Client,
    url: &str,
    dispatch: &SignedActionDispatch,
) -> Result<String, DispatchError> {
    let resp = client
        .post(url)
        .header("X-Governor-Command-Id", dispatch.command.command_id.to_string())
        .json(dispatch)
        .send()
        .await
        .map_err(|e| DispatchError::Transient(format!("HTTP request failed: {e}")))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if status.is_success() {
        return Ok(format!("http_{}", status.as_u16()));
    }
    if status.is_server_error() || status.as_u16() == 429 || status.as_u16() == 408 {
        return Err(DispatchError::Transient(format!(
            "HTTP {}: {}",
            status.as_u16(),
            text
        )));
    }
    Err(DispatchError::Permanent(format!(
        "HTTP {}: {}",
        status.as_u16(),
        text
    )))
}
