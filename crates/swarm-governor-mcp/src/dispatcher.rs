//! Pluggable action effect dispatcher and built-in idempotent handlers.
//!
//! Delivery is at-least-once via a static deployment-time [`HandlerRegistry`]. Outbox commands are
//! wrapped in [`SignedActionDispatch`] with a server-signed [`DispatchProof`] and retried with
//! bounded exponential backoff via [`dispatch_with_retry`]. Built-in handlers cover
//! `builtin.escalate` ([`EscalateHandler`]), `builtin.sanction` ([`SanctionHandler`]), and
//! generic external webhooks ([`HttpWebhookHandler`]).

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use swarm_governor_core::{ActionCommand, ActionOutcomeStatus, CommandId};
use tracing::{info, warn};

use crate::keys::DispatchProof;

/// Default maximum dispatch attempts before recording `PermanentFailure`.
pub const DEFAULT_MAX_DISPATCH_ATTEMPTS: u32 = 5;
/// Default cap on concurrent outbound action dispatches (`>= 1`).
pub const DEFAULT_MAX_CONCURRENT_DISPATCHES: usize = 32;

/// Envelope delivered to external/built-in handlers at dispatch time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedActionDispatch {
    /// Pure deterministic outbox command emitted by `swarm-governor-core`.
    pub command: ActionCommand,
    /// Server operational signature binding `command` to its resolving `state_root_hash`.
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
    /// Execute a signed outbox dispatch, returning optional status detail or a retry classification.
    async fn execute(
        &self,
        dispatch: &SignedActionDispatch,
    ) -> Result<Option<String>, DispatchError>;
}

/// Configuration for enshrined bounded exponential backoff retries and dispatch concurrency.
#[derive(Debug, Clone, Copy)]
pub struct DispatcherConfig {
    /// Maximum execution attempts per dispatch (`>= 1`).
    pub max_attempts: u32,
    /// Base backoff delay doubled after each transient failure.
    pub initial_backoff: Duration,
    /// Maximum concurrent outbound handler executions (`>= 1`; `0` is treated as `1`).
    pub max_concurrent_dispatches: usize,
}

impl Default for DispatcherConfig {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_MAX_DISPATCH_ATTEMPTS,
            initial_backoff: Duration::from_secs(1),
            max_concurrent_dispatches: DEFAULT_MAX_CONCURRENT_DISPATCHES,
        }
    }
}

/// Immutable deployment-time registry mapping `handler_id` to idempotent [`ActionHandler`]s.
#[derive(Default, Clone)]
pub struct HandlerRegistry {
    handlers: BTreeMap<String, Arc<dyn ActionHandler>>,
}

impl HandlerRegistry {
    /// Create an empty handler registry.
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

    /// Register or replace an [`ActionHandler`] under `handler_id`.
    pub fn register(&mut self, handler_id: impl Into<String>, handler: Arc<dyn ActionHandler>) {
        self.handlers.insert(handler_id.into(), handler);
    }

    /// Look up the [`ActionHandler`] registered for `handler_id`.
    pub fn get(&self, handler_id: &str) -> Option<Arc<dyn ActionHandler>> {
        self.handlers.get(handler_id).cloned()
    }

    /// Return all registered `handler_id`s in deterministic sorted order.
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
    dispatch_while_eligible(registry, dispatch, cfg, |_| true)
        .await
        .expect("unconditional dispatch always produces an outcome")
}

/// Recheck after backoff. An ineligible command stays pending for recovery.
pub(crate) async fn dispatch_while_eligible(
    registry: &HandlerRegistry,
    dispatch: &SignedActionDispatch,
    cfg: DispatcherConfig,
    mut eligible: impl FnMut(&ActionCommand) -> bool,
) -> Option<(ActionOutcomeStatus, Option<String>)> {
    let Some(handler) = registry.get(&dispatch.command.handler_id) else {
        return Some((
            ActionOutcomeStatus::PermanentFailure,
            Some(format!(
                "no statically registered handler for `{}`",
                dispatch.command.handler_id
            )),
        ));
    };

    let max_attempts = cfg.max_attempts.max(1);
    let mut last_err = String::new();

    for attempt in 1..=max_attempts {
        if !eligible(&dispatch.command) {
            return None;
        }
        match handler.execute(dispatch).await {
            Ok(detail) => {
                return Some((ActionOutcomeStatus::Succeeded, detail));
            }
            Err(DispatchError::Permanent(msg)) => {
                return Some((
                    ActionOutcomeStatus::PermanentFailure,
                    Some(format!("attempt {attempt}/{max_attempts}: {msg}")),
                ));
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

    Some((
        ActionOutcomeStatus::PermanentFailure,
        Some(format!(
            "exhausted {max_attempts} attempts; last error: {last_err}"
        )),
    ))
}

// ---------------------------------------------------------------------------
// Built-in Idempotent Handlers
// ---------------------------------------------------------------------------

/// Maximum webhook error response bytes read and recorded into `ActionOutcomePayload.detail`.
pub const MAX_WEBHOOK_ERROR_BODY_BYTES: usize = 4096;

/// Maximum number of recently processed `CommandId`s cached in memory per webhook handler.
pub const MAX_PROCESSED_COMMANDS: usize = 10_000;

struct BoundedProcessedCommands {
    set: HashSet<CommandId>,
    order: VecDeque<CommandId>,
    capacity: usize,
}

impl BoundedProcessedCommands {
    fn new(capacity: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    fn contains(&self, id: &CommandId) -> bool {
        self.set.contains(id)
    }

    fn insert(&mut self, id: CommandId) {
        if !self.set.insert(id) {
            return;
        }
        self.order.push_back(id);
        while self.order.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
    }
}

/// Validate that a configured webhook URL uses `http` or `https`, includes a host, and has no
/// embedded credentials (which could leak into ledger outcome details or logs).
pub fn validate_webhook_url(raw: &str) -> Result<(), String> {
    let parsed = url::Url::parse(raw).map_err(|e| format!("invalid webhook URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err("webhook URL must use http:// or https:// with a valid host".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "webhook URL must not contain embedded userinfo credentials (use header auth instead)"
                .into(),
        );
    }
    Ok(())
}

struct WebhookActionHandler {
    log_label: Option<&'static str>,
    webhook_url: Option<String>,
    default_detail: &'static str,
    client: reqwest::Client,
    in_flight: Mutex<BTreeSet<CommandId>>,
    processed: Mutex<BoundedProcessedCommands>,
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
                // Disable HTTP redirects to prevent SSRF / signed DispatchProof forwarding.
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .build()
                .expect("reqwest client"),
            in_flight: Mutex::new(BTreeSet::new()),
            processed: Mutex::new(BoundedProcessedCommands::new(MAX_PROCESSED_COMMANDS)),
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
    async fn execute(
        &self,
        dispatch: &SignedActionDispatch,
    ) -> Result<Option<String>, DispatchError> {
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
    /// Construct an escalation handler logging locally and optionally POSTing signed dispatches to `webhook_url`.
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
    async fn execute(
        &self,
        dispatch: &SignedActionDispatch,
    ) -> Result<Option<String>, DispatchError> {
        self.0.execute(dispatch).await
    }
}

/// Built-in idempotent handler for `builtin.sanction` (enforcement/revocation hook + optional webhook).
pub struct SanctionHandler(WebhookActionHandler);

impl SanctionHandler {
    /// Construct a sanction handler logging locally and optionally POSTing signed dispatches to `webhook_url`.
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
    async fn execute(
        &self,
        dispatch: &SignedActionDispatch,
    ) -> Result<Option<String>, DispatchError> {
        self.0.execute(dispatch).await
    }
}

/// Generic idempotent HTTP webhook handler for external domain actions (`std.external_handler`).
pub struct HttpWebhookHandler(WebhookActionHandler);

impl HttpWebhookHandler {
    /// Construct a redirect-disabled webhook handler targeting `url` with `X-Governor-Command-Id` idempotency.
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
    async fn execute(
        &self,
        dispatch: &SignedActionDispatch,
    ) -> Result<Option<String>, DispatchError> {
        self.0.execute(dispatch).await
    }
}

async fn read_bounded_error_body(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    let mut truncated = false;
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len() >= max_bytes {
            truncated = true;
            break;
        }
        let remaining = max_bytes - buf.len();
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        text.push_str("...[truncated]");
    }
    text
}

async fn post_signed_dispatch(
    client: &reqwest::Client,
    url: &str,
    dispatch: &SignedActionDispatch,
) -> Result<String, DispatchError> {
    if let Err(msg) = validate_webhook_url(url) {
        return Err(DispatchError::Permanent(msg));
    }
    let resp = client
        .post(url)
        .header(
            "X-Governor-Command-Id",
            dispatch.command.command_id.to_string(),
        )
        .json(dispatch)
        .send()
        .await
        .map_err(|e| DispatchError::Transient(format!("HTTP request failed: {e}")))?;

    let status = resp.status();
    if status.is_success() {
        // Discard 2xx response bodies without buffering in memory.
        drop(resp);
        return Ok(format!("http_{}", status.as_u16()));
    }
    let text = read_bounded_error_body(resp, MAX_WEBHOOK_ERROR_BODY_BYTES).await;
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
