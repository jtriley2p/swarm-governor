//! Live governance runtime ([`GovernorRuntime`]), serialized commit pipeline, session manager,
//! background scheduler, checkpoint emitter, and crash-safe action dispatch recovery.
//!
//! # Concurrency & Durability Invariants
//! - Writers acquire `commit_lock` before taking short-lived `state` or `sessions` locks; never
//!   hold `state` or `sessions` locks while awaiting `commit_lock`.
//! - Once `commit_lock` is acquired, a detached task owns `ingest` -> atomic SQLite WAL append ->
//!   RAM publication and releases `commit_lock` before follow-ups (juror swaps, checkpoints) so
//!   caller cancellation cannot desync SQLite and RAM.
//! - Handler I/O runs outside `commit_lock` with at-least-once delivery; crash recovery commits
//!   persisted `staged_outcomes` before retrying unstaged commands under their original `CommandId`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use swarm_governor_core::payloads::{
    ActionOutcomePayload, EscalatePayload, JurorReplacedPayload, ProposalExpiredPayload,
    SuspensionLiftedPayload,
};
use swarm_governor_core::{
    ActionCommand, ActionOutcomeStatus, ActionSpec, ActionType, AgentId, AgentStatus,
    CanonicalBytes, CheckpointBody, CommandId, Effect, EvalContext, Event, EventAuthor, EventKind,
    GovernanceMode, GovernorEngine, Hash, JurorReplacementReason, LeafState, PolicyOutcome,
    ProposalId, PublicKey, SignedCommand, State, SubPolicyId, canonical_hash, event_hash,
    from_cbor, rank_sortition_candidates, to_canonical_cbor,
};
use tokio::sync::{Semaphore, broadcast};
use tracing::{error, info, warn};

use crate::dispatcher::{
    DispatcherConfig, HandlerRegistry, MAX_WEBHOOK_ERROR_BODY_BYTES, SignedActionDispatch,
    dispatch_while_eligible,
};
use crate::error::{McpError, McpResult};
use crate::evidence::EvidenceSource;
use crate::keys::{
    AgentCheckpointHeader, DispatchProof, RevocationReceipt, SigningKeySeed, random_bytes,
    verify_session_auth_with_engine,
};
use crate::store::{EventStore, NewHumanAlert, StoredHumanAlert, extract_event_proposal_id};

/// Current Unix epoch seconds.
pub fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn truncate_utf8_detail(s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s[..end].to_owned();
    out.push_str("...[truncated]");
    out
}

/// Broadcast notification emitted when an agent is expelled or rotated (for `governor signer`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AgentLifecycleNotice {
    /// Agent was permanently expelled; signers should sever listeners and zeroize its key.
    Expelled {
        /// Expelled agent identifier.
        agent_id: AgentId,
        /// Ledger sequence number of the expelling event.
        seq: u64,
    },
    /// Agent's key was rotated; signers should reload the new key and re-handshake.
    KeyRotated {
        /// Rotated agent identifier.
        agent_id: AgentId,
        /// Ledger sequence number of the rotation event.
        seq: u64,
    },
}

/// Lightweight real-time operational event broadcast over `GET /admin/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminStreamEvent {
    /// A new ledger event was durably committed.
    EventCommitted {
        /// Committed ledger sequence number.
        seq: u64,
        /// Hex-encoded `event_hash`.
        event_hash_hex: String,
        /// Event timestamp (Unix seconds).
        timestamp: i64,
        /// Committed event kind.
        kind: EventKind,
        /// Formatted author principal string.
        author: String,
        /// Associated proposal ID, if any.
        #[serde(skip_serializing_if = "Option::is_none")]
        proposal_id: Option<ProposalId>,
        /// Resulting governance mode after applying this event.
        mode: GovernanceMode,
    },
    /// A signed `EventKind::Checkpoint` was committed.
    Checkpoint {
        /// Ledger sequence number of the checkpoint event.
        seq: u64,
        /// Sequential checkpoint identifier.
        checkpoint_id: u64,
        /// Highest ledger sequence number covered by this checkpoint.
        covers_seq: u64,
        /// Hex-encoded `state_root_hash` committed by the checkpoint.
        state_root_hash_hex: String,
        /// Checkpoint timestamp (Unix seconds).
        timestamp: i64,
    },
    /// A human operational alert was persisted.
    HumanAlert {
        /// Persisted alert row (including SQLite `id` for SSE cursoring).
        alert: StoredHumanAlert,
    },
    /// A server-signed `Expel` revocation receipt was persisted.
    Revocation {
        /// Signed revocation receipt.
        receipt: RevocationReceipt,
    },
    /// Ephemeral lifecycle status update for an outbox `ActionCommand` (`queued`, `dispatching`, `succeeded`, `permanent_failure`).
    EffectStatus {
        /// Hex `CommandId` of the outbox command.
        command_id: String,
        /// Originating proposal ID, if any.
        #[serde(skip_serializing_if = "Option::is_none")]
        proposal_id: Option<ProposalId>,
        /// Constitutional action type.
        action_type: ActionType,
        /// Target handler identifier in `HandlerRegistry`.
        handler_id: String,
        /// Dispatch lifecycle label.
        status: String,
        /// Optional truncated handler response or error detail.
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        /// Ledger sequence number of the resolving event.
        resolving_seq: u64,
        /// Unix timestamp (seconds) of this status transition.
        timestamp: i64,
    },
}

impl AdminStreamEvent {
    /// SSE `event:` type name for this admin notice.
    pub const fn sse_event_name(&self) -> &'static str {
        match self {
            Self::EventCommitted { .. } => "event_committed",
            Self::Checkpoint { .. } => "checkpoint",
            Self::HumanAlert { .. } => "human_alert",
            Self::Revocation { .. } => "revocation",
            Self::EffectStatus { .. } => "effect_status",
        }
    }

    /// Canonical ledger sequence number associated with durable events (used for SSE `id:` / `Last-Event-ID`).
    pub const fn ledger_seq(&self) -> Option<u64> {
        match self {
            Self::EventCommitted { seq, .. } | Self::Checkpoint { seq, .. } => Some(*seq),
            Self::HumanAlert { alert } => Some(alert.seq),
            Self::Revocation { receipt } => Some(receipt.revoked_seq),
            Self::EffectStatus { .. } => None,
        }
    }
}

/// Background scheduler configuration (checkpoint cadence and polling interval).
#[derive(Debug, Clone, Copy)]
pub struct SchedulerConfig {
    /// Emit a periodic SLH-DSA `Checkpoint` after this many non-checkpoint events.
    pub checkpoint_every_n_events: u64,
    /// Emit a periodic SLH-DSA `Checkpoint` after this many seconds (if new events exist).
    pub checkpoint_interval_secs: i64,
    /// Polling interval for the background scheduler loop.
    pub tick_interval: Duration,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            checkpoint_every_n_events: 50,
            checkpoint_interval_secs: 60,
            tick_interval: Duration::from_secs(1),
        }
    }
}

/// Result of committing a `SignedCommand` into the persistent ledger.
#[derive(Debug, Clone)]
pub struct CommitResult {
    /// Sequenced event durably appended to SQLite.
    pub event: Event,
    /// Deterministic `event_hash` of `event`.
    pub event_hash: Hash,
    /// Pure effects emitted by `apply_event` for this transition.
    pub effects: Vec<Effect>,
}

struct CommitOutcome {
    result: CommitResult,
    proposal_resolved: bool,
    resumed_from_pause: bool,
    sanctioned_agents_changed: bool,
}

#[derive(Debug, Clone)]
struct CheckpointState {
    header: AgentCheckpointHeader,
    /// Sequence number of the `Checkpoint` event itself (`0` for Genesis #0).
    /// Used to detect whether any new events occurred since the last checkpoint.
    checkpoint_event_seq: u64,
    timestamp: i64,
}

/// Complete Phase 2 governance runtime coordinating ledger, state, sessions, scheduler, and dispatcher.
pub struct GovernorRuntime {
    engine: Arc<GovernorEngine>,
    store: Arc<EventStore>,
    state: RwLock<Arc<State>>,
    commit_lock: Arc<tokio::sync::Mutex<()>>,
    server_op_key: Arc<SigningKeySeed>,
    server_cp_key: Arc<SigningKeySeed>,
    registry: Arc<HandlerRegistry>,
    dispatcher_cfg: DispatcherConfig,
    evidence_source: EvidenceSource,
    sessions: RwLock<SessionManager>,
    checkpoint: RwLock<CheckpointState>,
    scheduler_cfg: SchedulerConfig,
    latest_resolution: Mutex<u64>,
    analytics: RwLock<analytics::Timeline>,
    exhausted_alerts_sent: Mutex<BTreeSet<(ProposalId, SubPolicyId)>>,
    in_flight_dispatches: Arc<Mutex<BTreeSet<CommandId>>>,
    dispatch_semaphore: Arc<Semaphore>,
    pending_effect_state_roots: Mutex<BTreeMap<CommandId, Hash>>,
    metrics: Arc<RuntimeMetrics>,
    lifecycle_tx: broadcast::Sender<AgentLifecycleNotice>,
    admin_tx: broadcast::Sender<AdminStreamEvent>,
}

impl GovernorRuntime {
    /// Open an initialized ledger, replay from Genesis #0 through `engine`,
    /// verify server keys match the Constitution, and prepare crash-recovery state.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        engine: Arc<GovernorEngine>,
        store: Arc<EventStore>,
        server_op_key: SigningKeySeed,
        server_cp_key: SigningKeySeed,
        registry: Arc<HandlerRegistry>,
        dispatcher_cfg: DispatcherConfig,
        scheduler_cfg: SchedulerConfig,
        evidence_source: EvidenceSource,
    ) -> McpResult<Arc<Self>> {
        let events = store.load_all_events()?;
        if events.is_empty() {
            return Err(McpError::Config(
                "ledger is uninitialized (no Genesis Event #0); run `governor init` first".into(),
            ));
        }

        // Single deterministic replay pass from Genesis #0: verifies server keys at Genesis #0,
        // captures resolving_seq state roots for pending effects, and idempotently backfills any
        // missing `human_alerts` / `revocation_receipts` rows lost in a prior crash.
        let mut state = State::uninitialized();
        let mut latest_resolution = 0;
        let mut analytics = analytics::Timeline::default();
        let mut seq_to_root = BTreeMap::new();
        let mut all_event_effects: Vec<(&Event, Vec<Effect>)> = Vec::new();
        for (idx, ev) in events.iter().enumerate() {
            let (next, effects) = engine.apply_event(&state, ev)?;
            let resolved = next.resolved_proposals_len() > state.resolved_proposals_len();
            analytics.record(
                ev.timestamp,
                AnalyticsEvent::from_event(&state, ev, resolved),
            );
            if resolved {
                latest_resolution = ev.seq;
            }
            state = next;
            if idx == 0 {
                let constitution = state.constitution()?;
                if server_op_key.public_key() != constitution.server_pubkey {
                    return Err(McpError::Key(
                        "loaded server operational key does not match Constitution.server_pubkey"
                            .into(),
                    ));
                }
                if server_cp_key.public_key() != constitution.server_checkpoint_pubkey {
                    return Err(McpError::Key(
                        "loaded server checkpoint key does not match Constitution.server_checkpoint_pubkey"
                            .into(),
                    ));
                }
            }
            if effects
                .iter()
                .any(|e| matches!(e, Effect::DispatchAction(_)))
            {
                seq_to_root.insert(ev.seq, state.state_root_hash()?);
            }
            if ev.command.kind == EventKind::Escalate
                || effects
                    .iter()
                    .any(|e| matches!(e, Effect::HumanAlert { .. } | Effect::RevokeAgent { .. }))
            {
                all_event_effects.push((ev, effects));
            }
        }
        if !state.is_initialized() {
            return Err(McpError::Config(
                "ledger is uninitialized (no Genesis Event #0); run `governor init` first".into(),
            ));
        }

        // Idempotent backfill for side tables (`human_alerts`, `revocation_receipts`).
        for (ev, effects) in all_event_effects {
            if ev.command.kind == EventKind::Escalate
                && let Ok(esc) = from_cbor::<EscalatePayload>(ev.command.payload.as_slice())
            {
                let alert = NewHumanAlert {
                    code: format!("escalation_{}", esc.severity.trim().to_ascii_lowercase()),
                    message: format!("[{}] {}", ev.command.author, esc.summary),
                    proposal_id: None,
                    seq: ev.seq,
                    created_at: ev.timestamp,
                };
                store.ensure_alert_exists(&alert)?;
            }
            for eff in effects {
                match eff {
                    Effect::HumanAlert {
                        code,
                        message,
                        proposal_id,
                        seq,
                    } => {
                        let alert = NewHumanAlert {
                            code,
                            message,
                            proposal_id,
                            seq,
                            created_at: ev.timestamp,
                        };
                        store.ensure_alert_exists(&alert)?;
                    }
                    Effect::RevokeAgent {
                        agent_id,
                        pubkey,
                        seq,
                    } => {
                        let receipt = RevocationReceipt::sign(
                            agent_id,
                            &pubkey,
                            seq,
                            ev.timestamp,
                            &server_op_key,
                        )?;
                        store.ensure_revocation_receipt_exists(&receipt)?;
                    }
                    _ => {}
                }
            }
        }

        // Reconstruct initial compact agent checkpoint header from the latest Checkpoint event
        // (or Genesis #0 event_hash with checkpoint_id = 0 if no Checkpoint event has run yet).
        let mut last_cp_event_seq = 0u64;
        let mut last_cp_ts = events
            .first()
            .map(|e| e.timestamp)
            .unwrap_or(state.last_timestamp);
        let mut last_cp_id = 0u64;
        let mut last_cp_hash = state
            .latest_checkpoint_hash()
            .ok_or_else(|| McpError::Storage("missing genesis checkpoint hash".into()))?;

        for ev in events.iter().rev() {
            if ev.command.kind == EventKind::Checkpoint {
                let body: CheckpointBody = from_cbor(ev.command.payload.as_slice())?;
                last_cp_event_seq = ev.seq;
                last_cp_ts = ev.timestamp;
                last_cp_id = body.checkpoint_id;
                last_cp_hash = canonical_hash(&body)?;
                break;
            }
        }

        // Reconstruct exact resolving_seq state_root_hash for any unacknowledged pending effects
        // so crash-recovered DispatchProofs bind to the exact resolving state root.
        let mut recovered_roots = BTreeMap::new();
        for (cmd_id, pending) in &state.pending_effects {
            if let Some(&root) = seq_to_root.get(&pending.command.resolving_seq) {
                recovered_roots.insert(*cmd_id, root);
            }
        }

        let header =
            AgentCheckpointHeader::sign(last_cp_id, last_cp_hash, last_cp_ts, &server_op_key)?;
        let (lifecycle_tx, _) = broadcast::channel(256);
        let (admin_tx, _) = broadcast::channel(4096);

        Ok(Arc::new(Self {
            engine,
            store,
            state: RwLock::new(Arc::new(state)),
            commit_lock: Arc::new(tokio::sync::Mutex::new(())),
            server_op_key: Arc::new(server_op_key),
            server_cp_key: Arc::new(server_cp_key),
            registry,
            dispatcher_cfg,
            evidence_source,
            sessions: RwLock::new(SessionManager::default()),
            checkpoint: RwLock::new(CheckpointState {
                header,
                checkpoint_event_seq: last_cp_event_seq,
                timestamp: last_cp_ts,
            }),
            scheduler_cfg,
            latest_resolution: Mutex::new(latest_resolution),
            analytics: RwLock::new(analytics),
            exhausted_alerts_sent: Mutex::new(BTreeSet::new()),
            in_flight_dispatches: Arc::new(Mutex::new(BTreeSet::new())),
            dispatch_semaphore: Arc::new(Semaphore::new(
                dispatcher_cfg.max_concurrent_dispatches.max(1),
            )),
            pending_effect_state_roots: Mutex::new(recovered_roots),
            metrics: Arc::new(RuntimeMetrics::default()),
            lifecycle_tx,
            admin_tx,
        }))
    }

    /// Capture an atomic snapshot of runtime operational counters.
    pub fn metrics_snapshot(&self) -> RuntimeMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Render Prometheus exposition text (`0.0.4`) combining live state gauges and runtime counters.
    pub fn render_prometheus_metrics(&self, active_sse_streams: usize) -> String {
        let state = self.state_snapshot();
        let in_flight = self.in_flight_dispatches.lock().unwrap().len();
        self.metrics
            .render_prometheus(&state, in_flight, active_sse_streams)
    }

    pub(crate) fn record_mcp_request(&self) {
        self.metrics.record_mcp_request();
    }

    /// Borrow the configured [`GovernorEngine`].
    pub fn engine(&self) -> &Arc<GovernorEngine> {
        &self.engine
    }

    /// Borrow the persistent [`EventStore`].
    pub fn store(&self) -> &Arc<EventStore> {
        &self.store
    }

    /// Return a cheap `Arc` snapshot of the current in-memory [`State`].
    pub fn state_snapshot(&self) -> Arc<State> {
        Arc::clone(&self.state.read().unwrap())
    }

    /// Borrow the configured read-only [`EvidenceSource`].
    pub fn evidence_source(&self) -> &EvidenceSource {
        &self.evidence_source
    }

    /// Return the latest server-signed compact [`AgentCheckpointHeader`].
    pub fn agent_checkpoint_header(&self) -> AgentCheckpointHeader {
        self.checkpoint.read().unwrap().header.clone()
    }

    /// Subscribe to live `Expel` and `RotateAgentKey` notices (used by in-process `governor signer`).
    pub fn subscribe_lifecycle(&self) -> broadcast::Receiver<AgentLifecycleNotice> {
        self.lifecycle_tx.subscribe()
    }

    /// Subscribe to real-time admin operational notices (`EventCommitted`, `Checkpoint`,
    /// `HumanAlert`, `Revocation`, `EffectStatus`).
    pub fn subscribe_admin_events(&self) -> broadcast::Receiver<AdminStreamEvent> {
        self.admin_tx.subscribe()
    }

    /// Snapshot of action `CommandId`s currently executing in the async effect dispatcher.
    pub fn in_flight_command_ids(&self) -> BTreeSet<CommandId> {
        self.in_flight_dispatches.lock().unwrap().clone()
    }

    /// Look up the latest persisted server-signed [`RevocationReceipt`] for `agent_id`, logging and returning `None` on storage errors.
    pub fn latest_revocation_receipt_for_agent(
        &self,
        agent_id: &AgentId,
    ) -> Option<RevocationReceipt> {
        self.store
            .latest_revocation_receipt_for_agent(agent_id)
            .inspect_err(|e| warn!(%agent_id, error = %e, "revocation receipt lookup failed"))
            .ok()
            .flatten()
    }
}

mod analytics;
mod checkpoints;
pub(crate) use analytics::{AnalyticsEvent, HISTORY_SECS};
mod commit;
mod dispatch;
mod jurors;
mod metrics;
mod scheduler;
mod sessions;

pub use checkpoints::{AdminCheckpointRecord, extract_raw_checkpoints};
pub use jurors::sortition_leaf_can_still_pass;
pub use metrics::{RuntimeMetrics, RuntimeMetricsSnapshot};
pub use scheduler::SchedulerTickSummary;
use scheduler::stale_candidate;
use sessions::SessionManager;
pub use sessions::{AgentSession, MAX_AUTH_AGENT_ID_LEN};
