//! Core Phase 2 runtime (`GovernorRuntime`):
//! - Serializes `ingest` -> durable SQLite WAL persist -> `apply_event` -> effect handling.
//! - Crash recovery: replays event log from Genesis #0 and automatically re-dispatches all
//!   remaining entries in `State.pending_effects`.
//! - Authenticated per-agent MCP session manager (ML-DSA-65 challenge-response handshake,
//!   immediate session termination on `Expel`, forced re-handshake on `RotateAgentKey`).
//! - Background scheduler (`tick(now)` + loop):
//!   - Proposal TTL expiry (`ProposalExpired`)
//!   - Sortition juror replacement (`JurorReplaced` for `SilentTimeout` and immediate `VoterSanctioned`,
//!     plus human alert on reserve exhaustion when quorum becomes unreachable)
//!   - Temporary suspension expiry (`SuspensionLifted`)
//!   - Periodic & post-resolution SLH-DSA `Checkpoint` events + compact ML-DSA-65 `AgentCheckpointHeader`

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use governor_core::payloads::{
    ActionOutcomePayload, EscalatePayload, JurorReplacedPayload, ProposalExpiredPayload,
    SuspensionLiftedPayload,
};
use governor_core::{
    ActionCommand, ActionOutcomeStatus, ActionSpec, ActionType, AgentId, AgentStatus,
    CanonicalBytes, CheckpointBody, CommandId, Effect, EvalContext, Event, EventAuthor, EventKind,
    GovernanceMode, GovernorEngine, Hash, JurorReplacementReason, LeafState, PolicyOutcome,
    ProposalId, PublicKey, SignedCommand, State, SubPolicyId, canonical_hash, event_hash,
    from_cbor, rank_sortition_candidates, to_canonical_cbor,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tracing::{error, info, warn};

use crate::dispatcher::{
    DispatcherConfig, HandlerRegistry, SignedActionDispatch, dispatch_with_retry,
};
use crate::error::{McpError, McpResult};
use crate::evidence::EvidenceSource;
use crate::keys::{
    AgentCheckpointHeader, DispatchProof, RevocationReceipt, SigningKeySeed, random_bytes,
    verify_session_auth_with_engine,
};
use crate::store::{EventStore, StoredHumanAlert, extract_event_proposal_id};

/// Current Unix epoch seconds.
pub fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Broadcast notification emitted when an agent is expelled or rotated (for `governor signer`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AgentLifecycleNotice {
    Expelled { agent_id: AgentId, seq: u64 },
    KeyRotated { agent_id: AgentId, seq: u64 },
}

/// Lightweight real-time operational event broadcast over `GET /admin/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminStreamEvent {
    EventCommitted {
        seq: u64,
        event_hash_hex: String,
        timestamp: i64,
        kind: EventKind,
        author: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        proposal_id: Option<ProposalId>,
        mode: GovernanceMode,
    },
    Checkpoint {
        seq: u64,
        checkpoint_id: u64,
        covers_seq: u64,
        state_root_hash_hex: String,
        timestamp: i64,
    },
    HumanAlert {
        alert: StoredHumanAlert,
    },
    Revocation {
        receipt: RevocationReceipt,
    },
    EffectStatus {
        command_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        proposal_id: Option<ProposalId>,
        action_type: ActionType,
        handler_id: String,
        status: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        resolving_seq: u64,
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

/// Background scheduler configuration (§6.2, §9 #4).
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
    pub event: Event,
    pub event_hash: Hash,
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

/// Maximum pending auth challenges held in memory to prevent unauthenticated memory DoS.
const MAX_PENDING_CHALLENGES: usize = 1024;
/// Maximum concurrent sessions kept per agent (oldest evicted first).
const MAX_SESSIONS_PER_AGENT: usize = 8;
/// Default authenticated MCP session lifetime in seconds (24 hours).
const SESSION_TTL_SECS: i64 = 86_400;

/// Outstanding ML-DSA-65 session handshake challenge.
#[derive(Debug, Clone)]
struct PendingChallenge {
    agent_id: AgentId,
    challenge: Hash,
    expires_at: i64,
}

/// Authenticated per-agent MCP session entry.
#[derive(Debug, Clone)]
pub struct AgentSession {
    pub session_token: String,
    pub agent_id: AgentId,
    pub created_at: i64,
    pub pubkey_snapshot: PublicKey,
    needs_rehandshake: bool,
}

#[derive(Default)]
struct SessionManager {
    challenges: BTreeMap<String, PendingChallenge>,
    sessions: BTreeMap<String, AgentSession>,
}

impl SessionManager {
    fn issue_challenge(&mut self, agent_id: AgentId, now: i64) -> McpResult<(String, Hash, i64)> {
        self.challenges.retain(|_, c| c.expires_at > now);
        // Keep at most one active challenge per agent and cap total table size against DoS.
        self.challenges.retain(|_, c| c.agent_id != agent_id);
        if self.challenges.len() >= MAX_PENDING_CHALLENGES
            && let Some(oldest_key) = self
                .challenges
                .iter()
                .min_by_key(|(_, c)| c.expires_at)
                .map(|(k, _)| k.clone())
        {
            self.challenges.remove(&oldest_key);
        }
        let challenge_id = hex::encode(random_bytes::<16>()?);
        let challenge = random_bytes::<32>()?;
        let expires_at = now.saturating_add(120);
        self.challenges.insert(
            challenge_id.clone(),
            PendingChallenge {
                agent_id,
                challenge,
                expires_at,
            },
        );
        Ok((challenge_id, challenge, expires_at))
    }

    fn verify_and_create_session(
        &mut self,
        engine: &GovernorEngine,
        state: &State,
        agent_id: &AgentId,
        challenge_id: &str,
        signature: &[u8],
        now: i64,
    ) -> McpResult<AgentSession> {
        let pending = self
            .challenges
            .remove(challenge_id)
            .ok_or_else(|| McpError::Auth("unknown or already-consumed challenge_id".into()))?;
        if pending.expires_at < now {
            return Err(McpError::Auth("challenge expired".into()));
        }
        if &pending.agent_id != agent_id {
            return Err(McpError::Auth("challenge agent_id mismatch".into()));
        }
        let agent = state
            .org_graph
            .agents
            .get(agent_id)
            .ok_or_else(|| McpError::Auth(format!("unknown agent `{agent_id}`")))?;
        if agent.status.is_expelled() {
            return Err(McpError::Forbidden(format!(
                "agent `{agent_id}` is permanently expelled"
            )));
        }
        verify_session_auth_with_engine(
            engine,
            agent_id,
            pending.challenge,
            signature,
            &agent.pubkey,
        )?;

        // Prune expired sessions and stale pre-rotation sessions for this agent.
        self.sessions.retain(|_, s| {
            now.saturating_sub(s.created_at) <= SESSION_TTL_SECS
                && !(&s.agent_id == agent_id && s.needs_rehandshake)
        });
        // Enforce bounded concurrent sessions per agent.
        while self
            .sessions
            .values()
            .filter(|s| &s.agent_id == agent_id)
            .count()
            >= MAX_SESSIONS_PER_AGENT
        {
            let Some(oldest_tok) = self
                .sessions
                .iter()
                .filter(|(_, s)| &s.agent_id == agent_id)
                .min_by_key(|(_, s)| s.created_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.sessions.remove(&oldest_tok);
        }

        let session_token = hex::encode(random_bytes::<32>()?);
        let session = AgentSession {
            session_token: session_token.clone(),
            agent_id: agent_id.clone(),
            created_at: now,
            pubkey_snapshot: agent.pubkey.clone(),
            needs_rehandshake: false,
        };
        self.sessions.insert(session_token, session.clone());
        Ok(session)
    }

    fn validate_session(&self, state: &State, token: &str, now: i64) -> McpResult<AgentId> {
        let session = self
            .sessions
            .get(token)
            .ok_or_else(|| McpError::Auth("invalid or terminated MCP session token".into()))?;
        if now.saturating_sub(session.created_at) > SESSION_TTL_SECS {
            return Err(McpError::Auth("MCP session expired; re-authenticate".into()));
        }
        let agent = state
            .org_graph
            .agents
            .get(&session.agent_id)
            .ok_or_else(|| McpError::Forbidden("agent no longer exists".into()))?;
        if agent.status.is_expelled() {
            return Err(McpError::Forbidden(format!(
                "agent `{}` is permanently expelled",
                session.agent_id
            )));
        }
        if session.needs_rehandshake || agent.pubkey != session.pubkey_snapshot {
            return Err(McpError::RehandshakeRequired(
                "agent key rotated; session re-handshake required".into(),
            ));
        }
        Ok(session.agent_id.clone())
    }

    fn revoke_agent_sessions(&mut self, agent_id: &AgentId) -> usize {
        let before = self.sessions.len();
        self.sessions.retain(|_, s| &s.agent_id != agent_id);
        self.challenges.retain(|_, c| &c.agent_id != agent_id);
        before - self.sessions.len()
    }

    fn force_rehandshake_agent(&mut self, agent_id: &AgentId) -> usize {
        let mut count = 0;
        for session in self.sessions.values_mut() {
            if &session.agent_id == agent_id && !session.needs_rehandshake {
                session.needs_rehandshake = true;
                count += 1;
            }
        }
        count
    }

    fn active_session_count(&self, agent_id: &AgentId) -> usize {
        self.sessions
            .values()
            .filter(|s| &s.agent_id == agent_id && !s.needs_rehandshake)
            .count()
    }
}

struct InFlightGuard<'a> {
    set: &'a Mutex<BTreeSet<CommandId>>,
    cmd_id: CommandId,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.set.lock().unwrap().remove(&self.cmd_id);
    }
}

/// Complete Phase 2 governance runtime coordinating ledger, state, sessions, scheduler, and dispatcher.
pub struct GovernorRuntime {
    engine: Arc<GovernorEngine>,
    store: Arc<EventStore>,
    state: RwLock<Arc<State>>,
    commit_lock: tokio::sync::Mutex<()>,
    server_op_key: SigningKeySeed,
    server_cp_key: SigningKeySeed,
    registry: Arc<HandlerRegistry>,
    dispatcher_cfg: DispatcherConfig,
    evidence_source: EvidenceSource,
    sessions: RwLock<SessionManager>,
    checkpoint: RwLock<CheckpointState>,
    scheduler_cfg: SchedulerConfig,
    exhausted_alerts_sent: Mutex<BTreeSet<(ProposalId, SubPolicyId)>>,
    in_flight_dispatches: Mutex<BTreeSet<CommandId>>,
    pending_effect_state_roots: Mutex<BTreeMap<CommandId, Hash>>,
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
        let (state, events) = store.replay_state(&engine)?;
        if !state.is_initialized() {
            return Err(McpError::Config(
                "ledger is uninitialized (no Genesis Event #0); run `governor init` first".into(),
            ));
        }

        let constitution = state.constitution()?;
        if server_op_key.public_key() != constitution.server_pubkey {
            return Err(McpError::Key(
                "loaded server operational key does not match Constitution.server_pubkey".into(),
            ));
        }
        if server_cp_key.public_key() != constitution.server_checkpoint_pubkey {
            return Err(McpError::Key(
                "loaded server checkpoint key does not match Constitution.server_checkpoint_pubkey"
                    .into(),
            ));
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
        if !state.pending_effects.is_empty() {
            let needed_seqs: BTreeSet<u64> = state
                .pending_effects
                .values()
                .map(|p| p.command.resolving_seq)
                .collect();
            let max_needed = needed_seqs.iter().copied().max().unwrap_or(0);
            let mut replay = State::uninitialized();
            let mut seq_to_root = BTreeMap::new();
            for ev in &events {
                if ev.seq > max_needed {
                    break;
                }
                let (next, _) = engine.apply_event(&replay, ev)?;
                replay = next;
                if needed_seqs.contains(&ev.seq) {
                    seq_to_root.insert(ev.seq, replay.state_root_hash()?);
                }
            }
            for (cmd_id, pending) in &state.pending_effects {
                if let Some(&root) = seq_to_root.get(&pending.command.resolving_seq) {
                    recovered_roots.insert(*cmd_id, root);
                }
            }
        }

        let header = AgentCheckpointHeader::sign(last_cp_id, last_cp_hash, last_cp_ts, &server_op_key)?;
        let (lifecycle_tx, _) = broadcast::channel(256);
        let (admin_tx, _) = broadcast::channel(4096);

        Ok(Arc::new(Self {
            engine,
            store,
            state: RwLock::new(Arc::new(state)),
            commit_lock: tokio::sync::Mutex::new(()),
            server_op_key,
            server_cp_key,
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
            exhausted_alerts_sent: Mutex::new(BTreeSet::new()),
            in_flight_dispatches: Mutex::new(BTreeSet::new()),
            pending_effect_state_roots: Mutex::new(recovered_roots),
            lifecycle_tx,
            admin_tx,
        }))
    }

    pub fn engine(&self) -> &Arc<GovernorEngine> {
        &self.engine
    }

    pub fn store(&self) -> &Arc<EventStore> {
        &self.store
    }

    pub fn state_snapshot(&self) -> Arc<State> {
        Arc::clone(&self.state.read().unwrap())
    }

    pub fn evidence_source(&self) -> &EvidenceSource {
        &self.evidence_source
    }

    pub fn agent_checkpoint_header(&self) -> AgentCheckpointHeader {
        self.checkpoint.read().unwrap().header.clone()
    }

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

    pub fn active_session_count(&self, agent_id: &AgentId) -> usize {
        self.sessions.read().unwrap().active_session_count(agent_id)
    }

    // -----------------------------------------------------------------------
    // Authenticated Per-Agent Session Handshake (§5.2)
    // -----------------------------------------------------------------------

    pub fn issue_auth_challenge(
        &self,
        agent_id: AgentId,
        now: i64,
    ) -> McpResult<(String, Hash, i64)> {
        let st = self.state_snapshot();
        let agent = st
            .org_graph
            .agents
            .get(&agent_id)
            .ok_or_else(|| McpError::Auth(format!("unknown agent `{agent_id}`")))?;
        if agent.status.is_expelled() {
            return Err(McpError::Forbidden(format!(
                "agent `{agent_id}` is permanently expelled"
            )));
        }
        self.sessions.write().unwrap().issue_challenge(agent_id, now)
    }

    pub fn verify_auth_challenge(
        &self,
        agent_id: &AgentId,
        challenge_id: &str,
        signature: &[u8],
        now: i64,
    ) -> McpResult<(AgentSession, u64, AgentCheckpointHeader)> {
        let st = self.state_snapshot();
        let session = self.sessions.write().unwrap().verify_and_create_session(
            &self.engine,
            &st,
            agent_id,
            challenge_id,
            signature,
            now,
        )?;
        let last_nonce = st.last_nonce(&EventAuthor::Agent(agent_id.clone()));
        let cp = self.agent_checkpoint_header();
        Ok((session, last_nonce, cp))
    }

    pub fn authenticate_session(&self, token: &str) -> McpResult<AgentId> {
        let st = self.state_snapshot();
        self.sessions
            .read()
            .unwrap()
            .validate_session(&st, token, unix_now_secs())
    }

    // -----------------------------------------------------------------------
    // Crash Recovery & Pending Effect Dispatch (§7.2)
    // -----------------------------------------------------------------------

    /// Spawn async dispatch tasks for every pending effect still in `State.pending_effects`
    /// (called automatically on server startup and on `EmergencyResume`).
    pub fn spawn_pending_effect_recovery(self: &Arc<Self>) -> usize {
        let st = self.state_snapshot();
        if st.mode == GovernanceMode::Paused {
            return 0;
        }
        let mut spawned = 0;
        for pending in st.pending_effects.values() {
            if self.spawn_action_dispatch(pending.command.clone()) {
                spawned += 1;
            }
        }
        spawned
    }

    fn spawn_action_dispatch(self: &Arc<Self>, cmd: ActionCommand) -> bool {
        if !self.in_flight_dispatches.lock().unwrap().insert(cmd.command_id) {
            return false;
        }
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            runtime.execute_and_record_action(cmd).await;
        });
        true
    }

    /// Execute one pending `ActionCommand` synchronously (awaiting completion and recording `ActionOutcome`).
    pub async fn execute_and_record_action(self: &Arc<Self>, cmd: ActionCommand) {
        let cmd_id = cmd.command_id;
        let _in_flight_guard = InFlightGuard {
            set: &self.in_flight_dispatches,
            cmd_id,
        };

        let cached_root = self
            .pending_effect_state_roots
            .lock()
            .unwrap()
            .get(&cmd_id)
            .copied();
        let state_root = match cached_root {
            Some(h) => h,
            None => match self.state_snapshot().state_root_hash() {
                Ok(h) => h,
                Err(e) => {
                    error!(command_id = %cmd_id, error = %e, "failed computing state_root_hash for DispatchProof");
                    return;
                }
            },
        };
        let proof = match DispatchProof::sign(&cmd, state_root, &self.server_op_key) {
            Ok(p) => p,
            Err(e) => {
                error!(command_id = %cmd_id, error = %e, "failed signing DispatchProof");
                return;
            }
        };

        let dispatch = SignedActionDispatch {
            command: cmd,
            dispatch_proof: proof,
        };
        let _ = self.admin_tx.send(AdminStreamEvent::EffectStatus {
            command_id: cmd_id.to_string(),
            proposal_id: dispatch.command.proposal_id.clone(),
            action_type: dispatch.command.action_type.clone(),
            handler_id: dispatch.command.handler_id.clone(),
            status: "dispatching".into(),
            detail: None,
            resolving_seq: dispatch.command.resolving_seq,
            timestamp: unix_now_secs(),
        });
        let (status, detail) =
            dispatch_with_retry(&self.registry, &dispatch, self.dispatcher_cfg).await;

        let now = unix_now_secs();
        let status_label = match status {
            ActionOutcomeStatus::Succeeded => "succeeded",
            ActionOutcomeStatus::PermanentFailure => "permanent_failure",
        };
        let _ = self.admin_tx.send(AdminStreamEvent::EffectStatus {
            command_id: cmd_id.to_string(),
            proposal_id: dispatch.command.proposal_id.clone(),
            action_type: dispatch.command.action_type.clone(),
            handler_id: dispatch.command.handler_id.clone(),
            status: status_label.into(),
            detail: detail.clone(),
            resolving_seq: dispatch.command.resolving_seq,
            timestamp: now,
        });
        let outcome_payload = ActionOutcomePayload {
            command_id: cmd_id,
            status,
            detail,
        };
        if let Err(e) = self
            .submit_server_operational(EventKind::ActionOutcome, &outcome_payload, now)
            .await
        {
            warn!(
                command_id = %cmd_id,
                error = %e,
                "failed recording ActionOutcome event (may already be cleared)"
            );
        } else {
            self.pending_effect_state_roots
                .lock()
                .unwrap()
                .remove(&cmd_id);
        }
    }

    // -----------------------------------------------------------------------
    // Atomic Command Ingestion -> Durable Persist -> Apply -> Effects
    // -----------------------------------------------------------------------

    /// Build, validate, durably persist, and apply a single event while holding `commit_lock`.
    /// Passing a builder closure ensures server-authored commands read their `author_nonce` and
    /// `recent_checkpoint` strictly inside `commit_lock` (preventing concurrent server nonce races).
    async fn commit_locked(
        self: &Arc<Self>,
        now: i64,
        build_cmd: impl FnOnce(&State) -> McpResult<SignedCommand>,
    ) -> McpResult<CommitOutcome> {
        let _guard = self.commit_lock.lock().await;
        let current = self.state_snapshot();
        let cmd = build_cmd(&current)?;
        let effective_now = now.max(current.last_timestamp);
        let entropy = random_bytes::<32>()?;

        // Stage 1 & 2: pure core validation & replay check before persistence.
        let event = self.engine.ingest(&current, cmd, effective_now, entropy)?;
        let (next_state, effects) = self.engine.apply_event(&current, &event)?;

        // Prepare updated agent checkpoint header BEFORE WAL append so signing errors cannot diverge WAL/RAM.
        let mut checkpoint_notice: Option<AdminStreamEvent> = None;
        let new_checkpoint = if event.command.kind == EventKind::Checkpoint {
            let body: CheckpointBody = from_cbor(event.command.payload.as_slice())?;
            let cp_hash = canonical_hash(&body)?;
            let header = AgentCheckpointHeader::sign(
                body.checkpoint_id,
                cp_hash,
                event.timestamp,
                &self.server_op_key,
            )?;
            checkpoint_notice = Some(AdminStreamEvent::Checkpoint {
                seq: event.seq,
                checkpoint_id: body.checkpoint_id,
                covers_seq: body.covers_seq,
                state_root_hash_hex: hex::encode(body.state_root_hash),
                timestamp: event.timestamp,
            });
            Some(CheckpointState {
                header,
                checkpoint_event_seq: event.seq,
                timestamp: event.timestamp,
            })
        } else {
            None
        };

        // Precompute exact state_root_hash at `resolving_seq` for any newly emitted ActionCommands
        // before committing so DispatchProof binds strictly to the resolving state root.
        let dispatch_state_root = if effects
            .iter()
            .any(|e| matches!(e, Effect::DispatchAction(_)))
        {
            Some(next_state.state_root_hash()?)
        } else {
            None
        };

        // Durable WAL append BEFORE updating in-memory state.
        let ev_hash = self.store.append_event(&event)?;

        let proposal_resolved =
            next_state.resolved_proposals_len() > current.resolved_proposals_len();
        let resumed_from_pause = current.mode == GovernanceMode::Paused
            && next_state.mode == GovernanceMode::Active;
        let sanctioned_agents_changed = next_state.org_graph.agents.iter().any(|(aid, na)| {
            current
                .org_graph
                .agents
                .get(aid)
                .is_some_and(|pa| pa.status.is_active() && !na.status.is_active())
        });
        let paused_now = next_state.mode == GovernanceMode::Paused;
        let next_mode = next_state.mode;

        if let Some(cp_state) = new_checkpoint {
            *self.checkpoint.write().unwrap() = cp_state;
        }
        *self.state.write().unwrap() = Arc::new(next_state);

        // Emit lightweight admin stream event for every committed ledger event.
        let _ = self.admin_tx.send(AdminStreamEvent::EventCommitted {
            seq: event.seq,
            event_hash_hex: hex::encode(ev_hash),
            timestamp: event.timestamp,
            kind: event.command.kind,
            author: event.command.author.to_string(),
            proposal_id: extract_event_proposal_id(&event),
            mode: next_mode,
        });
        if let Some(cp_event) = checkpoint_notice {
            let _ = self.admin_tx.send(cp_event);
        }

        // Persist direct agent escalations into the human alert inbox as well so operators
        // see both agent escalations and runtime operational alerts in one stream.
        if event.command.kind == EventKind::Escalate
            && let Ok(esc) = from_cbor::<EscalatePayload>(event.command.payload.as_slice())
        {
            let code = format!("escalation_{}", esc.severity.trim().to_ascii_lowercase());
            let message = format!("[{}] {}", event.command.author, esc.summary);
            if let Ok(alert_id) =
                self.store
                    .record_alert(&code, &message, None, event.seq, event.timestamp)
            {
                let _ = self.admin_tx.send(AdminStreamEvent::HumanAlert {
                    alert: StoredHumanAlert {
                        id: alert_id,
                        code,
                        message,
                        proposal_id: None,
                        seq: event.seq,
                        created_at: event.timestamp,
                    },
                });
            }
        }

        // Handle immediate synchronous effects (session revocation, re-handshake, alerts).
        let mut to_dispatch = Vec::new();
        for eff in &effects {
            match eff {
                Effect::RevokeAgent {
                    agent_id,
                    pubkey,
                    seq,
                } => {
                    let killed = self
                        .sessions
                        .write()
                        .unwrap()
                        .revoke_agent_sessions(agent_id);
                    info!(agent_id = %agent_id, killed_sessions = killed, seq, "revoked expelled agent sessions");
                    if let Ok(receipt) = RevocationReceipt::sign(
                        agent_id.clone(),
                        pubkey,
                        *seq,
                        event.timestamp,
                        &self.server_op_key,
                    ) {
                        let _ = self.store.record_revocation_receipt(&receipt);
                        let _ = self.admin_tx.send(AdminStreamEvent::Revocation { receipt });
                    }
                    let _ = self.lifecycle_tx.send(AgentLifecycleNotice::Expelled {
                        agent_id: agent_id.clone(),
                        seq: *seq,
                    });
                }
                Effect::ForceRehandshake { agent_id, seq } => {
                    let invalidated = self
                        .sessions
                        .write()
                        .unwrap()
                        .force_rehandshake_agent(agent_id);
                    info!(agent_id = %agent_id, invalidated_sessions = invalidated, seq, "forced re-handshake after RotateAgentKey");
                    let _ = self.lifecycle_tx.send(AgentLifecycleNotice::KeyRotated {
                        agent_id: agent_id.clone(),
                        seq: *seq,
                    });
                }
                Effect::HumanAlert {
                    code,
                    message,
                    proposal_id,
                    seq,
                } => {
                    warn!(code, message, proposal_id = ?proposal_id, seq, "HUMAN ALERT recorded");
                    if let Ok(alert_id) = self.store.record_alert(
                        code,
                        message,
                        proposal_id.as_ref(),
                        *seq,
                        event.timestamp,
                    ) {
                        let _ = self.admin_tx.send(AdminStreamEvent::HumanAlert {
                            alert: StoredHumanAlert {
                                id: alert_id,
                                code: code.clone(),
                                message: message.clone(),
                                proposal_id: proposal_id.clone(),
                                seq: *seq,
                                created_at: event.timestamp,
                            },
                        });
                    }
                }
                Effect::DispatchAction(action_cmd) => {
                    if let Some(root) = dispatch_state_root {
                        self.pending_effect_state_roots
                            .lock()
                            .unwrap()
                            .insert(action_cmd.command_id, root);
                    }
                    let _ = self.admin_tx.send(AdminStreamEvent::EffectStatus {
                        command_id: action_cmd.command_id.to_string(),
                        proposal_id: action_cmd.proposal_id.clone(),
                        action_type: action_cmd.action_type.clone(),
                        handler_id: action_cmd.handler_id.clone(),
                        status: "queued".into(),
                        detail: None,
                        resolving_seq: action_cmd.resolving_seq,
                        timestamp: event.timestamp,
                    });
                    if !paused_now {
                        to_dispatch.push(action_cmd.clone());
                    }
                }
            }
        }

        for action_cmd in to_dispatch {
            self.spawn_action_dispatch(action_cmd);
        }

        Ok(CommitOutcome {
            result: CommitResult {
                event,
                event_hash: ev_hash,
                effects,
            },
            proposal_resolved,
            resumed_from_pause,
            sanctioned_agents_changed,
        })
    }

    fn build_server_operational_cmd<T: Serialize>(
        &self,
        st: &State,
        kind: EventKind,
        payload: &T,
    ) -> McpResult<SignedCommand> {
        let mut cmd = SignedCommand {
            author: EventAuthor::Server,
            author_nonce: st.expected_next_nonce(&EventAuthor::Server),
            recent_checkpoint: st
                .latest_checkpoint_hash()
                .ok_or_else(|| McpError::Storage("missing recent checkpoint".into()))?,
            kind,
            payload: CanonicalBytes(to_canonical_cbor(payload)?),
            author_sig: self.server_op_key.empty_signature(),
        };
        self.server_op_key.sign_command(&mut cmd)?;
        Ok(cmd)
    }

    /// Validate, durably persist, apply, and process effects for any `SignedCommand`
    /// (`Agent`, `HumanRoot`, or `Server`), triggering immediate sanctioned-juror swaps
    /// and post-resolution / periodic SLH-DSA checkpoints.
    pub async fn submit_signed_command(
        self: &Arc<Self>,
        cmd: SignedCommand,
        now: i64,
    ) -> McpResult<CommitResult> {
        let outcome = self.commit_locked(now, |_| Ok(cmd)).await?;

        if outcome.resumed_from_pause {
            self.spawn_pending_effect_recovery();
            let _ = self
                .replace_eligible_jurors(outcome.result.event.timestamp, true)
                .await;
        }

        // Immediate VoterSanctioned replacement for any unvoted sortition juror (§4.3).
        if outcome.sanctioned_agents_changed {
            let _ = self
                .replace_eligible_jurors(outcome.result.event.timestamp, true)
                .await;
        }

        // Post-resolution or event-count-threshold SLH-DSA Checkpoint (§6.2).
        if outcome.result.event.command.kind != EventKind::Checkpoint {
            let last_seq = self.state_snapshot().last_seq;
            let last_cp_seq = self.checkpoint.read().unwrap().checkpoint_event_seq;
            let delta = last_seq.saturating_sub(last_cp_seq);
            if outcome.proposal_resolved
                || (self.scheduler_cfg.checkpoint_every_n_events > 0
                    && delta >= self.scheduler_cfg.checkpoint_every_n_events)
            {
                let _ = self.emit_checkpoint(outcome.result.event.timestamp).await;
            }
        }

        Ok(outcome.result)
    }

    /// Author and commit a `Server`-signed operational command (ML-DSA-65).
    pub async fn submit_server_operational<T: Serialize>(
        self: &Arc<Self>,
        kind: EventKind,
        payload: &T,
        now: i64,
    ) -> McpResult<CommitResult> {
        let outcome = self
            .commit_locked(now, |st| self.build_server_operational_cmd(st, kind, payload))
            .await?;

        if outcome.sanctioned_agents_changed && kind != EventKind::JurorReplaced {
            let _ = self
                .replace_eligible_jurors(outcome.result.event.timestamp, true)
                .await;
        }
        let last_seq = self.state_snapshot().last_seq;
        let last_cp_seq = self.checkpoint.read().unwrap().checkpoint_event_seq;
        let delta = last_seq.saturating_sub(last_cp_seq);
        if outcome.proposal_resolved
            || (self.scheduler_cfg.checkpoint_every_n_events > 0
                && delta >= self.scheduler_cfg.checkpoint_every_n_events)
        {
            let _ = self.emit_checkpoint(outcome.result.event.timestamp).await;
        }
        Ok(outcome.result)
    }

    /// Author and commit a `Server`-signed SLH-DSA `Checkpoint` event (§6.2).
    pub async fn emit_checkpoint(self: &Arc<Self>, now: i64) -> McpResult<CommitResult> {
        let outcome = self
            .commit_locked(now, |st| {
                let body = CheckpointBody {
                    checkpoint_id: st.last_checkpoint_id + 1,
                    covers_seq: st.last_seq,
                    covers_head_hash: st.head_hash.0,
                    state_root_hash: st.state_root_hash()?,
                };
                let mut cmd = SignedCommand {
                    author: EventAuthor::Server,
                    author_nonce: st.expected_next_nonce(&EventAuthor::Server),
                    recent_checkpoint: st
                        .latest_checkpoint_hash()
                        .ok_or_else(|| McpError::Storage("missing recent checkpoint".into()))?,
                    kind: EventKind::Checkpoint,
                    payload: CanonicalBytes(to_canonical_cbor(&body)?),
                    author_sig: self.server_cp_key.empty_signature(),
                };
                self.server_cp_key.sign_command(&mut cmd)?;
                Ok(cmd)
            })
            .await?;
        Ok(outcome.result)
    }

    // -----------------------------------------------------------------------
    // Background Scheduler (§4.3, §6.2, §9 #4)
    // -----------------------------------------------------------------------

    /// Spawn the background scheduler loop (TTL expiry, juror replacements,
    /// suspension expiry, periodic SLH-DSA checkpoints).
    pub fn spawn_scheduler(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        let interval = runtime.scheduler_cfg.tick_interval;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let now = unix_now_secs();
                if let Err(e) = runtime.scheduler_tick(now).await {
                    warn!(error = %e, "scheduler tick encountered error");
                }
            }
        })
    }

    /// Deterministic single scheduler pass at timestamp `now` (callable directly from tests!).
    pub async fn scheduler_tick(self: &Arc<Self>, now: i64) -> McpResult<SchedulerTickSummary> {
        let mut summary = SchedulerTickSummary::default();

        // 1. Lift expired temporary suspensions (`SuspensionLifted`).
        let expired_suspensions: Vec<AgentId> = {
            let st = self.state_snapshot();
            st.org_graph
                .agents
                .iter()
                .filter_map(|(aid, node)| match node.status {
                    AgentStatus::Suspended { until } if now >= until => Some(aid.clone()),
                    _ => None,
                })
                .collect()
        };
        for agent_id in expired_suspensions {
            if self
                .submit_server_operational(
                    EventKind::SuspensionLifted,
                    &SuspensionLiftedPayload { agent_id },
                    now,
                )
                .await
                .is_ok()
            {
                summary.suspensions_lifted += 1;
            }
        }

        // 2 & 3. Skip juror replacement and proposal expiry while governance is Paused.
        if self.state_snapshot().mode == GovernanceMode::Active {
            // 2. Replace silent or sanctioned unvoted sortition jurors (`JurorReplaced`).
            summary.jurors_replaced += self.replace_eligible_jurors(now, false).await?;

            // 3. Expire proposals past `stage_expires_at` (`ProposalExpired`).
            let expired_proposals: Vec<ProposalId> = {
                let st = self.state_snapshot();
                st.pending_proposals
                    .values()
                    .filter(|p| now >= p.stage_expires_at)
                    .map(|p| p.id.clone())
                    .collect()
            };
            for proposal_id in expired_proposals {
                if self
                    .submit_server_operational(
                        EventKind::ProposalExpired,
                        &ProposalExpiredPayload { proposal_id },
                        now,
                    )
                    .await
                    .is_ok()
                {
                    summary.proposals_expired += 1;
                }
            }
        }

        // 4. Periodic checkpoint ONLY if at least one non-checkpoint event occurred since the last checkpoint.
        let last_seq = self.state_snapshot().last_seq;
        let (last_cp_seq, last_cp_at) = {
            let cp = self.checkpoint.read().unwrap();
            (cp.checkpoint_event_seq, cp.timestamp)
        };
        if last_seq > last_cp_seq
            && self.scheduler_cfg.checkpoint_interval_secs > 0
            && now.saturating_sub(last_cp_at) >= self.scheduler_cfg.checkpoint_interval_secs
            && self.emit_checkpoint(now).await.is_ok()
        {
            summary.checkpoints_emitted += 1;
        }

        Ok(summary)
    }

    async fn replace_eligible_jurors(
        self: &Arc<Self>,
        now: i64,
        sanctioned_only: bool,
    ) -> McpResult<usize> {
        let mut replaced_count = 0usize;

        // Loop because each replacement updates state & `ever_seated`.
        loop {
            let next_action = {
                let st = self.state_snapshot();
                if st.mode == GovernanceMode::Paused {
                    return Ok(replaced_count);
                }
                let constitution = st.constitution()?;
                let mut alerted = self.exhausted_alerts_sent.lock().unwrap();
                // Prune alert deduplication keys for resolved proposals.
                alerted.retain(|(pid, _)| st.pending_proposals.contains_key(pid));
                find_next_juror_replacement(
                    &st,
                    constitution,
                    &self.engine,
                    now,
                    sanctioned_only,
                    &alerted,
                )
            };

            match next_action {
                NextJurorAction::None => break,
                NextJurorAction::Replace(payload) => {
                    match self
                        .commit_locked(now, |st| {
                            self.build_server_operational_cmd(
                                st,
                                EventKind::JurorReplaced,
                                &payload,
                            )
                        })
                        .await
                    {
                        Ok(_) => replaced_count += 1,
                        Err(e) => {
                            warn!(error = %e, "JurorReplaced submission failed");
                            break;
                        }
                    }
                }
                NextJurorAction::ReserveExhausted {
                    proposal_id,
                    sub_policy_id,
                    seq,
                } => {
                    let key = (proposal_id.clone(), sub_policy_id.clone());
                    if self.exhausted_alerts_sent.lock().unwrap().insert(key) {
                        let msg = format!(
                            "Sortition reserve exhausted on proposal `{proposal_id}` leaf `{sub_policy_id}` and remaining active seats cannot reach quorum"
                        );
                        warn!("{msg}");
                        if let Ok(alert_id) = self.store.record_alert(
                            "sortition_reserve_exhausted",
                            &msg,
                            Some(&proposal_id),
                            seq,
                            now,
                        ) {
                            let _ = self.admin_tx.send(AdminStreamEvent::HumanAlert {
                                alert: StoredHumanAlert {
                                    id: alert_id,
                                    code: "sortition_reserve_exhausted".into(),
                                    message: msg,
                                    proposal_id: Some(proposal_id),
                                    seq,
                                    created_at: now,
                                },
                            });
                        }
                    }
                    // Continue scanning so additional exhausted proposals can also raise alerts.
                }
            }
        }

        Ok(replaced_count)
    }
}

/// Summary of actions taken during a single `scheduler_tick`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerTickSummary {
    pub suspensions_lifted: usize,
    pub jurors_replaced: usize,
    pub proposals_expired: usize,
    pub checkpoints_emitted: usize,
}

enum NextJurorAction {
    None,
    Replace(JurorReplacedPayload),
    ReserveExhausted {
        proposal_id: ProposalId,
        sub_policy_id: SubPolicyId,
        seq: u64,
    },
}

fn find_next_juror_replacement(
    state: &State,
    constitution: &governor_core::Constitution,
    engine: &GovernorEngine,
    now: i64,
    sanctioned_only: bool,
    already_alerted: &BTreeSet<(ProposalId, SubPolicyId)>,
) -> NextJurorAction {
    let mut exhausted: Option<NextJurorAction> = None;

    for proposal in state.pending_proposals.values() {
        let Some(spec) = constitution.actions.get(&proposal.action_type) else {
            continue;
        };
        let Some(seed) = proposal.sortition_seed.map(|h| h.0) else {
            continue;
        };
        let t_replace = constitution.resolved_t_replace(spec) as i64;

        for (sub_id, leaf_state) in proposal.active_leaves() {
            if leaf_state.outcome != PolicyOutcome::Pending {
                continue;
            }
            let Some(ref sort) = leaf_state.sortition else {
                continue;
            };
            let Some(leaf_spec) = spec.policy.find_stage_leaf(proposal.active_stage, sub_id) else {
                continue;
            };

            for old_juror in leaf_state.weights.keys() {
                if leaf_state.ballots.contains_key(old_juror) {
                    continue;
                }
                let reason = match state.org_graph.agents.get(old_juror) {
                    Some(node) if !node.status.is_active() => {
                        Some(JurorReplacementReason::VoterSanctioned)
                    }
                    Some(_) if !sanctioned_only => {
                        let assigned_at = sort.seat_assigned_at.get(old_juror).copied().unwrap_or(now);
                        if now.saturating_sub(assigned_at) >= t_replace {
                            Some(JurorReplacementReason::SilentTimeout)
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                let Some(reason) = reason else {
                    continue;
                };

                let mut reserve = state
                    .org_graph
                    .active_members_of_group(leaf_spec.target_group());
                for ex in &proposal.excluded_voters {
                    reserve.remove(ex);
                }
                for seated in &sort.ever_seated {
                    reserve.remove(seated);
                }

                let ranked = rank_sortition_candidates(&seed, &proposal.id, sub_id, &reserve);
                if let Some(new_juror) = ranked.into_iter().next() {
                    return NextJurorAction::Replace(JurorReplacedPayload {
                        proposal_id: proposal.id.clone(),
                        sub_policy_id: sub_id.clone(),
                        old_juror: old_juror.clone(),
                        new_juror,
                        reason,
                    });
                } else if exhausted.is_none()
                    && !already_alerted.contains(&(proposal.id.clone(), sub_id.clone()))
                    && !sortition_leaf_can_still_pass(
                        state,
                        engine,
                        spec,
                        sub_id,
                        proposal.active_stage,
                        leaf_state,
                    )
                {
                    exhausted = Some(NextJurorAction::ReserveExhausted {
                        proposal_id: proposal.id.clone(),
                        sub_policy_id: sub_id.clone(),
                        seq: state.last_seq,
                    });
                }
            }
        }
    }

    exhausted.unwrap_or(NextJurorAction::None)
}

/// Check whether a sortition leaf with exhausted reserves can still pass via its
/// registered [`governor_core::VotingRulePlugin::can_still_pass`] (§4.3).
pub fn sortition_leaf_can_still_pass(
    state: &State,
    engine: &GovernorEngine,
    spec: &ActionSpec,
    sub_policy_id: &SubPolicyId,
    stage_idx: usize,
    leaf_state: &LeafState,
) -> bool {
    let Ok(constitution) = state.constitution() else {
        return true;
    };
    let Some(leaf_spec) = spec.policy.find_stage_leaf(stage_idx, sub_policy_id) else {
        return true;
    };
    let Some(rule) = engine.voting_rule(&leaf_spec.rule.kind) else {
        return true;
    };
    let remaining_active_unvoted_weight: u128 = leaf_state
        .weights
        .iter()
        .filter(|(aid, _)| {
            !leaf_state.ballots.contains_key(*aid)
                && state
                    .org_graph
                    .agents
                    .get(*aid)
                    .is_some_and(|a| a.status.is_active())
        })
        .map(|(_, w)| w.as_u128())
        .sum();
    let ctx = EvalContext {
        default_quorum: constitution.default_quorum(),
        early_finalize: constitution.resolved_early_finalize(spec),
        is_expired: false,
    };
    rule.can_still_pass(
        &leaf_spec.rule.config,
        &leaf_state.tally,
        remaining_active_unvoted_weight,
        &ctx,
    )
    .unwrap_or(true)
}

/// Helper: extract all `Checkpoint` events with raw `covers_seq`/`state_root_hash` for the admin/auditor API.
pub fn extract_raw_checkpoints(events: &[Event]) -> McpResult<Vec<AdminCheckpointRecord>> {
    let mut out = Vec::new();
    for ev in events {
        if ev.command.kind == EventKind::Checkpoint {
            let body: CheckpointBody = from_cbor(ev.command.payload.as_slice())?;
            let cp_hash = canonical_hash(&body)?;
            out.push(AdminCheckpointRecord {
                seq: ev.seq,
                timestamp: ev.timestamp,
                checkpoint_id: body.checkpoint_id,
                covers_seq: body.covers_seq,
                covers_head_hash_hex: hex::encode(body.covers_head_hash),
                state_root_hash_hex: hex::encode(body.state_root_hash),
                checkpoint_hash_hex: hex::encode(cp_hash),
                event_hash_hex: hex::encode(event_hash(ev)?),
            });
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCheckpointRecord {
    pub seq: u64,
    pub timestamp: i64,
    pub checkpoint_id: u64,
    pub covers_seq: u64,
    pub covers_head_hash_hex: String,
    pub state_root_hash_hex: String,
    pub checkpoint_hash_hex: String,
    pub event_hash_hex: String,
}
