//! Core Phase 2 runtime (`GovernorRuntime`):
//! - Serializes `ingest` -> durable SQLite WAL persist -> `apply_event` -> effect handling.
//! - Crash recovery replays the ledger and records staged results before retrying pending work.
//! - Authenticated per-agent MCP session manager (ML-DSA-65 challenge-response handshake,
//!   immediate session termination on `Expel`, forced re-handshake on `RotateAgentKey`).
//! - Background scheduler (`tick(now)` + loop):
//!   - Proposal TTL expiry (`ProposalExpired`)
//!   - Sortition juror replacement (`JurorReplaced` for `SilentTimeout` and immediate `VoterSanctioned`,
//!     plus human alert on reserve exhaustion when quorum becomes unreachable)
//!   - Temporary suspension expiry (`SuspensionLifted`)
//!   - Periodic & post-resolution SLH-DSA `Checkpoint` events + compact ML-DSA-65 `AgentCheckpointHeader`

use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
    DispatcherConfig, HandlerRegistry, MAX_WEBHOOK_ERROR_BODY_BYTES, SignedActionDispatch,
    dispatch_with_retry,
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
/// Bounded FIFO of concurrent pending challenges per agent (prevents unauthenticated
/// challenge-eviction DoS against legitimate in-flight handshakes).
const MAX_CHALLENGES_PER_AGENT: usize = 8;
/// Sliding window duration for unauthenticated `/auth/challenge` rate limiting.
const AUTH_CHALLENGE_RATE_WINDOW_SECS: i64 = 60;
/// Maximum `/auth/challenge` requests per `agent_id` within `AUTH_CHALLENGE_RATE_WINDOW_SECS`.
const MAX_CHALLENGES_PER_AGENT_WINDOW: usize = 32;
/// Maximum `/auth/challenge` requests per client IP within `AUTH_CHALLENGE_RATE_WINDOW_SECS`.
const MAX_CHALLENGES_PER_IP_WINDOW: usize = 128;
/// Cap on tracked rate-limit buckets to prevent unbounded memory growth.
const MAX_RATE_LIMIT_BUCKETS: usize = 4096;
/// Maximum byte length accepted for `agent_id` on unauthenticated auth endpoints.
pub const MAX_AUTH_AGENT_ID_LEN: usize = 256;
/// Maximum concurrent sessions kept per agent (oldest evicted first).
const MAX_SESSIONS_PER_AGENT: usize = 8;
/// Default authenticated MCP session lifetime in seconds (24 hours).
const SESSION_TTL_SECS: i64 = 86_400;

/// Outstanding session handshake challenge.
#[derive(Debug, Clone)]
struct PendingChallenge {
    agent_id: AgentId,
    client_ip: Option<String>,
    challenge: Hash,
    expires_at: i64,
    seq: u64,
}

/// Authenticated per-agent MCP session entry returned on handshake verification.
#[derive(Debug, Clone)]
pub struct AgentSession {
    pub session_token: String,
    pub agent_id: AgentId,
    pub created_at: i64,
    pub pubkey_snapshot: PublicKey,
}

/// Internal session record keyed by `BLAKE3(token)` so raw bearer tokens are neither
/// stored in nor looked up directly in `BTreeMap` nodes.
#[derive(Debug, Clone)]
struct StoredSession {
    agent_id: AgentId,
    created_at: i64,
    pubkey_snapshot: PublicKey,
    needs_rehandshake: bool,
}

fn session_token_digest(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

#[derive(Default)]
struct SessionManager {
    challenges: BTreeMap<String, PendingChallenge>,
    challenge_seq: u64,
    /// Per-(client_ip, agent_id) challenge rate windows keyed by fixed-size BLAKE3 digest
    /// so one unauthenticated IP cannot lock out another IP or amplify memory via oversized IDs.
    agent_challenge_rates: BTreeMap<[u8; 32], VecDeque<i64>>,
    ip_challenge_rates: BTreeMap<String, VecDeque<i64>>,
    sessions: BTreeMap<[u8; 32], StoredSession>,
}

fn check_rate_bucket<K: Ord + Clone>(
    map: &mut BTreeMap<K, VecDeque<i64>>,
    key: K,
    now: i64,
    max_per_window: usize,
) -> bool {
    let cutoff = now.saturating_sub(AUTH_CHALLENGE_RATE_WINDOW_SECS);
    if map.len() >= MAX_RATE_LIMIT_BUCKETS && !map.contains_key(&key) {
        map.retain(|_, q| q.back().is_some_and(|&ts| ts > cutoff));
        if map.len() >= MAX_RATE_LIMIT_BUCKETS {
            // Evict the bucket with the oldest last-activity timestamp rather than the
            // lexicographically smallest key.
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, q)| q.back().copied().unwrap_or(i64::MIN))
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
    }
    let queue = map.entry(key).or_default();
    while queue.front().is_some_and(|&ts| ts <= cutoff) {
        queue.pop_front();
    }
    if queue.len() >= max_per_window {
        return false;
    }
    queue.push_back(now);
    true
}

fn challenge_rate_bucket_key(ip_scope: &str, agent_id: &AgentId) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"governor.auth_challenge_rate.v1\0");
    hasher.update(&(ip_scope.len() as u64).to_le_bytes());
    hasher.update(ip_scope.as_bytes());
    hasher.update(&(agent_id.as_str().len() as u64).to_le_bytes());
    hasher.update(agent_id.as_str().as_bytes());
    *hasher.finalize().as_bytes()
}

impl SessionManager {
    fn check_challenge_rate_limit(
        &mut self,
        agent_id: &AgentId,
        client_ip: Option<&str>,
        now: i64,
    ) -> McpResult<()> {
        if let Some(ip) = client_ip
            && !check_rate_bucket(
                &mut self.ip_challenge_rates,
                ip.to_owned(),
                now,
                MAX_CHALLENGES_PER_IP_WINDOW,
            )
        {
            return Err(McpError::RateLimited(
                "too many auth challenge requests from client IP; retry later".into(),
            ));
        }
        let ip_scope = client_ip.unwrap_or("");
        let bucket_key = challenge_rate_bucket_key(ip_scope, agent_id);
        if !check_rate_bucket(
            &mut self.agent_challenge_rates,
            bucket_key,
            now,
            MAX_CHALLENGES_PER_AGENT_WINDOW,
        ) {
            return Err(McpError::RateLimited(
                "too many auth challenge requests for agent; retry later".into(),
            ));
        }
        Ok(())
    }

    fn issue_challenge(
        &mut self,
        agent_id: AgentId,
        client_ip: Option<&str>,
        store_challenge: bool,
        now: i64,
    ) -> McpResult<(String, Hash, i64)> {
        let challenge_id = hex::encode(random_bytes::<16>()?);
        let challenge = random_bytes::<32>()?;
        let expires_at = now.saturating_add(120);

        if !store_challenge {
            return Ok((challenge_id, challenge, expires_at));
        }

        self.challenges.retain(|_, c| c.expires_at > now);

        let ip_owned = client_ip.map(ToOwned::to_owned);
        // Enforce a bounded FIFO per `(client_ip, agent_id)` so one unauthenticated IP
        // cannot evict another IP's in-flight challenge for the same `agent_id`.
        while self
            .challenges
            .values()
            .filter(|c| c.agent_id == agent_id && c.client_ip == ip_owned)
            .count()
            >= MAX_CHALLENGES_PER_AGENT
        {
            let Some(oldest_key) = self
                .challenges
                .iter()
                .filter(|(_, c)| c.agent_id == agent_id && c.client_ip == ip_owned)
                .min_by_key(|(_, c)| c.seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.challenges.remove(&oldest_key);
        }

        if self.challenges.len() >= MAX_PENDING_CHALLENGES
            && let Some(oldest_key) = self
                .challenges
                .iter()
                .min_by_key(|(_, c)| c.seq)
                .map(|(k, _)| k.clone())
        {
            self.challenges.remove(&oldest_key);
        }

        self.challenge_seq = self.challenge_seq.wrapping_add(1);
        let seq = self.challenge_seq;
        self.challenges.insert(
            challenge_id.clone(),
            PendingChallenge {
                agent_id,
                client_ip: ip_owned,
                challenge,
                expires_at,
                seq,
            },
        );
        Ok((challenge_id, challenge, expires_at))
    }

    fn take_pending_challenge(
        &mut self,
        agent_id: &AgentId,
        challenge_id: &str,
        now: i64,
    ) -> McpResult<PendingChallenge> {
        let pending = self
            .challenges
            .remove(challenge_id)
            .ok_or_else(|| McpError::Auth("authentication failed".into()))?;
        if pending.expires_at < now || &pending.agent_id != agent_id {
            return Err(McpError::Auth("authentication failed".into()));
        }
        Ok(pending)
    }

    fn create_verified_session(
        &mut self,
        agent_id: &AgentId,
        pubkey_snapshot: PublicKey,
        now: i64,
    ) -> McpResult<AgentSession> {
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
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.sessions.remove(&oldest_tok);
        }

        let session_token = hex::encode(random_bytes::<32>()?);
        let token_key = session_token_digest(&session_token);
        let stored = StoredSession {
            agent_id: agent_id.clone(),
            created_at: now,
            pubkey_snapshot: pubkey_snapshot.clone(),
            needs_rehandshake: false,
        };
        self.sessions.insert(token_key, stored);
        Ok(AgentSession {
            session_token,
            agent_id: agent_id.clone(),
            created_at: now,
            pubkey_snapshot,
        })
    }

    fn validate_session(&self, state: &State, token: &str, now: i64) -> McpResult<AgentId> {
        let token_key = session_token_digest(token);
        let session = self
            .sessions
            .get(&token_key)
            .ok_or_else(|| McpError::Auth("invalid or terminated MCP session token".into()))?;
        if now.saturating_sub(session.created_at) > SESSION_TTL_SECS {
            return Err(McpError::Auth(
                "MCP session expired; re-authenticate".into(),
            ));
        }
        let agent = state
            .org_graph
            .agents
            .get(&session.agent_id)
            .ok_or_else(|| McpError::Forbidden("agent no longer exists".into()))?;
        if agent.status.is_expelled() {
            return Err(McpError::Expelled(format!(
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

struct InFlightGuard {
    set: Arc<Mutex<BTreeSet<CommandId>>>,
    cmd_id: CommandId,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.set.lock().unwrap().remove(&self.cmd_id);
    }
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
    exhausted_alerts_sent: Mutex<BTreeSet<(ProposalId, SubPolicyId)>>,
    in_flight_dispatches: Arc<Mutex<BTreeSet<CommandId>>>,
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
        let mut seq_to_root = BTreeMap::new();
        let mut all_event_effects: Vec<(&Event, Vec<Effect>)> = Vec::new();
        for (idx, ev) in events.iter().enumerate() {
            let (next, effects) = engine.apply_event(&state, ev)?;
            if next.resolved_proposals_len() > state.resolved_proposals_len() {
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
            exhausted_alerts_sent: Mutex::new(BTreeSet::new()),
            in_flight_dispatches: Arc::new(Mutex::new(BTreeSet::new())),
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
        self.issue_auth_challenge_with_ip(agent_id, None, now)
    }

    pub fn issue_auth_challenge_with_ip(
        &self,
        agent_id: AgentId,
        client_ip: Option<&str>,
        now: i64,
    ) -> McpResult<(String, Hash, i64)> {
        if agent_id.as_str().is_empty() || agent_id.as_str().len() > MAX_AUTH_AGENT_ID_LEN {
            return Err(McpError::Protocol(format!(
                "agent_id must be 1..={MAX_AUTH_AGENT_ID_LEN} bytes"
            )));
        }
        let st = self.state_snapshot();
        // Return uniform challenge responses regardless of whether `agent_id` is unknown,
        // active, suspended, or expelled to prevent unauthenticated agent enumeration.
        // Unknown agent IDs are NOT stored in `challenges` so they cannot consume capacity.
        let is_known_agent = st.org_graph.agents.contains_key(&agent_id);
        let mut sessions = self.sessions.write().unwrap();
        sessions.check_challenge_rate_limit(&agent_id, client_ip, now)?;
        sessions.issue_challenge(agent_id, client_ip, is_known_agent, now)
    }

    pub fn has_pending_challenge(&self, challenge_id: &str) -> bool {
        self.sessions
            .read()
            .unwrap()
            .challenges
            .contains_key(challenge_id)
    }

    pub async fn verify_auth_challenge(
        &self,
        agent_id: &AgentId,
        challenge_id: &str,
        signature: &[u8],
        now: i64,
    ) -> McpResult<(AgentSession, u64, AgentCheckpointHeader)> {
        // 1. Pop the pending challenge under a brief write lock and release immediately.
        let pending = {
            let mut sessions = self.sessions.write().unwrap();
            sessions.take_pending_challenge(agent_id, challenge_id, now)?
        };

        // 2. Snapshot agent key without holding `self.sessions`.
        let st = self.state_snapshot();
        let agent = st
            .org_graph
            .agents
            .get(agent_id)
            .ok_or_else(|| McpError::Auth("authentication failed".into()))?;
        let pubkey = agent.pubkey.clone();
        let was_expelled = agent.status.is_expelled();

        // 3. Execute CPU-intensive PQC/ECDSA signature verification on a blocking worker thread
        //    with ZERO locks held, preventing authenticated `/mcp` reader starvation.
        let engine = Arc::clone(&self.engine);
        let aid_owned = agent_id.clone();
        let sig_owned = signature.to_vec();
        let pubkey_verify = pubkey.clone();
        let challenge = pending.challenge;
        let verify_res = tokio::task::spawn_blocking(move || {
            verify_session_auth_with_engine(
                &engine,
                &aid_owned,
                challenge,
                &sig_owned,
                &pubkey_verify,
            )
        })
        .await
        .map_err(|_| McpError::Auth("authentication failed".into()))?;
        if verify_res.is_err() {
            // Return uniform error message matching unknown/expired/mismatch challenge paths so
            // `/auth/verify` cannot be used as an unauthenticated agent enumeration oracle.
            return Err(McpError::Auth("authentication failed".into()));
        }

        // 4. Only disclose expulsion AFTER cryptographic proof of key possession.
        if was_expelled {
            return Err(McpError::Expelled(format!(
                "agent `{agent_id}` is permanently expelled"
            )));
        }

        // 5. Re-check live state for concurrent expel/rotation WHILE holding `self.sessions.write()`
        //    so a concurrent `Expel` / `RotateAgentKey` cannot race and leave an orphaned session.
        let (session, last_nonce) = {
            let mut sessions = self.sessions.write().unwrap();
            let st_after = self.state_snapshot();
            let agent_after = st_after
                .org_graph
                .agents
                .get(agent_id)
                .ok_or_else(|| McpError::Auth("authentication failed".into()))?;
            if agent_after.status.is_expelled() {
                return Err(McpError::Expelled(format!(
                    "agent `{agent_id}` is permanently expelled"
                )));
            }
            if agent_after.pubkey != pubkey {
                return Err(McpError::RehandshakeRequired(
                    "agent key rotated during handshake; retry authentication".into(),
                ));
            }
            let session = sessions.create_verified_session(agent_id, pubkey, now)?;
            let last_nonce = st_after.last_nonce(&EventAuthor::Agent(agent_id.clone()));
            (session, last_nonce)
        };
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

    pub fn session_agent_id(&self, token: &str) -> Option<AgentId> {
        let key = session_token_digest(token);
        self.sessions
            .read()
            .unwrap()
            .sessions
            .get(&key)
            .map(|s| s.agent_id.clone())
    }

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

    // -----------------------------------------------------------------------
    // Crash Recovery & Pending Effect Dispatch (§7.2)
    // -----------------------------------------------------------------------

    /// Spawn async dispatch tasks for every pending effect still in `State.pending_effects`
    /// (called automatically on server startup and on `EmergencyResume`).
    pub fn spawn_pending_effect_recovery(self: &Arc<Self>) -> usize {
        let st = self.state_snapshot();
        // Staged outcomes can still be committed while paused. The guarded dispatch
        // path checks mode before invoking any external handler.
        let mut spawned = 0;
        for pending in st.pending_effects.values() {
            if self.spawn_action_dispatch(pending.command.clone()) {
                spawned += 1;
            }
        }
        spawned
    }

    fn try_acquire_in_flight(&self, cmd_id: CommandId) -> Option<InFlightGuard> {
        if self.in_flight_dispatches.lock().unwrap().insert(cmd_id) {
            Some(InFlightGuard {
                set: Arc::clone(&self.in_flight_dispatches),
                cmd_id,
            })
        } else {
            None
        }
    }

    fn spawn_action_dispatch(self: &Arc<Self>, cmd: ActionCommand) -> bool {
        let Some(guard) = self.try_acquire_in_flight(cmd.command_id) else {
            return false;
        };
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            runtime
                .execute_and_record_action_with_guard(cmd, guard)
                .await;
        });
        true
    }

    /// Execute one pending `ActionCommand` synchronously (awaiting completion and recording `ActionOutcome`).
    /// Acquires `in_flight_dispatches` atomically so direct callers never race with spawned recovery tasks.
    pub async fn execute_and_record_action(self: &Arc<Self>, cmd: ActionCommand) {
        let Some(guard) = self.try_acquire_in_flight(cmd.command_id) else {
            return;
        };
        let runtime = Arc::clone(self);
        if let Err(e) = tokio::spawn(async move {
            runtime
                .execute_and_record_action_with_guard(cmd, guard)
                .await;
        })
        .await
        {
            error!(error = %e, "action task failed");
        }
    }

    async fn execute_and_record_action_with_guard(
        self: &Arc<Self>,
        cmd: ActionCommand,
        in_flight_guard: InFlightGuard,
    ) {
        let cmd_id = cmd.command_id;

        let mut delay = Duration::from_millis(50);
        loop {
            let store = Arc::clone(&self.store);
            match tokio::task::spawn_blocking(move || store.staged_outcome(cmd_id)).await {
                Ok(Ok(Some(payload))) => return self.record_outcome(payload, true).await,
                Ok(Ok(None)) => break,
                err => warn!(%cmd_id, ?err, "cannot check staged outcome"),
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(10));
        }

        // Recovery may have captured the command before a pause or another completion.
        {
            let state = self.state.read().unwrap();
            if state.mode == GovernanceMode::Paused
                || state
                    .pending_effects
                    .get(&cmd_id)
                    .is_none_or(|p| p.command != cmd)
            {
                // Release the slot before resume can publish Active and scan the outbox.
                drop(in_flight_guard);
                return;
            }
        }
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
        let (status, raw_detail) =
            dispatch_with_retry(&self.registry, &dispatch, self.dispatcher_cfg).await;
        let detail = raw_detail.map(|d| truncate_utf8_detail(d, MAX_WEBHOOK_ERROR_BODY_BYTES));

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

        self.record_outcome(outcome_payload, false).await;
    }

    async fn record_outcome(self: &Arc<Self>, payload: ActionOutcomePayload, mut staged: bool) {
        let id = payload.command_id;
        let mut delay = Duration::from_millis(50);
        while self.state_snapshot().pending_effects.contains_key(&id) {
            if !staged {
                let store = Arc::clone(&self.store);
                let copy = payload.clone();
                match tokio::task::spawn_blocking(move || store.stage_outcome(&copy)).await {
                    Ok(Ok(())) => staged = true,
                    err => warn!(%id, ?err, "cannot stage action outcome"),
                }
            }
            if staged {
                match self
                    .submit_server_operational(EventKind::ActionOutcome, &payload, unix_now_secs())
                    .await
                {
                    Ok(_)
                    | Err(McpError::Core(governor_core::GovernorError::UnknownPendingEffect(_))) => {
                        break;
                    }
                    Err(e) => warn!(%id, error = %e, "cannot commit staged action outcome"),
                }
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(10));
        }
        self.pending_effect_state_roots.lock().unwrap().remove(&id);
    }

    // -----------------------------------------------------------------------
    // Atomic Command Ingestion -> Durable Persist -> Apply -> Effects
    // -----------------------------------------------------------------------

    /// Build, validate, durably persist, and apply a single event while holding `commit_lock`.
    /// Passing a builder closure ensures server-authored commands read their `author_nonce` and
    /// `recent_checkpoint` strictly inside `commit_lock` (preventing concurrent server nonce races).
    /// CPU-intensive PQC/SLH-DSA crypto and blocking SQLite fsync run inside `spawn_blocking`
    /// so Tokio worker threads are never blocked.
    ///
    /// Cancel-safe: once `commit_lock` is acquired, the entire SQLite commit + RAM state/session/
    /// effect application runs inside a detached `tokio::spawn` holding the `OwnedMutexGuard`,
    /// so dropping the caller's HTTP future mid-commit can never desync SQLite vs. RAM.
    async fn commit_locked(
        self: &Arc<Self>,
        now: i64,
        build_cmd: impl FnOnce(&State) -> McpResult<Option<SignedCommand>> + Send + 'static,
    ) -> McpResult<Option<CommitOutcome>> {
        self.commit_then(now, build_cmd, |_, outcome| async move { outcome })
            .await
    }

    // The task owns both the commit and its continuation. The continuation can safely
    // submit more commands because it runs only after releasing the commit lock.
    async fn commit_then<T, F>(
        self: &Arc<Self>,
        now: i64,
        build_cmd: impl FnOnce(&State) -> McpResult<Option<SignedCommand>> + Send + 'static,
        after: impl FnOnce(Arc<Self>, CommitOutcome) -> F + Send + 'static,
    ) -> McpResult<Option<T>>
    where
        T: Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        let guard = Arc::clone(&self.commit_lock).lock_owned().await;
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let outcome = this.commit_while_locked(now, build_cmd).await?;
            drop(guard);
            match outcome {
                Some(outcome) => Ok(Some(after(this, outcome).await)),
                None => Ok(None),
            }
        })
        .await
        .map_err(|e| McpError::Storage(format!("commit task panicked: {e}")))?
    }

    async fn commit_while_locked(
        self: &Arc<Self>,
        now: i64,
        build_cmd: impl FnOnce(&State) -> McpResult<Option<SignedCommand>> + Send + 'static,
    ) -> McpResult<Option<CommitOutcome>> {
        let current = self.state_snapshot();
        let engine = Arc::clone(&self.engine);
        let store = Arc::clone(&self.store);
        let server_op_key = Arc::clone(&self.server_op_key);
        let current_for_blocking = Arc::clone(&current);

        let prepared = tokio::task::spawn_blocking(move || -> McpResult<Option<_>> {
            let Some(cmd) = build_cmd(&current_for_blocking)? else {
                return Ok(None);
            };
            let effective_now = now.max(current_for_blocking.last_timestamp);
            let entropy = random_bytes::<32>()?;

            // Stage 1 & 2: pure core validation & replay check before persistence.
            let event = engine.ingest(&current_for_blocking, cmd, effective_now, entropy)?;
            let (next_state, effects) = engine.apply_event(&current_for_blocking, &event)?;

            // Prepare updated agent checkpoint header BEFORE WAL append so signing errors cannot diverge WAL/RAM.
            let mut checkpoint_notice: Option<AdminStreamEvent> = None;
            let new_checkpoint = if event.command.kind == EventKind::Checkpoint {
                let body: CheckpointBody = from_cbor(event.command.payload.as_slice())?;
                let cp_hash = canonical_hash(&body)?;
                let header = AgentCheckpointHeader::sign(
                    body.checkpoint_id,
                    cp_hash,
                    event.timestamp,
                    &server_op_key,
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

            // Pre-build alerts and pre-sign RevocationReceipts BEFORE persistence so the event,
            // `human_alerts`, and `revocation_receipts` commit atomically in one SQLite transaction.
            let mut pending_alerts = Vec::new();
            if event.command.kind == EventKind::Escalate
                && let Ok(esc) = from_cbor::<EscalatePayload>(event.command.payload.as_slice())
            {
                pending_alerts.push(NewHumanAlert {
                    code: format!("escalation_{}", esc.severity.trim().to_ascii_lowercase()),
                    message: format!("[{}] {}", event.command.author, esc.summary),
                    proposal_id: None,
                    seq: event.seq,
                    created_at: event.timestamp,
                });
            }
            let mut pending_revocations = Vec::new();
            for eff in &effects {
                match eff {
                    Effect::HumanAlert {
                        code,
                        message,
                        proposal_id,
                        seq,
                    } => {
                        pending_alerts.push(NewHumanAlert {
                            code: code.clone(),
                            message: message.clone(),
                            proposal_id: proposal_id.clone(),
                            seq: *seq,
                            created_at: event.timestamp,
                        });
                    }
                    Effect::RevokeAgent {
                        agent_id,
                        pubkey,
                        seq,
                    } => {
                        let receipt = RevocationReceipt::sign(
                            agent_id.clone(),
                            pubkey,
                            *seq,
                            event.timestamp,
                            &server_op_key,
                        )?;
                        pending_revocations.push(receipt);
                    }
                    _ => {}
                }
            }

            // Durable atomic WAL append of event + alerts + revocation receipts BEFORE updating RAM.
            let (ev_hash, stored_alerts) =
                store.append_event_atomic(&event, &pending_alerts, &pending_revocations)?;

            Ok(Some((
                event,
                ev_hash,
                next_state,
                effects,
                new_checkpoint,
                checkpoint_notice,
                dispatch_state_root,
                stored_alerts,
                pending_revocations,
            )))
        })
        .await
        .map_err(|e| McpError::Storage(format!("commit blocking task panicked: {e}")))??;

        let Some((
            event,
            ev_hash,
            next_state,
            effects,
            new_checkpoint,
            checkpoint_notice,
            dispatch_state_root,
            stored_alerts,
            pending_revocations,
        )) = prepared
        else {
            return Ok(None);
        };

        let proposal_resolved =
            next_state.resolved_proposals_len() > current.resolved_proposals_len();
        if proposal_resolved {
            *self.latest_resolution.lock().unwrap() = event.seq;
        }
        let resumed_from_pause =
            current.mode == GovernanceMode::Paused && next_state.mode == GovernanceMode::Active;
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

        for alert in stored_alerts {
            warn!(
                code = %alert.code,
                message = %alert.message,
                proposal_id = ?alert.proposal_id,
                seq = alert.seq,
                "HUMAN ALERT recorded"
            );
            let _ = self.admin_tx.send(AdminStreamEvent::HumanAlert { alert });
        }

        for receipt in pending_revocations {
            let _ = self.admin_tx.send(AdminStreamEvent::Revocation { receipt });
        }

        // Handle immediate synchronous in-memory effects (session revocation, re-handshake, dispatch).
        let mut to_dispatch = Vec::new();
        for eff in &effects {
            match eff {
                Effect::RevokeAgent { agent_id, seq, .. } => {
                    let killed = self
                        .sessions
                        .write()
                        .unwrap()
                        .revoke_agent_sessions(agent_id);
                    info!(agent_id = %agent_id, killed_sessions = killed, seq, "revoked expelled agent sessions");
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
                Effect::HumanAlert { .. } => {}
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

        Ok(Some(CommitOutcome {
            result: CommitResult {
                event,
                event_hash: ev_hash,
                effects,
            },
            proposal_resolved,
            resumed_from_pause,
            sanctioned_agents_changed,
        }))
    }

    fn build_server_operational_cmd_bytes(
        server_op_key: &SigningKeySeed,
        st: &State,
        kind: EventKind,
        payload_bytes: CanonicalBytes,
    ) -> McpResult<SignedCommand> {
        let mut cmd = SignedCommand {
            author: EventAuthor::Server,
            author_nonce: st.checked_expected_next_nonce(&EventAuthor::Server)?,
            recent_checkpoint: st
                .latest_checkpoint_hash()
                .ok_or_else(|| McpError::Storage("missing recent checkpoint".into()))?,
            kind,
            payload: payload_bytes,
            author_sig: server_op_key.empty_signature(),
        };
        server_op_key.sign_command(&mut cmd)?;
        Ok(cmd)
    }

    fn build_checkpoint_cmd(
        server_cp_key: &SigningKeySeed,
        st: &State,
    ) -> McpResult<SignedCommand> {
        let next_cp_id = st
            .last_checkpoint_id
            .checked_add(1)
            .ok_or(governor_core::GovernorError::ArithmeticOverflow)?;
        let body = CheckpointBody {
            checkpoint_id: next_cp_id,
            covers_seq: st.last_seq,
            covers_head_hash: st.head_hash.0,
            state_root_hash: st.state_root_hash()?,
        };
        let mut cmd = SignedCommand {
            author: EventAuthor::Server,
            author_nonce: st.checked_expected_next_nonce(&EventAuthor::Server)?,
            recent_checkpoint: st
                .latest_checkpoint_hash()
                .ok_or_else(|| McpError::Storage("missing recent checkpoint".into()))?,
            kind: EventKind::Checkpoint,
            payload: CanonicalBytes(to_canonical_cbor(&body)?),
            author_sig: server_cp_key.empty_signature(),
        };
        server_cp_key.sign_command(&mut cmd)?;
        Ok(cmd)
    }

    /// Re-check checkpoint need strictly inside `commit_lock` to prevent concurrent tasks from
    /// emitting duplicate SLH-DSA checkpoints covering the same events.
    async fn maybe_emit_checkpoint_after_event(
        self: &Arc<Self>,
        now: i64,
        resolved_event_seq: Option<u64>,
    ) -> McpResult<Option<CommitResult>> {
        let every_n = self.scheduler_cfg.checkpoint_every_n_events;
        let cp_key = Arc::clone(&self.server_cp_key);
        let rt = Arc::clone(self);
        let outcome = self
            .commit_locked(now, move |st| {
                let last_cp_seq = rt.checkpoint.read().unwrap().checkpoint_event_seq;
                if st.last_seq <= last_cp_seq {
                    return Ok(None);
                }
                let delta = st.last_seq.saturating_sub(last_cp_seq);
                let resolved_uncovered = resolved_event_seq.is_some_and(|seq| seq > last_cp_seq);
                let threshold_reached = every_n > 0 && delta >= every_n;
                if !resolved_uncovered && !threshold_reached {
                    return Ok(None);
                }
                Self::build_checkpoint_cmd(&cp_key, st).map(Some)
            })
            .await?;
        Ok(outcome.map(|o| o.result))
    }

    async fn maybe_emit_periodic_checkpoint(
        self: &Arc<Self>,
        now: i64,
    ) -> McpResult<Option<CommitResult>> {
        let interval = self.scheduler_cfg.checkpoint_interval_secs;
        if interval <= 0 {
            return Ok(None);
        }
        let cp_key = Arc::clone(&self.server_cp_key);
        let rt = Arc::clone(self);
        let outcome = self
            .commit_locked(now, move |st| {
                let (last_cp_seq, last_cp_at) = {
                    let cp = rt.checkpoint.read().unwrap();
                    (cp.checkpoint_event_seq, cp.timestamp)
                };
                if st.last_seq <= last_cp_seq || now.saturating_sub(last_cp_at) < interval {
                    return Ok(None);
                }
                Self::build_checkpoint_cmd(&cp_key, st).map(Some)
            })
            .await?;
        Ok(outcome.map(|o| o.result))
    }

    /// Validate, durably persist, apply, and process effects for any `SignedCommand`
    /// (`Agent`, `HumanRoot`, or `Server`), triggering immediate sanctioned-juror swaps
    /// and post-resolution / periodic SLH-DSA checkpoints.
    pub async fn submit_signed_command(
        self: &Arc<Self>,
        cmd: SignedCommand,
        now: i64,
    ) -> McpResult<CommitResult> {
        self.submit_with_follow_up(now, move |_| Ok(Some(cmd)))
            .await
    }

    async fn submit_with_follow_up(
        self: &Arc<Self>,
        now: i64,
        build: impl FnOnce(&State) -> McpResult<Option<SignedCommand>> + Send + 'static,
    ) -> McpResult<CommitResult> {
        let result = self
            .commit_then(now, build, |runtime, outcome| async move {
                let event = &outcome.result.event;
                if outcome.resumed_from_pause {
                    runtime.spawn_pending_effect_recovery();
                }
                if outcome.resumed_from_pause || outcome.sanctioned_agents_changed {
                    let mut summary = SchedulerTickSummary::default();
                    if let Err(e) = runtime
                        .replace_eligible_jurors(event.timestamp, true, &mut summary)
                        .await
                    {
                        warn!(seq = event.seq, error = %e, "juror follow-up failed");
                    }
                }
                if event.command.kind != EventKind::Checkpoint {
                    let resolved = outcome.proposal_resolved.then_some(event.seq);
                    if let Err(e) = runtime
                        .maybe_emit_checkpoint_after_event(event.timestamp, resolved)
                        .await
                    {
                        warn!(seq = event.seq, error = %e, "checkpoint follow-up failed");
                    }
                }
                outcome.result
            })
            .await?;
        Ok(result.expect("unconditional commit"))
    }

    /// Author and commit a `Server`-signed operational command (ML-DSA-65).
    pub async fn submit_server_operational<T: Serialize>(
        self: &Arc<Self>,
        kind: EventKind,
        payload: &T,
        now: i64,
    ) -> McpResult<CommitResult> {
        let payload_bytes = CanonicalBytes(to_canonical_cbor(payload)?);
        let op_key = Arc::clone(&self.server_op_key);
        self.submit_with_follow_up(now, move |st| {
            Self::build_server_operational_cmd_bytes(&op_key, st, kind, payload_bytes).map(Some)
        })
        .await
    }

    /// Author and commit a `Server`-signed SLH-DSA `Checkpoint` event (§6.2).
    pub async fn emit_checkpoint(self: &Arc<Self>, now: i64) -> McpResult<CommitResult> {
        let cp_key = Arc::clone(&self.server_cp_key);
        let outcome = self
            .commit_locked(now, move |st| {
                Self::build_checkpoint_cmd(&cp_key, st).map(Some)
            })
            .await?
            .expect("unconditional checkpoint commit");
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
            match self
                .submit_server_operational(
                    EventKind::SuspensionLifted,
                    &SuspensionLiftedPayload {
                        agent_id: agent_id.clone(),
                    },
                    now,
                )
                .await
            {
                Ok(_) => summary.suspensions_lifted += 1,
                Err(e) if stale_candidate(&e) => {}
                Err(e) => {
                    summary.failures += 1;
                    warn!(%agent_id, error = %e, "SuspensionLifted failed");
                }
            }
        }

        // 2 & 3. Skip juror replacement and proposal expiry while governance is Paused.
        if self.state_snapshot().mode == GovernanceMode::Active {
            // 2. Replace silent or sanctioned unvoted sortition jurors (`JurorReplaced`).
            if let Err(e) = self.replace_eligible_jurors(now, false, &mut summary).await {
                summary.failures += 1;
                warn!(error = %e, "juror scan failed");
            }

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
                match self
                    .submit_server_operational(
                        EventKind::ProposalExpired,
                        &ProposalExpiredPayload {
                            proposal_id: proposal_id.clone(),
                        },
                        now,
                    )
                    .await
                {
                    Ok(_) => summary.proposals_expired += 1,
                    Err(e) if stale_candidate(&e) => {}
                    Err(e) => {
                        summary.failures += 1;
                        warn!(%proposal_id, error = %e, "ProposalExpired failed");
                    }
                }
            }
        }

        // Reconcile interrupted follow-up even when periodic checkpoints are disabled.
        let resolved = *self.latest_resolution.lock().unwrap();
        let checkpoint = match self
            .maybe_emit_checkpoint_after_event(now, Some(resolved))
            .await
        {
            Ok(None) => self.maybe_emit_periodic_checkpoint(now).await,
            result => result,
        };
        match checkpoint {
            Ok(Some(_)) => summary.checkpoints_emitted += 1,
            Ok(None) => {}
            Err(e) => {
                summary.failures += 1;
                warn!(now, error = %e, "scheduler checkpoint failed");
            }
        }

        Ok(summary)
    }

    async fn replace_eligible_jurors(
        self: &Arc<Self>,
        now: i64,
        sanctioned_only: bool,
        summary: &mut SchedulerTickSummary,
    ) -> McpResult<()> {
        let mut failed_alerts = BTreeSet::new();
        let mut skipped: BTreeSet<(ProposalId, SubPolicyId, AgentId)> = BTreeSet::new();

        // Loop because each replacement updates state & `ever_seated`.
        loop {
            let (candidate_seq, next_action) = {
                let st = self.state_snapshot();
                if st.mode == GovernanceMode::Paused {
                    return Ok(());
                }
                let constitution = st.constitution()?;
                let mut alerted = self.exhausted_alerts_sent.lock().unwrap();
                // Prune alert deduplication keys for resolved proposals.
                alerted.retain(|(pid, _)| st.pending_proposals.contains_key(pid));
                let mut excluded = alerted.clone();
                excluded.extend(failed_alerts.iter().cloned());
                (
                    st.last_seq,
                    find_next_juror_replacement(
                        &st,
                        constitution,
                        &self.engine,
                        now,
                        sanctioned_only,
                        &excluded,
                        &skipped,
                    ),
                )
            };

            match next_action {
                NextJurorAction::None => break,
                NextJurorAction::Replace(payload) => {
                    let skip_key = (
                        payload.proposal_id.clone(),
                        payload.sub_policy_id.clone(),
                        payload.old_juror.clone(),
                    );
                    let payload_bytes = CanonicalBytes(to_canonical_cbor(&payload)?);
                    let op_key = Arc::clone(&self.server_op_key);
                    let result = self
                        .commit_then(
                            now,
                            move |st| {
                                // A vote, pause or another replacement may have invalidated the seat.
                                if st.last_seq != candidate_seq {
                                    return Ok(None);
                                }
                                Self::build_server_operational_cmd_bytes(
                                    &op_key,
                                    st,
                                    EventKind::JurorReplaced,
                                    payload_bytes,
                                )
                                .map(Some)
                            },
                            |runtime, outcome| async move {
                                runtime
                                    .maybe_emit_checkpoint_after_event(
                                        outcome.result.event.timestamp,
                                        None,
                                    )
                                    .await
                            },
                        )
                        .await;
                    match result {
                        Ok(Some(cp)) => {
                            summary.jurors_replaced += 1;
                            match cp {
                                Ok(Some(_)) => summary.checkpoints_emitted += 1,
                                Ok(None) => {}
                                Err(e) => {
                                    summary.failures += 1;
                                    warn!(error = %e, "replacement checkpoint failed");
                                }
                            }
                        }
                        Ok(None) => continue,
                        Err(e) if stale_candidate(&e) => {
                            skipped.insert(skip_key);
                        }
                        Err(e) => {
                            summary.failures += 1;
                            warn!(
                                proposal_id = %skip_key.0,
                                sub_policy_id = %skip_key.1,
                                old_juror = %skip_key.2,
                                error = %e,
                                "JurorReplaced submission failed; skipping seat and continuing"
                            );
                            skipped.insert(skip_key);
                        }
                    }
                }
                NextJurorAction::ReserveExhausted {
                    proposal_id,
                    sub_policy_id,
                    seq,
                } => {
                    let key = (proposal_id.clone(), sub_policy_id.clone());
                    let msg = format!(
                        "Sortition reserve exhausted on proposal `{proposal_id}` leaf `{sub_policy_id}` and remaining active seats cannot reach quorum"
                    );
                    let store = Arc::clone(&self.store);
                    let result = tokio::task::spawn_blocking(move || {
                        let id = store.record_reserve_alert(&proposal_id, &msg, seq, now)?;
                        Ok::<_, McpError>(id.map(|id| StoredHumanAlert {
                            id,
                            code: "sortition_reserve_exhausted".into(),
                            message: msg,
                            proposal_id: Some(proposal_id),
                            seq,
                            created_at: now,
                        }))
                    })
                    .await;
                    match result {
                        Ok(Ok(alert)) => {
                            self.exhausted_alerts_sent.lock().unwrap().insert(key);
                            if let Some(alert) = alert {
                                warn!("{}", alert.message);
                                let _ = self.admin_tx.send(AdminStreamEvent::HumanAlert { alert });
                            }
                        }
                        err => {
                            summary.failures += 1;
                            warn!(proposal_id = %key.0, %sub_policy_id, ?err, "reserve alert failed");
                            failed_alerts.insert(key);
                        }
                    }
                    // Continue scanning so additional exhausted proposals can also raise alerts.
                }
            }
        }

        Ok(())
    }
}

fn stale_candidate(error: &McpError) -> bool {
    use governor_core::GovernorError::*;
    matches!(
        error,
        McpError::Core(
            SystemPaused
                | AgentNotSuspended(_)
                | SuspensionNotExpired { .. }
                | UnknownProposal(_)
                | ProposalNotPending(_)
                | ProposalNotExpired { .. }
        )
    )
}

/// Summary of actions taken during a single `scheduler_tick`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerTickSummary {
    pub failures: usize,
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
    skipped: &BTreeSet<(ProposalId, SubPolicyId, AgentId)>,
) -> NextJurorAction {
    let mut exhausted: Option<NextJurorAction> = None;

    for proposal in state.pending_proposals.values() {
        if now >= proposal.stage_expires_at {
            continue;
        }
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
                if leaf_state.ballots.contains_key(old_juror)
                    || skipped.contains(&(proposal.id.clone(), sub_id.clone(), old_juror.clone()))
                {
                    continue;
                }
                let reason = match state.org_graph.agents.get(old_juror) {
                    Some(node) if !node.status.is_active() => {
                        Some(JurorReplacementReason::VoterSanctioned)
                    }
                    Some(_) if !sanctioned_only => {
                        let assigned_at =
                            sort.seat_assigned_at.get(old_juror).copied().unwrap_or(now);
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
