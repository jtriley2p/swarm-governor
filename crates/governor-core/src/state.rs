//! Pure deterministic event-sourced governance [`State`], proposal/leaf lifecycles, and [`State::state_root_hash`].
//!
//! Resolved proposals move into an immutable persistent ordered archive and are incrementally folded
//! into [`State::resolved_proposals_digest`], keeping cloning and state-root hashing proportional to
//! active state rather than lifetime history.

use std::collections::btree_map::Iter as BTreeMapIter;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::iter::Peekable;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::canonical::canonical_hash;
use crate::constitution::Constitution;
use crate::error::GovernorError;
use crate::graph::{AgentNode, AgentStatus, OrgGraph};
use crate::math::Weight;
use crate::payloads::RegisterAgentPayload;
use crate::plugin::BallotValue;
use crate::types::{
    ActionType, AgentId, CanonicalBytes, CommandId, EventAuthor, GroupId, Hash, HashBytes,
    PendingEffect, ProposalId, PublicKey, SubPolicyId, TypedParams,
};
use crate::voting::{FailureOutcome, PolicyOutcome};

/// Fixed capacity of `State.recent_checkpoints` rolling FIFO ring buffer.
pub const RECENT_CHECKPOINTS_CAPACITY: usize = 64;

/// Domain separator for [`State::state_root_hash`].
pub const STATE_ROOT_DOMAIN: &str = "governor.state_root.v2";

/// Domain separator for incremental folding of [`State::resolved_proposals_digest`].
pub const RESOLVED_PROPOSALS_DIGEST_DOMAIN: &[u8] = b"governor.resolved_proposals.v1";

/// Global governance operating mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceMode {
    /// Normal operation: agent commands, timers, and action dispatch run normally.
    #[default]
    Active,
    /// Emergency pause: agent commands and proposal/juror expiry events are blocked until `EmergencyResume`.
    Paused,
}

/// Recorded ballot inside a `LeafState` (keyed by voter `AgentId`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BallotRecord {
    /// Discrete choice or structured ballot payload.
    pub value: BallotValue,
    /// Optional validated, trimmed rationale.
    pub reason: Option<String>,
    /// Unix timestamp (seconds) when the ballot was recorded.
    pub cast_at: i64,
    /// Snapshotted voter weight applied to the leaf tally.
    pub weight: Weight,
}

/// Sortition-only state for a `LeafState` (present iff the leaf uses sortition).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SortitionLeafState {
    /// Timestamp when each currently seated juror was assigned (used for sortition `T_replace`).
    pub seat_assigned_at: BTreeMap<AgentId, i64>,
    /// All agents ever seated in this sortition leaf (prevents re-drafting silent/sanctioned jurors).
    pub ever_seated: BTreeSet<AgentId>,
}

/// Snapshotted voting state for a single leaf policy within a proposal stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafState {
    /// Zero-based sequential stage index to which this leaf belongs.
    pub stage_idx: usize,
    /// Snapshotted eligible voter weights (immutable for non-sortition; 1-for-1 swappable for sortition).
    pub weights: BTreeMap<AgentId, Weight>,
    /// Sortition juror seat metadata (`Some` iff this leaf uses sortition).
    pub sortition: Option<SortitionLeafState>,
    /// Cast ballots keyed by voter.
    pub ballots: BTreeMap<AgentId, BallotRecord>,
    /// Canonical CBOR tally state owned by this leaf's [`crate::plugin::VotingRulePlugin`].
    pub tally: CanonicalBytes,
    /// Latest evaluated outcome for this leaf.
    pub outcome: PolicyOutcome,
}

/// Final resolved outcome of a proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedOutcome {
    /// All required policy stages passed and action execution succeeded.
    Passed,
    /// Proposal failed voting, stage-open eligibility, or action execution.
    Failed(FailureOutcome),
}

/// Lifecycle status of a proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    /// Open and accepting ballots or stage transitions.
    Pending,
    /// Permanently finalized and archived.
    Resolved {
        /// Final pass/fail outcome.
        outcome: ResolvedOutcome,
        /// Unix timestamp (seconds) of the resolving event.
        resolved_at: i64,
        /// Ledger sequence number of the resolving event.
        resolved_seq: u64,
    },
}

impl ProposalStatus {
    /// Returns `true` iff this proposal is [`ProposalStatus::Pending`].
    #[inline]
    pub const fn is_pending(&self) -> bool {
        matches!(self, Self::Pending)
    }
}

/// Complete deterministic state of a governance proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalState {
    /// Deterministic proposal identifier (`prop-<created_seq>`).
    pub id: ProposalId,
    /// Active agent that submitted the proposal.
    pub proposer: AgentId,
    /// Registered action type from [`Constitution::actions`].
    pub action_type: ActionType,
    /// Validated typed action parameters.
    pub params: TypedParams,
    /// Canonical BLAKE3 hash of `params`.
    pub params_hash: HashBytes,
    /// Ledger sequence number of the creating `Proposal` event.
    pub created_seq: u64,
    /// Creation timestamp (Unix seconds).
    pub created_at: i64,
    /// Host-supplied 32-byte sortition seed (`Some` iff the action's policy uses sortition).
    pub sortition_seed: Option<HashBytes>,
    /// Union of constitutional and action-module excluded voters for this proposal.
    pub excluded_voters: BTreeSet<AgentId>,
    /// Zero-based index of the currently active stage (`0` for non-`Sequential` policies).
    pub active_stage: usize,
    /// Unix timestamp (seconds) when `active_stage` opened.
    pub stage_opened_at: i64,
    /// Unix timestamp (seconds) when `active_stage` expires (shifted forward on `EmergencyResume`).
    pub stage_expires_at: i64,
    /// Snapshotted leaves across opened stages, keyed by auto-derived [`SubPolicyId`].
    pub leaves: BTreeMap<SubPolicyId, LeafState>,
    /// Current lifecycle status (`Pending` or `Resolved`).
    pub status: ProposalStatus,
    /// Optional lightweight lineage link to a prior proposal (validated/tracked by proposal guards).
    pub supersedes: Option<ProposalId>,
}

impl ProposalState {
    /// Returns an iterator over leaves belonging to the currently active stage.
    pub fn active_leaves(&self) -> impl Iterator<Item = (&SubPolicyId, &LeafState)> {
        let stage = self.active_stage;
        self.leaves
            .iter()
            .filter(move |(_, leaf)| leaf.stage_idx == stage)
    }

    /// Returns all active `SubPolicyId`s where `voter` is currently eligible (in `weights`).
    pub fn eligible_active_leaves(&self, voter: &AgentId) -> Vec<SubPolicyId> {
        self.active_leaves()
            .filter(|(_, leaf)| leaf.weights.contains_key(voter))
            .map(|(id, _)| id.clone())
            .collect()
    }
}

mod opt_arc_constitution {
    use super::*;

    pub fn serialize<S: Serializer>(
        val: &Option<Arc<Constitution>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            Some(c) => serializer.serialize_some(c.as_ref()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Arc<Constitution>>, D::Error> {
        Option::<Constitution>::deserialize(deserializer).map(|opt| opt.map(Arc::new))
    }
}

// Persistent ordered tree. Retained states share untouched branches on insertion.
type Archive = imbl::OrdMap<ProposalId, Arc<ProposalState>>;

mod arc_resolved_proposals {
    use super::*;
    use serde::ser::SerializeMap;

    pub fn serialize<S: Serializer>(val: &Archive, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(val.len()))?;
        for (k, v) in val.iter() {
            map.serialize_entry(k, v.as_ref())?;
        }
        map.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Archive, D::Error> {
        let raw = BTreeMap::<ProposalId, ProposalState>::deserialize(deserializer)?;
        Ok(raw.into_iter().map(|(k, v)| (k, Arc::new(v))).collect())
    }
}

/// Sorted merge iterator yielding all proposals (pending + resolved)
/// in strict ascending `ProposalId` order.
pub struct AllProposalsIter<'a> {
    pending: Peekable<BTreeMapIter<'a, ProposalId, ProposalState>>,
    resolved: Peekable<<&'a Archive as IntoIterator>::IntoIter>,
}

impl<'a> Iterator for AllProposalsIter<'a> {
    type Item = (&'a ProposalId, &'a ProposalState);

    fn next(&mut self) -> Option<Self::Item> {
        match (self.pending.peek(), self.resolved.peek()) {
            (Some((pk, _)), Some((rk, _))) => {
                if pk <= rk {
                    self.pending.next()
                } else {
                    self.resolved.next().map(|(k, v)| (k, v.as_ref()))
                }
            }
            (Some(_), None) => self.pending.next(),
            (None, Some(_)) => self.resolved.next().map(|(k, v)| (k, v.as_ref())),
            (None, None) => None,
        }
    }
}

#[derive(Serialize)]
struct StateRootPreimage<'a> {
    domain: &'static str,
    last_seq: u64,
    head_hash: HashBytes,
    last_timestamp: i64,
    mode: GovernanceMode,
    paused_at: Option<i64>,
    constitution_hash: Option<HashBytes>,
    org_graph: &'a OrgGraph,
    revoked_pubkeys: &'a BTreeSet<PublicKey>,
    author_nonces: &'a BTreeMap<EventAuthor, u64>,
    recent_checkpoints: &'a VecDeque<HashBytes>,
    last_checkpoint_id: u64,
    pending_proposals: &'a BTreeMap<ProposalId, ProposalState>,
    resolved_proposals_count: u64,
    resolved_proposals_digest: HashBytes,
    escalation_history: &'a BTreeMap<AgentId, Vec<i64>>,
    pending_effects: &'a BTreeMap<CommandId, PendingEffect>,
    module_state: &'a BTreeMap<String, CanonicalBytes>,
}

/// Complete, event-sourced governance state folded purely by [`crate::engine::GovernorEngine::apply_event`].
///
/// Resolved proposals are archived immutably in a persistent ordered map and folded once into
/// `resolved_proposals_digest`, keeping [`State::state_root_hash`], [`State::clone`], and active
/// pending-proposal scans bounded by active state rather than total lifetime proposal history.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Sequence number of the last applied event (`0` after Genesis `#0`).
    pub last_seq: u64,
    /// `event_hash` of the last applied event (`ZERO_HASH` before Genesis `#0`).
    pub head_hash: HashBytes,
    /// Non-decreasing Unix timestamp (seconds) of the last applied event.
    pub last_timestamp: i64,
    /// Current global governance mode (`Active` or `Paused`).
    pub mode: GovernanceMode,
    /// Timestamp when the current `EmergencyPause` began (used on `EmergencyResume` to shift
    /// pending proposal/juror deadlines forward by the pause duration).
    pub paused_at: Option<i64>,
    #[serde(with = "opt_arc_constitution")]
    constitution: Option<Arc<Constitution>>,
    constitution_hash: Option<HashBytes>,
    /// Live organizational graph of agents, groups, hierarchy, authority, and isolation edges.
    pub org_graph: OrgGraph,
    /// Permanently revoked public keys (from `Expel`, `std.sanction`, or `RotateAgentKey`).
    pub revoked_pubkeys: BTreeSet<PublicKey>,
    /// Last committed sequential nonce per [`EventAuthor`].
    pub author_nonces: BTreeMap<EventAuthor, u64>,
    /// Rolling 64-entry FIFO of accepted `recent_checkpoint` hashes (bootstrapped with Genesis `#0`).
    pub recent_checkpoints: VecDeque<HashBytes>,
    /// Sequential ID of the last committed `EventKind::Checkpoint` (`0` before any checkpoint).
    pub last_checkpoint_id: u64,
    /// Active `PENDING` proposals (mutable until resolved).
    pub pending_proposals: BTreeMap<ProposalId, ProposalState>,
    /// Structurally immutable archive of `Resolved` proposals, folded into `resolved_proposals_digest`.
    #[serde(with = "arc_resolved_proposals")]
    resolved_proposals: Archive,
    /// Running BLAKE3 digest over every proposal archived into `resolved_proposals` in resolution order.
    resolved_proposals_digest: HashBytes,
    /// Rolling escalation timestamps per agent for the kernel escalation safety valve.
    pub escalation_history: BTreeMap<AgentId, Vec<i64>>,
    /// Unacknowledged outbox action commands awaiting `EventKind::ActionOutcome`.
    pub pending_effects: BTreeMap<CommandId, PendingEffect>,
    /// Plugin-owned canonical CBOR state entries (used by `ActionModule`s and `ProposalGuard`s).
    pub module_state: BTreeMap<String, CanonicalBytes>,
}

impl State {
    /// Construct a fresh, uninitialized `State` ready to accept Genesis Event #0.
    pub fn uninitialized() -> Self {
        Self::default()
    }

    /// Returns `true` once Genesis Event #0 has been applied.
    #[inline]
    pub fn is_initialized(&self) -> bool {
        self.constitution.is_some()
    }

    /// Next expected sequence number (`0` before Genesis #0, `last_seq + 1` thereafter).
    #[inline]
    pub fn next_seq(&self) -> u64 {
        if self.is_initialized() {
            self.last_seq.saturating_add(1)
        } else {
            0
        }
    }

    /// Checked next expected sequence number (`ArithmeticOverflow` if `last_seq == u64::MAX`).
    #[inline]
    pub fn checked_next_seq(&self) -> Result<u64, GovernorError> {
        if self.is_initialized() {
            self.last_seq
                .checked_add(1)
                .ok_or(GovernorError::ArithmeticOverflow)
        } else {
            Ok(0)
        }
    }

    /// Returns the immutable Genesis `Constitution` if initialized.
    pub fn constitution(&self) -> Result<&Constitution, GovernorError> {
        self.constitution
            .as_deref()
            .ok_or(GovernorError::Uninitialized)
    }

    /// Cached canonical hash of the Genesis `Constitution` (`None` before Genesis #0).
    #[inline]
    pub fn constitution_hash(&self) -> Option<Hash> {
        self.constitution_hash.map(|h| h.0)
    }

    /// Install the immutable Genesis `Constitution` and cache its canonical hash once.
    pub(crate) fn set_constitution(
        &mut self,
        constitution: Constitution,
    ) -> Result<(), GovernorError> {
        let hash = HashBytes(canonical_hash(&constitution)?);
        self.constitution = Some(Arc::new(constitution));
        self.constitution_hash = Some(hash);
        Ok(())
    }

    /// Look up any proposal (pending or resolved) by ID.
    pub fn proposal(&self, id: &ProposalId) -> Option<&ProposalState> {
        self.pending_proposals
            .get(id)
            .or_else(|| self.resolved_proposals.get(id).map(Arc::as_ref))
    }

    /// Look up a currently `PENDING` proposal by ID.
    pub fn pending_proposal(&self, id: &ProposalId) -> Option<&ProposalState> {
        self.pending_proposals.get(id)
    }

    /// Look up a currently `PENDING` proposal mutably by ID.
    pub fn pending_proposal_mut(&mut self, id: &ProposalId) -> Option<&mut ProposalState> {
        self.pending_proposals.get_mut(id)
    }

    /// Require that `id` exists and is currently `PENDING`, returning `ProposalNotPending`
    /// if already resolved or `UnknownProposal` if never created.
    pub(crate) fn require_pending_proposal(
        &self,
        id: &ProposalId,
    ) -> Result<&ProposalState, GovernorError> {
        if let Some(p) = self.pending_proposals.get(id) {
            Ok(p)
        } else if self.resolved_proposals.contains_key(id) {
            Err(GovernorError::ProposalNotPending(id.clone()))
        } else {
            Err(GovernorError::UnknownProposal(id.clone()))
        }
    }

    /// Mutable counterpart to [`Self::require_pending_proposal`].
    pub(crate) fn require_pending_proposal_mut(
        &mut self,
        id: &ProposalId,
    ) -> Result<&mut ProposalState, GovernorError> {
        if self.pending_proposals.contains_key(id) {
            Ok(self.pending_proposals.get_mut(id).expect("checked above"))
        } else if self.resolved_proposals.contains_key(id) {
            Err(GovernorError::ProposalNotPending(id.clone()))
        } else {
            Err(GovernorError::UnknownProposal(id.clone()))
        }
    }

    /// Look up an archived `Resolved` proposal by ID.
    pub fn resolved_proposal(&self, id: &ProposalId) -> Option<&ProposalState> {
        self.resolved_proposals.get(id).map(Arc::as_ref)
    }

    /// Iterate over all archived `Resolved` proposals in ascending `ProposalId` order.
    pub fn resolved_proposals(&self) -> impl Iterator<Item = (&ProposalId, &ProposalState)> {
        self.resolved_proposals.iter().map(|(k, v)| (k, v.as_ref()))
    }

    /// Iterate over all proposals (pending + resolved) in ascending `ProposalId` order.
    pub fn all_proposals(&self) -> AllProposalsIter<'_> {
        AllProposalsIter {
            pending: self.pending_proposals.iter().peekable(),
            resolved: self.resolved_proposals.iter().peekable(),
        }
    }

    /// Total number of proposals (pending + resolved).
    #[inline]
    pub fn proposal_count(&self) -> usize {
        self.pending_proposals.len() + self.resolved_proposals.len()
    }

    /// Number of archived `Resolved` proposals.
    #[inline]
    pub fn resolved_proposals_len(&self) -> usize {
        self.resolved_proposals.len()
    }

    /// Running BLAKE3 digest over all archived `Resolved` proposals.
    #[inline]
    pub fn resolved_proposals_digest(&self) -> Hash {
        self.resolved_proposals_digest.0
    }

    /// Atomically archive a newly `Resolved` proposal into `resolved_proposals` and fold its
    /// canonical hash into `resolved_proposals_digest`.
    ///
    /// This is the sole mutation path into `resolved_proposals`, guaranteeing structural
    /// immutability so `resolved_proposals_digest` can never drift from archived proposals.
    pub(crate) fn archive_resolved_proposal(
        &mut self,
        proposal: ProposalState,
    ) -> Result<Arc<ProposalState>, GovernorError> {
        if proposal.status.is_pending() {
            return Err(GovernorError::InvalidPolicy(format!(
                "cannot archive pending proposal `{}`",
                proposal.id
            )));
        }
        let proposal_hash = canonical_hash(&proposal)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(RESOLVED_PROPOSALS_DIGEST_DOMAIN);
        hasher.update(&self.resolved_proposals_digest.0);
        hasher.update(&(proposal.id.as_str().len() as u64).to_be_bytes());
        hasher.update(proposal.id.as_str().as_bytes());
        hasher.update(&proposal_hash);
        self.resolved_proposals_digest = HashBytes(*hasher.finalize().as_bytes());

        let id = proposal.id.clone();
        let arc = Arc::new(proposal);
        self.resolved_proposals.insert(id, Arc::clone(&arc));
        Ok(arc)
    }

    /// Grow a synthetic archive without replaying a quadratic setup workload.
    #[cfg(feature = "test-utils")]
    pub fn seed_archive(&mut self, count: usize) {
        let template = self.resolved_proposals().next().unwrap().1.clone();
        for i in self.resolved_proposals_len()..count {
            let mut proposal = template.clone();
            proposal.id = ProposalId::from_seq(1_000_000 + i as u64);
            self.archive_resolved_proposal(proposal).unwrap();
        }
    }

    /// Last committed nonce for `author` (`0` if none yet, so first post-Genesis nonce is `1`).
    pub fn last_nonce(&self, author: &EventAuthor) -> u64 {
        self.author_nonces.get(author).copied().unwrap_or(0)
    }

    /// Expected next nonce for `author`.
    pub fn expected_next_nonce(&self, author: &EventAuthor) -> u64 {
        if !self.is_initialized() {
            0
        } else {
            self.last_nonce(author).saturating_add(1)
        }
    }

    /// Checked expected next nonce for `author` (`ArithmeticOverflow` if `last_nonce == u64::MAX`).
    pub fn checked_expected_next_nonce(&self, author: &EventAuthor) -> Result<u64, GovernorError> {
        if !self.is_initialized() {
            Ok(0)
        } else {
            self.last_nonce(author)
                .checked_add(1)
                .ok_or(GovernorError::ArithmeticOverflow)
        }
    }

    /// Returns `true` if `hash` is currently inside the 64-entry rolling checkpoint ring buffer.
    pub fn is_recent_checkpoint(&self, hash: Hash) -> bool {
        self.recent_checkpoints.contains(&HashBytes(hash))
    }

    /// Most recently pushed checkpoint hash (Genesis #0 `event_hash` initially, then latest `CheckpointBody` hash).
    pub fn latest_checkpoint_hash(&self) -> Option<Hash> {
        self.recent_checkpoints.back().map(|h| h.0)
    }

    /// Push a checkpoint hash into the 64-entry FIFO ring buffer.
    pub(crate) fn push_checkpoint_hash(&mut self, hash: Hash) {
        if self.recent_checkpoints.len() >= RECENT_CHECKPOINTS_CAPACITY {
            self.recent_checkpoints.pop_front();
        }
        self.recent_checkpoints.push_back(HashBytes(hash));
    }

    /// Count currently `PENDING` proposals authored by `agent_id`.
    pub fn active_proposal_count(&self, agent_id: &AgentId) -> u32 {
        self.pending_proposals
            .values()
            .filter(|p| &p.proposer == agent_id)
            .count() as u32
    }

    /// Read a plugin-owned canonical CBOR entry from `module_state`.
    pub fn module_state_entry(&self, key: &str) -> Option<&CanonicalBytes> {
        self.module_state.get(key)
    }

    /// Write a plugin-owned canonical CBOR entry into `module_state`.
    pub fn set_module_state(&mut self, key: impl Into<String>, value: CanonicalBytes) {
        self.module_state.insert(key.into(), value);
    }

    /// Validate that a candidate agent public key is non-empty, not revoked, and does not
    /// collide with server or human-root keys (cross-role key separation).
    pub fn validate_agent_pubkey_not_revoked_or_cross_role(
        &self,
        pubkey: &PublicKey,
    ) -> Result<(), GovernorError> {
        let constitution = self.constitution()?;
        if pubkey.alg.trim().is_empty() || pubkey.bytes.is_empty() {
            return Err(GovernorError::SignatureAlgorithmMismatch);
        }
        if self.revoked_pubkeys.contains(pubkey)
            || pubkey == &constitution.server_pubkey
            || pubkey == &constitution.server_checkpoint_pubkey
            || constitution
                .human_root_pubkeys
                .values()
                .any(|rk| rk == pubkey)
        {
            return Err(GovernorError::DuplicateOrRevokedPublicKey);
        }
        Ok(())
    }

    /// Validate that a candidate agent public key is non-empty and neither revoked nor colliding.
    ///
    /// Scheme registration, role compatibility (`KeyRole::Agent`), and byte-format checks are
    /// enforced by [`crate::GovernorEngine::validate_pubkey_for_role`].
    pub fn validate_new_agent_pubkey(&self, pubkey: &PublicKey) -> Result<(), GovernorError> {
        self.validate_agent_pubkey_not_revoked_or_cross_role(pubkey)?;
        if self.org_graph.contains_pubkey(pubkey) {
            return Err(GovernorError::DuplicateOrRevokedPublicKey);
        }
        Ok(())
    }

    /// Atomically register a new active agent into `self.org_graph`, enforcing key uniqueness,
    /// `OrgGraph` invariants, and (when `allowed_groups` is `Some`) non-`JuryPool` allowlist rules.
    pub fn register_agent(
        &mut self,
        payload: RegisterAgentPayload,
        allowed_groups: Option<&BTreeSet<GroupId>>,
    ) -> Result<(), GovernorError> {
        let max_weight = self.constitution()?.max_weight();
        if self.org_graph.agents.contains_key(&payload.agent_id) {
            return Err(GovernorError::DuplicateAgent(payload.agent_id));
        }
        self.validate_new_agent_pubkey(&payload.pubkey)?;

        if let Some(allowlist) = allowed_groups {
            for g in &payload.groups {
                if !allowlist.contains(g) {
                    return Err(GovernorError::ImmutableGraphGuardrail(format!(
                        "group `{g}` not in constitutional allowed_groups"
                    )));
                }
                if self.org_graph.is_or_under_jury_pool(g) {
                    return Err(GovernorError::ImmutableGraphGuardrail(format!(
                        "cannot register into JuryPool group `{g}` via agent action"
                    )));
                }
            }
        }

        let mut next_graph = self.org_graph.clone();
        next_graph.agents.insert(
            payload.agent_id.clone(),
            AgentNode {
                pubkey: payload.pubkey,
                status: AgentStatus::Active,
                strikes: 0,
                metadata: payload.metadata,
            },
        );
        if !payload.groups.is_empty() {
            next_graph
                .member_of
                .insert(payload.agent_id, payload.groups);
        }
        next_graph.validate(max_weight)?;
        self.org_graph = next_graph;
        Ok(())
    }

    /// Enforce and record an escalation against the constitutional rolling rate limit.
    /// Shared by both the kernel `EventKind::Escalate` safety valve and `std.escalate`.
    pub fn record_escalation(&mut self, agent_id: &AgentId, now: i64) -> Result<(), GovernorError> {
        let rate = self.constitution()?.escalation_rate_limit();
        let window = rate.window_secs as i64;
        let cutoff = i128::from(now) - i128::from(rate.window_secs);
        let history = self.escalation_history.entry(agent_id.clone()).or_default();
        history.retain(|&ts| i128::from(ts) > cutoff);
        if history.len() >= rate.max_count as usize {
            let retry_after = history[0].saturating_add(window);
            return Err(GovernorError::EscalationRateLimited { retry_after });
        }
        history.push(now);
        Ok(())
    }

    /// Deterministic canonical state-root hash committing to active state, cached `constitution_hash`,
    /// and the running `resolved_proposals_digest` + count.
    pub fn state_root_hash(&self) -> Result<Hash, GovernorError> {
        let preimage = StateRootPreimage {
            domain: STATE_ROOT_DOMAIN,
            last_seq: self.last_seq,
            head_hash: self.head_hash,
            last_timestamp: self.last_timestamp,
            mode: self.mode,
            paused_at: self.paused_at,
            constitution_hash: self.constitution_hash,
            org_graph: &self.org_graph,
            revoked_pubkeys: &self.revoked_pubkeys,
            author_nonces: &self.author_nonces,
            recent_checkpoints: &self.recent_checkpoints,
            last_checkpoint_id: self.last_checkpoint_id,
            pending_proposals: &self.pending_proposals,
            resolved_proposals_count: self.resolved_proposals.len() as u64,
            resolved_proposals_digest: self.resolved_proposals_digest,
            escalation_history: &self.escalation_history,
            pending_effects: &self.pending_effects,
            module_state: &self.module_state,
        };
        canonical_hash(&preimage)
    }
}
