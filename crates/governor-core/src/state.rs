//! Pure deterministic governance `State`, `ProposalState`, `LeafState`, and `state_root_hash`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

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

/// Global governance operating mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceMode {
    #[default]
    Active,
    Paused,
}

/// Recorded ballot inside a `LeafState` (keyed by voter `AgentId`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BallotRecord {
    pub value: BallotValue,
    pub reason: Option<String>,
    pub cast_at: i64,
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
    Passed,
    Failed(FailureOutcome),
}

/// Lifecycle status of a proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    Pending,
    Resolved {
        outcome: ResolvedOutcome,
        resolved_at: i64,
        resolved_seq: u64,
    },
}

impl ProposalStatus {
    #[inline]
    pub const fn is_pending(&self) -> bool {
        matches!(self, Self::Pending)
    }
}

/// Complete deterministic state of a governance proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalState {
    pub id: ProposalId,
    pub proposer: AgentId,
    pub action_type: ActionType,
    pub params: TypedParams,
    pub params_hash: HashBytes,
    pub created_seq: u64,
    pub created_at: i64,
    pub sortition_seed: Option<HashBytes>,
    pub excluded_voters: BTreeSet<AgentId>,
    pub active_stage: usize,
    pub stage_opened_at: i64,
    pub stage_expires_at: i64,
    pub leaves: BTreeMap<SubPolicyId, LeafState>,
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

/// Complete, event-sourced governance state folded purely by [`crate::engine::GovernorEngine::apply_event`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub last_seq: u64,
    pub head_hash: HashBytes,
    pub last_timestamp: i64,
    pub mode: GovernanceMode,
    pub constitution: Option<Constitution>,
    pub org_graph: OrgGraph,
    pub revoked_pubkeys: BTreeSet<PublicKey>,
    pub author_nonces: BTreeMap<EventAuthor, u64>,
    pub recent_checkpoints: VecDeque<HashBytes>,
    pub last_checkpoint_id: u64,
    pub proposals: BTreeMap<ProposalId, ProposalState>,
    /// Rolling escalation timestamps per agent for the kernel escalation safety valve.
    pub escalation_history: BTreeMap<AgentId, Vec<i64>>,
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
            self.last_seq + 1
        } else {
            0
        }
    }

    /// Returns the immutable Genesis `Constitution` if initialized.
    pub fn constitution(&self) -> Result<&Constitution, GovernorError> {
        self.constitution
            .as_ref()
            .ok_or(GovernorError::Uninitialized)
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
            self.last_nonce(author) + 1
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
        self.proposals
            .values()
            .filter(|p| p.status.is_pending() && &p.proposer == agent_id)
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

    /// Validate that a candidate agent public key is non-empty and neither revoked nor colliding.
    ///
    /// Scheme registration, role compatibility (`KeyRole::Agent`), and byte-format checks are
    /// enforced by [`crate::GovernorEngine::validate_pubkey_for_role`].
    pub fn validate_new_agent_pubkey(&self, pubkey: &PublicKey) -> Result<(), GovernorError> {
        let constitution = self.constitution()?;
        if pubkey.alg.trim().is_empty() || pubkey.bytes.is_empty() {
            return Err(GovernorError::SignatureAlgorithmMismatch);
        }
        if self.revoked_pubkeys.contains(pubkey)
            || self.org_graph.contains_pubkey(pubkey)
            || pubkey == &constitution.server_pubkey
        {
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
        let cutoff = now.saturating_sub(window);
        let history = self
            .escalation_history
            .entry(agent_id.clone())
            .or_default();
        history.retain(|&ts| ts > cutoff);
        if history.len() >= rate.max_count as usize {
            let retry_after = history[0].saturating_add(window);
            return Err(GovernorError::EscalationRateLimited { retry_after });
        }
        history.push(now);
        Ok(())
    }

    /// Deterministic canonical state-root hash (`BLAKE3(CanonicalCBOR(State))`).
    pub fn state_root_hash(&self) -> Result<Hash, GovernorError> {
        canonical_hash(self)
    }
}
