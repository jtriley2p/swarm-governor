//! Pure deterministic governance `State`, `ProposalState`, `LeafState`, and `state_root_hash`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::canonical::canonical_hash;
use crate::constitution::{Constitution, OperationalParams};
use crate::error::GovernorError;
use crate::graph::OrgGraph;
use crate::math::Weight;
use crate::types::{
    ActionType, AgentId, BallotChoice, CommandId, EventAuthor, Hash, PendingEffect, PqcPublicKey,
    ProposalId, SubPolicyId, TypedParams, ZERO_HASH,
};
use crate::voting::{FailureReason, PolicyOutcome, TallyScore};

/// Fixed capacity of `State.recent_checkpoints` rolling FIFO ring buffer (§6.1).
pub const RECENT_CHECKPOINTS_CAPACITY: usize = 64;

/// Wrapper for 32-byte hashes serialized compactly as CBOR byte strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HashBytes(#[serde(with = "crate::types::bytes32")] pub Hash);

/// Global governance operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceMode {
    Active,
    Paused,
}

/// Recorded ballot inside a `LeafState`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BallotRecord {
    pub voter: AgentId,
    pub choice: BallotChoice,
    pub reason: Option<String>,
    pub cast_at: i64,
    pub weight: Weight,
}

/// Snapshotted voting state for a single leaf policy within a proposal stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafState {
    pub sub_policy_id: SubPolicyId,
    pub stage_idx: usize,
    pub is_sortition: bool,
    /// Snapshotted eligible voter weights (immutable for non-sortition; 1-for-1 swappable for sortition).
    pub weights: BTreeMap<AgentId, Weight>,
    /// Timestamp when each currently seated juror was assigned (used for sortition `T_replace`).
    pub seat_assigned_at: BTreeMap<AgentId, i64>,
    /// All agents ever seated in this sortition leaf (prevents re-drafting silent/sanctioned jurors).
    pub ever_seated: BTreeSet<AgentId>,
    /// Cast ballots keyed by voter.
    pub ballots: BTreeMap<AgentId, BallotRecord>,
    /// Exact permutation-invariant tally accumulator.
    pub tally: TallyScore,
    /// Latest evaluated outcome for this leaf.
    pub outcome: PolicyOutcome,
}

/// Final resolved outcome of a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedOutcome {
    Passed,
    Failed {
        reason: FailureReason,
        block_driven: bool,
    },
}

/// Lifecycle status of a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    pub const fn is_pending(self) -> bool {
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
    pub dedup_key: Option<HashBytes>,
    pub created_seq: u64,
    pub created_at: i64,
    pub sortition_seed: Option<HashBytes>,
    pub excluded_voters: BTreeSet<AgentId>,
    pub active_stage: usize,
    pub stage_opened_at: i64,
    pub stage_expires_at: i64,
    pub leaves: BTreeMap<SubPolicyId, LeafState>,
    pub status: ProposalStatus,
    pub supersedes: Option<ProposalId>,
    pub superseded_by: Option<ProposalId>,
    pub revision_depth: u32,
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

/// Key for tracking per-proposer post-failure cooldowns.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CooldownKey {
    pub proposer: AgentId,
    pub action_type: ActionType,
    pub dedup_key: Option<HashBytes>,
}

/// Complete, event-sourced governance state folded purely by `apply_event`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub initialized: bool,
    pub last_seq: u64,
    pub head_hash: HashBytes,
    pub last_timestamp: i64,
    pub mode: GovernanceMode,
    pub constitution: Option<Constitution>,
    pub org_graph: OrgGraph,
    pub operational_params: OperationalParams,
    pub revoked_pubkeys: BTreeSet<PqcPublicKey>,
    pub author_nonces: BTreeMap<EventAuthor, u64>,
    pub recent_checkpoints: VecDeque<HashBytes>,
    pub last_checkpoint_id: u64,
    pub proposals: BTreeMap<ProposalId, ProposalState>,
    pub active_dedup_keys: BTreeMap<HashBytes, ProposalId>,
    pub failure_cooldowns: BTreeMap<CooldownKey, i64>,
    pub escalation_history: BTreeMap<AgentId, Vec<i64>>,
    pub pending_effects: BTreeMap<CommandId, PendingEffect>,
}

impl Default for State {
    fn default() -> Self {
        Self::uninitialized()
    }
}

impl State {
    /// Construct a fresh, uninitialized `State` ready to accept Genesis Event #0.
    pub fn uninitialized() -> Self {
        Self {
            initialized: false,
            last_seq: 0,
            head_hash: HashBytes(ZERO_HASH),
            last_timestamp: 0,
            mode: GovernanceMode::Active,
            constitution: None,
            org_graph: OrgGraph::new(),
            operational_params: OperationalParams::default(),
            revoked_pubkeys: BTreeSet::new(),
            author_nonces: BTreeMap::new(),
            recent_checkpoints: VecDeque::new(),
            last_checkpoint_id: 0,
            proposals: BTreeMap::new(),
            active_dedup_keys: BTreeMap::new(),
            failure_cooldowns: BTreeMap::new(),
            escalation_history: BTreeMap::new(),
            pending_effects: BTreeMap::new(),
        }
    }

    /// Next expected sequence number (`0` before Genesis #0, `last_seq + 1` thereafter).
    #[inline]
    pub fn next_seq(&self) -> u64 {
        if self.initialized {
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
        if !self.initialized {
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

    /// Deterministic canonical state-root hash (`BLAKE3(CanonicalCBOR(State))`).
    pub fn state_root_hash(&self) -> Result<Hash, GovernorError> {
        canonical_hash(self)
    }
}
