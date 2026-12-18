//! Canonical CBOR command payloads for all 17 [`crate::EventKind`] variants.
//!
//! Each payload struct is serialized into [`crate::SignedCommand::payload`] and decoded
//! deterministically during [`crate::GovernorEngine::apply_event`].
//! `EventKind::Checkpoint` uses [`crate::CheckpointBody`] directly.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::constitution::Constitution;
use crate::graph::HumanGraphMutation;
use crate::plugin::BallotValue;
use crate::types::{
    ActionOutcomeStatus, ActionType, AgentId, CommandId, EvidenceRef, GroupId, HashBytes,
    JurorReplacementReason, ProposalId, PublicKey, SubPolicyId, TypedParams,
};

/// Payload for [`crate::EventKind::Genesis`] (`seq == 0`), installing the immutable constitution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisPayload {
    /// Immutable deployment constitution recorded at Genesis `#0`.
    pub constitution: Constitution,
}

/// Shared payload carrying an optional human-supplied rationale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReasonPayload {
    /// Optional audit rationale.
    pub reason: Option<String>,
}

/// Payload for [`crate::EventKind::EmergencyPause`].
pub type EmergencyPausePayload = ReasonPayload;
/// Payload for [`crate::EventKind::EmergencyResume`].
pub type EmergencyResumePayload = ReasonPayload;

/// Shared payload targeting a single agent with an optional audit rationale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReasonPayload {
    /// Target agent identifier.
    pub agent_id: AgentId,
    /// Optional audit rationale.
    pub reason: Option<String>,
}

/// Payload for [`crate::EventKind::Expel`] (`HumanRoot`-only immediate permanent expulsion).
pub type ExpelPayload = AgentReasonPayload;
/// Payload for [`crate::EventKind::LiftSanction`] (`HumanRoot`-only early suspension lift).
pub type LiftSanctionPayload = AgentReasonPayload;
/// Payload for [`crate::EventKind::ResetStrikes`] (`HumanRoot`-only strike counter reset).
pub type ResetStrikesPayload = AgentReasonPayload;

/// Payload for [`crate::EventKind::RegisterAgent`] (`HumanRoot` registration or `std.register_agent`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterAgentPayload {
    /// Unique identifier for the new active agent.
    pub agent_id: AgentId,
    /// Initial verifying key (must be unique, unrevoked, and permitted for [`crate::KeyRole::Agent`]).
    pub pubkey: PublicKey,
    /// Initial direct `MemberOf` group assignments.
    pub groups: BTreeSet<GroupId>,
    /// Arbitrary key-value agent metadata.
    pub metadata: BTreeMap<String, String>,
}

/// Payload for [`crate::EventKind::RotateAgentKey`] (`HumanRoot`-only key rotation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateAgentKeyPayload {
    /// Non-expelled agent whose verifying key is being rotated.
    pub agent_id: AgentId,
    /// Replacement verifying key; the previous key is permanently moved to [`crate::State::revoked_pubkeys`].
    pub new_pubkey: PublicKey,
}

/// Payload for [`crate::EventKind::HumanGraphMutation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanGraphMutationPayload {
    /// Atomic organizational graph mutation to validate and apply.
    pub mutation: HumanGraphMutation,
}

/// Payload for [`crate::EventKind::Proposal`] submitted by an authorized active agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalPayload {
    /// Constitutional action type from [`Constitution::actions`].
    pub action_type: ActionType,
    /// Typed action parameters validated against [`crate::ActionSpec::params_schema`].
    pub params: TypedParams,
    /// Optional prior proposal ID being revised (validated by proposal guards such as cooldown waivers).
    pub supersedes: Option<ProposalId>,
}

/// Payload for [`crate::EventKind::Vote`] cast by an eligible active voter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VotePayload {
    /// Target `PENDING` proposal.
    pub proposal_id: ProposalId,
    /// Target active leaf; may be `None` only when the voter is eligible in exactly one active leaf.
    pub sub_policy_id: Option<SubPolicyId>,
    /// Discrete choice tag or float-free structured ballot matching the leaf's [`crate::BallotSchema`].
    pub value: BallotValue,
    /// Optional rationale (required when the chosen tag sets `requires_reason: true`).
    pub reason: Option<String>,
    /// Optional cryptographic commitment to `ProposalState::params_hash` preventing vote
    /// bait-and-switch if a server or MITM tampers with read projections. Omitted on the wire when
    /// `None` for backwards compatibility with legacy ledgers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params_hash: Option<HashBytes>,
}

/// Payload for [`crate::EventKind::Escalate`] (kernel safety-valve alert to human operators).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalatePayload {
    /// Non-empty severity label (1..=64 bytes, e.g. `"high"`, `"critical"`).
    pub severity: String,
    /// Human-readable alert summary (bounded by [`crate::PayloadCaps::max_summary_bytes`]).
    pub summary: String,
    /// Optional content-addressed evidence references.
    pub evidence_refs: Vec<EvidenceRef>,
}

/// Payload for [`crate::EventKind::ProposalExpired`] (`Server`-authored stage TTL resolution).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalExpiredPayload {
    /// Proposal whose active stage has reached `stage_expires_at`.
    pub proposal_id: ProposalId,
}

/// Payload for [`crate::EventKind::JurorReplaced`] (`Server`-authored deterministic 1-for-1 sortition swap).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JurorReplacedPayload {
    /// Proposal containing the sortition leaf.
    pub proposal_id: ProposalId,
    /// Active sortition leaf identifier.
    pub sub_policy_id: SubPolicyId,
    /// Currently seated, unvoted juror being replaced.
    pub old_juror: AgentId,
    /// Next highest-ranked reserve juror derived deterministically from `sortition_seed`.
    pub new_juror: AgentId,
    /// Trigger justifying the replacement.
    pub reason: JurorReplacementReason,
}

/// Payload for [`crate::EventKind::SuspensionLifted`] (`Server`-authored timer expiry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspensionLiftedPayload {
    /// Suspended agent whose `until` timestamp has elapsed.
    pub agent_id: AgentId,
}

/// Payload for [`crate::EventKind::ActionOutcome`] (`Server`-authored outbox acknowledgement).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOutcomePayload {
    /// Deterministic [`CommandId`] of the completed [`crate::PendingEffect`].
    pub command_id: CommandId,
    /// Terminal dispatch result (`Succeeded` or `PermanentFailure`).
    pub status: ActionOutcomeStatus,
    /// Optional truncated handler response or error detail.
    pub detail: Option<String>,
}
