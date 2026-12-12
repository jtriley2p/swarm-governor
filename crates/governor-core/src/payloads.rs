//! Typed command/event payload bodies for all 17 `EventKind` variants.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::constitution::Constitution;
use crate::graph::HumanGraphMutation;
use crate::types::{
    ActionOutcomeStatus, ActionType, AgentId, BallotChoice, CommandId, EvidenceRef, GroupId,
    JurorReplacementReason, PqcPublicKey, ProposalId, SubPolicyId, TypedParams,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisPayload {
    pub constitution: Constitution,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyPausePayload {
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyResumePayload {
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterAgentPayload {
    pub agent_id: AgentId,
    pub pubkey: PqcPublicKey,
    pub groups: BTreeSet<GroupId>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpelPayload {
    pub agent_id: AgentId,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateAgentKeyPayload {
    pub agent_id: AgentId,
    pub new_pubkey: PqcPublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiftSanctionPayload {
    pub agent_id: AgentId,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetStrikesPayload {
    pub agent_id: AgentId,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanGraphMutationPayload {
    pub mutation: HumanGraphMutation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalPayload {
    pub action_type: ActionType,
    pub params: TypedParams,
    pub supersedes: Option<ProposalId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VotePayload {
    pub proposal_id: ProposalId,
    pub sub_policy_id: Option<SubPolicyId>,
    pub choice: BallotChoice,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalatePayload {
    pub severity: String,
    pub summary: String,
    pub evidence_refs: Vec<EvidenceRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalExpiredPayload {
    pub proposal_id: ProposalId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JurorReplacedPayload {
    pub proposal_id: ProposalId,
    pub sub_policy_id: SubPolicyId,
    pub old_juror: AgentId,
    pub new_juror: AgentId,
    pub reason: JurorReplacementReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspensionLiftedPayload {
    pub agent_id: AgentId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOutcomePayload {
    pub command_id: CommandId,
    pub status: ActionOutcomeStatus,
    pub detail: Option<String>,
}
