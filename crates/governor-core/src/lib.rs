//! `governor-core` — Minimal, pure, deterministic, trait-driven operational self-governance kernel.
//!
//! Zero network, disk, system clock, ambient RNG, or floating-point arithmetic.
//!
//! Registry-driven two-stage transition API via [`GovernorEngine`]:
//! - [`GovernorEngine::ingest`] validates a [`SignedCommand`], attaches server sequence/timestamp/`sortition_seed`
//!   metadata outside the verbatim signed payload, and returns an [`Event`].
//! - [`GovernorEngine::apply_event`] deterministically replays an [`Event`] against [`State`] (with no wall clock
//!   or entropy), verifying plugin manifest compatibility, chain linkage, signatures, and all kernel + plugin
//!   invariants, returning `(State, Vec<Effect>)`.
//! - [`GovernorEngine::verify_event_chain`] replays and verifies a full linear ledger from Genesis #0.

pub mod canonical;
pub mod constitution;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod graph;
pub mod math;
pub mod payloads;
pub mod plugin;
pub mod state;
pub mod types;
pub mod voting;

pub use canonical::{
    CanonicalValue, MAX_CBOR_DEPTH, PluginSpec, blake3_hash, canonical_hash, from_canonical_cbor,
    from_cbor, to_canonical_cbor,
};
pub use constitution::{
    ActionOverrides, ActionSpec, CONSTITUTION_VERSION, Constitution, ConstitutionDefaults,
    ConstitutionInvariants, EscalationRateLimit, PayloadCaps, VoterExclusion,
    validate_action_params, validate_evidence_refs, validate_string_list,
};
pub use crypto::{KeyRole, SignatureScheme, command_signing_bytes, verify_signed_command};
pub use engine::{
    EngineBuilder, GovernorEngine, compute_params_hash, derive_command_id, event_hash,
};
pub use error::GovernorError;
pub use graph::{
    ALL_ACTIVE_GROUP, AgentNode, AgentStatus, AuthorityEdge, AuthoritySource, GroupKind, GroupNode,
    HumanGraphMutation, OrgGraph, UniformWeightResolver, WeightContext, WeightResolver,
    rank_sortition_candidates, sortition_rank_hash,
};
pub use math::{Ratio, Weight, format_scaled_u128, gcd_u64};
pub use plugin::{
    ActionModule, BallotChoiceSpec, BallotInput, BallotPayloadKind, BallotSchema, BallotValue,
    EvalContext, ExecutionContext, PluginManifest, PluginVersion, ProposalGuard, ProposalGuardCtx,
    ProposalResolvedCtx, VotingRulePlugin,
};
pub use state::{
    AllProposalsIter, BallotRecord, GovernanceMode, LeafState, ProposalState, ProposalStatus,
    RECENT_CHECKPOINTS_CAPACITY, RESOLVED_PROPOSALS_DIGEST_DOMAIN, ResolvedOutcome,
    STATE_ROOT_DOMAIN, SortitionLeafState, State,
};
pub use types::{
    ActionCommand, ActionOutcomeStatus, ActionType, AgentId, BallotVisibility, CanonicalBytes,
    CheckpointBody, CommandId, DigestAlg, Effect, Event, EventAuthor, EventKind, EvidenceRef,
    GroupId, Hash, HashBytes, JurorReplacementReason, KeyId, ParamFieldSpec, ParamType,
    ParamsSchema, PendingEffect, ProposalId, PublicKey, ServerEventMeta, Signature, SignedCommand,
    SubPolicyId, TypedParams, TypedValue, ZERO_HASH,
};
pub use voting::{
    FAILURE_COMPOUND_NOT_MET, FAILURE_EXECUTION_FAILED, FAILURE_INSUFFICIENT_ELIGIBLE_VOTERS,
    FailureOutcome, IndexedLeaf, LeafPolicy, MAX_POLICY_COMPOUND_DEPTH, Policy, PolicyOutcome,
    VoterTarget, evaluate_policy_tree,
};
