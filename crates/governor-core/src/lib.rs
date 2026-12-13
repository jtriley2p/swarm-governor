//! `governor-core` — Pure, deterministic operational self-governance core for AI agent swarms.
//!
//! Zero network, disk, system clock, ambient RNG, or floating-point arithmetic.
//!
//! Two-stage transition API:
//! - [`ingest`] validates a [`SignedCommand`], attaches server sequence/timestamp/`sortition_seed`
//!   metadata outside the verbatim signed payload, and returns an [`Event`].
//! - [`apply_event`] deterministically replays an [`Event`] against [`State`] (with no wall clock
//!   or entropy), verifying chain linkage, PQC signatures, and all governance invariants, returning
//!   `(State, Vec<Effect>)`.
//! - [`verify_event_chain`] replays and verifies a full linear ledger from Genesis #0.

pub mod canonical;
pub mod constitution;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod graph;
pub mod math;
pub mod payloads;
pub mod state;
pub mod types;
pub mod voting;

pub use canonical::{
    blake3_hash, canonical_hash, from_canonical_cbor, from_cbor, to_canonical_cbor,
};
pub use constitution::{
    ActionKind, ActionOverrides, ActionSpec, Constitution, ConstitutionDefaults,
    ConstitutionInvariants, EscalationRateLimit, OperationalParamField, OperationalParams,
    PayloadCaps, VoterExclusion,
};
pub use crypto::{PqcVerifier, RealPqcVerifier, command_signing_bytes, verify_signed_command};
pub use engine::{
    apply_event, apply_event_with_resolver, compute_dedup_key, compute_params_hash,
    derive_command_id, event_hash, ingest, verify_event_chain,
};
pub use error::GovernorError;
pub use graph::{
    ALL_ACTIVE_GROUP, AgentNode, AgentStatus, AuthorityEdge, AuthoritySource,
    DefaultWeightResolver, GroupKind, GroupNode, HumanGraphMutation, OrgGraph, WeightContext,
    WeightResolver, rank_sortition_candidates, sortition_rank_hash,
};
pub use math::{Ratio, Weight, gcd_u64};
pub use state::{
    BallotRecord, CooldownKey, GovernanceMode, LeafState, ProposalState, ProposalStatus,
    RECENT_CHECKPOINTS_CAPACITY, ResolvedOutcome, SortitionLeafState, State,
};
pub use types::{
    ActionCommand, ActionOutcomeStatus, ActionType, AgentId, BallotChoice, BallotVisibility,
    CanonicalBytes, CheckpointBody, CommandId, DigestAlg, Effect, Event, EventAuthor, EventKind,
    EvidenceRef, GroupId, Hash, HashBytes, JurorReplacementReason, KeyId, ParamFieldSpec,
    ParamType, ParamsSchema, PendingEffect, PqcPublicKey, PqcSignature, ProposalId, SanctionMode,
    ServerEventMeta, SignedCommand, SubPolicyId, TypedParams, TypedValue, ZERO_HASH,
};
pub use voting::{
    FailureReason, IndexedLeaf, LeafPolicy, MAX_POLICY_COMPOUND_DEPTH, Policy, PolicyOutcome,
    TallyScore, VoterTarget, VotingRule, evaluate_leaf, evaluate_policy_tree,
};
