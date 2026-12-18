//! Pure, deterministic, trait-driven operational self-governance kernel.
//!
//! `governor-core` performs no network, disk, system-clock, ambient-RNG, or floating-point operations.
//! Concrete cryptography, voting rules, action handlers, weight resolvers, and admission guards are
//! supplied through pluggable traits and pinned in [`Constitution::plugin_manifest`].
//!
//! # Two-Stage Transition Model
//! - [`GovernorEngine::ingest`] validates a [`SignedCommand`], binds sequence, timestamp, and any
//!   host-supplied `sortition_seed` outside the verbatim signed payload, and returns an [`Event`].
//! - [`GovernorEngine::apply_event`] deterministically replays an [`Event`] against [`State`] without
//!   clock or entropy inputs, returning `(State, Vec<Effect>)`.
//! - [`GovernorEngine::verify_event_chain`] replays and verifies a full linear ledger from Genesis `#0`.
//!
//! # System Architecture
//!
#![doc = include_str!("../../../doc/architecture.svg")]
//!
//! # Modules
//! - [`engine`] — [`GovernorEngine`] transition pipeline and [`EngineBuilder`] registry.
//! - [`state`] — Event-sourced [`State`], [`ProposalState`], [`LeafState`], and [`State::state_root_hash`].
//! - [`constitution`] — Immutable Genesis `#0` [`Constitution`], defaults, and parameter schema validation.
//! - [`graph`] — Organizational multigraph ([`OrgGraph`]), [`WeightResolver`], and deterministic sortition.
//! - [`voting`] — Depth-bounded composable [`Policy`] trees and compound evaluation.
//! - [`plugin`] — Extension traits: [`VotingRulePlugin`], [`ActionModule`], and [`ProposalGuard`].
//! - [`crypto`] — Pluggable [`SignatureScheme`] trait, [`KeyRole`], and canonical signing preimages.
//! - [`canonical`] — RFC 8949 §4.2 deterministic CBOR, BLAKE3 hashing, and float-free [`CanonicalValue`].
//! - [`math`] — Exact fixed-point [`Weight`] and GCD-normalized [`Ratio`].
//! - [`types`], [`payloads`], [`error`] — Core identifiers, wire envelopes, command payloads, and [`GovernorError`].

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
