//! `governor-std` — Standard library of deterministic governance plugins built on `governor-core`.
//!
//! Includes:
//! - **Voting rules:** `std.relative_majority`, `std.absolute_threshold`, `std.consensus`, `std.sociocracy`
//! - **Weight resolvers:** `std.authority_over` ([`AuthorityOverWeightResolver`]), plus `UniformWeightResolver`
//! - **Action modules:** `std.sanction`, `std.register_agent`, `std.escalate`, `std.typed_kv`, `std.external_handler`
//! - **Proposal guards:** `std.active_proposal_cap`, `std.dedup_key`, `std.cooldown_and_revisions`

pub mod actions;
pub mod guards;
pub mod voting;
pub mod weights;

use std::sync::Arc;

use governor_core::{EngineBuilder, GovernorEngine, PqcVerifier};

pub use actions::{
    ACTION_ESCALATE, ACTION_EXTERNAL_HANDLER, ACTION_REGISTER_AGENT, ACTION_SANCTION,
    ACTION_TYPED_KV, EscalateActionModule, ExternalHandlerActionModule, ExternalHandlerConfig,
    RegisterAgentActionConfig, RegisterAgentActionModule, SanctionActionModule,
    SanctionGenesisConfig, SanctionMode, SanctionModuleState, SanctionRecord, TypedKvActionConfig,
    TypedKvActionModule, TypedKvGenesisConfig, TypedKvKeySpec, TypedKvKeyType, TypedKvState,
    TypedKvValue,
};
pub use guards::{
    ActiveProposalCapConfig, ActiveProposalCapGuard, CooldownAndRevisionsConfig,
    CooldownAndRevisionsGuard, CooldownGuardState, CooldownKey, DEFAULT_COOLDOWN_SECS,
    DEFAULT_MAX_ACTIVE_PROPOSALS, DEFAULT_MAX_REVISIONS, DEFAULT_REVISION_WINDOW_SECS,
    DedupKeyConfig, DedupKeyGuard, GUARD_ACTIVE_PROPOSAL_CAP, GUARD_COOLDOWN_AND_REVISIONS,
    GUARD_DEDUP_KEY, compute_dedup_key, compute_effective_dedup_key,
};
pub use voting::{
    AbsoluteThresholdConfig, AbsoluteThresholdRule, ConsensusConfig, ConsensusRule, FAILURE_BLOCK,
    FAILURE_INSUFFICIENT_SUPPORT, FAILURE_NO_QUORUM, FAILURE_PARAMOUNT_OBJECTION,
    FAILURE_THRESHOLD_NOT_MET, RULE_ABSOLUTE_THRESHOLD, RULE_CONSENSUS, RULE_RELATIVE_MAJORITY,
    RULE_SOCIOCRACY, RelativeMajorityConfig, RelativeMajorityRule, SociocracyConfig,
    SociocracyRule, WeightedTally,
};
pub use weights::{
    AuthorityOverWeightResolver, UniformWeightResolver, WEIGHT_RESOLVER_AUTHORITY_OVER,
};

/// Register all standard voting rules, action modules, proposal guards, and
/// [`AuthorityOverWeightResolver`] onto an [`EngineBuilder`].
pub fn register_std(builder: EngineBuilder) -> EngineBuilder {
    builder
        .with_weight_resolver(Arc::new(AuthorityOverWeightResolver))
        .with_voting_rule(Arc::new(RelativeMajorityRule))
        .with_voting_rule(Arc::new(AbsoluteThresholdRule))
        .with_voting_rule(Arc::new(ConsensusRule))
        .with_voting_rule(Arc::new(SociocracyRule))
        .with_action_module(Arc::new(SanctionActionModule))
        .with_action_module(Arc::new(RegisterAgentActionModule))
        .with_action_module(Arc::new(EscalateActionModule))
        .with_action_module(Arc::new(TypedKvActionModule))
        .with_action_module(Arc::new(ExternalHandlerActionModule))
        .with_proposal_guard(Arc::new(ActiveProposalCapGuard))
        .with_proposal_guard(Arc::new(DedupKeyGuard))
        .with_proposal_guard(Arc::new(CooldownAndRevisionsGuard))
}

/// Start an [`EngineBuilder`] pre-populated with all `governor-std` plugins so callers
/// can chain additional custom rules, actions, or guards before calling `.build()`.
pub fn standard_builder(verifier: Arc<dyn PqcVerifier>) -> EngineBuilder {
    register_std(GovernorEngine::builder(verifier))
}

/// Build a ready-to-use [`GovernorEngine`] with all `governor-std` plugins registered.
pub fn standard_engine(verifier: Arc<dyn PqcVerifier>) -> GovernorEngine {
    standard_builder(verifier).build()
}
