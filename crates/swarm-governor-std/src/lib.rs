//! Standard library of pure, deterministic governance plugins built on [`swarm_governor_core`].
//!
//! Wire all built-in plugins into a [`GovernorEngine`] via [`standard_engine`] or customize from
//! [`standard_builder`], [`register_std`], [`register_std_plugins`], and [`register_std_signatures`].
//!
//! # System Architecture
//!
#![doc = include_str!("../doc/architecture.svg")]
//!
//! # Modules
//! - [`signatures`] — `ml-dsa-65` & `slh-dsa-sha2-128s` (`pqc` feature), `ecdsa-p384` (`ecdsa-p384` feature).
//! - [`weights`] — `std.authority_over` ([`AuthorityOverWeightResolver`]) and [`UniformWeightResolver`].
//! - [`voting`] — `std.relative_majority`, `std.absolute_threshold`, `std.consensus`, `std.sociocracy`.
//! - [`actions`] — `std.sanction`, `std.register_agent`, `std.escalate`, `std.typed_kv`, `std.external_handler`.
//! - [`guards`] — `std.active_proposal_cap`, `std.dedup_key`, `std.cooldown_and_revisions`.

pub mod actions;
pub mod guards;
pub mod signatures;
pub mod voting;
pub mod weights;

use std::sync::Arc;

use swarm_governor_core::{EngineBuilder, GovernorEngine};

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
    CooldownAndRevisionsGuard, CooldownEntry, CooldownGuardState, CooldownKey,
    DEFAULT_COOLDOWN_SECS, DEFAULT_MAX_ACTIVE_PROPOSALS, DEFAULT_MAX_REVISIONS,
    DEFAULT_REVISION_WINDOW_SECS, DedupKeyConfig, DedupKeyGuard, GUARD_ACTIVE_PROPOSAL_CAP,
    GUARD_COOLDOWN_AND_REVISIONS, GUARD_DEDUP_KEY, compute_dedup_key, compute_effective_dedup_key,
};
#[cfg(feature = "ecdsa-p384")]
pub use signatures::EcdsaP384Scheme;
pub use signatures::{
    ALG_ECDSA_P384, ALG_ML_DSA_65, ALG_SLH_DSA, ECDSA_P384_COMPRESSED_PUBKEY_LEN,
    ECDSA_P384_SIGNATURE_LEN, register_std_signatures, std_signature_scheme,
    verify_with_std_scheme,
};
#[cfg(feature = "pqc")]
pub use signatures::{MlDsa65Scheme, SlhDsaScheme};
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
/// [`AuthorityOverWeightResolver`] onto an [`EngineBuilder`] (leaving signature schemes untouched).
pub fn register_std_plugins(builder: EngineBuilder) -> EngineBuilder {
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

/// Register all standard plugins **and** all feature-enabled standard signature schemes
/// (`ml-dsa-65`, `slh-dsa-sha2-128s`, `ecdsa-p384`) onto an [`EngineBuilder`].
pub fn register_std(builder: EngineBuilder) -> EngineBuilder {
    register_std_signatures(register_std_plugins(builder))
}

/// Start an [`EngineBuilder`] pre-populated with all `swarm-governor-std` plugins and signature schemes
/// so callers can chain additional custom schemes, rules, actions, or guards before `.build()`.
pub fn standard_builder() -> EngineBuilder {
    register_std(GovernorEngine::builder())
}

/// Build a ready-to-use [`GovernorEngine`] with all `swarm-governor-std` plugins and signature schemes.
pub fn standard_engine() -> GovernorEngine {
    standard_builder().build()
}
