//! Standard library [`governor_core::ProposalGuard`] implementations.

pub mod active_cap;
pub mod cooldown;
pub mod dedup;

pub use active_cap::{
    ActiveProposalCapConfig, ActiveProposalCapGuard, DEFAULT_MAX_ACTIVE_PROPOSALS,
    GUARD_ACTIVE_PROPOSAL_CAP,
};
pub use cooldown::{
    CooldownAndRevisionsConfig, CooldownAndRevisionsGuard, CooldownEntry, CooldownGuardState,
    CooldownKey, DEFAULT_COOLDOWN_SECS, DEFAULT_MAX_REVISIONS, DEFAULT_REVISION_WINDOW_SECS,
    GUARD_COOLDOWN_AND_REVISIONS,
};
pub use dedup::{
    DedupKeyConfig, DedupKeyGuard, GUARD_DEDUP_KEY, compute_dedup_key, compute_effective_dedup_key,
};
