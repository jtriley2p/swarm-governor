//! Standard library [`swarm_governor_core::ProposalGuard`] implementations.
//!
//! Includes:
//! - [`active_cap`] (`std.active_proposal_cap`) — caps concurrent `PENDING` proposals per proposer.
//! - [`dedup`] (`std.dedup_key`) — blocks duplicate concurrent proposals over selected parameter fields.
//! - [`cooldown`] (`std.cooldown_and_revisions`) — enforces post-failure cooldowns and `supersedes` revision waivers.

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
