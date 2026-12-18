//! `std.active_proposal_cap` — limits concurrent `PENDING` proposals per agent.
//!
//! Ignores `Policy::Immediate` actions (which never enter `pending_proposals`).

use serde::{Deserialize, Serialize};
use swarm_governor_core::{
    ActionSpec, ActionType, CanonicalBytes, CanonicalValue, Constitution, GovernorError,
    PluginSpec, Policy, ProposalGuard, ProposalGuardCtx, ProposalResolvedCtx, State,
    from_canonical_cbor, to_canonical_cbor,
};

/// Plugin identifier for [`ActiveProposalCapGuard`] (`"std.active_proposal_cap"`).
pub const GUARD_ACTIVE_PROPOSAL_CAP: &str = "std.active_proposal_cap";
/// Default maximum concurrent `PENDING` proposals per agent (`5`).
pub const DEFAULT_MAX_ACTIVE_PROPOSALS: u32 = 5;

const fn default_max_active() -> u32 {
    DEFAULT_MAX_ACTIVE_PROPOSALS
}

/// Configuration for `std.active_proposal_cap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveProposalCapConfig {
    /// Maximum concurrent `PENDING` proposals permitted per proposer (must be `>= 1`).
    #[serde(default = "default_max_active")]
    pub max_active: u32,
}

impl Default for ActiveProposalCapConfig {
    fn default() -> Self {
        Self {
            max_active: DEFAULT_MAX_ACTIVE_PROPOSALS,
        }
    }
}

impl ActiveProposalCapConfig {
    /// Encode a [`PluginSpec`] targeting [`GUARD_ACTIVE_PROPOSAL_CAP`].
    pub fn spec(max_active: u32) -> Result<PluginSpec, GovernorError> {
        PluginSpec::from_config(GUARD_ACTIVE_PROPOSAL_CAP, &Self { max_active })
    }

    /// Validate that `max_active >= 1`.
    pub fn validate(&self) -> Result<(), GovernorError> {
        if self.max_active == 0 {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: GUARD_ACTIVE_PROPOSAL_CAP.to_owned(),
                message: "max_active must be >= 1".into(),
            });
        }
        Ok(())
    }
}

/// Standard active-proposal-cap [`ProposalGuard`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ActiveProposalCapGuard;

impl ProposalGuard for ActiveProposalCapGuard {
    fn id(&self) -> &'static str {
        GUARD_ACTIVE_PROPOSAL_CAP
    }

    fn compile_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        let cfg: ActiveProposalCapConfig = if raw.is_null() {
            ActiveProposalCapConfig::default()
        } else {
            raw.deserialize_into()
                .map_err(|e| GovernorError::InvalidPluginConfig {
                    plugin: self.id().to_owned(),
                    message: e.to_string(),
                })?
        };
        cfg.validate()?;
        Ok(CanonicalBytes(to_canonical_cbor(&cfg)?))
    }

    fn validate_config(
        &self,
        _constitution: &Constitution,
        _action_ctx: Option<(&ActionType, &ActionSpec)>,
        cfg: &CanonicalBytes,
    ) -> Result<(), GovernorError> {
        let parsed: ActiveProposalCapConfig = from_canonical_cbor(cfg.as_slice()).map_err(|e| {
            GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: e.to_string(),
            }
        })?;
        parsed.validate()
    }

    fn on_propose(
        &self,
        state: &mut State,
        ctx: &ProposalGuardCtx<'_>,
        cfg_bytes: &CanonicalBytes,
    ) -> Result<(), GovernorError> {
        if matches!(ctx.spec.policy, Policy::Immediate) {
            return Ok(());
        }
        let cfg: ActiveProposalCapConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        if state.active_proposal_count(ctx.proposer) >= cfg.max_active {
            return Err(GovernorError::GuardRejected {
                guard: self.id().to_owned(),
                message: format!(
                    "active proposal cap ({}) exceeded for agent `{}`",
                    cfg.max_active, ctx.proposer
                ),
                retry_after: None,
            });
        }
        Ok(())
    }

    fn on_resolved(
        &self,
        _state: &mut State,
        _ctx: &ProposalResolvedCtx<'_>,
        _cfg: &CanonicalBytes,
    ) -> Result<(), GovernorError> {
        Ok(())
    }
}
