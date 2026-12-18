//! `std.escalate` — optional [`ActionModule`] for proposal-routed human escalations.
//!
//! Direct `EventKind::Escalate` remains a kernel safety valve in `swarm-governor-core`;
//! both share the same constitutional `escalation_rate_limit`, `State.escalation_history`,
//! and `builtin.escalate` dispatch target.

use swarm_governor_core::{
    ActionModule, ActionSpec, ActionType, AgentId, CanonicalBytes, CanonicalValue, Constitution,
    Effect, ExecutionContext, GovernorError, PluginSpec, Policy, ProposalState, State, TypedParams,
    from_canonical_cbor, to_canonical_cbor,
};

/// Plugin identifier for [`EscalateActionModule`] (`"std.escalate"`).
pub const ACTION_ESCALATE: &str = "std.escalate";

/// Optional proposal-routed human escalation [`ActionModule`].
#[derive(Debug, Default, Clone, Copy)]
pub struct EscalateActionModule;

impl EscalateActionModule {
    /// Construct an empty [`PluginSpec`] referencing [`ACTION_ESCALATE`].
    pub fn action_spec() -> PluginSpec {
        PluginSpec::empty(ACTION_ESCALATE)
    }
}

impl ActionModule for EscalateActionModule {
    fn id(&self) -> &'static str {
        ACTION_ESCALATE
    }

    fn compile_action_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        if !raw.is_null() && raw.as_map().is_none_or(|m| !m.is_empty()) {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: "std.escalate does not take per-action module_config".into(),
            });
        }
        Ok(CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?))
    }

    fn validate_action_spec(
        &self,
        _constitution: &Constitution,
        _action_type: &ActionType,
        spec: &ActionSpec,
    ) -> Result<(), GovernorError> {
        let cfg_val: CanonicalValue = from_canonical_cbor(spec.module.config.as_slice())?;
        if !cfg_val.is_null() {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: "std.escalate action module.config must be canonical null".into(),
            });
        }
        Ok(())
    }

    fn validate_proposal(
        &self,
        state: &State,
        _spec: &ActionSpec,
        _proposer: &AgentId,
        _params: &TypedParams,
    ) -> Result<(), GovernorError> {
        if !state
            .constitution()?
            .invariants
            .always_allow_human_escalation
        {
            return Err(GovernorError::EscalationDisabled);
        }
        Ok(())
    }

    fn execute(
        &self,
        state: &mut State,
        ctx: &ExecutionContext<'_>,
        spec: &ActionSpec,
        proposal: &ProposalState,
        effects: &mut Vec<Effect>,
    ) -> Result<(), GovernorError> {
        if matches!(spec.policy, Policy::Immediate) {
            // Immediate proposal-routed escalations enforce the proposer's individual rate limit.
            state.record_escalation(&proposal.proposer, ctx.timestamp)?;
        } else {
            // Collectively voted escalations should never wedge proposal resolution if the
            // proposer subsequently hit their individual direct-escalation rate limit.
            let _ = state.record_escalation(&proposal.proposer, ctx.timestamp);
        }
        ctx.emit_proposal_action(state, proposal, "builtin.escalate", 0, effects)?;
        Ok(())
    }
}
