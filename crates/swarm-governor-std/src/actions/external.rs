//! `std.external_handler` — emits `Effect::DispatchAction` for external domain handlers/webhooks.
//!
//! Maps a constitutional action to a static `handler_id` resolved at runtime by the host
//! dispatcher registry.

use serde::{Deserialize, Serialize};
use swarm_governor_core::{
    ActionModule, ActionSpec, ActionType, AgentId, CanonicalBytes, CanonicalValue, Constitution,
    Effect, ExecutionContext, GovernorError, PluginSpec, ProposalState, State, TypedParams,
    from_canonical_cbor, to_canonical_cbor,
};

/// Plugin identifier for [`ExternalHandlerActionModule`] (`"std.external_handler"`).
pub const ACTION_EXTERNAL_HANDLER: &str = "std.external_handler";

/// Per-action config for `std.external_handler`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalHandlerConfig {
    /// Non-empty static handler identifier bound in the host dispatcher registry.
    pub handler_id: String,
}

impl ExternalHandlerConfig {
    /// Encode a [`PluginSpec`] targeting [`ACTION_EXTERNAL_HANDLER`].
    pub fn spec(handler_id: impl Into<String>) -> Result<PluginSpec, GovernorError> {
        PluginSpec::from_config(
            ACTION_EXTERNAL_HANDLER,
            &Self {
                handler_id: handler_id.into(),
            },
        )
    }

    /// Validate that `handler_id` is non-empty after trimming.
    pub fn validate(&self) -> Result<(), GovernorError> {
        if self.handler_id.trim().is_empty() {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: ACTION_EXTERNAL_HANDLER.to_owned(),
                message: "handler_id must be non-empty".into(),
            });
        }
        Ok(())
    }
}

/// Standard external handler [`ActionModule`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ExternalHandlerActionModule;

impl ActionModule for ExternalHandlerActionModule {
    fn id(&self) -> &'static str {
        ACTION_EXTERNAL_HANDLER
    }

    fn compile_action_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        let cfg: ExternalHandlerConfig =
            raw.deserialize_into()
                .map_err(|e| GovernorError::InvalidPluginConfig {
                    plugin: self.id().to_owned(),
                    message: e.to_string(),
                })?;
        cfg.validate()?;
        Ok(CanonicalBytes(to_canonical_cbor(&cfg)?))
    }

    fn validate_action_spec(
        &self,
        _constitution: &Constitution,
        _action_type: &ActionType,
        spec: &ActionSpec,
    ) -> Result<(), GovernorError> {
        let cfg: ExternalHandlerConfig = from_canonical_cbor(spec.module.config.as_slice())
            .map_err(|e| GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: e.to_string(),
            })?;
        cfg.validate()
    }

    fn validate_proposal(
        &self,
        _state: &State,
        _spec: &ActionSpec,
        _proposer: &AgentId,
        _params: &TypedParams,
    ) -> Result<(), GovernorError> {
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
        let cfg: ExternalHandlerConfig = from_canonical_cbor(spec.module.config.as_slice())?;
        ctx.emit_proposal_action(state, proposal, cfg.handler_id, 0, effects)?;
        Ok(())
    }
}
