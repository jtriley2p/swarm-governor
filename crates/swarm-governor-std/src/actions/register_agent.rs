//! `std.register_agent` — agent-governed registration with non-`JuryPool` `allowed_groups` guardrail.
//!
//! Validates candidate keys against pinned signature schemes at proposal time and enforces
//! `IsolatedFrom` and non-`JuryPool` group constraints; execution-time conflicts emit a `HumanAlert`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use swarm_governor_core::payloads::RegisterAgentPayload;
use swarm_governor_core::{
    ActionModule, ActionSpec, ActionType, AgentId, CanonicalBytes, CanonicalValue, Constitution,
    Effect, ExecutionContext, GovernorError, GroupId, ParamFieldSpec, ParamType, PluginSpec,
    ProposalState, PublicKey, State, TypedParams, TypedValue, from_canonical_cbor,
    to_canonical_cbor,
};

/// Plugin identifier for [`RegisterAgentActionModule`] (`"std.register_agent"`).
pub const ACTION_REGISTER_AGENT: &str = "std.register_agent";

/// Per-action config for `std.register_agent`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterAgentActionConfig {
    /// Explicit allowlist of non-`JuryPool` groups an agent-governed registration may assign.
    #[serde(default)]
    pub allowed_groups: BTreeSet<GroupId>,
}

impl RegisterAgentActionConfig {
    /// Encode a [`PluginSpec`] targeting [`ACTION_REGISTER_AGENT`].
    pub fn spec(allowed_groups: BTreeSet<GroupId>) -> Result<PluginSpec, GovernorError> {
        PluginSpec::from_config(ACTION_REGISTER_AGENT, &Self { allowed_groups })
    }
}

struct ParsedRegisterAgentParams {
    agent_id: AgentId,
    pubkey: PublicKey,
    groups: BTreeSet<GroupId>,
}

impl ParsedRegisterAgentParams {
    fn parse(params: &TypedParams, default_alg: &str) -> Result<Self, GovernorError> {
        let agent_id = match params.get("agent_id") {
            Some(TypedValue::AgentId(aid))
                if !aid.as_str().trim().is_empty()
                    && aid.as_str().trim() == aid.as_str()
                    && aid.as_str().len() <= 128
                    && !aid.as_str().chars().any(|c| c.is_control()) =>
            {
                aid.clone()
            }
            _ => {
                return Err(GovernorError::InvalidParams(
                    "std.register_agent requires non-empty, trimmed `agent_id` (<= 128 bytes, no control characters)".into(),
                ));
            }
        };
        let pubkey_bytes = match params.get("pubkey") {
            Some(TypedValue::Bytes(b)) if !b.is_empty() => b.clone(),
            _ => {
                return Err(GovernorError::InvalidParams(
                    "std.register_agent requires non-empty `pubkey` bytes".into(),
                ));
            }
        };
        let pubkey_alg = match params.get("pubkey_alg") {
            None => default_alg.to_owned(),
            Some(TypedValue::String(s)) if !s.trim().is_empty() && s.trim() == s => s.clone(),
            _ => {
                return Err(GovernorError::InvalidParams(
                    "std.register_agent `pubkey_alg` must be a non-empty, trimmed string".into(),
                ));
            }
        };
        let groups = match params.get("groups") {
            None => BTreeSet::new(),
            Some(TypedValue::StringList(gs)) => {
                let mut set = BTreeSet::new();
                for g in gs {
                    if g.trim().is_empty() || g.trim() != g {
                        return Err(GovernorError::InvalidParams(
                            "std.register_agent `groups` entries must be non-empty trimmed group IDs"
                                .into(),
                        ));
                    }
                    let gid = GroupId::new(g.clone());
                    if !set.insert(gid) {
                        return Err(GovernorError::InvalidParams(format!(
                            "std.register_agent `groups` contains duplicate group `{g}`"
                        )));
                    }
                }
                set
            }
            Some(_) => {
                return Err(GovernorError::InvalidParams(
                    "std.register_agent `groups` must be a StringList".into(),
                ));
            }
        };
        Ok(Self {
            agent_id,
            pubkey: PublicKey::new(pubkey_alg, pubkey_bytes),
            groups,
        })
    }
}

/// Standard agent-governed registration [`ActionModule`].
#[derive(Debug, Default, Clone, Copy)]
pub struct RegisterAgentActionModule;

impl ActionModule for RegisterAgentActionModule {
    fn id(&self) -> &'static str {
        ACTION_REGISTER_AGENT
    }

    fn compile_action_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        let cfg: RegisterAgentActionConfig = if raw.is_null() {
            RegisterAgentActionConfig::default()
        } else {
            raw.deserialize_into()
                .map_err(|e| GovernorError::InvalidPluginConfig {
                    plugin: self.id().to_owned(),
                    message: e.to_string(),
                })?
        };
        Ok(CanonicalBytes(to_canonical_cbor(&cfg)?))
    }

    fn validate_action_spec(
        &self,
        constitution: &Constitution,
        action_type: &ActionType,
        spec: &ActionSpec,
    ) -> Result<(), GovernorError> {
        let cfg: RegisterAgentActionConfig = from_canonical_cbor(spec.module.config.as_slice())
            .map_err(|e| GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: e.to_string(),
            })?;
        for g in &cfg.allowed_groups {
            constitution.swarm_graph_genesis.ensure_concrete_group(g)?;
            if constitution.swarm_graph_genesis.is_or_under_jury_pool(g) {
                return Err(GovernorError::ImmutableGraphGuardrail(format!(
                    "std.register_agent `{action_type}` allowed_groups cannot contain JuryPool group `{g}`"
                )));
            }
        }
        match spec.params_schema.get("agent_id") {
            Some(ParamFieldSpec {
                ty: ParamType::AgentId,
                required: true,
            }) => {}
            _ => {
                return Err(GovernorError::InvalidConstitution(format!(
                    "std.register_agent `{action_type}` must declare required `agent_id: AgentId`"
                )));
            }
        }
        match spec.params_schema.get("pubkey") {
            Some(ParamFieldSpec {
                ty: ParamType::Bytes { .. },
                required: true,
            }) => {}
            _ => {
                return Err(GovernorError::InvalidConstitution(format!(
                    "std.register_agent `{action_type}` must declare required `pubkey: Bytes`"
                )));
            }
        }
        if let Some(alg) = spec.params_schema.get("pubkey_alg")
            && !matches!(alg.ty, ParamType::String { .. })
        {
            return Err(GovernorError::InvalidConstitution(format!(
                "std.register_agent `{action_type}` `pubkey_alg` must have type String"
            )));
        }
        if let Some(grps) = spec.params_schema.get("groups")
            && !matches!(grps.ty, ParamType::StringList { .. })
        {
            return Err(GovernorError::InvalidConstitution(format!(
                "std.register_agent `{action_type}` `groups` must have type StringList"
            )));
        }
        Ok(())
    }

    fn validate_proposal(
        &self,
        state: &State,
        spec: &ActionSpec,
        _proposer: &AgentId,
        params: &TypedParams,
    ) -> Result<(), GovernorError> {
        let cfg: RegisterAgentActionConfig = from_canonical_cbor(spec.module.config.as_slice())?;
        let default_alg = state.constitution()?.server_pubkey.alg.as_str();
        let parsed = ParsedRegisterAgentParams::parse(params, default_alg)?;

        let mut effective_groups = BTreeSet::new();
        for gid in &parsed.groups {
            if !cfg.allowed_groups.contains(gid) {
                return Err(GovernorError::ImmutableGraphGuardrail(format!(
                    "group `{gid}` is not in action allowed_groups"
                )));
            }
            state.org_graph.ensure_concrete_group(gid)?;
            if state.org_graph.is_or_under_jury_pool(gid) {
                return Err(GovernorError::ImmutableGraphGuardrail(format!(
                    "cannot register into JuryPool group `{gid}` via agent action"
                )));
            }
            effective_groups.extend(state.org_graph.group_ancestors(gid));
        }
        for (ga, gb) in &state.org_graph.isolated_from {
            if effective_groups.contains(ga) && effective_groups.contains(gb) {
                return Err(GovernorError::IsolationViolation(format!(
                    "proposed agent `{}` cannot belong to isolated groups `{ga}` and `{gb}`",
                    parsed.agent_id
                )));
            }
        }
        if state.org_graph.agents.contains_key(&parsed.agent_id) {
            return Err(GovernorError::DuplicateAgent(parsed.agent_id));
        }
        state.validate_new_agent_pubkey(&parsed.pubkey)?;
        Ok(())
    }

    fn proposed_agent_pubkeys(
        &self,
        state: &State,
        _spec: &ActionSpec,
        params: &TypedParams,
    ) -> Result<Vec<PublicKey>, GovernorError> {
        let default_alg = state.constitution()?.server_pubkey.alg.as_str();
        let parsed = ParsedRegisterAgentParams::parse(params, default_alg)?;
        Ok(vec![parsed.pubkey])
    }

    fn execute(
        &self,
        state: &mut State,
        ctx: &ExecutionContext<'_>,
        spec: &ActionSpec,
        proposal: &ProposalState,
        effects: &mut Vec<Effect>,
    ) -> Result<(), GovernorError> {
        let cfg: RegisterAgentActionConfig = from_canonical_cbor(spec.module.config.as_slice())?;
        let parsed = ParsedRegisterAgentParams::parse(
            &proposal.params,
            ctx.constitution.server_pubkey.alg.as_str(),
        )?;
        let reg = RegisterAgentPayload {
            agent_id: parsed.agent_id,
            pubkey: parsed.pubkey,
            groups: parsed.groups,
            metadata: BTreeMap::new(),
        };
        // If concurrent mutations made registration invalid (e.g., duplicate key or new isolation),
        // emit a human alert rather than failing replay of an already-decided vote.
        if let Err(err) = state.register_agent(reg, Some(&cfg.allowed_groups)) {
            effects.push(Effect::HumanAlert {
                code: "register_agent_conflict".into(),
                message: format!(
                    "passed RegisterAgent proposal `{}` could not be applied: {err}",
                    proposal.id
                ),
                proposal_id: Some(proposal.id.clone()),
                seq: ctx.resolving_seq,
            });
        }
        Ok(())
    }
}
