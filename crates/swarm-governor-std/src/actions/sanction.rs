//! `std.sanction` — graduated sanctions (`admonish`, `suspend`, `expel`), strike auto-expulsion,
//! and unconditional `target_agent` voter exclusion.
//!
//! Persists up to [`MAX_SANCTION_RECORDS`] recent [`SanctionRecord`] entries in
//! `State.module_state["std.sanction"]` and emits `builtin.sanction` outbox commands (plus
//! `Effect::RevokeAgent` on direct or strike-triggered expulsion).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use swarm_governor_core::{
    ActionModule, ActionSpec, ActionType, AgentId, AgentStatus, CanonicalBytes, CanonicalValue,
    Constitution, Effect, ExecutionContext, GovernorError, ParamFieldSpec, ParamType, PluginSpec,
    ProposalId, ProposalState, State, TypedParams, TypedValue, from_canonical_cbor,
    to_canonical_cbor,
};

/// Plugin identifier for [`SanctionActionModule`] (`"std.sanction"`).
pub const ACTION_SANCTION: &str = "std.sanction";
/// Default auto-expulsion strike threshold (`Some(3)`).
pub const DEFAULT_MAX_STRIKES: Option<u32> = Some(3);
/// Default inclusive `(min_secs, max_secs)` bounds on `suspend` duration (`(60, 86_400)`).
pub const DEFAULT_SUSPEND_DURATION_BOUNDS: (u64, u64) = (60, 86_400);
/// Maximum number of recent sanction audit records retained in `State.module_state["std.sanction"]`
/// (full history remains permanently in the append-only event ledger).
pub const MAX_SANCTION_RECORDS: usize = 1024;

const fn default_max_strikes() -> Option<u32> {
    DEFAULT_MAX_STRIKES
}

const fn default_suspend_bounds() -> (u64, u64) {
    DEFAULT_SUSPEND_DURATION_BOUNDS
}

/// Graduated sanction modes supported by `std.sanction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SanctionMode {
    /// Record a formal warning and increment strikes (auto-expels if `max_strikes` reached).
    Admonish,
    /// Increment strikes and suspend the agent for `duration_secs` (auto-expels if `max_strikes` reached).
    Suspend,
    /// Permanently expel the agent and revoke its verifying key.
    Expel,
}

impl SanctionMode {
    /// Parse a snake_case sanction mode string (`"admonish"`, `"suspend"`, `"expel"`).
    pub fn from_str_variant(s: &str) -> Result<Self, GovernorError> {
        match s {
            "admonish" => Ok(Self::Admonish),
            "suspend" => Ok(Self::Suspend),
            "expel" => Ok(Self::Expel),
            other => Err(GovernorError::InvalidParams(format!(
                "invalid sanction mode `{other}`"
            ))),
        }
    }

    /// Return the canonical snake_case mode name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admonish => "admonish",
            Self::Suspend => "suspend",
            Self::Expel => "expel",
        }
    }
}

/// Genesis configuration for `std.sanction` stored under `Constitution.module_genesis["std.sanction"]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanctionGenesisConfig {
    /// Auto-expulsion strike limit (`None` disables auto-expulsion; default `Some(3)`).
    #[serde(default = "default_max_strikes")]
    pub max_strikes: Option<u32>,
    /// `(min_secs, max_secs)` bounds on `suspend` sanction duration (default `(60, 86_400)`).
    #[serde(default = "default_suspend_bounds")]
    pub suspend_duration_bounds: (u64, u64),
}

impl Default for SanctionGenesisConfig {
    fn default() -> Self {
        Self {
            max_strikes: DEFAULT_MAX_STRIKES,
            suspend_duration_bounds: DEFAULT_SUSPEND_DURATION_BOUNDS,
        }
    }
}

impl SanctionGenesisConfig {
    /// Validate that `max_strikes` is `None` or `>= 1` and `0 < min <= max <= i64::MAX`.
    pub fn validate(&self) -> Result<(), GovernorError> {
        if let Some(0) = self.max_strikes {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: ACTION_SANCTION.to_owned(),
                message: "max_strikes must be >= 1 or null".into(),
            });
        }
        let (min_s, max_s) = self.suspend_duration_bounds;
        if min_s == 0 || min_s > max_s || max_s > i64::MAX as u64 {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: ACTION_SANCTION.to_owned(),
                message: "suspend_duration_bounds must satisfy 0 < min <= max <= i64::MAX".into(),
            });
        }
        Ok(())
    }

    /// Encode this genesis config as canonical CBOR bytes.
    pub fn to_bytes(&self) -> Result<CanonicalBytes, GovernorError> {
        Ok(CanonicalBytes(to_canonical_cbor(self)?))
    }
}

/// Public audit record of an applied graduated sanction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanctionRecord {
    /// Originating passed sanction proposal ID.
    pub proposal_id: ProposalId,
    /// Sanctioned agent identifier.
    pub target_agent: AgentId,
    /// Sanction mode requested by the proposal.
    pub mode: SanctionMode,
    /// Suspension duration in seconds (`Some` only for [`SanctionMode::Suspend`]).
    pub duration_secs: Option<u64>,
    /// Target agent's cumulative strike count after applying this sanction.
    pub strikes_after: u32,
    /// `true` iff reaching `max_strikes` escalated an admonish/suspend into permanent expulsion.
    pub auto_expelled: bool,
    /// Unix timestamp (seconds) when the sanction was applied.
    pub applied_at: i64,
    /// Ledger sequence number of the resolving event (stripped from agent-facing projections).
    pub applied_seq: u64,
}

/// Persistent state stored under `State.module_state["std.sanction"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanctionModuleState {
    /// Immutable genesis configuration active for this deployment.
    pub config: SanctionGenesisConfig,
    /// Rolling audit window of recent applied sanctions (capped at [`MAX_SANCTION_RECORDS`]).
    pub records: Vec<SanctionRecord>,
}

struct SanctionParams {
    target_agent: AgentId,
    mode: SanctionMode,
    duration_secs: Option<u64>,
}

impl SanctionParams {
    fn parse(params: &TypedParams) -> Result<Self, GovernorError> {
        let target_agent = match params.get("target_agent") {
            Some(TypedValue::AgentId(a)) => a.clone(),
            _ => {
                return Err(GovernorError::InvalidParams(
                    "sanction requires AgentId `target_agent`".into(),
                ));
            }
        };
        let mode_str = match params.get("mode") {
            Some(TypedValue::Enum(s)) => s.as_str(),
            _ => {
                return Err(GovernorError::InvalidParams(
                    "sanction requires enum `mode`".into(),
                ));
            }
        };
        let mode = SanctionMode::from_str_variant(mode_str)?;
        let duration_secs = match params.get("duration_secs") {
            None => None,
            Some(TypedValue::U64(d)) => Some(*d),
            Some(_) => {
                return Err(GovernorError::InvalidParams(
                    "`duration_secs` must be U64".into(),
                ));
            }
        };
        Ok(Self {
            target_agent,
            mode,
            duration_secs,
        })
    }
}

/// Standard graduated sanction [`ActionModule`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SanctionActionModule;

impl SanctionActionModule {
    /// Convenience constructor for an `ActionSpec.module` referencing `std.sanction`.
    pub fn action_spec() -> PluginSpec {
        PluginSpec::empty(ACTION_SANCTION)
    }

    /// Read the module's current state from `State.module_state`.
    pub fn read_state(state: &State) -> Result<SanctionModuleState, GovernorError> {
        match state.module_state_entry(ACTION_SANCTION) {
            Some(bytes) => from_canonical_cbor(bytes.as_slice()),
            None => Ok(SanctionModuleState::default()),
        }
    }

    fn config_from_constitution(
        constitution: &Constitution,
    ) -> Result<SanctionGenesisConfig, GovernorError> {
        match constitution.module_genesis.get(ACTION_SANCTION) {
            Some(bytes) => Self::decode_genesis_cfg(bytes),
            None => Ok(SanctionGenesisConfig::default()),
        }
    }

    fn decode_genesis_cfg(bytes: &CanonicalBytes) -> Result<SanctionGenesisConfig, GovernorError> {
        let val: CanonicalValue = from_canonical_cbor(bytes.as_slice()).map_err(|e| {
            GovernorError::InvalidPluginConfig {
                plugin: ACTION_SANCTION.to_owned(),
                message: e.to_string(),
            }
        })?;
        if val.is_null() {
            return Ok(SanctionGenesisConfig::default());
        }
        from_canonical_cbor(bytes.as_slice()).map_err(|e| GovernorError::InvalidPluginConfig {
            plugin: ACTION_SANCTION.to_owned(),
            message: e.to_string(),
        })
    }
}

impl ActionModule for SanctionActionModule {
    fn id(&self) -> &'static str {
        ACTION_SANCTION
    }

    fn compile_genesis_config(
        &self,
        raw: &CanonicalValue,
    ) -> Result<CanonicalBytes, GovernorError> {
        let cfg: SanctionGenesisConfig = if raw.is_null() {
            SanctionGenesisConfig::default()
        } else {
            raw.deserialize_into()
                .map_err(|e| GovernorError::InvalidPluginConfig {
                    plugin: self.id().to_owned(),
                    message: e.to_string(),
                })?
        };
        cfg.validate()?;
        cfg.to_bytes()
    }

    fn validate_genesis_config(
        &self,
        genesis_cfg: &CanonicalBytes,
        _constitution: &Constitution,
    ) -> Result<(), GovernorError> {
        Self::decode_genesis_cfg(genesis_cfg)?.validate()
    }

    fn init_state(
        &self,
        genesis_cfg: &CanonicalBytes,
        _constitution: &Constitution,
    ) -> Result<Option<CanonicalBytes>, GovernorError> {
        let config = Self::decode_genesis_cfg(genesis_cfg)?;
        config.validate()?;
        let initial = SanctionModuleState {
            config,
            records: Vec::new(),
        };
        Ok(Some(CanonicalBytes(to_canonical_cbor(&initial)?)))
    }

    fn compile_action_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        if !raw.is_null() && raw.as_map().is_none_or(|m| !m.is_empty()) {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message:
                    "std.sanction does not take per-action module_config (use modules.std.sanction)"
                        .into(),
            });
        }
        Ok(CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?))
    }

    fn validate_action_spec(
        &self,
        _constitution: &Constitution,
        action_type: &ActionType,
        spec: &ActionSpec,
    ) -> Result<(), GovernorError> {
        let cfg_val: CanonicalValue = from_canonical_cbor(spec.module.config.as_slice())?;
        if !cfg_val.is_null() {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: "std.sanction action module.config must be canonical null".into(),
            });
        }
        match spec.params_schema.get("target_agent") {
            Some(ParamFieldSpec {
                ty: ParamType::AgentId,
                required: true,
            }) => {}
            _ => {
                return Err(GovernorError::InvalidConstitution(format!(
                    "std.sanction action `{action_type}` must declare required `target_agent: AgentId`"
                )));
            }
        }
        let mut allows_suspend = false;
        let mut allows_non_suspend = false;
        match spec.params_schema.get("mode") {
            Some(ParamFieldSpec {
                ty: ParamType::Enum { variants },
                required: true,
            }) => {
                if variants.is_empty() {
                    return Err(GovernorError::InvalidConstitution(format!(
                        "std.sanction action `{action_type}` `mode` enum must declare at least one variant"
                    )));
                }
                for v in variants {
                    let parsed_mode = SanctionMode::from_str_variant(v).map_err(|_| {
                        GovernorError::InvalidConstitution(format!(
                            "std.sanction action `{action_type}` `mode` enum has invalid variant `{v}`"
                        ))
                    })?;
                    match parsed_mode {
                        SanctionMode::Suspend => allows_suspend = true,
                        SanctionMode::Admonish | SanctionMode::Expel => allows_non_suspend = true,
                    }
                }
            }
            _ => {
                return Err(GovernorError::InvalidConstitution(format!(
                    "std.sanction action `{action_type}` must declare required `mode: Enum`"
                )));
            }
        }
        match spec.params_schema.get("duration_secs") {
            Some(dur) => {
                if !matches!(dur.ty, ParamType::U64 { .. }) {
                    return Err(GovernorError::InvalidConstitution(format!(
                        "std.sanction action `{action_type}` `duration_secs` must have type U64"
                    )));
                }
                if dur.required && (!allows_suspend || allows_non_suspend) {
                    return Err(GovernorError::InvalidConstitution(format!(
                        "std.sanction action `{action_type}` cannot mark `duration_secs` required when non-suspend modes are enabled or suspend is disabled"
                    )));
                }
            }
            None if allows_suspend => {
                return Err(GovernorError::InvalidConstitution(format!(
                    "std.sanction action `{action_type}` enables `suspend` mode and must declare `duration_secs: U64`"
                )));
            }
            None => {}
        }
        Ok(())
    }

    fn validate_proposal(
        &self,
        state: &State,
        _spec: &ActionSpec,
        _proposer: &AgentId,
        params: &TypedParams,
    ) -> Result<(), GovernorError> {
        let parsed = SanctionParams::parse(params)?;
        let config = Self::config_from_constitution(state.constitution()?)?;

        match parsed.mode {
            SanctionMode::Admonish | SanctionMode::Expel => {
                if parsed.duration_secs.is_some() {
                    return Err(GovernorError::InvalidParams(format!(
                        "`duration_secs` must be omitted for sanction mode `{}`",
                        parsed.mode.as_str()
                    )));
                }
            }
            SanctionMode::Suspend => {
                let d = parsed.duration_secs.ok_or_else(|| {
                    GovernorError::InvalidParams(
                        "`duration_secs` is required for sanction mode `suspend`".into(),
                    )
                })?;
                let (min_d, max_d) = config.suspend_duration_bounds;
                if d < min_d || d > max_d {
                    return Err(GovernorError::InvalidParams(format!(
                        "suspend `duration_secs` {d} outside constitutional bounds [{min_d}, {max_d}]"
                    )));
                }
            }
        }

        let target_node = state
            .org_graph
            .agents
            .get(&parsed.target_agent)
            .ok_or_else(|| GovernorError::UnknownAgent(parsed.target_agent.clone()))?;
        if target_node.status.is_expelled() {
            return Err(GovernorError::AgentExpelled(parsed.target_agent));
        }

        Ok(())
    }

    fn extra_voter_exclusions(
        &self,
        _spec: &ActionSpec,
        _proposer: &AgentId,
        params: &TypedParams,
    ) -> BTreeSet<AgentId> {
        // Unconditional invariant: target_agent can NEVER vote on their own sanction.
        let mut out = BTreeSet::new();
        if let Some(TypedValue::AgentId(target)) = params.get("target_agent") {
            out.insert(target.clone());
        }
        out
    }

    fn execute(
        &self,
        state: &mut State,
        ctx: &ExecutionContext<'_>,
        _spec: &ActionSpec,
        proposal: &ProposalState,
        effects: &mut Vec<Effect>,
    ) -> Result<(), GovernorError> {
        let parsed = SanctionParams::parse(&proposal.params)?;
        let mut mod_state = Self::read_state(state)?;

        let mut strikes_after = 0u32;
        let mut auto_expelled = false;
        let mut applied = false;

        // If target was already expelled by another proposal in the meantime, do nothing destructive.
        let revoked_pk = state
            .org_graph
            .agents
            .get_mut(&parsed.target_agent)
            .filter(|agent| !agent.status.is_expelled())
            .and_then(|agent| {
                applied = true;
                match parsed.mode {
                    SanctionMode::Expel => {
                        agent.status = AgentStatus::Expelled;
                        strikes_after = agent.strikes;
                        Some(agent.pubkey.clone())
                    }
                    SanctionMode::Admonish | SanctionMode::Suspend => {
                        agent.strikes = agent.strikes.saturating_add(1);
                        strikes_after = agent.strikes;
                        if mod_state
                            .config
                            .max_strikes
                            .is_some_and(|max_s| agent.strikes >= max_s)
                        {
                            agent.status = AgentStatus::Expelled;
                            auto_expelled = true;
                            Some(agent.pubkey.clone())
                        } else {
                            if let (SanctionMode::Suspend, Some(d)) =
                                (parsed.mode, parsed.duration_secs)
                            {
                                let new_until = ctx.timestamp.saturating_add(d as i64);
                                let prev_until = match agent.status {
                                    AgentStatus::Suspended { until } => until,
                                    _ => i64::MIN,
                                };
                                agent.status = AgentStatus::Suspended {
                                    until: prev_until.max(new_until),
                                };
                            }
                            None
                        }
                    }
                }
            });

        if let Some(pk) = revoked_pk {
            state.revoked_pubkeys.insert(pk.clone());
            effects.push(Effect::RevokeAgent {
                agent_id: parsed.target_agent.clone(),
                pubkey: pk,
                seq: ctx.resolving_seq,
            });
        }

        if applied {
            if mod_state.records.len() >= MAX_SANCTION_RECORDS {
                let excess = mod_state.records.len() + 1 - MAX_SANCTION_RECORDS;
                mod_state.records.drain(0..excess);
            }
            mod_state.records.push(SanctionRecord {
                proposal_id: proposal.id.clone(),
                target_agent: parsed.target_agent,
                mode: parsed.mode,
                duration_secs: parsed.duration_secs,
                strikes_after,
                auto_expelled,
                applied_at: ctx.timestamp,
                applied_seq: ctx.resolving_seq,
            });
            state.set_module_state(
                ACTION_SANCTION,
                CanonicalBytes(to_canonical_cbor(&mod_state)?),
            );
            // Emit an ActionCommand outbox entry for external enforcement hooks only when applied.
            ctx.emit_proposal_action(state, proposal, "builtin.sanction", 0, effects)?;
        }
        Ok(())
    }

    fn project_state(&self, state: &State) -> Result<Option<CanonicalValue>, GovernorError> {
        let Some(bytes) = state.module_state_entry(ACTION_SANCTION) else {
            return Ok(None);
        };
        let mod_state: SanctionModuleState = from_canonical_cbor(bytes.as_slice())?;
        let mut records_arr = Vec::with_capacity(mod_state.records.len());
        for rec in &mod_state.records {
            let mut m = BTreeMap::new();
            m.insert(
                "proposal_id".into(),
                CanonicalValue::String(rec.proposal_id.to_string()),
            );
            m.insert(
                "target_agent".into(),
                CanonicalValue::String(rec.target_agent.to_string()),
            );
            m.insert(
                "mode".into(),
                CanonicalValue::String(rec.mode.as_str().to_owned()),
            );
            if let Some(d) = rec.duration_secs {
                m.insert("duration_secs".into(), CanonicalValue::Int(i128::from(d)));
            }
            m.insert(
                "strikes_after".into(),
                CanonicalValue::Int(i128::from(rec.strikes_after)),
            );
            m.insert(
                "auto_expelled".into(),
                CanonicalValue::Bool(rec.auto_expelled),
            );
            m.insert(
                "applied_at".into(),
                CanonicalValue::Int(i128::from(rec.applied_at)),
            );
            m.insert(
                "applied_seq".into(),
                CanonicalValue::Int(i128::from(rec.applied_seq)),
            );
            records_arr.push(CanonicalValue::Map(m));
        }
        let mut root = BTreeMap::new();
        root.insert(
            "max_strikes".into(),
            match mod_state.config.max_strikes {
                Some(v) => CanonicalValue::Int(i128::from(v)),
                None => CanonicalValue::Null,
            },
        );
        root.insert("records".into(), CanonicalValue::Array(records_arr));
        Ok(Some(CanonicalValue::Map(root)))
    }
}
