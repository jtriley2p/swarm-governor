//! Immutable Genesis `Constitution`, 3-tier default resolution, `OperationalParams`, and schema validation.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::GovernorError;
use crate::graph::OrgGraph;
use crate::math::{Ratio, Weight};
use crate::types::{
    ActionType, AgentId, BallotVisibility, EvidenceRef, GroupId, KeyId, ParamFieldSpec, ParamType,
    ParamsSchema, PqcPublicKey, SanctionMode, TypedParams, TypedValue,
};
use crate::voting::Policy;

/// Supported constitution schema version.
pub const CONSTITUTION_VERSION: u32 = 1;

// --- Tier 1: Core Enshrined Defaults ---
pub const CORE_DEFAULT_TTL_SECS: u64 = 300;
pub const CORE_DEFAULT_QUORUM: Ratio = Ratio::HALF;
pub const CORE_DEFAULT_VISIBILITY: BallotVisibility = BallotVisibility::TallyOnly;
pub const CORE_DEFAULT_EARLY_FINALIZE: bool = true;
pub const CORE_DEFAULT_COOLDOWN_SECS: u64 = 300;
pub const CORE_DEFAULT_MAX_REVISIONS: u32 = 3;
pub const CORE_DEFAULT_REVISION_WINDOW_SECS: u64 = 900;
pub const CORE_DEFAULT_T_REPLACE_SECS: u64 = 60;
pub const CORE_DEFAULT_MAX_ACTIVE_PROPOSALS: u32 = 5;
pub const CORE_DEFAULT_MAX_WEIGHT: Weight = Weight::DEFAULT_MAX;
pub const CORE_DEFAULT_MAX_STRIKES: Option<u32> = Some(3);
pub const CORE_DEFAULT_SUSPEND_BOUNDS: (u64, u64) = (60, 86_400);
pub const CORE_DEFAULT_ESCALATION_MAX_COUNT: u32 = 3;
pub const CORE_DEFAULT_ESCALATION_WINDOW_SECS: u64 = 600;

/// Rolling-window anti-DoS rate limit for `builtin.escalate` (per `AgentId`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationRateLimit {
    pub max_count: u32,
    pub window_secs: u64,
}

impl Default for EscalationRateLimit {
    fn default() -> Self {
        Self {
            max_count: CORE_DEFAULT_ESCALATION_MAX_COUNT,
            window_secs: CORE_DEFAULT_ESCALATION_WINDOW_SECS,
        }
    }
}

/// Pure structural payload size caps enforced by `governor-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadCaps {
    pub max_reason_bytes: usize,
    pub max_summary_bytes: usize,
    pub max_evidence_refs: usize,
    pub max_evidence_bytes: usize,
    pub max_list_items: usize,
    pub max_list_item_bytes: usize,
}

impl Default for PayloadCaps {
    fn default() -> Self {
        Self {
            max_reason_bytes: 1024,
            max_summary_bytes: 2048,
            max_evidence_refs: 16,
            max_evidence_bytes: 65_536,
            max_list_items: 64,
            max_list_item_bytes: 256,
        }
    }
}

/// Shared Tier-2 (constitution-wide) and Tier-3 (per-action) optional policy overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOverrides {
    pub ttl: Option<u64>,
    pub ballot_visibility_after_close: Option<BallotVisibility>,
    pub early_finalize: Option<bool>,
    pub cooldown: Option<u64>,
    pub max_revisions: Option<u32>,
    pub revision_window: Option<u64>,
    pub t_replace: Option<u64>,
    pub max_active_proposals_per_agent: Option<u32>,
}

/// Optional Tier-2 constitution-wide overrides over core defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstitutionDefaults {
    #[serde(flatten)]
    pub overrides: ActionOverrides,
    pub quorum: Option<Ratio>,
    /// Global-only cap on `AuthorityOver` weights (`0 < weight <= max_weight`).
    pub max_weight: Option<Weight>,
    /// Global-only auto-expulsion strike limit (`Some(None)` explicitly disables auto-expulsion).
    pub max_strikes: Option<Option<u32>>,
    /// Global-only `(min_secs, max_secs)` bounds on `suspend` sanction duration.
    pub suspend_duration_bounds: Option<(u64, u64)>,
    /// Global-only per-agent rolling rate limit for `builtin.escalate`.
    pub escalation_rate_limit: Option<EscalationRateLimit>,
    /// Optional override for pure structural payload caps.
    pub payload_caps: Option<PayloadCaps>,
}

/// Immutable constitutional invariants (unreachable by `OperationalParams`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstitutionInvariants {
    /// Must always be `false` in v1 (agents cannot amend the constitution at runtime).
    pub mutable_constitution: bool,
    /// When `true`, `Active` agents can always submit `Escalate` (subject to rate limit).
    pub always_allow_human_escalation: bool,
    /// Immutable rules structurally unreachable by `builtin.update_param`.
    pub protected_rules: Vec<String>,
}

/// Fixed, typed operational parameters mutable only via bounded `builtin.update_param`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalParams {
    pub default_proposal_ttl_secs: u64,
    pub banned_keywords: Vec<String>,
    pub operational_rules: Vec<String>,
}

impl Default for OperationalParams {
    fn default() -> Self {
        Self {
            default_proposal_ttl_secs: CORE_DEFAULT_TTL_SECS,
            banned_keywords: Vec::new(),
            operational_rules: Vec::new(),
        }
    }
}

/// Strongly-typed field selector for `builtin.update_param` allowlists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationalParamField {
    DefaultProposalTtlSecs,
    BannedKeywords,
    OperationalRules,
}

impl OperationalParamField {
    pub fn from_str_variant(s: &str) -> Result<Self, GovernorError> {
        match s {
            "default_proposal_ttl_secs" => Ok(Self::DefaultProposalTtlSecs),
            "banned_keywords" => Ok(Self::BannedKeywords),
            "operational_rules" => Ok(Self::OperationalRules),
            other => Err(GovernorError::InvalidParams(format!(
                "unknown operational param field `{other}`"
            ))),
        }
    }
}

/// Constitution-driven voter exclusion selector.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoterExclusion {
    /// Exclude the proposal's author.
    Proposer,
    /// Exclude agent(s) referenced by a `ParamType::AgentId` or `ParamType::AgentIdList` param field.
    ParamField(String),
}

/// Action kind inside the closed constitutional Action Registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    BuiltinEscalate,
    BuiltinSanction,
    BuiltinUpdateParam {
        allowed_params: BTreeSet<OperationalParamField>,
        default_proposal_ttl_bounds: Option<(u64, u64)>,
    },
    BuiltinRegisterAgent {
        /// Explicit allowlist of non-`JuryPool` groups an agent-governed registration may assign.
        allowed_groups: BTreeSet<GroupId>,
    },
    ExternalHandler {
        handler_id: String,
    },
}

/// Constitutional specification for a registered action type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionSpec {
    pub kind: ActionKind,
    /// Static constitutional scope matched by `AuthorityOver.scope` (never proposer-supplied).
    pub scope: Option<String>,
    /// Group permitted to propose this action (may be `all_active`).
    pub proposers: GroupId,
    pub policy: Policy,
    pub exclude_voters: Vec<VoterExclusion>,
    pub dedup_fields: Vec<String>,
    pub params_schema: ParamsSchema,
    /// Tier-3 per-action optional overrides.
    #[serde(flatten)]
    pub overrides: ActionOverrides,
}

/// Immutable Deployment Constitution recorded inside Genesis Event #0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Constitution {
    pub constitution_version: u32,
    /// `1-of-N` SLH-DSA trust roots for human operators.
    pub human_root_pubkeys: BTreeMap<KeyId, PqcPublicKey>,
    /// ML-DSA-65 verifying key for `Server` operational events, `DispatchProof`, and agent checkpoints.
    pub server_pubkey: PqcPublicKey,
    /// SLH-DSA verifying key for long-lived ledger `EventKind::Checkpoint` events.
    pub server_checkpoint_pubkey: PqcPublicKey,
    pub swarm_graph_genesis: OrgGraph,
    pub defaults: ConstitutionDefaults,
    pub invariants: ConstitutionInvariants,
    pub operational_params_genesis: OperationalParams,
    pub actions: BTreeMap<ActionType, ActionSpec>,
}

impl Constitution {
    // --- Effective Global Setting Accessors ---

    pub fn max_weight(&self) -> Weight {
        self.defaults.max_weight.unwrap_or(CORE_DEFAULT_MAX_WEIGHT)
    }

    pub fn max_strikes(&self) -> Option<u32> {
        self.defaults
            .max_strikes
            .unwrap_or(CORE_DEFAULT_MAX_STRIKES)
    }

    pub fn suspend_duration_bounds(&self) -> (u64, u64) {
        self.defaults
            .suspend_duration_bounds
            .unwrap_or(CORE_DEFAULT_SUSPEND_BOUNDS)
    }

    pub fn escalation_rate_limit(&self) -> EscalationRateLimit {
        self.defaults.escalation_rate_limit.unwrap_or_default()
    }

    pub fn payload_caps(&self) -> PayloadCaps {
        self.defaults.payload_caps.unwrap_or_default()
    }

    pub fn default_quorum(&self) -> Ratio {
        self.defaults.quorum.unwrap_or(CORE_DEFAULT_QUORUM)
    }

    // --- 3-Tier Per-Action Setting Accessors ---

    pub fn resolved_ttl(&self, action: &ActionSpec, op_params: &OperationalParams) -> u64 {
        action
            .overrides
            .ttl
            .or(self.defaults.overrides.ttl)
            .unwrap_or(op_params.default_proposal_ttl_secs)
    }

    pub fn resolved_visibility(&self, action: &ActionSpec) -> BallotVisibility {
        self.resolve_override(
            action,
            |o| o.ballot_visibility_after_close,
            CORE_DEFAULT_VISIBILITY,
        )
    }

    pub fn resolved_early_finalize(&self, action: &ActionSpec) -> bool {
        self.resolve_override(action, |o| o.early_finalize, CORE_DEFAULT_EARLY_FINALIZE)
    }

    pub fn resolved_cooldown(&self, action: &ActionSpec) -> u64 {
        self.resolve_override(action, |o| o.cooldown, CORE_DEFAULT_COOLDOWN_SECS)
    }

    pub fn resolved_max_revisions(&self, action: &ActionSpec) -> u32 {
        self.resolve_override(action, |o| o.max_revisions, CORE_DEFAULT_MAX_REVISIONS)
    }

    pub fn resolved_revision_window(&self, action: &ActionSpec) -> u64 {
        self.resolve_override(
            action,
            |o| o.revision_window,
            CORE_DEFAULT_REVISION_WINDOW_SECS,
        )
    }

    pub fn resolved_t_replace(&self, action: &ActionSpec) -> u64 {
        self.resolve_override(action, |o| o.t_replace, CORE_DEFAULT_T_REPLACE_SECS)
    }

    pub fn resolved_max_active_proposals(&self, action: &ActionSpec) -> u32 {
        self.resolve_override(
            action,
            |o| o.max_active_proposals_per_agent,
            CORE_DEFAULT_MAX_ACTIVE_PROPOSALS,
        )
    }

    #[inline]
    fn resolve_override<T>(
        &self,
        action: &ActionSpec,
        pick: impl Fn(&ActionOverrides) -> Option<T>,
        default: T,
    ) -> T {
        pick(&action.overrides)
            .or_else(|| pick(&self.defaults.overrides))
            .unwrap_or(default)
    }

    /// Validate all Genesis #0 constitutional invariants.
    pub fn validate(&self) -> Result<(), GovernorError> {
        if self.constitution_version != CONSTITUTION_VERSION {
            return Err(GovernorError::InvalidConstitution(format!(
                "unsupported constitution_version {} (expected {CONSTITUTION_VERSION})",
                self.constitution_version
            )));
        }

        if self.invariants.mutable_constitution {
            return Err(GovernorError::InvalidConstitution(
                "invariants.mutable_constitution must be false".into(),
            ));
        }

        // Validate trust root keys and algorithm bindings.
        if self.human_root_pubkeys.is_empty() {
            return Err(GovernorError::InvalidConstitution(
                "human_root_pubkeys must contain at least one SLH-DSA key".into(),
            ));
        }
        let mut seen_root_pks = BTreeSet::new();
        for (kid, pk) in &self.human_root_pubkeys {
            if !matches!(pk, PqcPublicKey::SlhDsa(_)) {
                return Err(GovernorError::InvalidConstitution(format!(
                    "human root key `{kid}` must be SLH-DSA"
                )));
            }
            if !seen_root_pks.insert(pk) {
                return Err(GovernorError::InvalidConstitution(format!(
                    "duplicate human root pubkey for `{kid}`"
                )));
            }
        }
        if !matches!(self.server_pubkey, PqcPublicKey::MlDsa65(_)) {
            return Err(GovernorError::InvalidConstitution(
                "server_pubkey must be ML-DSA-65".into(),
            ));
        }
        if !matches!(self.server_checkpoint_pubkey, PqcPublicKey::SlhDsa(_)) {
            return Err(GovernorError::InvalidConstitution(
                "server_checkpoint_pubkey must be SLH-DSA".into(),
            ));
        }

        // Validate global defaults.
        let max_weight = self.max_weight();
        if max_weight == Weight::ZERO {
            return Err(GovernorError::InvalidConstitution(
                "defaults.max_weight must be > 0".into(),
            ));
        }
        if let Some(q) = self.defaults.quorum {
            q.validate()?;
        }
        let (min_s, max_s) = self.suspend_duration_bounds();
        if min_s == 0 || min_s > max_s {
            return Err(GovernorError::InvalidConstitution(
                "suspend_duration_bounds must satisfy 0 < min <= max".into(),
            ));
        }
        let rate = self.escalation_rate_limit();
        if rate.max_count == 0 || rate.window_secs == 0 {
            return Err(GovernorError::InvalidConstitution(
                "escalation_rate_limit max_count and window_secs must be > 0".into(),
            ));
        }
        if let Some(Some(ms)) = self.defaults.max_strikes
            && ms == 0
        {
            return Err(GovernorError::InvalidConstitution(
                "defaults.max_strikes must be >= 1 or null".into(),
            ));
        }

        // Validate OperationalParams genesis bounds.
        let caps = self.payload_caps();
        if self.operational_params_genesis.default_proposal_ttl_secs == 0 {
            return Err(GovernorError::InvalidConstitution(
                "operational_params_genesis.default_proposal_ttl_secs must be > 0".into(),
            ));
        }
        validate_string_list(
            &self.operational_params_genesis.banned_keywords,
            caps.max_list_items,
            caps.max_list_item_bytes,
            "banned_keywords",
        )?;
        validate_string_list(
            &self.operational_params_genesis.operational_rules,
            caps.max_list_items,
            caps.max_list_item_bytes,
            "operational_rules",
        )?;

        // Validate Genesis OrgGraph invariants.
        self.swarm_graph_genesis.validate(max_weight)?;

        // Ensure server_pubkey does not collide with any agent pubkey.
        if self
            .swarm_graph_genesis
            .contains_pubkey(&self.server_pubkey)
        {
            return Err(GovernorError::DuplicateOrRevokedPublicKey);
        }

        // Validate every registered action.
        for (action_type, spec) in &self.actions {
            self.validate_action_spec(action_type, spec)?;
        }

        Ok(())
    }

    fn validate_action_spec(
        &self,
        action_type: &ActionType,
        spec: &ActionSpec,
    ) -> Result<(), GovernorError> {
        // Proposer group must exist or be `all_active`.
        if !OrgGraph::is_all_active(&spec.proposers)
            && !self
                .swarm_graph_genesis
                .groups
                .contains_key(&spec.proposers)
        {
            return Err(GovernorError::UnknownGroup(spec.proposers.clone()));
        }

        // Policy tree validation (depth <= 2, valid ratios, valid groups/JuryPools).
        spec.policy.validate(&self.swarm_graph_genesis)?;

        // Validate `exclude_voters` selectors against `params_schema`.
        for excl in &spec.exclude_voters {
            if let VoterExclusion::ParamField(field) = excl {
                let field_spec = spec.params_schema.get(field).ok_or_else(|| {
                    GovernorError::InvalidConstitution(format!(
                        "action `{action_type}` exclude_voters references unknown param `{field}`"
                    ))
                })?;
                if !matches!(
                    field_spec.ty,
                    ParamType::AgentId | ParamType::AgentIdList { .. }
                ) {
                    return Err(GovernorError::InvalidConstitution(format!(
                        "action `{action_type}` exclude_voters field `{field}` must have type AgentId or AgentIdList"
                    )));
                }
            }
        }

        // Validate `dedup_fields` against `params_schema`.
        for field in &spec.dedup_fields {
            if !spec.params_schema.contains_key(field) {
                return Err(GovernorError::InvalidConstitution(format!(
                    "action `{action_type}` dedup_fields references unknown param `{field}`"
                )));
            }
        }

        // Validate kind-specific constitutional requirements.
        match &spec.kind {
            ActionKind::BuiltinSanction => {
                // Must declare target_agent: AgentId (required) and mode: Enum (required).
                match spec.params_schema.get("target_agent") {
                    Some(ParamFieldSpec {
                        ty: ParamType::AgentId,
                        required: true,
                    }) => {}
                    _ => {
                        return Err(GovernorError::InvalidConstitution(format!(
                            "builtin.sanction action `{action_type}` must declare required `target_agent: AgentId`"
                        )));
                    }
                }
                match spec.params_schema.get("mode") {
                    Some(ParamFieldSpec {
                        ty: ParamType::Enum { .. },
                        required: true,
                    }) => {}
                    _ => {
                        return Err(GovernorError::InvalidConstitution(format!(
                            "builtin.sanction action `{action_type}` must declare required `mode: Enum`"
                        )));
                    }
                }
            }
            ActionKind::BuiltinRegisterAgent { allowed_groups } => {
                for g in allowed_groups {
                    self.swarm_graph_genesis.ensure_concrete_group(g)?;
                    if self.swarm_graph_genesis.is_or_under_jury_pool(g) {
                        return Err(GovernorError::ImmutableGraphGuardrail(format!(
                            "builtin.register_agent `{action_type}` allowed_groups cannot contain JuryPool group `{g}`"
                        )));
                    }
                }
            }
            ActionKind::BuiltinUpdateParam {
                allowed_params,
                default_proposal_ttl_bounds,
            } => {
                if allowed_params.is_empty() {
                    return Err(GovernorError::InvalidConstitution(format!(
                        "builtin.update_param action `{action_type}` must specify non-empty allowed_params"
                    )));
                }
                if let Some((min, max)) = default_proposal_ttl_bounds
                    && (*min == 0 || min > max)
                {
                    return Err(GovernorError::InvalidConstitution(format!(
                        "builtin.update_param action `{action_type}` invalid ttl bounds"
                    )));
                }
            }
            ActionKind::ExternalHandler { handler_id } => {
                if handler_id.trim().is_empty() {
                    return Err(GovernorError::InvalidConstitution(format!(
                        "external handler action `{action_type}` must have non-empty handler_id"
                    )));
                }
            }
            ActionKind::BuiltinEscalate => {}
        }

        if let Some(0) = spec.overrides.ttl {
            return Err(GovernorError::InvalidConstitution(format!(
                "action `{action_type}` ttl must be > 0"
            )));
        }

        Ok(())
    }
}

fn param_enum<'a>(params: &'a TypedParams, key: &str, msg: &str) -> Result<&'a str, GovernorError> {
    match params.get(key) {
        Some(TypedValue::Enum(s)) => Ok(s.as_str()),
        _ => Err(GovernorError::InvalidParams(msg.into())),
    }
}

/// Parsed typed parameters for `ActionKind::BuiltinSanction`.
pub(crate) struct SanctionParams {
    pub target_agent: AgentId,
    pub mode: SanctionMode,
    pub duration_secs: Option<u64>,
}

impl SanctionParams {
    pub(crate) fn parse(params: &TypedParams) -> Result<Self, GovernorError> {
        let target_agent = match params.get("target_agent") {
            Some(TypedValue::AgentId(a)) => a.clone(),
            _ => {
                return Err(GovernorError::InvalidParams(
                    "sanction requires AgentId `target_agent`".into(),
                ));
            }
        };
        let mode = SanctionMode::from_str_variant(param_enum(
            params,
            "mode",
            "sanction requires enum `mode`",
        )?)?;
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

/// Parsed list operation for `ActionKind::BuiltinUpdateParam`.
pub(crate) enum ListParamOp {
    Add(String),
    Remove(String),
    Clear,
}

/// Parsed typed parameters for `ActionKind::BuiltinUpdateParam`.
pub(crate) enum UpdateParamRequest {
    DefaultProposalTtlSecs(u64),
    List {
        field: OperationalParamField,
        op: ListParamOp,
    },
}

impl UpdateParamRequest {
    pub(crate) fn field(&self) -> OperationalParamField {
        match self {
            Self::DefaultProposalTtlSecs(_) => OperationalParamField::DefaultProposalTtlSecs,
            Self::List { field, .. } => *field,
        }
    }

    pub(crate) fn parse(params: &TypedParams, caps: &PayloadCaps) -> Result<Self, GovernorError> {
        let field = OperationalParamField::from_str_variant(param_enum(
            params,
            "param",
            "builtin.update_param requires enum `param`",
        )?)?;
        match field {
            OperationalParamField::DefaultProposalTtlSecs => match params.get("u64_value") {
                Some(TypedValue::U64(v)) => Ok(Self::DefaultProposalTtlSecs(*v)),
                _ => Err(GovernorError::InvalidParams(
                    "updating `default_proposal_ttl_secs` requires `u64_value`".into(),
                )),
            },
            OperationalParamField::BannedKeywords | OperationalParamField::OperationalRules => {
                let op_str = param_enum(
                    params,
                    "op",
                    "updating list param requires enum `op` (add|remove|clear)",
                )?;
                let op = match op_str {
                    "add" | "remove" => match params.get("item") {
                        Some(TypedValue::String(s))
                            if !s.trim().is_empty() && s.len() <= caps.max_list_item_bytes =>
                        {
                            if op_str == "add" {
                                ListParamOp::Add(s.clone())
                            } else {
                                ListParamOp::Remove(s.clone())
                            }
                        }
                        Some(TypedValue::String(_)) => {
                            return Err(GovernorError::InvalidParams(
                                "list `item` must be non-empty and within max_list_item_bytes"
                                    .into(),
                            ));
                        }
                        _ => {
                            return Err(GovernorError::InvalidParams(
                                "list `add`/`remove` requires string `item`".into(),
                            ));
                        }
                    },
                    "clear" => ListParamOp::Clear,
                    other => {
                        return Err(GovernorError::InvalidParams(format!(
                            "invalid list op `{other}`"
                        )));
                    }
                };
                Ok(Self::List { field, op })
            }
        }
    }
}

/// Parsed typed parameters for `ActionKind::BuiltinRegisterAgent`.
pub(crate) struct RegisterAgentParams {
    pub agent_id: AgentId,
    pub pubkey: PqcPublicKey,
    pub groups: BTreeSet<GroupId>,
}

impl RegisterAgentParams {
    pub(crate) fn parse(params: &TypedParams) -> Result<Self, GovernorError> {
        let agent_id = match params.get("agent_id") {
            Some(TypedValue::AgentId(aid)) if !aid.as_str().trim().is_empty() => aid.clone(),
            _ => {
                return Err(GovernorError::InvalidParams(
                    "builtin.register_agent requires non-empty `agent_id`".into(),
                ));
            }
        };
        let pubkey_bytes = match params.get("pubkey") {
            Some(TypedValue::Bytes(b)) if !b.is_empty() => b.clone(),
            _ => {
                return Err(GovernorError::InvalidParams(
                    "builtin.register_agent requires non-empty `pubkey` bytes".into(),
                ));
            }
        };
        let groups = match params.get("groups") {
            Some(TypedValue::StringList(gs)) => gs.iter().cloned().map(GroupId::new).collect(),
            _ => BTreeSet::new(),
        };
        Ok(Self {
            agent_id,
            pubkey: PqcPublicKey::MlDsa65(pubkey_bytes),
            groups,
        })
    }
}

/// Purely validate a `TypedParams` map against an `ActionSpec`'s `params_schema`,
/// payload size caps, and builtin-specific parameter rules.
pub fn validate_action_params(
    constitution: &Constitution,
    spec: &ActionSpec,
    params: &TypedParams,
) -> Result<(), GovernorError> {
    let caps = constitution.payload_caps();

    // Reject undeclared fields.
    for key in params.keys() {
        if !spec.params_schema.contains_key(key) {
            return Err(GovernorError::InvalidParams(format!(
                "unexpected parameter `{key}`"
            )));
        }
    }

    // Validate every declared field.
    for (name, field_spec) in &spec.params_schema {
        match params.get(name) {
            None if field_spec.required => {
                return Err(GovernorError::InvalidParams(format!(
                    "missing required parameter `{name}`"
                )));
            }
            None => {}
            Some(val) => validate_typed_value(name, val, &field_spec.ty, &caps)?,
        }
    }

    // Kind-specific structural validation via shared typed parsers.
    match &spec.kind {
        ActionKind::BuiltinSanction => {
            let parsed = SanctionParams::parse(params)?;
            match parsed.mode {
                SanctionMode::Admonish | SanctionMode::Expel => {
                    if parsed.duration_secs.is_some() {
                        return Err(GovernorError::InvalidParams(format!(
                            "`duration_secs` must be omitted for sanction mode `{:?}`",
                            parsed.mode
                        )));
                    }
                }
                SanctionMode::Suspend => {
                    let d = parsed.duration_secs.ok_or_else(|| {
                        GovernorError::InvalidParams(
                            "`duration_secs` is required for sanction mode `suspend`".into(),
                        )
                    })?;
                    let (min_d, max_d) = constitution.suspend_duration_bounds();
                    if d < min_d || d > max_d {
                        return Err(GovernorError::InvalidParams(format!(
                            "suspend `duration_secs` {d} outside constitutional bounds [{min_d}, {max_d}]"
                        )));
                    }
                }
            }
        }
        ActionKind::BuiltinUpdateParam {
            allowed_params,
            default_proposal_ttl_bounds,
        } => {
            let req = UpdateParamRequest::parse(params, &caps)?;
            if !allowed_params.contains(&req.field()) {
                return Err(GovernorError::InvalidParams(format!(
                    "operational param `{:?}` is not in action allowed_params",
                    req.field()
                )));
            }
            if let UpdateParamRequest::DefaultProposalTtlSecs(val) = req {
                if val == 0 {
                    return Err(GovernorError::InvalidParams(
                        "default_proposal_ttl_secs must be > 0".into(),
                    ));
                }
                if let Some((min, max)) = default_proposal_ttl_bounds
                    && (val < *min || val > *max)
                {
                    return Err(GovernorError::InvalidParams(format!(
                        "default_proposal_ttl_secs {val} outside bounds [{min}, {max}]"
                    )));
                }
            }
        }
        ActionKind::BuiltinRegisterAgent { allowed_groups } => {
            let parsed = RegisterAgentParams::parse(params)?;
            for gid in &parsed.groups {
                if !allowed_groups.contains(gid) {
                    return Err(GovernorError::ImmutableGraphGuardrail(format!(
                        "group `{gid}` is not in action allowed_groups"
                    )));
                }
            }
        }
        ActionKind::BuiltinEscalate | ActionKind::ExternalHandler { .. } => {}
    }

    Ok(())
}

fn validate_typed_value(
    name: &str,
    val: &TypedValue,
    ty: &ParamType,
    caps: &PayloadCaps,
) -> Result<(), GovernorError> {
    match (val, ty) {
        (TypedValue::String(s), ParamType::String { max_bytes }) => {
            let cap = max_bytes.unwrap_or(caps.max_summary_bytes);
            if s.len() > cap {
                return Err(GovernorError::InvalidParams(format!(
                    "string param `{name}` exceeds max_bytes ({} > {cap})",
                    s.len()
                )));
            }
            Ok(())
        }
        (
            TypedValue::StringList(items),
            ParamType::StringList {
                max_items,
                max_item_bytes,
            },
        ) => validate_string_list(
            items,
            max_items.unwrap_or(caps.max_list_items),
            max_item_bytes.unwrap_or(caps.max_list_item_bytes),
            name,
        ),
        (TypedValue::Bytes(bytes), ParamType::Bytes { max_bytes }) => {
            let cap = max_bytes.unwrap_or(4096);
            if bytes.len() > cap {
                return Err(GovernorError::InvalidParams(format!(
                    "bytes param `{name}` exceeds max_bytes ({} > {cap})",
                    bytes.len()
                )));
            }
            Ok(())
        }
        (TypedValue::U64(v), ParamType::U64 { min, max }) => {
            if let Some(lo) = min
                && v < lo
            {
                return Err(GovernorError::InvalidParams(format!(
                    "u64 param `{name}` below min ({v} < {lo})"
                )));
            }
            if let Some(hi) = max
                && v > hi
            {
                return Err(GovernorError::InvalidParams(format!(
                    "u64 param `{name}` above max ({v} > {hi})"
                )));
            }
            Ok(())
        }
        (TypedValue::Bool(_), ParamType::Bool) => Ok(()),
        (TypedValue::AgentId(aid), ParamType::AgentId) => {
            if aid.as_str().trim().is_empty() {
                return Err(GovernorError::InvalidParams(format!(
                    "AgentId param `{name}` must be non-empty"
                )));
            }
            Ok(())
        }
        (TypedValue::AgentIdList(ids), ParamType::AgentIdList { max_items }) => {
            let cap = max_items.unwrap_or(caps.max_list_items);
            if ids.len() > cap {
                return Err(GovernorError::InvalidParams(format!(
                    "AgentIdList param `{name}` exceeds max_items ({} > {cap})",
                    ids.len()
                )));
            }
            for aid in ids {
                if aid.as_str().trim().is_empty() {
                    return Err(GovernorError::InvalidParams(format!(
                        "AgentIdList param `{name}` contains empty AgentId"
                    )));
                }
            }
            Ok(())
        }
        (TypedValue::EvidenceRefList(refs), ParamType::EvidenceRefList) => {
            validate_evidence_refs(refs, caps)
        }
        (TypedValue::Enum(v), ParamType::Enum { variants }) => {
            if !variants.iter().any(|allowed| allowed == v) {
                return Err(GovernorError::InvalidParams(format!(
                    "enum param `{name}` value `{v}` not in {variants:?}"
                )));
            }
            Ok(())
        }
        _ => Err(GovernorError::InvalidParams(format!(
            "parameter `{name}` has wrong type"
        ))),
    }
}

/// Pure structural validation of an `EvidenceRef` list (zero I/O).
pub fn validate_evidence_refs(
    refs: &[EvidenceRef],
    caps: &PayloadCaps,
) -> Result<(), GovernorError> {
    if refs.len() > caps.max_evidence_refs {
        return Err(GovernorError::InvalidParams(format!(
            "evidence_refs length {} exceeds max_evidence_refs {}",
            refs.len(),
            caps.max_evidence_refs
        )));
    }
    for r in refs {
        if r.uri.trim().is_empty() || r.uri.len() > 1024 || r.uri.chars().any(char::is_control) {
            return Err(GovernorError::InvalidParams(
                "EvidenceRef.uri must be non-empty, <= 1024 bytes, without control characters"
                    .into(),
            ));
        }
        if let Some(mt) = &r.media_type
            && (mt.trim().is_empty()
                || mt.len() > 128
                || !mt.contains('/')
                || mt.chars().any(|c| !c.is_ascii_graphic()))
        {
            return Err(GovernorError::InvalidParams(
                "EvidenceRef.media_type must be a valid MIME type".into(),
            ));
        }
        if let Some(lbl) = &r.label
            && (lbl.len() > 256 || lbl.chars().any(char::is_control))
        {
            return Err(GovernorError::InvalidParams(
                "EvidenceRef.label must be <= 256 bytes without control characters".into(),
            ));
        }
    }
    Ok(())
}

fn validate_string_list(
    items: &[String],
    max_items: usize,
    max_item_bytes: usize,
    name: &str,
) -> Result<(), GovernorError> {
    if items.len() > max_items {
        return Err(GovernorError::InvalidParams(format!(
            "list `{name}` length {} exceeds max {max_items}",
            items.len()
        )));
    }
    for item in items {
        if item.len() > max_item_bytes {
            return Err(GovernorError::InvalidParams(format!(
                "item in `{name}` exceeds max_item_bytes ({} > {max_item_bytes})",
                item.len()
            )));
        }
    }
    Ok(())
}

/// Extract excluded voters for a proposal according to `action.exclude_voters`
/// plus the unconditional core invariant excluding `params.target_agent` on `builtin.sanction`.
pub fn resolve_excluded_voters(
    spec: &ActionSpec,
    proposer: &AgentId,
    params: &TypedParams,
) -> BTreeSet<AgentId> {
    let mut excluded = BTreeSet::new();
    for rule in &spec.exclude_voters {
        match rule {
            VoterExclusion::Proposer => {
                excluded.insert(proposer.clone());
            }
            VoterExclusion::ParamField(field) => match params.get(field) {
                Some(TypedValue::AgentId(aid)) => {
                    excluded.insert(aid.clone());
                }
                Some(TypedValue::AgentIdList(ids)) => {
                    for aid in ids {
                        excluded.insert(aid.clone());
                    }
                }
                _ => {}
            },
        }
    }
    // Unconditional core invariant: target_agent is ALWAYS excluded on builtin.sanction.
    if matches!(spec.kind, ActionKind::BuiltinSanction)
        && let Some(TypedValue::AgentId(target)) = params.get("target_agent")
    {
        excluded.insert(target.clone());
    }
    excluded
}
