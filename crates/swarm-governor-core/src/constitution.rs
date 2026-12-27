//! Immutable Genesis `#0` [`Constitution`] (v2), 3-tier kernel defaults, and parameter validation.
//!
//! Kernel settings resolve in 3 tiers (highest precedence first): per-action [`ActionOverrides`],
//! constitution-wide [`ConstitutionDefaults`], and core constants (`CORE_DEFAULT_*`).
//! Parameter validation ([`validate_action_params`], [`validate_evidence_refs`]) is pure and zero-I/O.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::PluginSpec;
use crate::error::GovernorError;
use crate::graph::OrgGraph;
use crate::math::{Ratio, Weight};
use crate::plugin::PluginManifest;
use crate::types::{
    ActionType, AgentId, BallotVisibility, CanonicalBytes, EvidenceRef, GroupId, KeyId, ParamType,
    ParamsSchema, PublicKey, TypedParams, TypedValue,
};
use crate::voting::Policy;

/// Supported constitution schema version.
pub const CONSTITUTION_VERSION: u32 = 2;

// --- Tier 1: Core Enshrined Kernel Defaults ---
/// Tier-1 default proposal stage TTL in seconds (`300s`).
pub const CORE_DEFAULT_TTL_SECS: u64 = 300;
/// Tier-1 default voting quorum (`1/2`).
pub const CORE_DEFAULT_QUORUM: Ratio = Ratio::HALF;
/// Tier-1 default post-close ballot visibility (`TallyOnly`).
pub const CORE_DEFAULT_VISIBILITY: BallotVisibility = BallotVisibility::TallyOnly;
/// Tier-1 default early finalization setting (`true`).
pub const CORE_DEFAULT_EARLY_FINALIZE: bool = true;
/// Tier-1 default sortition silent-juror replacement timeout in seconds (`60s`).
pub const CORE_DEFAULT_T_REPLACE_SECS: u64 = 60;
/// Tier-1 default cap on `AuthorityOver` edge weights (`10.0`).
pub const CORE_DEFAULT_MAX_WEIGHT: Weight = Weight::DEFAULT_MAX;
/// Tier-1 default max human escalations per agent per rolling window (`3`).
pub const CORE_DEFAULT_ESCALATION_MAX_COUNT: u32 = 3;
/// Tier-1 default rolling escalation rate-limit window in seconds (`600s`).
pub const CORE_DEFAULT_ESCALATION_WINDOW_SECS: u64 = 600;

/// Rolling-window anti-DoS rate limit for human escalations (per `AgentId`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationRateLimit {
    /// Maximum escalations allowed per agent within `window_secs` (must be `> 0`).
    pub max_count: u32,
    /// Rolling lookback window duration in seconds (`0 < window_secs <= i64::MAX`).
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

/// Pure structural payload size caps enforced by `swarm-governor-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PayloadCaps {
    /// Maximum UTF-8 byte length of a ballot rationale (`VotePayload.reason`).
    pub max_reason_bytes: usize,
    /// Maximum UTF-8 byte length of escalation summaries and unbounded `ParamType::String` fields.
    pub max_summary_bytes: usize,
    /// Maximum number of `EvidenceRef` entries per proposal parameter or escalation.
    pub max_evidence_refs: usize,
    /// Maximum byte size fetched for a single evidence artifact by host evidence fetchers.
    pub max_evidence_bytes: usize,
    /// Default maximum item count for unbounded list parameters.
    pub max_list_items: usize,
    /// Default maximum UTF-8 byte length per item in unbounded string lists.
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

/// Shared Tier-2 (constitution-wide) and Tier-3 (per-action) kernel-owned policy overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOverrides {
    /// Stage voting window duration in seconds (`0 < ttl <= i64::MAX`).
    pub ttl: Option<u64>,
    /// Ballot and blocking-reason disclosure mode after proposal resolution.
    pub ballot_visibility_after_close: Option<BallotVisibility>,
    /// Whether mathematically decided leaves/trees resolve before `stage_expires_at`.
    pub early_finalize: Option<bool>,
    /// Silence duration in seconds before an unvoted sortition juror can be swapped (`0 < t_replace <= i64::MAX`).
    pub t_replace: Option<u64>,
}

/// Optional Tier-2 constitution-wide overrides over core kernel defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstitutionDefaults {
    /// Constitution-wide defaults for `ttl`, visibility, `early_finalize`, and `t_replace`.
    #[serde(flatten)]
    pub overrides: ActionOverrides,
    /// Default voting quorum passed to voting rules when a leaf omits its own quorum.
    pub quorum: Option<Ratio>,
    /// Global-only cap on `AuthorityOver` weights (`0 < weight <= max_weight`).
    pub max_weight: Option<Weight>,
    /// Global-only per-agent rolling rate limit for human escalations.
    pub escalation_rate_limit: Option<EscalationRateLimit>,
    /// Optional override for pure structural payload caps.
    pub payload_caps: Option<PayloadCaps>,
}

/// Immutable constitutional invariants enforced by the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConstitutionInvariants {
    /// Must always be `false` (agents cannot amend the constitution at runtime).
    pub mutable_constitution: bool,
    /// When `true`, `Active` agents can always submit direct `EventKind::Escalate` (subject to rate limit).
    pub always_allow_human_escalation: bool,
    /// Immutable rules structurally unreachable by operational action modules.
    pub protected_rules: Vec<String>,
}

impl Default for ConstitutionInvariants {
    fn default() -> Self {
        Self {
            mutable_constitution: false,
            always_allow_human_escalation: true,
            protected_rules: Vec::new(),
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

/// Constitutional specification for a registered action type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionSpec {
    /// Registered [`crate::plugin::ActionModule`] ID and compiled per-action CBOR config.
    pub module: PluginSpec,
    /// Static constitutional scope matched by `AuthorityOver.scope` (never proposer-supplied).
    pub scope: Option<String>,
    /// Group permitted to propose this action (may be `all_active`).
    pub proposers: GroupId,
    /// Decision policy tree governing proposal passage.
    pub policy: Policy,
    /// Declarative voter exclusion selectors applied in addition to module exclusions.
    pub exclude_voters: Vec<VoterExclusion>,
    /// Per-action [`crate::plugin::ProposalGuard`] overrides/additions over `Constitution.default_guards`.
    pub guards: Vec<PluginSpec>,
    /// Closed parameter schema validated on every proposal submission.
    pub params_schema: ParamsSchema,
    /// Tier-3 per-action optional kernel overrides.
    #[serde(flatten)]
    pub overrides: ActionOverrides,
}

/// Immutable Deployment Constitution recorded inside Genesis Event #0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Constitution {
    /// Schema version (must equal [`CONSTITUTION_VERSION`]).
    pub constitution_version: u32,
    /// Fail-closed manifest mapping each required plugin ID to its exact expected version.
    pub plugin_manifest: PluginManifest,
    /// `1-of-N` trust roots for human operators (algorithm validated by registered [`crate::SignatureScheme`]s).
    pub human_root_pubkeys: BTreeMap<KeyId, PublicKey>,
    /// Operational verifying key for `Server` events, `DispatchProof`, and agent checkpoints.
    pub server_pubkey: PublicKey,
    /// Checkpoint verifying key for long-lived ledger `EventKind::Checkpoint` events.
    pub server_checkpoint_pubkey: PublicKey,
    /// Initial organizational graph installed at Genesis `#0`.
    pub swarm_graph_genesis: OrgGraph,
    /// Tier-2 constitution-wide overrides over core kernel defaults.
    pub defaults: ConstitutionDefaults,
    /// Immutable safety invariants enforced by the kernel.
    pub invariants: ConstitutionInvariants,
    /// Module-level genesis configs keyed by `ActionModule::id()`.
    pub module_genesis: BTreeMap<String, CanonicalBytes>,
    /// Default proposal guards applied to all actions (overridable per action by matching `kind`).
    pub default_guards: Vec<PluginSpec>,
    /// Closed registry of proposal action types permitted in this deployment.
    pub actions: BTreeMap<ActionType, ActionSpec>,
}

impl Constitution {
    // --- Effective Global Kernel Setting Accessors ---

    /// Effective cap on `AuthorityOver` edge weights.
    pub fn max_weight(&self) -> Weight {
        self.defaults.max_weight.unwrap_or(CORE_DEFAULT_MAX_WEIGHT)
    }

    /// Effective per-agent rolling rate limit for human escalations.
    pub fn escalation_rate_limit(&self) -> EscalationRateLimit {
        self.defaults.escalation_rate_limit.unwrap_or_default()
    }

    /// Effective structural payload size caps.
    pub fn payload_caps(&self) -> PayloadCaps {
        self.defaults.payload_caps.unwrap_or_default()
    }

    /// Effective default voting quorum when a leaf omits its own quorum.
    pub fn default_quorum(&self) -> Ratio {
        self.defaults.quorum.unwrap_or(CORE_DEFAULT_QUORUM)
    }

    // --- 3-Tier Per-Action Kernel Setting Accessors ---

    /// Effective stage TTL in seconds for `action` (Tier 3 -> Tier 2 -> Tier 1).
    pub fn resolved_ttl(&self, action: &ActionSpec) -> u64 {
        self.resolve_override(action, |o| o.ttl, CORE_DEFAULT_TTL_SECS)
    }

    /// Effective post-close [`BallotVisibility`] for `action` (Tier 3 -> Tier 2 -> Tier 1).
    pub fn resolved_visibility(&self, action: &ActionSpec) -> BallotVisibility {
        self.resolve_override(
            action,
            |o| o.ballot_visibility_after_close,
            CORE_DEFAULT_VISIBILITY,
        )
    }

    /// Effective early-finalization flag for `action` (Tier 3 -> Tier 2 -> Tier 1).
    pub fn resolved_early_finalize(&self, action: &ActionSpec) -> bool {
        self.resolve_override(action, |o| o.early_finalize, CORE_DEFAULT_EARLY_FINALIZE)
    }

    /// Effective sortition juror replacement timeout in seconds for `action` (Tier 3 -> Tier 2 -> Tier 1).
    pub fn resolved_t_replace(&self, action: &ActionSpec) -> u64 {
        self.resolve_override(action, |o| o.t_replace, CORE_DEFAULT_T_REPLACE_SECS)
    }

    /// Resolve the effective ordered list of [`PluginSpec`] guards for `action`:
    /// starts with `self.default_guards` (replacing any entry whose `kind` appears in
    /// `action.guards`), then appends any additional guards from `action.guards`.
    pub fn effective_guards(&self, action: &ActionSpec) -> Vec<PluginSpec> {
        let mut out = Vec::with_capacity(self.default_guards.len() + action.guards.len());
        let mut overridden = BTreeSet::new();

        for dg in &self.default_guards {
            if let Some(override_g) = action.guards.iter().find(|ag| ag.kind == dg.kind) {
                out.push(override_g.clone());
                overridden.insert(dg.kind.as_str());
            } else {
                out.push(dg.clone());
            }
        }
        for ag in &action.guards {
            if !overridden.contains(ag.kind.as_str()) {
                out.push(ag.clone());
            }
        }
        out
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

    /// Validate all kernel-level Genesis #0 constitutional invariants (plugin-specific validation
    /// is performed by [`crate::engine::GovernorEngine::validate_constitution`]).
    pub fn validate_structure(&self) -> Result<(), GovernorError> {
        self.validate_structure_with_keys(false)
    }

    pub(crate) fn validate_structure_with_keys(
        &self,
        allow_deferred: bool,
    ) -> Result<(), GovernorError> {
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

        // Validate trust root keys structurally (scheme/role/byte validation runs in GovernorEngine::validate_constitution).
        if self.human_root_pubkeys.is_empty() {
            return Err(GovernorError::InvalidConstitution(
                "human_root_pubkeys must contain at least one root key".into(),
            ));
        }
        let mut seen_root_pks = BTreeSet::new();
        for (kid, pk) in &self.human_root_pubkeys {
            if allow_deferred && pk.bytes.is_empty() {
                continue;
            }
            if pk.alg.trim().is_empty() || pk.bytes.is_empty() {
                return Err(GovernorError::InvalidConstitution(format!(
                    "human root key `{kid}` must have non-empty alg and bytes"
                )));
            }
            if !seen_root_pks.insert(pk) {
                return Err(GovernorError::InvalidConstitution(format!(
                    "duplicate human root pubkey for `{kid}`"
                )));
            }
        }
        if self.server_pubkey.alg.trim().is_empty()
            || (!allow_deferred && self.server_pubkey.bytes.is_empty())
        {
            return Err(GovernorError::InvalidConstitution(
                "server_pubkey must have non-empty alg and bytes".into(),
            ));
        }
        if self.server_checkpoint_pubkey.alg.trim().is_empty()
            || (!allow_deferred && self.server_checkpoint_pubkey.bytes.is_empty())
        {
            return Err(GovernorError::InvalidConstitution(
                "server_checkpoint_pubkey must have non-empty alg and bytes".into(),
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
        if let Some(ttl) = self.defaults.overrides.ttl
            && (ttl == 0 || ttl > i64::MAX as u64)
        {
            return Err(GovernorError::InvalidConstitution(
                "defaults.ttl must satisfy 0 < ttl <= i64::MAX".into(),
            ));
        }
        if let Some(tr) = self.defaults.overrides.t_replace
            && (tr == 0 || tr > i64::MAX as u64)
        {
            return Err(GovernorError::InvalidConstitution(
                "defaults.t_replace must satisfy 0 < t_replace <= i64::MAX".into(),
            ));
        }
        let rate = self.escalation_rate_limit();
        if rate.max_count == 0 || rate.window_secs == 0 || rate.window_secs > i64::MAX as u64 {
            return Err(GovernorError::InvalidConstitution(
                "escalation_rate_limit max_count must be > 0 and 0 < window_secs <= i64::MAX"
                    .into(),
            ));
        }

        // Validate unique default guard kinds.
        let mut seen_default_guards = BTreeSet::new();
        for g in &self.default_guards {
            if g.kind.trim().is_empty() {
                return Err(GovernorError::InvalidConstitution(
                    "default_guards entry has empty kind".into(),
                ));
            }
            if !seen_default_guards.insert(g.kind.as_str()) {
                return Err(GovernorError::InvalidConstitution(format!(
                    "duplicate default guard kind `{}`",
                    g.kind
                )));
            }
        }

        // Validate Genesis OrgGraph invariants.
        self.swarm_graph_genesis
            .validate_graph(max_weight, allow_deferred)?;

        // Enforce pairwise public key uniqueness across ALL roles (HumanRoot, ServerOperational,
        // ServerCheckpoint, and Genesis Agents) to prevent cross-role key reuse (e.g. under ecdsa-p384).
        let mut all_pks: BTreeSet<&PublicKey> = seen_root_pks;
        if (!allow_deferred || !self.server_pubkey.bytes.is_empty())
            && !all_pks.insert(&self.server_pubkey)
        {
            return Err(GovernorError::DuplicateOrRevokedPublicKey);
        }
        if (!allow_deferred || !self.server_checkpoint_pubkey.bytes.is_empty())
            && !all_pks.insert(&self.server_checkpoint_pubkey)
        {
            return Err(GovernorError::DuplicateOrRevokedPublicKey);
        }
        for node in self.swarm_graph_genesis.agents.values() {
            if (!allow_deferred || !node.pubkey.bytes.is_empty()) && !all_pks.insert(&node.pubkey) {
                return Err(GovernorError::DuplicateOrRevokedPublicKey);
            }
        }

        // Validate every registered action structurally.
        for (action_type, spec) in &self.actions {
            spec.validate_structure(action_type, &self.swarm_graph_genesis)?;
        }

        Ok(())
    }
}

impl ActionSpec {
    /// Validate one action's group references, policy structure, exclusions,
    /// guard uniqueness, and overrides without installing it in a constitution.
    pub fn validate_structure(
        &self,
        action_type: &ActionType,
        graph: &OrgGraph,
    ) -> Result<(), GovernorError> {
        if self.module.kind.trim().is_empty() {
            return Err(GovernorError::InvalidConstitution(format!(
                "action `{action_type}` module.kind must be non-empty"
            )));
        }

        // Proposer group must exist or be `all_active`.
        if !OrgGraph::is_all_active(&self.proposers) && !graph.groups.contains_key(&self.proposers)
        {
            return Err(GovernorError::UnknownGroup(self.proposers.clone()));
        }

        // Policy tree structural validation (depth <= 2, valid groups/JuryPools, non-empty rule kinds).
        self.policy.validate(graph)?;

        // Validate `exclude_voters` selectors against `params_schema`.
        for excl in &self.exclude_voters {
            if let VoterExclusion::ParamField(field) = excl {
                let field_spec = self.params_schema.get(field).ok_or_else(|| {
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

        // Validate unique per-action guard kinds.
        let mut seen_guards = BTreeSet::new();
        for g in &self.guards {
            if g.kind.trim().is_empty() {
                return Err(GovernorError::InvalidConstitution(format!(
                    "action `{action_type}` has guard with empty kind"
                )));
            }
            if !seen_guards.insert(g.kind.as_str()) {
                return Err(GovernorError::InvalidConstitution(format!(
                    "action `{action_type}` has duplicate guard kind `{}`",
                    g.kind
                )));
            }
        }

        if let Some(ttl) = self.overrides.ttl
            && (ttl == 0 || ttl > i64::MAX as u64)
        {
            return Err(GovernorError::InvalidConstitution(format!(
                "action `{action_type}` ttl must satisfy 0 < ttl <= i64::MAX"
            )));
        }
        if let Some(tr) = self.overrides.t_replace
            && (tr == 0 || tr > i64::MAX as u64)
        {
            return Err(GovernorError::InvalidConstitution(format!(
                "action `{action_type}` t_replace must satisfy 0 < t_replace <= i64::MAX"
            )));
        }

        Ok(())
    }
}

/// Purely validate a `TypedParams` map against an `ActionSpec`'s `params_schema` and payload caps.
///
/// Action-specific domain checks live in [`crate::plugin::ActionModule::validate_proposal`].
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

/// Validate a string list against maximum item count and per-item byte length.
pub fn validate_string_list(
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
/// unioned with any unconditional exclusions returned by the action's [`crate::plugin::ActionModule`].
pub fn resolve_excluded_voters(
    spec: &ActionSpec,
    proposer: &AgentId,
    params: &TypedParams,
    module_exclusions: BTreeSet<AgentId>,
) -> BTreeSet<AgentId> {
    let mut excluded = module_exclusions;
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
    excluded
}
