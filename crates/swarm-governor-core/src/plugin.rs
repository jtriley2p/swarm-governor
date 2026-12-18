//! Extensible plugin traits for `swarm-governor-core`:
//! - [`VotingRulePlugin`] — pluggable voting rules, ballot schemas, and tallies
//! - [`ActionModule`] — pluggable proposal execution, validation, and module state
//! - [`ProposalGuard`] — pluggable docket & admission protections (caps, dedup, cooldowns)
//! - [`PluginManifest`] — fail-closed plugin version manifest embedded in Genesis #0

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalValue, PluginSpec, to_canonical_cbor};
use crate::constitution::{ActionSpec, Constitution};
use crate::engine::derive_command_id;
use crate::error::GovernorError;
use crate::math::{Ratio, Weight};
use crate::state::{ProposalState, ResolvedOutcome, State};
use crate::types::{
    ActionCommand, ActionType, AgentId, CanonicalBytes, Effect, Hash, PendingEffect, ProposalId,
    PublicKey, TypedParams,
};
use crate::voting::PolicyOutcome;

/// Version identifier for a registered plugin (e.g. `"1"`).
pub type PluginVersion = String;

/// Fail-closed manifest mapping each required plugin ID to its exact expected version.
pub type PluginManifest = BTreeMap<String, PluginVersion>;

/// Describes whether a voting rule accepts discrete choice tags or structured payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BallotPayloadKind {
    /// Discrete string choice tag from [`BallotSchema::choices`] (`BallotValue::Choice`).
    DiscreteChoice,
    /// Structured float-free [`CanonicalValue`] (`BallotValue::Structured`) with a human-readable hint.
    Structured {
        /// Human-readable description of the expected structured ballot shape.
        description: String,
    },
}

/// Specification for a single discrete ballot choice tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BallotChoiceSpec {
    /// Canonical discrete ballot tag (e.g. `"approve"`, `"reject"`, `"block"`).
    pub tag: String,
    /// If `true`, casting this choice requires a non-empty `reason`.
    pub requires_reason: bool,
    /// If `true`, this choice's reason is surfaced in `blocking_reasons` after resolution.
    pub is_blocking: bool,
}

impl BallotChoiceSpec {
    /// Construct a non-blocking choice tag that does not require a rationale.
    pub fn simple(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            requires_reason: false,
            is_blocking: false,
        }
    }

    /// Construct a blocking choice tag that requires a rationale and surfaces in `blocking_reasons`.
    pub fn blocking(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            requires_reason: true,
            is_blocking: true,
        }
    }
}

/// Describes the valid ballot surface for a configured voting rule.
/// Used both by `apply_vote` validation and `gov_status` / MCP projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BallotSchema {
    /// Allowed discrete choice tags (empty if rule accepts only structured payloads).
    pub choices: Vec<BallotChoiceSpec>,
    /// Whether the rule expects discrete choice tags or structured canonical payloads.
    pub payload_kind: BallotPayloadKind,
}

impl BallotSchema {
    /// Convenience constructor for discrete-choice voting rules.
    pub fn discrete(choices: Vec<BallotChoiceSpec>) -> Self {
        Self {
            choices,
            payload_kind: BallotPayloadKind::DiscreteChoice,
        }
    }

    /// Convenience constructor for structured-ballot voting rules.
    pub fn structured(description: impl Into<String>) -> Self {
        Self {
            choices: Vec::new(),
            payload_kind: BallotPayloadKind::Structured {
                description: description.into(),
            },
        }
    }

    /// Look up a discrete choice spec by its tag.
    pub fn find_choice(&self, tag: &str) -> Option<&BallotChoiceSpec> {
        self.choices.iter().find(|c| c.tag == tag)
    }
}

/// Extensible ballot value carried in `VotePayload` and `BallotRecord`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BallotValue {
    /// Standard discrete choice (e.g. `"approve"`, `"reject"`, `"block"`, `"paramount_objection"`).
    Choice(String),
    /// Structured float-free ballot for custom rules (e.g. ranked choices, score vectors, quadratic credits).
    Structured(CanonicalValue),
}

impl BallotValue {
    /// Construct a discrete [`BallotValue::Choice`].
    pub fn choice(tag: impl Into<String>) -> Self {
        Self::Choice(tag.into())
    }

    /// Construct a structured [`BallotValue::Structured`].
    pub fn structured(value: CanonicalValue) -> Self {
        Self::Structured(value)
    }

    /// Returns the discrete choice tag if this is `BallotValue::Choice`.
    pub fn as_choice(&self) -> Option<&str> {
        match self {
            Self::Choice(tag) => Some(tag.as_str()),
            Self::Structured(_) => None,
        }
    }

    /// Returns the structured value if this is `BallotValue::Structured`.
    pub fn as_structured(&self) -> Option<&CanonicalValue> {
        match self {
            Self::Structured(val) => Some(val),
            Self::Choice(_) => None,
        }
    }
}

/// Evaluation context passed into [`VotingRulePlugin::evaluate`] and [`VotingRulePlugin::can_still_pass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalContext {
    /// Fallback constitutional quorum when the leaf rule config omits its own quorum.
    pub default_quorum: Ratio,
    /// Whether mathematically decided outcomes may finalize before stage expiry.
    pub early_finalize: bool,
    /// `true` when evaluating at or after `stage_expires_at` (`ProposalExpired`).
    pub is_expired: bool,
}

/// Single voter ballot passed into [`VotingRulePlugin::record_ballot`].
#[derive(Debug, Clone, Copy)]
pub struct BallotInput<'a> {
    /// Voter agent identifier.
    pub voter: &'a AgentId,
    /// Snapshotted fixed-point voter weight for this leaf.
    pub weight: Weight,
    /// Submitted discrete or structured ballot value.
    pub value: &'a BallotValue,
    /// Optional validated and trimmed rationale text.
    pub reason: Option<&'a str>,
}

/// Pluggable deterministic voting rule trait.
///
/// Implementations must be completely pure, deterministic, and float-free.
pub trait VotingRulePlugin: Send + Sync {
    /// Unique string identifier (e.g. `"std.relative_majority"`, `"custom.quadratic"`).
    fn id(&self) -> &'static str;

    /// Plugin implementation version embedded into `Constitution.plugin_manifest`.
    fn version(&self) -> &'static str {
        "1"
    }

    /// Parse & validate a float-free config AST (e.g. from YAML) into Canonical CBOR bytes.
    fn compile_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError>;

    /// Validate already-encoded Canonical CBOR config bytes during Genesis #0 / replay.
    fn validate_config(&self, cfg: &CanonicalBytes) -> Result<(), GovernorError>;

    /// Return the ballot vocabulary / reason rules for this configuration.
    fn ballot_schema(&self, cfg: &CanonicalBytes) -> Result<BallotSchema, GovernorError>;

    /// Initialize canonical CBOR tally state for a newly opened leaf.
    fn init_tally(
        &self,
        cfg: &CanonicalBytes,
        weights: &BTreeMap<AgentId, Weight>,
    ) -> Result<CanonicalBytes, GovernorError>;

    /// Validate `ballot.value` against `cfg` and fold it into the leaf tally.
    fn record_ballot(
        &self,
        cfg: &CanonicalBytes,
        tally: &CanonicalBytes,
        ballot: &BallotInput<'_>,
    ) -> Result<CanonicalBytes, GovernorError>;

    /// Evaluate the current tally (pure, deterministic).
    fn evaluate(
        &self,
        cfg: &CanonicalBytes,
        tally: &CanonicalBytes,
        ctx: &EvalContext,
    ) -> Result<PolicyOutcome, GovernorError>;

    /// Check whether remaining active unvoted weight can still allow the leaf to pass
    /// (used by sortition reserve-exhaustion monitoring in `swarm-governor-mcp`).
    fn can_still_pass(
        &self,
        cfg: &CanonicalBytes,
        tally: &CanonicalBytes,
        remaining_active_weight: u128,
        ctx: &EvalContext,
    ) -> Result<bool, GovernorError>;

    /// Produce a secret-ballot-safe aggregate summary for `gov_status`.
    /// Structurally receives ONLY `cfg` and `tally` (never individual ballots or voter IDs).
    fn summarize_tally(
        &self,
        cfg: &CanonicalBytes,
        tally: &CanonicalBytes,
    ) -> Result<CanonicalValue, GovernorError>;
}

/// Execution context passed into [`ActionModule::execute`] when a proposal passes.
#[derive(Debug, Clone, Copy)]
pub struct ExecutionContext<'a> {
    /// Immutable Genesis `#0` constitution.
    pub constitution: &'a Constitution,
    /// Ledger sequence number of the event that resolved the proposal.
    pub resolving_seq: u64,
    /// `event_hash` of the resolving event.
    pub resolving_event_hash: Hash,
    /// Timestamp (Unix seconds) of the resolving event.
    pub timestamp: i64,
}

impl ExecutionContext<'_> {
    /// Emit an `ActionCommand` into both `state.pending_effects` and `effects` for a passed proposal.
    pub fn emit_proposal_action(
        &self,
        state: &mut State,
        proposal: &ProposalState,
        handler_id: impl Into<String>,
        effect_index: u32,
        effects: &mut Vec<Effect>,
    ) -> Result<(), GovernorError> {
        let cmd = ActionCommand {
            command_id: derive_command_id(
                self.resolving_seq,
                self.resolving_event_hash,
                effect_index,
            )?,
            proposal_id: Some(proposal.id.clone()),
            action_type: proposal.action_type.clone(),
            handler_id: handler_id.into(),
            params: proposal.params.clone(),
            params_hash: proposal.params_hash.0,
            resolving_seq: self.resolving_seq,
            resolving_event_hash: self.resolving_event_hash,
        };
        state.pending_effects.insert(
            cmd.command_id,
            PendingEffect {
                command: cmd.clone(),
                emitted_at: self.timestamp,
            },
        );
        effects.push(Effect::DispatchAction(cmd));
        Ok(())
    }
}

/// Pluggable action execution module trait.
///
/// Action modules own their own validation rules, optional `State.module_state` entry,
/// unconditional voter exclusions, execution side-effects, and status projections.
pub trait ActionModule: Send + Sync {
    /// Unique string identifier (e.g. `"std.sanction"`, `"std.typed_kv"`, `"std.external_handler"`).
    fn id(&self) -> &'static str;

    /// Plugin implementation version embedded into `Constitution.plugin_manifest`.
    fn version(&self) -> &'static str {
        "1"
    }

    /// Compile module-level genesis config (optional, e.g. `max_strikes`, initial KV params).
    fn compile_genesis_config(
        &self,
        raw: &CanonicalValue,
    ) -> Result<CanonicalBytes, GovernorError> {
        if !raw.is_null() && raw.as_map().is_none_or(|m| !m.is_empty()) {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: "module does not accept genesis configuration".into(),
            });
        }
        Ok(CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?))
    }

    /// Validate module-level genesis config bytes at Genesis #0.
    fn validate_genesis_config(
        &self,
        genesis_cfg: &CanonicalBytes,
        constitution: &Constitution,
    ) -> Result<(), GovernorError> {
        let _ = constitution;
        let val: CanonicalValue = crate::canonical::from_canonical_cbor(genesis_cfg.as_slice())?;
        if !val.is_null() {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: "module does not accept non-null genesis configuration".into(),
            });
        }
        Ok(())
    }

    /// Initialize this module's entry in `State.module_state` at Genesis #0.
    fn init_state(
        &self,
        genesis_cfg: &CanonicalBytes,
        constitution: &Constitution,
    ) -> Result<Option<CanonicalBytes>, GovernorError> {
        let _ = (genesis_cfg, constitution);
        Ok(None)
    }

    /// Compile per-action config from a float-free AST into Canonical CBOR bytes.
    fn compile_action_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError>;

    /// Validate an `ActionSpec` using this module at Genesis #0.
    fn validate_action_spec(
        &self,
        constitution: &Constitution,
        action_type: &ActionType,
        spec: &ActionSpec,
    ) -> Result<(), GovernorError>;

    /// Validate proposal parameters against live `State` at `EventKind::Proposal` time.
    fn validate_proposal(
        &self,
        state: &State,
        spec: &ActionSpec,
        proposer: &AgentId,
        params: &TypedParams,
    ) -> Result<(), GovernorError>;

    /// Return any candidate agent public keys introduced by this proposal so `GovernorEngine`
    /// can validate them against registered [`crate::SignatureScheme`]s (`KeyRole::Agent`) at
    /// proposal admission time rather than failing at execution time.
    fn proposed_agent_pubkeys(
        &self,
        state: &State,
        spec: &ActionSpec,
        params: &TypedParams,
    ) -> Result<Vec<PublicKey>, GovernorError> {
        let _ = (state, spec, params);
        Ok(Vec::new())
    }

    /// Return any unconditional voter exclusions enforced by this module
    /// (e.g., `std.sanction` always excludes `params.target_agent`).
    fn extra_voter_exclusions(
        &self,
        spec: &ActionSpec,
        proposer: &AgentId,
        params: &TypedParams,
    ) -> BTreeSet<AgentId> {
        let _ = (spec, proposer, params);
        BTreeSet::new()
    }

    /// Execute a passed proposal (mutating `state.org_graph` or `state.module_state` and emitting `Effect`s).
    fn execute(
        &self,
        state: &mut State,
        ctx: &ExecutionContext<'_>,
        spec: &ActionSpec,
        proposal: &ProposalState,
        effects: &mut Vec<Effect>,
    ) -> Result<(), GovernorError>;

    /// Optional: project module state for `gov_status`.
    fn project_state(&self, state: &State) -> Result<Option<CanonicalValue>, GovernorError> {
        let _ = state;
        Ok(None)
    }
}

/// Context passed into [`ProposalGuard::on_propose`] when evaluating proposal admission.
#[derive(Debug, Clone, Copy)]
pub struct ProposalGuardCtx<'a> {
    /// Immutable Genesis `#0` constitution.
    pub constitution: &'a Constitution,
    /// Action type being proposed.
    pub action_type: &'a ActionType,
    /// Constitutional specification for `action_type`.
    pub spec: &'a ActionSpec,
    /// Effective ordered guards for this action (merged from `default_guards` and `spec.guards`).
    pub effective_guards: &'a [PluginSpec],
    /// Deterministic ID assigned to the incoming proposal (`prop-<seq>`).
    pub proposal_id: &'a ProposalId,
    /// Active agent submitting the proposal.
    pub proposer: &'a AgentId,
    /// Validated typed action parameters.
    pub params: &'a TypedParams,
    /// Canonical BLAKE3 hash of `params`.
    pub params_hash: Hash,
    /// Optional prior proposal ID being superseded.
    pub supersedes: Option<&'a ProposalId>,
    /// Event timestamp (Unix seconds).
    pub now: i64,
}

/// Context passed into [`ProposalGuard::on_resolved`] when a proposal resolves.
#[derive(Debug, Clone, Copy)]
pub struct ProposalResolvedCtx<'a> {
    /// Immutable Genesis `#0` constitution.
    pub constitution: &'a Constitution,
    /// Constitutional specification for `proposal.action_type`.
    pub spec: &'a ActionSpec,
    /// Effective ordered guards for this action.
    pub effective_guards: &'a [PluginSpec],
    /// Archived resolved proposal state.
    pub proposal: &'a ProposalState,
    /// Final outcome (`Passed` or `Failed`).
    pub outcome: &'a ResolvedOutcome,
    /// Resolution timestamp (Unix seconds).
    pub now: i64,
}

/// Pluggable proposal admission & docket protection trait.
///
/// Guards can enforce active proposal caps, deduplication keys, post-failure cooldowns,
/// revision waivers, or custom admission policies, persisting any state inside
/// `State.module_state` (conventionally keyed under `"guard.<id>"`).
pub trait ProposalGuard: Send + Sync {
    /// Unique string identifier (e.g. `"std.active_proposal_cap"`, `"std.dedup_key"`).
    fn id(&self) -> &'static str;

    /// Plugin implementation version embedded into `Constitution.plugin_manifest`.
    fn version(&self) -> &'static str {
        "1"
    }

    /// Compile guard configuration from a float-free AST into Canonical CBOR bytes.
    fn compile_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError>;

    /// Validate guard configuration bytes at Genesis #0 (both on `default_guards` and per-action `guards`).
    ///
    /// When validating a `default_guards` entry that is not yet bound to a specific action,
    /// `action_ctx` is `None`. When validating against a specific action, `action_ctx` is
    /// `Some((action_type, spec))`.
    fn validate_config(
        &self,
        constitution: &Constitution,
        action_ctx: Option<(&ActionType, &ActionSpec)>,
        cfg: &CanonicalBytes,
    ) -> Result<(), GovernorError>;

    /// Checked before a proposal is admitted (may reject or record guard state in `state.module_state`).
    fn on_propose(
        &self,
        state: &mut State,
        ctx: &ProposalGuardCtx<'_>,
        cfg: &CanonicalBytes,
    ) -> Result<(), GovernorError>;

    /// Called when a proposal resolves (`Passed` or `Failed`) to release dedup keys or set cooldowns.
    fn on_resolved(
        &self,
        state: &mut State,
        ctx: &ProposalResolvedCtx<'_>,
        cfg: &CanonicalBytes,
    ) -> Result<(), GovernorError>;
}
