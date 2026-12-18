//! `std.dedup_key` — prevents concurrent `PENDING` proposals with identical selected param values.
//!
//! Computes a canonical BLAKE3 key over `(action_type, selected_fields)` and tracks active keys in
//! `State.module_state["guard.std.dedup_key"]`, releasing each key when its proposal resolves.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use swarm_governor_core::{
    ActionSpec, ActionType, CanonicalBytes, CanonicalValue, Constitution, GovernorError, Hash,
    HashBytes, PluginSpec, Policy, ProposalGuard, ProposalGuardCtx, ProposalId,
    ProposalResolvedCtx, State, TypedParams, TypedValue, canonical_hash, from_canonical_cbor,
    to_canonical_cbor,
};

/// Plugin identifier for [`DedupKeyGuard`] (`"std.dedup_key"`).
pub const GUARD_DEDUP_KEY: &str = "std.dedup_key";
const STATE_KEY: &str = "guard.std.dedup_key";

/// Configuration for `std.dedup_key`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DedupKeyConfig {
    /// Ordered list of `params_schema` field names hashed into the deduplication key.
    pub fields: Vec<String>,
}

impl DedupKeyConfig {
    /// Encode a [`PluginSpec`] targeting [`GUARD_DEDUP_KEY`].
    pub fn spec(fields: Vec<String>) -> Result<PluginSpec, GovernorError> {
        PluginSpec::from_config(GUARD_DEDUP_KEY, &Self { fields })
    }
}

/// Persistent active-dedup-key map stored in `State.module_state["guard.std.dedup_key"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupGuardState {
    /// Currently active deduplication hashes mapped to their owning `PENDING` proposal ID.
    pub active_keys: BTreeMap<HashBytes, ProposalId>,
}

/// Compute `BLAKE3(CanonicalCBOR((action_type, selected_values)))`, or `None` if `fields` is empty.
pub fn compute_dedup_key(
    action_type: &ActionType,
    fields: &[String],
    params: &TypedParams,
) -> Result<Option<Hash>, GovernorError> {
    if fields.is_empty() {
        return Ok(None);
    }
    let selected: Vec<(&String, Option<&TypedValue>)> =
        fields.iter().map(|f| (f, params.get(f))).collect();
    Ok(Some(canonical_hash(&(action_type, selected))?))
}

/// Compute the dedup key for an action if `std.dedup_key` is present among `effective_guards`.
pub fn compute_effective_dedup_key(
    effective_guards: &[PluginSpec],
    action_type: &ActionType,
    params: &TypedParams,
) -> Result<Option<Hash>, GovernorError> {
    let Some(spec) = effective_guards.iter().find(|g| g.kind == GUARD_DEDUP_KEY) else {
        return Ok(None);
    };
    let cfg: DedupKeyConfig = from_canonical_cbor(spec.config.as_slice())?;
    compute_dedup_key(action_type, &cfg.fields, params)
}

/// Standard deduplication-key [`ProposalGuard`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DedupKeyGuard;

impl DedupKeyGuard {
    /// Read the current [`DedupGuardState`] from `State.module_state`.
    pub fn read_state(state: &State) -> Result<DedupGuardState, GovernorError> {
        match state.module_state_entry(STATE_KEY) {
            Some(bytes) => from_canonical_cbor(bytes.as_slice()),
            None => Ok(DedupGuardState::default()),
        }
    }

    fn write_state(state: &mut State, guard_state: &DedupGuardState) -> Result<(), GovernorError> {
        state.set_module_state(STATE_KEY, CanonicalBytes(to_canonical_cbor(guard_state)?));
        Ok(())
    }
}

impl ProposalGuard for DedupKeyGuard {
    fn id(&self) -> &'static str {
        GUARD_DEDUP_KEY
    }

    fn compile_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        let cfg: DedupKeyConfig =
            raw.deserialize_into()
                .map_err(|e| GovernorError::InvalidPluginConfig {
                    plugin: self.id().to_owned(),
                    message: e.to_string(),
                })?;
        if cfg.fields.is_empty() {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: "std.dedup_key `fields` must be non-empty".into(),
            });
        }
        Ok(CanonicalBytes(to_canonical_cbor(&cfg)?))
    }

    fn validate_config(
        &self,
        _constitution: &Constitution,
        action_ctx: Option<(&ActionType, &ActionSpec)>,
        cfg_bytes: &CanonicalBytes,
    ) -> Result<(), GovernorError> {
        let cfg: DedupKeyConfig = from_canonical_cbor(cfg_bytes.as_slice()).map_err(|e| {
            GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: e.to_string(),
            }
        })?;
        if cfg.fields.is_empty() {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: "std.dedup_key `fields` must be non-empty".into(),
            });
        }
        if let Some((action_type, spec)) = action_ctx {
            for field in &cfg.fields {
                if !spec.params_schema.contains_key(field) {
                    return Err(GovernorError::InvalidConstitution(format!(
                        "action `{action_type}` std.dedup_key references unknown param `{field}`"
                    )));
                }
            }
        }
        Ok(())
    }

    fn on_propose(
        &self,
        state: &mut State,
        ctx: &ProposalGuardCtx<'_>,
        cfg_bytes: &CanonicalBytes,
    ) -> Result<(), GovernorError> {
        let cfg: DedupKeyConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        let Some(dk) = compute_dedup_key(ctx.action_type, &cfg.fields, ctx.params)? else {
            return Ok(());
        };
        let mut guard_state = Self::read_state(state)?;
        if guard_state.active_keys.contains_key(&HashBytes(dk)) {
            return Err(GovernorError::GuardRejected {
                guard: self.id().to_owned(),
                message: format!(
                    "duplicate PENDING proposal with same dedup_key for action `{}`",
                    ctx.action_type
                ),
                retry_after: None,
            });
        }
        if !matches!(ctx.spec.policy, Policy::Immediate) {
            guard_state
                .active_keys
                .insert(HashBytes(dk), ctx.proposal_id.clone());
            Self::write_state(state, &guard_state)?;
        }
        Ok(())
    }

    fn on_resolved(
        &self,
        state: &mut State,
        ctx: &ProposalResolvedCtx<'_>,
        cfg_bytes: &CanonicalBytes,
    ) -> Result<(), GovernorError> {
        let cfg: DedupKeyConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        let Some(dk) =
            compute_dedup_key(&ctx.proposal.action_type, &cfg.fields, &ctx.proposal.params)?
        else {
            return Ok(());
        };
        let mut guard_state = Self::read_state(state)?;
        if guard_state
            .active_keys
            .get(&HashBytes(dk))
            .is_some_and(|pid| pid == &ctx.proposal.id)
        {
            guard_state.active_keys.remove(&HashBytes(dk));
            Self::write_state(state, &guard_state)?;
        }
        Ok(())
    }
}
