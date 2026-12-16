//! `std.cooldown_and_revisions` — post-failure cooldown + `supersedes` revision waiver
//! on `block_driven` failures.

use std::collections::BTreeMap;

use governor_core::{
    ActionSpec, ActionType, AgentId, CanonicalBytes, CanonicalValue, Constitution, GovernorError,
    HashBytes, PluginSpec, ProposalGuard, ProposalGuardCtx, ProposalId, ProposalResolvedCtx,
    ProposalStatus, ResolvedOutcome, State, from_cbor, to_canonical_cbor,
};
use serde::{Deserialize, Serialize};

use super::dedup::compute_effective_dedup_key;

pub const GUARD_COOLDOWN_AND_REVISIONS: &str = "std.cooldown_and_revisions";
const STATE_KEY: &str = "guard.std.cooldown_and_revisions";

pub const DEFAULT_COOLDOWN_SECS: u64 = 300;
pub const DEFAULT_MAX_REVISIONS: u32 = 3;
pub const DEFAULT_REVISION_WINDOW_SECS: u64 = 900;

const fn default_cooldown_secs() -> u64 {
    DEFAULT_COOLDOWN_SECS
}
const fn default_max_revisions() -> u32 {
    DEFAULT_MAX_REVISIONS
}
const fn default_revision_window_secs() -> u64 {
    DEFAULT_REVISION_WINDOW_SECS
}

/// Configuration for `std.cooldown_and_revisions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CooldownAndRevisionsConfig {
    /// Post-failure cooldown in seconds (`0` disables cooldown).
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u64,
    /// Maximum revision depth allowed via `supersedes` on block-driven failures.
    #[serde(default = "default_max_revisions")]
    pub max_revisions: u32,
    /// Window in seconds after failure during which `supersedes` may waive cooldown.
    #[serde(default = "default_revision_window_secs")]
    pub revision_window_secs: u64,
}

impl Default for CooldownAndRevisionsConfig {
    fn default() -> Self {
        Self {
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
            max_revisions: DEFAULT_MAX_REVISIONS,
            revision_window_secs: DEFAULT_REVISION_WINDOW_SECS,
        }
    }
}

impl CooldownAndRevisionsConfig {
    pub fn spec(
        cooldown_secs: u64,
        max_revisions: u32,
        revision_window_secs: u64,
    ) -> Result<PluginSpec, GovernorError> {
        PluginSpec::from_config(
            GUARD_COOLDOWN_AND_REVISIONS,
            &Self {
                cooldown_secs,
                max_revisions,
                revision_window_secs,
            },
        )
    }

    pub fn validate(&self) -> Result<(), GovernorError> {
        if self.cooldown_secs > i64::MAX as u64 {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: GUARD_COOLDOWN_AND_REVISIONS.to_owned(),
                message: "cooldown_secs must be <= i64::MAX".into(),
            });
        }
        if self.revision_window_secs > i64::MAX as u64 {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: GUARD_COOLDOWN_AND_REVISIONS.to_owned(),
                message: "revision_window_secs must be <= i64::MAX".into(),
            });
        }
        Ok(())
    }
}

/// Key for tracking per-proposer post-failure cooldowns.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CooldownKey {
    pub proposer: AgentId,
    pub action_type: ActionType,
    pub dedup_key: Option<HashBytes>,
}

/// Persistent state stored in `State.module_state["guard.std.cooldown_and_revisions"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownGuardState {
    pub failure_cooldowns: BTreeMap<CooldownKey, i64>,
    pub superseded_by: BTreeMap<ProposalId, ProposalId>,
    pub revision_depths: BTreeMap<ProposalId, u32>,
}

/// Standard post-failure cooldown & block-driven revision waiver [`ProposalGuard`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CooldownAndRevisionsGuard;

impl CooldownAndRevisionsGuard {
    pub fn read_state(state: &State) -> Result<CooldownGuardState, GovernorError> {
        match state.module_state_entry(STATE_KEY) {
            Some(bytes) => from_cbor(bytes.as_slice()),
            None => Ok(CooldownGuardState::default()),
        }
    }

    fn write_state(
        state: &mut State,
        guard_state: &CooldownGuardState,
    ) -> Result<(), GovernorError> {
        state.set_module_state(STATE_KEY, CanonicalBytes(to_canonical_cbor(guard_state)?));
        Ok(())
    }
}

impl ProposalGuard for CooldownAndRevisionsGuard {
    fn id(&self) -> &'static str {
        GUARD_COOLDOWN_AND_REVISIONS
    }

    fn compile_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        let cfg: CooldownAndRevisionsConfig = if raw.is_null() {
            CooldownAndRevisionsConfig::default()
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
        cfg_bytes: &CanonicalBytes,
    ) -> Result<(), GovernorError> {
        let parsed: CooldownAndRevisionsConfig =
            from_cbor(cfg_bytes.as_slice()).map_err(|e| GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: e.to_string(),
            })?;
        parsed.validate()
    }

    fn on_propose(
        &self,
        state: &mut State,
        ctx: &ProposalGuardCtx<'_>,
        cfg_bytes: &CanonicalBytes,
    ) -> Result<(), GovernorError> {
        let cfg: CooldownAndRevisionsConfig = from_cbor(cfg_bytes.as_slice())?;
        let dedup_key =
            compute_effective_dedup_key(ctx.effective_guards, ctx.action_type, ctx.params)?;
        let mut guard_state = Self::read_state(state)?;

        let reject = |msg: String, retry_after: Option<i64>| GovernorError::GuardRejected {
            guard: self.id().to_owned(),
            message: msg,
            retry_after,
        };

        if let Some(prev_id) = ctx.supersedes {
            let prev = state.proposal(prev_id).ok_or_else(|| {
                reject(
                    format!("supersedes target proposal `{prev_id}` does not exist"),
                    None,
                )
            })?;
            let (resolved_at, block_driven) = match &prev.status {
                ProposalStatus::Resolved {
                    outcome: ResolvedOutcome::Failed(failure),
                    resolved_at,
                    ..
                } => (*resolved_at, failure.block_driven),
                _ => {
                    return Err(reject(
                        "supersedes target proposal did not fail with a blocking objection".into(),
                        None,
                    ));
                }
            };
            if !block_driven {
                return Err(reject(
                    "supersedes waiver applies only to block/objection-driven failures".into(),
                    None,
                ));
            }
            if &prev.proposer != ctx.proposer {
                return Err(reject(
                    "supersedes target has a different proposer".into(),
                    None,
                ));
            }
            if &prev.action_type != ctx.action_type {
                return Err(reject(
                    "supersedes target has a different action_type".into(),
                    None,
                ));
            }
            let prev_dedup_key = compute_effective_dedup_key(
                ctx.effective_guards,
                &prev.action_type,
                &prev.params,
            )?;
            if prev_dedup_key != dedup_key {
                return Err(reject(
                    "supersedes target has a different dedup_key".into(),
                    None,
                ));
            }
            if guard_state.superseded_by.contains_key(prev_id) {
                return Err(reject(
                    "target proposal has already been superseded".into(),
                    None,
                ));
            }
            let prev_depth = guard_state
                .revision_depths
                .get(prev_id)
                .copied()
                .unwrap_or(0);
            let next_depth = prev_depth
                .checked_add(1)
                .ok_or(GovernorError::ArithmeticOverflow)?;
            if next_depth > cfg.max_revisions {
                return Err(reject(
                    format!(
                        "revision depth {next_depth} exceeds max_revisions {}",
                        cfg.max_revisions
                    ),
                    None,
                ));
            }
            let rev_window = cfg.revision_window_secs as i64;
            if ctx.now.saturating_sub(resolved_at) > rev_window {
                return Err(reject(
                    "supersedes revision_window has expired".into(),
                    None,
                ));
            }
            if ctx.params_hash == prev.params_hash.0 {
                return Err(reject(
                    "superseding proposal must materially change params_hash".into(),
                    None,
                ));
            }

            guard_state
                .superseded_by
                .insert(prev_id.clone(), ctx.proposal_id.clone());
            guard_state
                .revision_depths
                .insert(ctx.proposal_id.clone(), next_depth);
            Self::write_state(state, &guard_state)?;
        } else {
            let ck = CooldownKey {
                proposer: ctx.proposer.clone(),
                action_type: ctx.action_type.clone(),
                dedup_key: dedup_key.map(HashBytes),
            };
            if let Some(&until) = guard_state.failure_cooldowns.get(&ck)
                && ctx.now < until
            {
                return Err(reject(
                    format!("post-failure cooldown active until {until}"),
                    Some(until),
                ));
            }
        }

        Ok(())
    }

    fn on_resolved(
        &self,
        state: &mut State,
        ctx: &ProposalResolvedCtx<'_>,
        cfg_bytes: &CanonicalBytes,
    ) -> Result<(), GovernorError> {
        let cfg: CooldownAndRevisionsConfig = from_cbor(cfg_bytes.as_slice())?;
        let dedup_key = compute_effective_dedup_key(
            ctx.effective_guards,
            &ctx.proposal.action_type,
            &ctx.proposal.params,
        )?;
        let ck = CooldownKey {
            proposer: ctx.proposal.proposer.clone(),
            action_type: ctx.proposal.action_type.clone(),
            dedup_key: dedup_key.map(HashBytes),
        };
        match ctx.outcome {
            ResolvedOutcome::Passed => {
                // If a superseding revision succeeded, clear any lingering cooldown for that key.
                if ctx.proposal.supersedes.is_some() {
                    let mut guard_state = Self::read_state(state)?;
                    if guard_state.failure_cooldowns.remove(&ck).is_some() {
                        Self::write_state(state, &guard_state)?;
                    }
                }
                Ok(())
            }
            ResolvedOutcome::Failed(_) => {
                if cfg.cooldown_secs == 0 {
                    return Ok(());
                }
                let mut guard_state = Self::read_state(state)?;
                guard_state
                    .failure_cooldowns
                    .insert(ck, ctx.now.saturating_add(cfg.cooldown_secs as i64));
                Self::write_state(state, &guard_state)
            }
        }
    }
}
