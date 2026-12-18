//! `std.cooldown_and_revisions` — post-failure cooldowns and `supersedes` revision waivers.
//!
//! Tracks per-`(proposer, action_type, dedup_key)` cooldowns in
//! `State.module_state["guard.std.cooldown_and_revisions"]`. Non-blocking failures enforce strict
//! unwaivable cooldowns; `block_driven` failures allow materially modified `supersedes` revisions
//! within `revision_window_secs` and `max_revisions` without repeating ancestor `params_hash`es.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use swarm_governor_core::{
    ActionSpec, ActionType, AgentId, CanonicalBytes, CanonicalValue, Constitution, GovernorError,
    HashBytes, PluginSpec, ProposalGuard, ProposalGuardCtx, ProposalId, ProposalResolvedCtx,
    ProposalStatus, ResolvedOutcome, State, from_canonical_cbor, to_canonical_cbor,
};

use super::dedup::compute_effective_dedup_key;

/// Plugin identifier for [`CooldownAndRevisionsGuard`] (`"std.cooldown_and_revisions"`).
pub const GUARD_COOLDOWN_AND_REVISIONS: &str = "std.cooldown_and_revisions";
const STATE_KEY: &str = "guard.std.cooldown_and_revisions";

/// Default post-failure cooldown in seconds (`300s`).
pub const DEFAULT_COOLDOWN_SECS: u64 = 300;
/// Default maximum `supersedes` revision depth (`3`).
pub const DEFAULT_MAX_REVISIONS: u32 = 3;
/// Default post-failure window in seconds during which `supersedes` is accepted (`900s`).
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
    /// Encode a [`PluginSpec`] targeting [`GUARD_COOLDOWN_AND_REVISIONS`].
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

    /// Validate that `cooldown_secs` and `revision_window_secs` fit within `i64::MAX`.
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
    /// Proposing agent identifier.
    pub proposer: AgentId,
    /// Action type that failed.
    pub action_type: ActionType,
    /// Optional effective `std.dedup_key` hash scoping the cooldown.
    pub dedup_key: Option<HashBytes>,
}

/// Recorded active post-failure cooldown for a `(proposer, action_type, dedup_key)` tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownEntry {
    /// Unix timestamp (seconds) until which non-waived resubmissions are rejected.
    pub until: i64,
    /// Failed proposal ID that triggered this cooldown.
    pub source_proposal: ProposalId,
    /// `true` iff `source_proposal` failed due to blocking/objection ballots.
    pub block_driven: bool,
}

/// Recorded active non-blocking post-failure cooldown (never waivable via `supersedes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonBlockingCooldownEntry {
    /// Unix timestamp (seconds) until which all resubmissions are rejected.
    pub until: i64,
    /// Non-blocking failed proposal ID that triggered this cooldown.
    pub source_proposal: ProposalId,
}

/// Persistent state stored in `State.module_state["guard.std.cooldown_and_revisions"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownGuardState {
    /// Active block-driven failure cooldowns (waivable by superseding `source_proposal`).
    pub failure_cooldowns: BTreeMap<CooldownKey, CooldownEntry>,
    /// Separate non-blocking failure cooldowns so a concurrent `block_driven` failure or
    /// superseding revision can never overwrite, shorten, or clear a non-blocking cooldown.
    #[serde(default)]
    pub non_blocking_cooldowns: BTreeMap<CooldownKey, NonBlockingCooldownEntry>,
    /// Maps each already-superseded proposal ID to its direct superseding revision.
    pub superseded_by: BTreeMap<ProposalId, ProposalId>,
    /// Tracks 1-based revision chain depth per superseding proposal ID.
    pub revision_depths: BTreeMap<ProposalId, u32>,
}

/// Standard post-failure cooldown & block-driven revision waiver [`ProposalGuard`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CooldownAndRevisionsGuard;

impl CooldownAndRevisionsGuard {
    /// Read the current [`CooldownGuardState`] from `State.module_state`.
    pub fn read_state(state: &State) -> Result<CooldownGuardState, GovernorError> {
        match state.module_state_entry(STATE_KEY) {
            Some(bytes) => from_canonical_cbor(bytes.as_slice()),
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

    /// Compute the maximum configured `revision_window_secs` across all `std.cooldown_and_revisions`
    /// guards in `constitution` so pruning never drops revision metadata still within any action's window.
    fn max_revision_window_secs(constitution: &Constitution) -> i64 {
        let mut max_w: u64 = 0;
        let consider = |spec: &PluginSpec, acc: &mut u64| {
            if spec.kind == GUARD_COOLDOWN_AND_REVISIONS
                && let Ok(c) =
                    from_canonical_cbor::<CooldownAndRevisionsConfig>(spec.config.as_slice())
            {
                *acc = (*acc).max(c.revision_window_secs);
            }
        };
        for g in &constitution.default_guards {
            consider(g, &mut max_w);
        }
        for act in constitution.actions.values() {
            for g in &act.guards {
                consider(g, &mut max_w);
            }
        }
        max_w.min(i64::MAX as u64) as i64
    }

    /// Prune expired cooldowns and aged `superseded_by` / `revision_depths` entries outside
    /// every configured `revision_window_secs`. Returns `true` if any entries were removed.
    fn prune_expired(
        state: &State,
        constitution: &Constitution,
        guard_state: &mut CooldownGuardState,
        now: i64,
    ) -> bool {
        let before = guard_state.failure_cooldowns.len()
            + guard_state.non_blocking_cooldowns.len()
            + guard_state.superseded_by.len()
            + guard_state.revision_depths.len();

        guard_state
            .failure_cooldowns
            .retain(|_, entry| now < entry.until);
        guard_state
            .non_blocking_cooldowns
            .retain(|_, entry| now < entry.until);

        let max_rev_window = Self::max_revision_window_secs(constitution);
        let is_still_within_window = |pid: &ProposalId| -> bool {
            if state.pending_proposal(pid).is_some() {
                return true;
            }
            match state.resolved_proposal(pid) {
                Some(p) => match p.status {
                    ProposalStatus::Resolved { resolved_at, .. } => {
                        now.saturating_sub(resolved_at) <= max_rev_window
                    }
                    ProposalStatus::Pending => true,
                },
                None => false,
            }
        };
        guard_state
            .superseded_by
            .retain(|prev_id, _| is_still_within_window(prev_id));
        guard_state
            .revision_depths
            .retain(|pid, _| is_still_within_window(pid));

        let after = guard_state.failure_cooldowns.len()
            + guard_state.non_blocking_cooldowns.len()
            + guard_state.superseded_by.len()
            + guard_state.revision_depths.len();
        after < before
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
        let parsed: CooldownAndRevisionsConfig = from_canonical_cbor(cfg_bytes.as_slice())
            .map_err(|e| GovernorError::InvalidPluginConfig {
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
        let cfg: CooldownAndRevisionsConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        let dedup_key =
            compute_effective_dedup_key(ctx.effective_guards, ctx.action_type, ctx.params)?;
        let mut guard_state = Self::read_state(state)?;
        let mut dirty = Self::prune_expired(state, ctx.constitution, &mut guard_state, ctx.now);

        let reject = |msg: String, retry_after: Option<i64>| GovernorError::GuardRejected {
            guard: self.id().to_owned(),
            message: msg,
            retry_after,
        };

        let ck = CooldownKey {
            proposer: ctx.proposer.clone(),
            action_type: ctx.action_type.clone(),
            dedup_key: dedup_key.map(HashBytes),
        };

        // Unconditionally enforce any active non-blocking failure cooldown first — neither
        // normal proposals nor `supersedes` revisions may waive a non-blocking failure cooldown.
        if let Some(nb) = guard_state.non_blocking_cooldowns.get(&ck)
            && ctx.now < nb.until
        {
            return Err(reject(
                format!(
                    "post-failure cooldown active until {} (non-blocking failure `{}` cannot be waived via supersedes)",
                    nb.until, nb.source_proposal
                ),
                Some(nb.until),
            ));
        }

        if let Some(prev_id) = ctx.supersedes {
            // If an active post-failure cooldown exists for this key, a `supersedes` waiver
            // is only allowed when the active cooldown itself was block-driven AND `prev_id`
            // is the exact proposal that triggered that cooldown.
            if let Some(entry) = guard_state.failure_cooldowns.get(&ck)
                && ctx.now < entry.until
            {
                if !entry.block_driven {
                    return Err(reject(
                        format!(
                            "post-failure cooldown active until {} (non-blocking failure `{}` cannot be waived via supersedes)",
                            entry.until, entry.source_proposal
                        ),
                        Some(entry.until),
                    ));
                }
                if &entry.source_proposal != prev_id {
                    return Err(reject(
                        format!(
                            "post-failure cooldown active until {} (must supersede active block-driven failure `{}`)",
                            entry.until, entry.source_proposal
                        ),
                        Some(entry.until),
                    ));
                }
            }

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
            let prev_dedup_key =
                compute_effective_dedup_key(ctx.effective_guards, &prev.action_type, &prev.params)?;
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
            // Enforce params_hash uniqueness across the entire supersedes ancestor chain
            // to prevent A -> B -> A oscillation within max_revisions.
            let mut ancestor_id = Some(prev_id);
            let mut visited = BTreeSet::new();
            while let Some(anc_id) = ancestor_id {
                if !visited.insert(anc_id.clone()) {
                    break;
                }
                if let Some(anc) = state.proposal(anc_id) {
                    if ctx.params_hash == anc.params_hash.0 {
                        return Err(reject(
                            format!(
                                "superseding proposal must materially change params_hash (matches `{anc_id}`)"
                            ),
                            None,
                        ));
                    }
                    ancestor_id = anc.supersedes.as_ref();
                } else {
                    break;
                }
            }

            guard_state
                .superseded_by
                .insert(prev_id.clone(), ctx.proposal_id.clone());
            guard_state
                .revision_depths
                .insert(ctx.proposal_id.clone(), next_depth);
            dirty = true;
        } else if let Some(entry) = guard_state.failure_cooldowns.get(&ck)
            && ctx.now < entry.until
        {
            return Err(reject(
                format!("post-failure cooldown active until {}", entry.until),
                Some(entry.until),
            ));
        }

        if dirty {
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
        let cfg: CooldownAndRevisionsConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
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
        let mut guard_state = Self::read_state(state)?;
        let mut dirty = Self::prune_expired(state, ctx.constitution, &mut guard_state, ctx.now);
        match ctx.outcome {
            ResolvedOutcome::Passed => {
                // If a superseding revision succeeded, clear the cooldown ONLY when it
                // supersedes the exact proposal that set the active cooldown.
                if let Some(sup_id) = ctx.proposal.supersedes.as_ref()
                    && guard_state
                        .failure_cooldowns
                        .get(&ck)
                        .is_some_and(|e| &e.source_proposal == sup_id)
                {
                    guard_state.failure_cooldowns.remove(&ck);
                    dirty = true;
                }
            }
            ResolvedOutcome::Failed(failure) => {
                if cfg.cooldown_secs > 0 {
                    let until = ctx.now.saturating_add(cfg.cooldown_secs as i64);
                    if !failure.block_driven {
                        // Never shorten an active non-blocking cooldown.
                        let should_update = guard_state
                            .non_blocking_cooldowns
                            .get(&ck)
                            .is_none_or(|existing| until >= existing.until);
                        if should_update {
                            guard_state.non_blocking_cooldowns.insert(
                                ck.clone(),
                                NonBlockingCooldownEntry {
                                    until,
                                    source_proposal: ctx.proposal.id.clone(),
                                },
                            );
                        }
                    } else {
                        guard_state.failure_cooldowns.insert(
                            ck,
                            CooldownEntry {
                                until,
                                source_proposal: ctx.proposal.id.clone(),
                                block_driven: true,
                            },
                        );
                    }
                    dirty = true;
                }
            }
        }
        if dirty {
            Self::write_state(state, &guard_state)?;
        }
        Ok(())
    }
}
