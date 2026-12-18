//! `std.consensus` voting rule plugin.
//!
//! Accepts discrete `support`, `stand_aside`, and blocking `block` (reason required) ballots.
//! Any single `block` fails the leaf (taking precedence over quorum/support); pass-side early
//! finalization is disabled while uncast weight remains so late blocks are never cut off.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use swarm_governor_core::{
    AgentId, BallotChoiceSpec, BallotInput, BallotSchema, CanonicalBytes, CanonicalValue,
    EvalContext, FAILURE_INSUFFICIENT_ELIGIBLE_VOTERS, FailureOutcome, GovernorError, PluginSpec,
    PolicyOutcome, Ratio, VotingRulePlugin, Weight, from_canonical_cbor, to_canonical_cbor,
};

use super::{
    FAILURE_BLOCK, FAILURE_INSUFFICIENT_SUPPORT, FAILURE_NO_QUORUM, RULE_CONSENSUS, WeightedTally,
};

/// Configuration for [`ConsensusRule`] (`std.consensus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsensusConfig {
    /// Optional leaf-level participation quorum overriding `Constitution::default_quorum()`.
    #[serde(default)]
    pub quorum: Option<Ratio>,
    /// Minimum `support / eligible_weight` required to pass (defaults to `0/1`).
    #[serde(default = "default_min_support")]
    pub min_support: Ratio,
}

const fn default_min_support() -> Ratio {
    Ratio::ZERO
}

impl ConsensusConfig {
    /// Construct a config with optional `quorum` and `min_support`.
    pub fn new(quorum: Option<Ratio>, min_support: Ratio) -> Self {
        Self {
            quorum,
            min_support,
        }
    }

    /// Encode a [`PluginSpec`] targeting [`RULE_CONSENSUS`].
    pub fn spec(quorum: Option<Ratio>, min_support: Ratio) -> Result<PluginSpec, GovernorError> {
        PluginSpec::from_config(
            RULE_CONSENSUS,
            &Self {
                quorum,
                min_support,
            },
        )
    }

    /// Validate that `quorum` (if set) and `min_support` satisfy [`Ratio::validate`].
    pub fn validate(&self) -> Result<(), GovernorError> {
        if let Some(q) = self.quorum {
            q.validate()?;
        }
        self.min_support.validate()
    }
}

/// Consensus rule over `support`, `stand_aside`, and blocking `block` (requires reason).
#[derive(Debug, Default, Clone, Copy)]
pub struct ConsensusRule;

impl VotingRulePlugin for ConsensusRule {
    fn id(&self) -> &'static str {
        RULE_CONSENSUS
    }

    fn compile_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        let cfg: ConsensusConfig = if raw.is_null() {
            ConsensusConfig::new(None, Ratio::ZERO)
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

    fn validate_config(&self, cfg: &CanonicalBytes) -> Result<(), GovernorError> {
        let parsed: ConsensusConfig = from_canonical_cbor(cfg.as_slice()).map_err(|e| {
            GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: e.to_string(),
            }
        })?;
        parsed.validate()
    }

    fn ballot_schema(&self, _cfg: &CanonicalBytes) -> Result<BallotSchema, GovernorError> {
        Ok(BallotSchema::discrete(vec![
            BallotChoiceSpec::simple("support"),
            BallotChoiceSpec::simple("stand_aside"),
            BallotChoiceSpec::blocking("block"),
        ]))
    }

    fn init_tally(
        &self,
        _cfg: &CanonicalBytes,
        weights: &BTreeMap<AgentId, Weight>,
    ) -> Result<CanonicalBytes, GovernorError> {
        WeightedTally::from_weights(weights)?.to_bytes()
    }

    fn record_ballot(
        &self,
        _cfg: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
        ballot: &BallotInput<'_>,
    ) -> Result<CanonicalBytes, GovernorError> {
        let tag = ballot.value.as_choice().ok_or_else(|| {
            GovernorError::InvalidBallot("std.consensus requires a discrete choice".into())
        })?;
        let mut tally = WeightedTally::from_bytes(tally_bytes)?;
        let w = ballot.weight.as_u128();
        tally.add_cast(w)?;
        match tag {
            "support" => tally.add_approve(w)?,
            "stand_aside" => {}
            "block" => tally.add_block()?,
            other => {
                return Err(GovernorError::InvalidBallot(format!(
                    "choice `{other}` is not allowed for std.consensus"
                )));
            }
        }
        tally.to_bytes()
    }

    fn evaluate(
        &self,
        cfg_bytes: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
        ctx: &EvalContext,
    ) -> Result<PolicyOutcome, GovernorError> {
        let cfg: ConsensusConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        let tally = WeightedTally::from_bytes(tally_bytes)?;
        eval_blocking_tally(
            &tally,
            cfg.quorum.unwrap_or(ctx.default_quorum),
            cfg.min_support,
            FAILURE_BLOCK,
            ctx,
        )
    }

    fn can_still_pass(
        &self,
        cfg_bytes: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
        remaining_active_weight: u128,
        ctx: &EvalContext,
    ) -> Result<bool, GovernorError> {
        let cfg: ConsensusConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        let tally = WeightedTally::from_bytes(tally_bytes)?;
        if tally.eligible_weight == 0 || tally.block_count > 0 {
            return Ok(false);
        }
        let quorum = cfg.quorum.unwrap_or(ctx.default_quorum);
        let clamped_remaining = remaining_active_weight.min(tally.uncast_weight()?);
        let max_cast = tally.cast_weight.saturating_add(clamped_remaining);
        let max_approve = tally.approve_weight.saturating_add(clamped_remaining);
        Ok(quorum.met_inclusive(max_cast, tally.eligible_weight)?
            && cfg
                .min_support
                .met_inclusive(max_approve, tally.eligible_weight)?)
    }

    fn summarize_tally(
        &self,
        _cfg: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
    ) -> Result<CanonicalValue, GovernorError> {
        Ok(WeightedTally::from_bytes(tally_bytes)?.summarize())
    }
}

/// Shared evaluator for blocking rules (`std.consensus` and `std.sociocracy`).
pub(crate) fn eval_blocking_tally(
    tally: &WeightedTally,
    quorum: Ratio,
    min_support: Ratio,
    block_code: &str,
    ctx: &EvalContext,
) -> Result<PolicyOutcome, GovernorError> {
    if tally.eligible_weight == 0 {
        return Ok(PolicyOutcome::Failed(FailureOutcome::non_blocking(
            FAILURE_INSUFFICIENT_ELIGIBLE_VOTERS,
        )));
    }

    let uncast = tally.uncast_weight()?;

    // Block / ParamountObjection takes precedence over NoQuorum and InsufficientSupport.
    if tally.block_count > 0 {
        return Ok(if ctx.is_expired || ctx.early_finalize {
            PolicyOutcome::Failed(FailureOutcome::blocking(block_code))
        } else {
            PolicyOutcome::Pending
        });
    }

    let quorum_met = quorum.met_inclusive(tally.cast_weight, tally.eligible_weight)?;
    let support_met = min_support.met_inclusive(tally.approve_weight, tally.eligible_weight)?;

    // Pass-side early finalization is DISABLED whenever uncast > 0 because an uncast voter could block/object.
    if ctx.is_expired || (ctx.early_finalize && uncast == 0) {
        if !quorum_met {
            return Ok(PolicyOutcome::Failed(FailureOutcome::non_blocking(
                FAILURE_NO_QUORUM,
            )));
        }
        if !support_met {
            return Ok(PolicyOutcome::Failed(FailureOutcome::non_blocking(
                FAILURE_INSUFFICIENT_SUPPORT,
            )));
        }
        return Ok(PolicyOutcome::Passed);
    }

    // Fail-side early finalization triggers if min_support is mathematically unreachable.
    if ctx.early_finalize {
        let best_approve = tally
            .approve_weight
            .checked_add(uncast)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        if !min_support.met_inclusive(best_approve, tally.eligible_weight)? {
            return Ok(PolicyOutcome::Failed(FailureOutcome::non_blocking(
                FAILURE_INSUFFICIENT_SUPPORT,
            )));
        }
    }

    Ok(PolicyOutcome::Pending)
}
