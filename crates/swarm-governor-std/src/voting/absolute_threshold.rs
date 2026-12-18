//! `std.absolute_threshold` voting rule plugin.
//!
//! Accepts discrete `approve`, `reject`, and `abstain` ballots. Passes when
//! `approve / eligible_weight` satisfies `threshold` (strict `>` for `1/2`, inclusive `>=` above),
//! treating both non-votes and `reject`/`abstain` as non-approving weight.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use swarm_governor_core::{
    AgentId, BallotChoiceSpec, BallotInput, BallotSchema, CanonicalBytes, CanonicalValue,
    EvalContext, FAILURE_INSUFFICIENT_ELIGIBLE_VOTERS, FailureOutcome, GovernorError, PluginSpec,
    PolicyOutcome, Ratio, VotingRulePlugin, Weight, from_canonical_cbor, to_canonical_cbor,
};

use super::{
    FAILURE_THRESHOLD_NOT_MET, RULE_ABSOLUTE_THRESHOLD, WeightedTally, validate_majority_threshold,
};

/// Configuration for [`AbsoluteThresholdRule`] (`std.absolute_threshold`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbsoluteThresholdConfig {
    /// Required share of `approve_weight / eligible_weight` (must be `>= 1/2`).
    pub threshold: Ratio,
}

impl AbsoluteThresholdConfig {
    /// Construct a config with the given absolute `threshold`.
    pub fn new(threshold: Ratio) -> Self {
        Self { threshold }
    }

    /// Encode a [`PluginSpec`] targeting [`RULE_ABSOLUTE_THRESHOLD`].
    pub fn spec(threshold: Ratio) -> Result<PluginSpec, GovernorError> {
        PluginSpec::from_config(RULE_ABSOLUTE_THRESHOLD, &Self { threshold })
    }

    /// Validate that `threshold >= 1/2` and satisfies [`Ratio::validate`].
    pub fn validate(&self) -> Result<(), GovernorError> {
        validate_majority_threshold(RULE_ABSOLUTE_THRESHOLD, self.threshold)
    }
}

/// Absolute threshold rule: requires `approve_weight / eligible_weight` to meet `threshold`.
#[derive(Debug, Default, Clone, Copy)]
pub struct AbsoluteThresholdRule;

impl VotingRulePlugin for AbsoluteThresholdRule {
    fn id(&self) -> &'static str {
        RULE_ABSOLUTE_THRESHOLD
    }

    fn compile_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        let cfg: AbsoluteThresholdConfig =
            raw.deserialize_into()
                .map_err(|e| GovernorError::InvalidPluginConfig {
                    plugin: self.id().to_owned(),
                    message: e.to_string(),
                })?;
        cfg.validate()?;
        Ok(CanonicalBytes(to_canonical_cbor(&cfg)?))
    }

    fn validate_config(&self, cfg: &CanonicalBytes) -> Result<(), GovernorError> {
        let parsed: AbsoluteThresholdConfig = from_canonical_cbor(cfg.as_slice()).map_err(|e| {
            GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: e.to_string(),
            }
        })?;
        parsed.validate()
    }

    fn ballot_schema(&self, _cfg: &CanonicalBytes) -> Result<BallotSchema, GovernorError> {
        Ok(BallotSchema::discrete(vec![
            BallotChoiceSpec::simple("approve"),
            BallotChoiceSpec::simple("reject"),
            BallotChoiceSpec::simple("abstain"),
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
            GovernorError::InvalidBallot("std.absolute_threshold requires a discrete choice".into())
        })?;
        let mut tally = WeightedTally::from_bytes(tally_bytes)?;
        let w = ballot.weight.as_u128();
        tally.add_cast(w)?;
        match tag {
            "approve" => tally.add_approve(w)?,
            // On AbsoluteThreshold, `reject` and `abstain` both resist passage by staying
            // out of `approve_weight` while counting toward `cast_weight`.
            "reject" | "abstain" => {}
            other => {
                return Err(GovernorError::InvalidBallot(format!(
                    "choice `{other}` is not allowed for std.absolute_threshold"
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
        let cfg: AbsoluteThresholdConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        let tally = WeightedTally::from_bytes(tally_bytes)?;
        if tally.eligible_weight == 0 {
            return Ok(PolicyOutcome::Failed(FailureOutcome::non_blocking(
                FAILURE_INSUFFICIENT_ELIGIBLE_VOTERS,
            )));
        }

        let uncast = tally.uncast_weight()?;
        let passed_now = cfg
            .threshold
            .absolute_threshold_met(tally.approve_weight, tally.eligible_weight)?;

        if ctx.is_expired || (ctx.early_finalize && uncast == 0) {
            return Ok(if passed_now {
                PolicyOutcome::Passed
            } else {
                PolicyOutcome::Failed(FailureOutcome::non_blocking(FAILURE_THRESHOLD_NOT_MET))
            });
        }

        if !ctx.early_finalize {
            return Ok(PolicyOutcome::Pending);
        }

        if passed_now {
            return Ok(PolicyOutcome::Passed);
        }

        let best_approve = tally
            .approve_weight
            .checked_add(uncast)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        if !cfg
            .threshold
            .absolute_threshold_met(best_approve, tally.eligible_weight)?
        {
            return Ok(PolicyOutcome::Failed(FailureOutcome::non_blocking(
                FAILURE_THRESHOLD_NOT_MET,
            )));
        }

        Ok(PolicyOutcome::Pending)
    }

    fn can_still_pass(
        &self,
        cfg_bytes: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
        remaining_active_weight: u128,
        _ctx: &EvalContext,
    ) -> Result<bool, GovernorError> {
        let cfg: AbsoluteThresholdConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        let tally = WeightedTally::from_bytes(tally_bytes)?;
        if tally.eligible_weight == 0 {
            return Ok(false);
        }
        let clamped_remaining = remaining_active_weight.min(tally.uncast_weight()?);
        let max_approve = tally.approve_weight.saturating_add(clamped_remaining);
        cfg.threshold
            .absolute_threshold_met(max_approve, tally.eligible_weight)
    }

    fn summarize_tally(
        &self,
        _cfg: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
    ) -> Result<CanonicalValue, GovernorError> {
        Ok(WeightedTally::from_bytes(tally_bytes)?.summarize())
    }
}
