//! `std.relative_majority` voting rule plugin.
//!
//! Accepts discrete `approve`, `reject`, and `abstain` ballots. Passes when quorum is met and
//! `approve / (approve + reject)` satisfies `threshold` (strict `>` for `1/2`, inclusive `>=` for
//! supermajorities). Supports both pass-side and fail-side early finalization.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use swarm_governor_core::{
    AgentId, BallotChoiceSpec, BallotInput, BallotSchema, CanonicalBytes, CanonicalValue,
    EvalContext, FAILURE_INSUFFICIENT_ELIGIBLE_VOTERS, FailureOutcome, GovernorError, PluginSpec,
    PolicyOutcome, Ratio, VotingRulePlugin, Weight, from_canonical_cbor, to_canonical_cbor,
};

use super::{
    FAILURE_NO_QUORUM, FAILURE_THRESHOLD_NOT_MET, RULE_RELATIVE_MAJORITY, WeightedTally,
    validate_majority_threshold,
};

/// Configuration for [`RelativeMajorityRule`] (`std.relative_majority`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelativeMajorityConfig {
    /// Required share of `approve / (approve + reject)` (must be `>= 1/2`).
    pub threshold: Ratio,
    /// Optional leaf-level participation quorum overriding `Constitution::default_quorum()`.
    #[serde(default)]
    pub quorum: Option<Ratio>,
}

impl RelativeMajorityConfig {
    /// Construct a config with `threshold` and optional leaf `quorum`.
    pub fn new(threshold: Ratio, quorum: Option<Ratio>) -> Self {
        Self { threshold, quorum }
    }

    /// Encode a [`PluginSpec`] targeting [`RULE_RELATIVE_MAJORITY`].
    pub fn spec(threshold: Ratio, quorum: Option<Ratio>) -> Result<PluginSpec, GovernorError> {
        PluginSpec::from_config(RULE_RELATIVE_MAJORITY, &Self { threshold, quorum })
    }

    /// Validate that `threshold >= 1/2` and any `quorum` satisfies [`Ratio::validate`].
    pub fn validate(&self) -> Result<(), GovernorError> {
        validate_majority_threshold(RULE_RELATIVE_MAJORITY, self.threshold)?;
        if let Some(q) = self.quorum {
            q.validate()?;
        }
        Ok(())
    }
}

/// Relative majority / supermajority rule over `approve`, `reject`, `abstain`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RelativeMajorityRule;

impl VotingRulePlugin for RelativeMajorityRule {
    fn id(&self) -> &'static str {
        RULE_RELATIVE_MAJORITY
    }

    fn compile_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        let cfg: RelativeMajorityConfig =
            raw.deserialize_into()
                .map_err(|e| GovernorError::InvalidPluginConfig {
                    plugin: self.id().to_owned(),
                    message: e.to_string(),
                })?;
        cfg.validate()?;
        Ok(CanonicalBytes(to_canonical_cbor(&cfg)?))
    }

    fn validate_config(&self, cfg: &CanonicalBytes) -> Result<(), GovernorError> {
        let parsed: RelativeMajorityConfig = from_canonical_cbor(cfg.as_slice()).map_err(|e| {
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
            GovernorError::InvalidBallot("std.relative_majority requires a discrete choice".into())
        })?;
        let mut tally = WeightedTally::from_bytes(tally_bytes)?;
        let w = ballot.weight.as_u128();
        tally.add_cast(w)?;
        match tag {
            "approve" => tally.add_approve(w)?,
            "reject" => tally.add_reject(w)?,
            "abstain" => {}
            other => {
                return Err(GovernorError::InvalidBallot(format!(
                    "choice `{other}` is not allowed for std.relative_majority"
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
        let cfg: RelativeMajorityConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        let tally = WeightedTally::from_bytes(tally_bytes)?;
        if tally.eligible_weight == 0 {
            return Ok(PolicyOutcome::Failed(FailureOutcome::non_blocking(
                FAILURE_INSUFFICIENT_ELIGIBLE_VOTERS,
            )));
        }

        let quorum = cfg.quorum.unwrap_or(ctx.default_quorum);
        let uncast = tally.uncast_weight()?;
        let quorum_met = quorum.met_inclusive(tally.cast_weight, tally.eligible_weight)?;

        if ctx.is_expired || (ctx.early_finalize && uncast == 0) {
            if !quorum_met {
                return Ok(PolicyOutcome::Failed(FailureOutcome::non_blocking(
                    FAILURE_NO_QUORUM,
                )));
            }
            return Ok(
                if cfg
                    .threshold
                    .relative_threshold_met(tally.approve_weight, tally.reject_weight)?
                {
                    PolicyOutcome::Passed
                } else {
                    PolicyOutcome::Failed(FailureOutcome::non_blocking(FAILURE_THRESHOLD_NOT_MET))
                },
            );
        }

        if !ctx.early_finalize {
            return Ok(PolicyOutcome::Pending);
        }

        // Worst-case for Pass: quorum already met AND even if every uncast voter votes Reject, threshold holds.
        let worst_reject = tally
            .reject_weight
            .checked_add(uncast)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        if quorum_met
            && tally.approve_weight > 0
            && cfg
                .threshold
                .relative_threshold_met(tally.approve_weight, worst_reject)?
        {
            return Ok(PolicyOutcome::Passed);
        }

        // Best-case for Pass: even if every uncast voter votes Approve, threshold cannot be met.
        let best_approve = tally
            .approve_weight
            .checked_add(uncast)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        if !cfg
            .threshold
            .relative_threshold_met(best_approve, tally.reject_weight)?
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
        ctx: &EvalContext,
    ) -> Result<bool, GovernorError> {
        let cfg: RelativeMajorityConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        let tally = WeightedTally::from_bytes(tally_bytes)?;
        if tally.eligible_weight == 0 {
            return Ok(false);
        }
        let quorum = cfg.quorum.unwrap_or(ctx.default_quorum);
        let clamped_remaining = remaining_active_weight.min(tally.uncast_weight()?);
        let max_cast = tally.cast_weight.saturating_add(clamped_remaining);
        let max_approve = tally.approve_weight.saturating_add(clamped_remaining);
        Ok(quorum.met_inclusive(max_cast, tally.eligible_weight)?
            && cfg
                .threshold
                .relative_threshold_met(max_approve, tally.reject_weight)?)
    }

    fn summarize_tally(
        &self,
        _cfg: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
    ) -> Result<CanonicalValue, GovernorError> {
        Ok(WeightedTally::from_bytes(tally_bytes)?.summarize())
    }
}
