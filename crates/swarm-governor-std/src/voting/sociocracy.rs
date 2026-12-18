//! `std.sociocracy` voting rule plugin (lazy-consensus `consent` / `paramount_objection`).
//!
//! Defaults to `0/1` quorum (passes at expiry unless a voter casts a reasoned `paramount_objection`)
//! and disables pass-side early finalization while uncast weight remains.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use swarm_governor_core::{
    AgentId, BallotChoiceSpec, BallotInput, BallotSchema, CanonicalBytes, CanonicalValue,
    EvalContext, GovernorError, PluginSpec, PolicyOutcome, Ratio, VotingRulePlugin, Weight,
    from_canonical_cbor, to_canonical_cbor,
};

use super::consensus::eval_blocking_tally;
use super::{FAILURE_PARAMOUNT_OBJECTION, RULE_SOCIOCRACY, WeightedTally};

/// Configuration for [`SociocracyRule`] (`std.sociocracy`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SociocracyConfig {
    /// Defaults to `Ratio::ZERO` (lazy consensus) when `None`.
    #[serde(default)]
    pub quorum: Option<Ratio>,
}

impl SociocracyConfig {
    /// Construct a config with an optional participation `quorum`.
    pub fn new(quorum: Option<Ratio>) -> Self {
        Self { quorum }
    }

    /// Encode a [`PluginSpec`] targeting [`RULE_SOCIOCRACY`].
    pub fn spec(quorum: Option<Ratio>) -> Result<PluginSpec, GovernorError> {
        PluginSpec::from_config(RULE_SOCIOCRACY, &Self { quorum })
    }

    /// Validate that `quorum` (if set) satisfies [`Ratio::validate`].
    pub fn validate(&self) -> Result<(), GovernorError> {
        if let Some(q) = self.quorum {
            q.validate()?;
        }
        Ok(())
    }
}

/// Sociocracy rule over `consent` and blocking `paramount_objection` (requires reason).
#[derive(Debug, Default, Clone, Copy)]
pub struct SociocracyRule;

impl VotingRulePlugin for SociocracyRule {
    fn id(&self) -> &'static str {
        RULE_SOCIOCRACY
    }

    fn compile_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        let cfg: SociocracyConfig = if raw.is_null() {
            SociocracyConfig::default()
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
        let parsed: SociocracyConfig = from_canonical_cbor(cfg.as_slice()).map_err(|e| {
            GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: e.to_string(),
            }
        })?;
        parsed.validate()
    }

    fn ballot_schema(&self, _cfg: &CanonicalBytes) -> Result<BallotSchema, GovernorError> {
        Ok(BallotSchema::discrete(vec![
            BallotChoiceSpec::simple("consent"),
            BallotChoiceSpec::blocking("paramount_objection"),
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
            GovernorError::InvalidBallot("std.sociocracy requires a discrete choice".into())
        })?;
        let mut tally = WeightedTally::from_bytes(tally_bytes)?;
        let w = ballot.weight.as_u128();
        tally.add_cast(w)?;
        match tag {
            "consent" => tally.add_approve(w)?,
            "paramount_objection" => tally.add_block()?,
            other => {
                return Err(GovernorError::InvalidBallot(format!(
                    "choice `{other}` is not allowed for std.sociocracy"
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
        let cfg: SociocracyConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        let tally = WeightedTally::from_bytes(tally_bytes)?;
        // Sociocracy defaults to lazy consensus `0/1` unless overridden on the leaf.
        eval_blocking_tally(
            &tally,
            cfg.quorum.unwrap_or(Ratio::ZERO),
            Ratio::ZERO,
            FAILURE_PARAMOUNT_OBJECTION,
            ctx,
        )
    }

    fn can_still_pass(
        &self,
        cfg_bytes: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
        remaining_active_weight: u128,
        _ctx: &EvalContext,
    ) -> Result<bool, GovernorError> {
        let cfg: SociocracyConfig = from_canonical_cbor(cfg_bytes.as_slice())?;
        let tally = WeightedTally::from_bytes(tally_bytes)?;
        if tally.eligible_weight == 0 || tally.block_count > 0 {
            return Ok(false);
        }
        let quorum = cfg.quorum.unwrap_or(Ratio::ZERO);
        let clamped_remaining = remaining_active_weight.min(tally.uncast_weight()?);
        let max_cast = tally.cast_weight.saturating_add(clamped_remaining);
        quorum.met_inclusive(max_cast, tally.eligible_weight)
    }

    fn summarize_tally(
        &self,
        _cfg: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
    ) -> Result<CanonicalValue, GovernorError> {
        Ok(WeightedTally::from_bytes(tally_bytes)?.summarize())
    }
}
