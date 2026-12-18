//! Standard library of built-in [`VotingRulePlugin`] implementations.

pub mod absolute_threshold;
pub mod consensus;
pub mod relative_majority;
pub mod sociocracy;

use std::collections::BTreeMap;

use governor_core::{
    AgentId, CanonicalBytes, CanonicalValue, GovernorError, Weight, format_scaled_u128,
    from_canonical_cbor, to_canonical_cbor,
};
use serde::{Deserialize, Serialize};

pub use absolute_threshold::{AbsoluteThresholdConfig, AbsoluteThresholdRule};
pub use consensus::{ConsensusConfig, ConsensusRule};
pub use relative_majority::{RelativeMajorityConfig, RelativeMajorityRule};
pub use sociocracy::{SociocracyConfig, SociocracyRule};

pub const RULE_RELATIVE_MAJORITY: &str = "std.relative_majority";
pub const RULE_ABSOLUTE_THRESHOLD: &str = "std.absolute_threshold";
pub const RULE_CONSENSUS: &str = "std.consensus";
pub const RULE_SOCIOCRACY: &str = "std.sociocracy";

pub const FAILURE_BLOCK: &str = "block";
pub const FAILURE_PARAMOUNT_OBJECTION: &str = "paramount_objection";
pub const FAILURE_THRESHOLD_NOT_MET: &str = "threshold_not_met";
pub const FAILURE_NO_QUORUM: &str = "no_quorum";
pub const FAILURE_INSUFFICIENT_SUPPORT: &str = "insufficient_support";

/// Shared exact integer tally accumulator for all four standard voting rules
/// (permutation-invariant `u128` sums, zero floating-point arithmetic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightedTally {
    /// Count of eligible blocking ballots (`block` or `paramount_objection`).
    pub block_count: u32,
    /// `Σ w_i` for positive ballots (`approve`, `support`, or `consent`).
    pub approve_weight: u128,
    /// `Σ w_i` for explicit rejection ballots (`reject` on relative majority).
    pub reject_weight: u128,
    /// `Σ w_i` for ALL eligible ballots cast (including `abstain`, `stand_aside`, blocking).
    pub cast_weight: u128,
    /// `Σ w_i` across the snapshotted eligible voter set.
    pub eligible_weight: u128,
}

impl WeightedTally {
    pub const fn new(eligible_weight: u128) -> Self {
        Self {
            block_count: 0,
            approve_weight: 0,
            reject_weight: 0,
            cast_weight: 0,
            eligible_weight,
        }
    }

    pub fn from_weights(weights: &BTreeMap<AgentId, Weight>) -> Result<Self, GovernorError> {
        let mut eligible_weight: u128 = 0;
        for w in weights.values() {
            eligible_weight = eligible_weight
                .checked_add(w.as_u128())
                .ok_or(GovernorError::ArithmeticOverflow)?;
        }
        Ok(Self::new(eligible_weight))
    }

    pub fn to_bytes(&self) -> Result<CanonicalBytes, GovernorError> {
        Ok(CanonicalBytes(to_canonical_cbor(self)?))
    }

    pub fn from_bytes(bytes: &CanonicalBytes) -> Result<Self, GovernorError> {
        from_canonical_cbor(bytes.as_slice())
    }

    pub fn uncast_weight(&self) -> Result<u128, GovernorError> {
        self.eligible_weight
            .checked_sub(self.cast_weight)
            .ok_or(GovernorError::ArithmeticOverflow)
    }

    pub fn add_cast(&mut self, w: u128) -> Result<(), GovernorError> {
        self.cast_weight = self
            .cast_weight
            .checked_add(w)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        if self.cast_weight > self.eligible_weight {
            return Err(GovernorError::ArithmeticOverflow);
        }
        Ok(())
    }

    pub fn add_approve(&mut self, w: u128) -> Result<(), GovernorError> {
        self.approve_weight = self
            .approve_weight
            .checked_add(w)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        Ok(())
    }

    pub fn add_reject(&mut self, w: u128) -> Result<(), GovernorError> {
        self.reject_weight = self
            .reject_weight
            .checked_add(w)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        Ok(())
    }

    pub fn add_block(&mut self) -> Result<(), GovernorError> {
        self.block_count = self
            .block_count
            .checked_add(1)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        Ok(())
    }

    /// Secret-ballot-safe aggregate summary map for `gov_status`.
    pub fn summarize(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        map.insert(
            "block_count".into(),
            CanonicalValue::Int(i128::from(self.block_count)),
        );
        map.insert(
            "approve_weight".into(),
            CanonicalValue::String(format_scaled_u128(self.approve_weight)),
        );
        map.insert(
            "reject_weight".into(),
            CanonicalValue::String(format_scaled_u128(self.reject_weight)),
        );
        map.insert(
            "cast_weight".into(),
            CanonicalValue::String(format_scaled_u128(self.cast_weight)),
        );
        map.insert(
            "eligible_weight".into(),
            CanonicalValue::String(format_scaled_u128(self.eligible_weight)),
        );
        CanonicalValue::Map(map)
    }
}

pub(crate) fn validate_majority_threshold(
    plugin: &str,
    threshold: governor_core::Ratio,
) -> Result<(), GovernorError> {
    threshold.validate()?;
    if !threshold.is_at_least_half() {
        return Err(GovernorError::InvalidPluginConfig {
            plugin: plugin.to_owned(),
            message: format!("threshold `{threshold}` must be >= 1/2"),
        });
    }
    Ok(())
}
