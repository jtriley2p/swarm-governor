//! Exact integer-weighted voting engine and depth-bounded composable policy trees.
//!
//! Zero floating-point arithmetic: all threshold, quorum, `min_support`, and
//! `WeightedCombine` evaluations use checked `u128` cross-multiplication.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::GovernorError;
use crate::graph::{GroupKind, OrgGraph};
use crate::math::{Ratio, Weight};
use crate::types::{BallotChoice, GroupId, SubPolicyId};

/// Maximum permitted compound nesting depth in a `Policy` tree.
pub const MAX_POLICY_COMPOUND_DEPTH: usize = 2;

/// Evaluation rule applied over a leaf's eligible voters or seated sortition jury.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VotingRule {
    RelativeMajority {
        threshold: Ratio,
        quorum: Option<Ratio>,
    },
    AbsoluteThreshold {
        threshold: Ratio,
    },
    Consensus {
        quorum: Option<Ratio>,
        min_support: Ratio,
    },
    Sociocracy {
        quorum: Option<Ratio>,
    },
}

impl VotingRule {
    /// Returns the disjoint set of `BallotChoice` variants permitted by this rule.
    pub const fn allowed_choices(self) -> &'static [BallotChoice] {
        match self {
            Self::RelativeMajority { .. } | Self::AbsoluteThreshold { .. } => &[
                BallotChoice::Approve,
                BallotChoice::Reject,
                BallotChoice::Abstain,
            ],
            Self::Consensus { .. } => &[
                BallotChoice::Support,
                BallotChoice::StandAside,
                BallotChoice::Block,
            ],
            Self::Sociocracy { .. } => &[BallotChoice::Consent, BallotChoice::ParamountObjection],
        }
    }

    /// Validate rule ratios and threshold lower bounds.
    pub fn validate(self) -> Result<(), GovernorError> {
        let validate_majority_threshold = |t: Ratio| -> Result<(), GovernorError> {
            t.validate()?;
            if !t.is_at_least_half() {
                return Err(GovernorError::InvalidPolicy(format!(
                    "majority/absolute threshold `{t}` must be >= 1/2"
                )));
            }
            Ok(())
        };

        match self {
            Self::RelativeMajority { threshold, quorum } => {
                validate_majority_threshold(threshold)?;
                if let Some(q) = quorum {
                    q.validate()?;
                }
            }
            Self::AbsoluteThreshold { threshold } => {
                validate_majority_threshold(threshold)?;
            }
            Self::Consensus {
                quorum,
                min_support,
            } => {
                if let Some(q) = quorum {
                    q.validate()?;
                }
                min_support.validate()?;
            }
            Self::Sociocracy { quorum } => {
                if let Some(q) = quorum {
                    q.validate()?;
                }
            }
        }
        Ok(())
    }
}

/// Voter selection target for a `LeafPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoterTarget {
    /// All active members of `GroupId` (including virtual `all_active`), weighted via `WeightResolver`.
    Group(GroupId),
    /// Deterministic uniform-weight `k`-juror sample from a `GroupKind::JuryPool`.
    Sortition { pool: GroupId, k: u32 },
}

/// Leaf decision mechanism operating over a single group or sortition jury pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafPolicy {
    pub target: VoterTarget,
    pub rule: VotingRule,
}

impl LeafPolicy {
    /// Construct a group-targeted leaf policy.
    pub fn group(group: impl Into<GroupId>, rule: VotingRule) -> Self {
        Self {
            target: VoterTarget::Group(group.into()),
            rule,
        }
    }

    /// Construct a sortition jury leaf policy.
    pub fn sortition(pool: impl Into<GroupId>, k: u32, rule: VotingRule) -> Self {
        Self {
            target: VoterTarget::Sortition {
                pool: pool.into(),
                k,
            },
            rule,
        }
    }

    /// Target group or jury pool referenced by this leaf.
    pub fn target_group(&self) -> &GroupId {
        match &self.target {
            VoterTarget::Group(group) => group,
            VoterTarget::Sortition { pool, .. } => pool,
        }
    }

    /// Returns `true` if this leaf uses sortition sampling.
    pub const fn is_sortition(&self) -> bool {
        matches!(self.target, VoterTarget::Sortition { .. })
    }

    /// Returns the disjoint set of `BallotChoice` variants permitted on this leaf.
    pub const fn allowed_choices(&self) -> &'static [BallotChoice] {
        self.rule.allowed_choices()
    }

    /// Validate leaf ratios and graph references.
    pub fn validate(&self, graph: &OrgGraph) -> Result<(), GovernorError> {
        match &self.target {
            VoterTarget::Group(group) => {
                if !OrgGraph::is_all_active(group) && !graph.groups.contains_key(group) {
                    return Err(GovernorError::UnknownGroup(group.clone()));
                }
            }
            VoterTarget::Sortition { pool, k } => {
                if *k == 0 {
                    return Err(GovernorError::InvalidPolicy(
                        "sortition k must be >= 1".into(),
                    ));
                }
                if OrgGraph::is_all_active(pool) {
                    return Err(GovernorError::InvalidPolicy(
                        "sortition pool must be a JuryPool group, not all_active".into(),
                    ));
                }
                let group = graph
                    .groups
                    .get(pool)
                    .ok_or_else(|| GovernorError::UnknownGroup(pool.clone()))?;
                if group.kind != GroupKind::JuryPool {
                    return Err(GovernorError::InvalidPolicy(format!(
                        "sortition pool `{pool}` must have kind JuryPool"
                    )));
                }
            }
        }
        self.rule.validate()
    }
}

/// Composable decision policy tree (bounded to max compound nesting depth 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    /// Immediate passage with no voting (e.g., `builtin.escalate`).
    Immediate,
    /// Single leaf voting mechanism.
    Leaf(LeafPolicy),
    /// Passes iff every child policy passes.
    All(Vec<Policy>),
    /// Passes iff at least one child policy passes.
    Any(Vec<Policy>),
    /// Passes iff `pass_weight * 2 > total_weight` (enshrined strict majority, ties fail).
    WeightedCombine(Vec<(Policy, Weight)>),
    /// Multi-stage sequential pipeline (root-level only; each stage receives action's `ttl`).
    Sequential(Vec<Policy>),
}

/// Descriptor for a leaf policy with its auto-derived deterministic `SubPolicyId`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedLeaf<'a> {
    pub id: SubPolicyId,
    pub leaf: &'a LeafPolicy,
}

impl Policy {
    /// Validate policy structure, max compound nesting depth (<= 2), non-empty compounds,
    /// positive weights in `WeightedCombine`, and leaf graph/ratio invariants.
    pub fn validate(&self, graph: &OrgGraph) -> Result<(), GovernorError> {
        self.validate_inner(graph, 0, true)
    }

    fn validate_inner(
        &self,
        graph: &OrgGraph,
        compound_depth: usize,
        is_root: bool,
    ) -> Result<(), GovernorError> {
        let check_depth = |next_depth: usize| -> Result<(), GovernorError> {
            if next_depth > MAX_POLICY_COMPOUND_DEPTH {
                return Err(GovernorError::InvalidPolicy(format!(
                    "policy compound nesting depth exceeds maximum of {MAX_POLICY_COMPOUND_DEPTH}"
                )));
            }
            Ok(())
        };

        match self {
            Self::Immediate => {
                if !is_root {
                    return Err(GovernorError::InvalidPolicy(
                        "Immediate policy is only permitted at the root".into(),
                    ));
                }
                Ok(())
            }
            Self::Leaf(leaf) => leaf.validate(graph),
            Self::All(children) | Self::Any(children) => {
                let next_depth = compound_depth + 1;
                check_depth(next_depth)?;
                if children.is_empty() {
                    let kind = if matches!(self, Self::All(_)) {
                        "All"
                    } else {
                        "Any"
                    };
                    return Err(GovernorError::InvalidPolicy(format!(
                        "{kind} policy must have at least one child"
                    )));
                }
                for child in children {
                    child.validate_inner(graph, next_depth, false)?;
                }
                Ok(())
            }
            Self::WeightedCombine(weighted_children) => {
                let next_depth = compound_depth + 1;
                check_depth(next_depth)?;
                if weighted_children.is_empty() {
                    return Err(GovernorError::InvalidPolicy(
                        "WeightedCombine policy must have at least one child".into(),
                    ));
                }
                let mut total: u128 = 0;
                for (child, weight) in weighted_children {
                    if *weight == Weight::ZERO {
                        return Err(GovernorError::InvalidPolicy(
                            "WeightedCombine child weight must be > 0".into(),
                        ));
                    }
                    total = total
                        .checked_add(weight.as_u128())
                        .ok_or(GovernorError::ArithmeticOverflow)?;
                    child.validate_inner(graph, next_depth, false)?;
                }
                // Verify `total * 2` cannot overflow u128.
                total
                    .checked_mul(2)
                    .ok_or(GovernorError::ArithmeticOverflow)?;
                Ok(())
            }
            Self::Sequential(stages) => {
                if !is_root {
                    return Err(GovernorError::InvalidPolicy(
                        "Sequential policy is only permitted at the root".into(),
                    ));
                }
                if stages.is_empty() {
                    return Err(GovernorError::InvalidPolicy(
                        "Sequential policy must have at least one stage".into(),
                    ));
                }
                for stage in stages {
                    stage.validate_inner(graph, compound_depth + 1, false)?;
                }
                Ok(())
            }
        }
    }

    /// Returns `true` if any leaf anywhere in the policy tree uses `Sortition`.
    pub fn contains_sortition(&self) -> bool {
        match self {
            Self::Immediate => false,
            Self::Leaf(leaf) => leaf.is_sortition(),
            Self::All(cs) | Self::Any(cs) | Self::Sequential(cs) => {
                cs.iter().any(Self::contains_sortition)
            }
            Self::WeightedCombine(wcs) => wcs.iter().any(|(c, _)| c.contains_sortition()),
        }
    }

    /// Number of sequential stages (`1` for non-`Sequential` policies).
    pub fn stage_count(&self) -> usize {
        match self {
            Self::Sequential(stages) => stages.len(),
            _ => 1,
        }
    }

    /// Return the sub-policy for a given stage index (`0` for non-`Sequential` policies)
    /// along with its deterministic ID prefix.
    pub fn stage_policy(&self, stage_idx: usize) -> Option<(&Policy, String)> {
        match self {
            Self::Sequential(stages) => stages
                .get(stage_idx)
                .map(|p| (p, format!("seq.{stage_idx}"))),
            other if stage_idx == 0 => Some((other, String::new())),
            _ => None,
        }
    }

    /// Look up a leaf policy by `SubPolicyId` within `stage_idx`.
    pub fn find_stage_leaf(
        &self,
        stage_idx: usize,
        sub_policy_id: &SubPolicyId,
    ) -> Option<&LeafPolicy> {
        let (stage_policy, prefix) = self.stage_policy(stage_idx)?;
        stage_policy
            .collect_leaves(&prefix)
            .into_iter()
            .find(|il| &il.id == sub_policy_id)
            .map(|il| il.leaf)
    }

    /// Collect all leaves within a policy subtree with auto-derived deterministic `SubPolicyId`s.
    pub fn collect_leaves<'a>(&'a self, prefix: &str) -> Vec<IndexedLeaf<'a>> {
        let mut out = Vec::new();
        self.collect_leaves_into(prefix, &mut out);
        out
    }

    fn collect_leaves_into<'a>(&'a self, prefix: &str, out: &mut Vec<IndexedLeaf<'a>>) {
        match self {
            Self::Immediate => {}
            Self::Leaf(leaf) => {
                let id = if prefix.is_empty() {
                    SubPolicyId::new("leaf")
                } else {
                    SubPolicyId::new(prefix)
                };
                out.push(IndexedLeaf { id, leaf });
            }
            Self::All(children) | Self::Any(children) | Self::Sequential(children) => {
                let tag = match self {
                    Self::All(_) => "all",
                    Self::Any(_) => "any",
                    Self::Sequential(_) => "seq",
                    _ => unreachable!(),
                };
                for (i, child) in children.iter().enumerate() {
                    let next = join_prefix(prefix, &format!("{tag}.{i}"));
                    child.collect_leaves_into(&next, out);
                }
            }
            Self::WeightedCombine(children) => {
                for (i, (child, _)) in children.iter().enumerate() {
                    let next = join_prefix(prefix, &format!("wc.{i}"));
                    child.collect_leaves_into(&next, out);
                }
            }
        }
    }
}

fn join_prefix(prefix: &str, seg: &str) -> String {
    if prefix.is_empty() {
        seg.to_owned()
    } else {
        format!("{prefix}.{seg}")
    }
}

/// Exact integer tally accumulator for a single policy leaf (permutation-invariant `u128` sums).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TallyScore {
    /// Count of eligible `Block` or `ParamountObjection` ballots (`is_blocked := block_count > 0`).
    pub block_count: u32,
    /// `Σ w_i` for `Approve`, `Support`, or `Consent`.
    pub approve_weight: u128,
    /// `Σ w_i` for `Reject` (on relative majority policies).
    pub reject_weight: u128,
    /// `Σ w_i` for ALL eligible ballots cast (including `Abstain`, `StandAside`, `Block`, `ParamountObjection`).
    pub cast_weight: u128,
    /// `Σ w_i` across the snapshotted eligible voter set.
    pub eligible_weight: u128,
}

impl TallyScore {
    /// Initialize an empty tally with the given snapshotted `eligible_weight`.
    pub const fn new(eligible_weight: u128) -> Self {
        Self {
            block_count: 0,
            approve_weight: 0,
            reject_weight: 0,
            cast_weight: 0,
            eligible_weight,
        }
    }

    /// Remaining uncast eligible weight (`eligible_weight - cast_weight`).
    pub fn uncast_weight(&self) -> Result<u128, GovernorError> {
        self.eligible_weight
            .checked_sub(self.cast_weight)
            .ok_or(GovernorError::ArithmeticOverflow)
    }

    /// Apply a single valid eligible ballot of weight `weight` to this tally.
    ///
    /// Assumes `choice` has already been validated against `leaf.allowed_choices()`.
    pub fn record_ballot(
        &mut self,
        leaf: &LeafPolicy,
        choice: BallotChoice,
        weight: Weight,
    ) -> Result<(), GovernorError> {
        let w = weight.as_u128();
        self.cast_weight = self
            .cast_weight
            .checked_add(w)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        if self.cast_weight > self.eligible_weight {
            return Err(GovernorError::ArithmeticOverflow);
        }

        match choice {
            BallotChoice::Approve | BallotChoice::Support | BallotChoice::Consent => {
                self.approve_weight = self
                    .approve_weight
                    .checked_add(w)
                    .ok_or(GovernorError::ArithmeticOverflow)?;
            }
            BallotChoice::Reject => {
                // On AbsoluteThreshold, Reject resists passage by remaining out of approve_weight
                // while counting toward cast_weight (per §4.2 table).
                if !matches!(leaf.rule, VotingRule::AbsoluteThreshold { .. }) {
                    self.reject_weight = self
                        .reject_weight
                        .checked_add(w)
                        .ok_or(GovernorError::ArithmeticOverflow)?;
                }
            }
            BallotChoice::Abstain | BallotChoice::StandAside => {
                // Counts toward cast_weight (quorum) only.
            }
            BallotChoice::Block | BallotChoice::ParamountObjection => {
                self.block_count = self
                    .block_count
                    .checked_add(1)
                    .ok_or(GovernorError::ArithmeticOverflow)?;
            }
        }

        Ok(())
    }
}

/// Cause of a failed leaf or proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    Block,
    ParamountObjection,
    ThresholdNotMet,
    NoQuorum,
    InsufficientSupport,
    InsufficientEligibleVoters,
    CompoundNotMet,
}

/// Evaluation status of a single leaf or a compound policy node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOutcome {
    Pending,
    Passed,
    Failed {
        reason: FailureReason,
        /// `true` iff top-level failure was driven by blocking failure(s) without an independent non-block rejection.
        block_driven: bool,
    },
}

/// Evaluate a single leaf policy against its current `TallyScore`.
pub fn evaluate_leaf(
    leaf: &LeafPolicy,
    tally: &TallyScore,
    default_quorum: Ratio,
    early_finalize: bool,
    is_expired: bool,
) -> Result<PolicyOutcome, GovernorError> {
    if tally.eligible_weight == 0 {
        return Ok(PolicyOutcome::Failed {
            reason: FailureReason::InsufficientEligibleVoters,
            block_driven: false,
        });
    }

    match leaf.rule {
        VotingRule::RelativeMajority { threshold, quorum } => eval_relative_majority(
            tally,
            threshold,
            quorum.unwrap_or(default_quorum),
            early_finalize,
            is_expired,
        ),
        VotingRule::AbsoluteThreshold { threshold } => {
            eval_absolute_threshold(tally, threshold, early_finalize, is_expired)
        }
        VotingRule::Consensus {
            quorum,
            min_support,
        } => eval_blocking_leaf(
            tally,
            quorum.unwrap_or(default_quorum),
            min_support,
            FailureReason::Block,
            early_finalize,
            is_expired,
        ),
        VotingRule::Sociocracy { quorum } => eval_blocking_leaf(
            tally,
            // Sociocracy defaults to lazy consensus `0/1` unless overridden on the leaf.
            quorum.unwrap_or(Ratio::ZERO),
            Ratio::ZERO,
            FailureReason::ParamountObjection,
            early_finalize,
            is_expired,
        ),
    }
}

fn eval_relative_majority(
    tally: &TallyScore,
    threshold: Ratio,
    quorum: Ratio,
    early_finalize: bool,
    is_expired: bool,
) -> Result<PolicyOutcome, GovernorError> {
    let uncast = tally.uncast_weight()?;
    let quorum_met = quorum.met_inclusive(tally.cast_weight, tally.eligible_weight)?;

    if is_expired || (early_finalize && uncast == 0) {
        if !quorum_met {
            return Ok(PolicyOutcome::Failed {
                reason: FailureReason::NoQuorum,
                block_driven: false,
            });
        }
        return Ok(
            if threshold.relative_threshold_met(tally.approve_weight, tally.reject_weight)? {
                PolicyOutcome::Passed
            } else {
                PolicyOutcome::Failed {
                    reason: FailureReason::ThresholdNotMet,
                    block_driven: false,
                }
            },
        );
    }

    if !early_finalize {
        return Ok(PolicyOutcome::Pending);
    }

    // Worst-case for Pass: quorum already met AND even if every uncast voter votes Reject, threshold holds.
    let worst_reject = tally
        .reject_weight
        .checked_add(uncast)
        .ok_or(GovernorError::ArithmeticOverflow)?;
    if quorum_met
        && tally.approve_weight > 0
        && threshold.relative_threshold_met(tally.approve_weight, worst_reject)?
    {
        return Ok(PolicyOutcome::Passed);
    }

    // Best-case for Pass: even if every uncast voter votes Approve, threshold cannot be met.
    let best_approve = tally
        .approve_weight
        .checked_add(uncast)
        .ok_or(GovernorError::ArithmeticOverflow)?;
    if !threshold.relative_threshold_met(best_approve, tally.reject_weight)? {
        return Ok(PolicyOutcome::Failed {
            reason: FailureReason::ThresholdNotMet,
            block_driven: false,
        });
    }

    Ok(PolicyOutcome::Pending)
}

fn eval_absolute_threshold(
    tally: &TallyScore,
    threshold: Ratio,
    early_finalize: bool,
    is_expired: bool,
) -> Result<PolicyOutcome, GovernorError> {
    let uncast = tally.uncast_weight()?;
    let passed_now =
        threshold.absolute_threshold_met(tally.approve_weight, tally.eligible_weight)?;

    if is_expired || (early_finalize && uncast == 0) {
        return Ok(if passed_now {
            PolicyOutcome::Passed
        } else {
            PolicyOutcome::Failed {
                reason: FailureReason::ThresholdNotMet,
                block_driven: false,
            }
        });
    }

    if !early_finalize {
        return Ok(PolicyOutcome::Pending);
    }

    if passed_now {
        return Ok(PolicyOutcome::Passed);
    }

    let best_approve = tally
        .approve_weight
        .checked_add(uncast)
        .ok_or(GovernorError::ArithmeticOverflow)?;
    if !threshold.absolute_threshold_met(best_approve, tally.eligible_weight)? {
        return Ok(PolicyOutcome::Failed {
            reason: FailureReason::ThresholdNotMet,
            block_driven: false,
        });
    }

    Ok(PolicyOutcome::Pending)
}

/// Unified evaluator for blocking policies (`Consensus` and `Sociocracy`).
///
/// For `Sociocracy`, `min_support` is `Ratio::ZERO` (always met) and `block_reason` is
/// `FailureReason::ParamountObjection`.
fn eval_blocking_leaf(
    tally: &TallyScore,
    quorum: Ratio,
    min_support: Ratio,
    block_reason: FailureReason,
    early_finalize: bool,
    is_expired: bool,
) -> Result<PolicyOutcome, GovernorError> {
    let uncast = tally.uncast_weight()?;

    // Block / ParamountObjection takes precedence over NoQuorum and InsufficientSupport.
    if tally.block_count > 0 {
        return Ok(if is_expired || early_finalize {
            PolicyOutcome::Failed {
                reason: block_reason,
                block_driven: true,
            }
        } else {
            PolicyOutcome::Pending
        });
    }

    let quorum_met = quorum.met_inclusive(tally.cast_weight, tally.eligible_weight)?;
    let support_met = min_support.met_inclusive(tally.approve_weight, tally.eligible_weight)?;

    // Pass-side early finalization is DISABLED whenever uncast > 0 because an uncast voter could block/object.
    if is_expired || (early_finalize && uncast == 0) {
        if !quorum_met {
            return Ok(PolicyOutcome::Failed {
                reason: FailureReason::NoQuorum,
                block_driven: false,
            });
        }
        if !support_met {
            return Ok(PolicyOutcome::Failed {
                reason: FailureReason::InsufficientSupport,
                block_driven: false,
            });
        }
        return Ok(PolicyOutcome::Passed);
    }

    // Fail-side early finalization triggers if min_support is mathematically unreachable.
    if early_finalize {
        let best_approve = tally
            .approve_weight
            .checked_add(uncast)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        if !min_support.met_inclusive(best_approve, tally.eligible_weight)? {
            return Ok(PolicyOutcome::Failed {
                reason: FailureReason::InsufficientSupport,
                block_driven: false,
            });
        }
    }

    Ok(PolicyOutcome::Pending)
}

/// Evaluate a (non-`Sequential`) stage policy subtree given the already-evaluated outcomes of its leaves.
pub fn evaluate_policy_tree(
    policy: &Policy,
    prefix: &str,
    leaf_outcomes: &BTreeMap<SubPolicyId, PolicyOutcome>,
    early_finalize: bool,
    is_expired: bool,
) -> Result<PolicyOutcome, GovernorError> {
    match policy {
        Policy::Immediate => Ok(PolicyOutcome::Passed),
        Policy::Leaf(_) => {
            let id = if prefix.is_empty() {
                SubPolicyId::new("leaf")
            } else {
                SubPolicyId::new(prefix)
            };
            leaf_outcomes.get(&id).copied().ok_or_else(|| {
                GovernorError::InvalidPolicy(format!("missing evaluated leaf `{id}`"))
            })
        }
        Policy::All(children) | Policy::Any(children) => {
            let is_all = matches!(policy, Policy::All(_));
            let tag = if is_all { "all" } else { "any" };
            let mut any_pending = false;
            let mut any_passed = false;
            let mut failed = Vec::new();

            for (i, child) in children.iter().enumerate() {
                let next = join_prefix(prefix, &format!("{tag}.{i}"));
                match evaluate_policy_tree(child, &next, leaf_outcomes, early_finalize, is_expired)?
                {
                    PolicyOutcome::Pending => any_pending = true,
                    PolicyOutcome::Passed => any_passed = true,
                    PolicyOutcome::Failed {
                        reason,
                        block_driven,
                    } => failed.push((reason, block_driven)),
                }
            }

            if is_all {
                if !failed.is_empty() && (early_finalize || !any_pending || is_expired) {
                    return Ok(aggregate_failures(&failed, None));
                }
                Ok(if !any_pending {
                    PolicyOutcome::Passed
                } else {
                    PolicyOutcome::Pending
                })
            } else {
                if any_passed && (early_finalize || !any_pending || is_expired) {
                    return Ok(PolicyOutcome::Passed);
                }
                Ok(if !any_pending {
                    aggregate_failures(&failed, None)
                } else {
                    PolicyOutcome::Pending
                })
            }
        }
        Policy::WeightedCombine(children) => {
            let mut total_weight: u128 = 0;
            let mut pass_weight: u128 = 0;
            let mut pending_weight: u128 = 0;
            let mut failed = Vec::new();

            for (i, (child, weight)) in children.iter().enumerate() {
                let w = weight.as_u128();
                total_weight = total_weight
                    .checked_add(w)
                    .ok_or(GovernorError::ArithmeticOverflow)?;
                let next = join_prefix(prefix, &format!("wc.{i}"));
                match evaluate_policy_tree(child, &next, leaf_outcomes, early_finalize, is_expired)?
                {
                    PolicyOutcome::Passed => {
                        pass_weight = pass_weight
                            .checked_add(w)
                            .ok_or(GovernorError::ArithmeticOverflow)?;
                    }
                    PolicyOutcome::Pending => {
                        pending_weight = pending_weight
                            .checked_add(w)
                            .ok_or(GovernorError::ArithmeticOverflow)?;
                    }
                    PolicyOutcome::Failed {
                        reason,
                        block_driven,
                    } => failed.push((reason, block_driven)),
                }
            }

            let pass_double = pass_weight
                .checked_mul(2)
                .ok_or(GovernorError::ArithmeticOverflow)?;
            let best_pass_double = pass_weight
                .checked_add(pending_weight)
                .and_then(|v| v.checked_mul(2))
                .ok_or(GovernorError::ArithmeticOverflow)?;

            // Enshrined strict majority: pass_weight * 2 > total_weight (ties fail).
            if early_finalize || pending_weight == 0 || is_expired {
                if pass_double > total_weight {
                    return Ok(PolicyOutcome::Passed);
                }
                if pending_weight == 0 || is_expired || best_pass_double <= total_weight {
                    return Ok(aggregate_failures(
                        &failed,
                        Some(FailureReason::CompoundNotMet),
                    ));
                }
            }

            Ok(PolicyOutcome::Pending)
        }
        Policy::Sequential(_) => Err(GovernorError::InvalidPolicy(
            "Sequential must be evaluated stage-by-stage via Policy::stage_policy".into(),
        )),
    }
}

/// Aggregate failed child outcomes into a single `PolicyOutcome::Failed`.
///
/// `block_driven` is `true` iff at least one failed child is block-driven AND zero failed
/// children had an independent non-block failure.
fn aggregate_failures(
    failed: &[(FailureReason, bool)],
    non_block_override: Option<FailureReason>,
) -> PolicyOutcome {
    let has_block = failed.iter().any(|(_, bd)| *bd);
    let has_non_block = failed.iter().any(|(_, bd)| !*bd);
    let block_driven = has_block && !has_non_block;
    let reason = if block_driven {
        if failed.iter().any(|(r, _)| *r == FailureReason::Block) {
            FailureReason::Block
        } else if failed
            .iter()
            .any(|(r, _)| *r == FailureReason::ParamountObjection)
        {
            FailureReason::ParamountObjection
        } else {
            failed
                .first()
                .map(|(r, _)| *r)
                .unwrap_or(FailureReason::CompoundNotMet)
        }
    } else {
        non_block_override
            .or_else(|| failed.first().map(|(r, _)| *r))
            .unwrap_or(FailureReason::CompoundNotMet)
    };
    PolicyOutcome::Failed {
        reason,
        block_driven,
    }
}
