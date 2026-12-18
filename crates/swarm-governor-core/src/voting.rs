//! Depth-bounded composable policy trees and compound tree evaluation.
//!
//! Concrete voting rules and tally representations live in [`crate::plugin::VotingRulePlugin`]
//! implementations (such as `swarm-governor-std`). The kernel owns only the policy tree combinators
//! (`Immediate`, `Leaf`, `All`, `Any`, `WeightedCombine`, `Sequential`) and exact integer
//! `WeightedCombine` evaluation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::PluginSpec;
use crate::error::GovernorError;
use crate::graph::{GroupKind, OrgGraph};
use crate::math::Weight;
use crate::types::{GroupId, SubPolicyId};

/// Maximum permitted compound nesting depth in a `Policy` tree.
pub const MAX_POLICY_COMPOUND_DEPTH: usize = 2;

/// Well-known kernel failure code when a leaf or stage has too few eligible voters.
pub const FAILURE_INSUFFICIENT_ELIGIBLE_VOTERS: &str = "insufficient_eligible_voters";

/// Well-known kernel failure code when a compound policy (`WeightedCombine` / `All` / `Any`) fails.
pub const FAILURE_COMPOUND_NOT_MET: &str = "compound_not_met";

/// Well-known kernel failure code when a passed proposal fails during `ActionModule::execute`.
pub const FAILURE_EXECUTION_FAILED: &str = "execution_failed";

/// Voter selection target for a `LeafPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoterTarget {
    /// All active members of `GroupId` (including virtual `all_active`), weighted via `WeightResolver`.
    Group(GroupId),
    /// Deterministic uniform-weight `k`-juror sample from a `GroupKind::JuryPool`.
    Sortition {
        /// Concrete `JuryPool` group from which jurors are sampled.
        pool: GroupId,
        /// Number of jurors seated (`k >= 1`).
        k: u32,
    },
}

/// Leaf decision mechanism operating over a single group or sortition jury pool,
/// delegating ballot validation and tally evaluation to a registered [`crate::plugin::VotingRulePlugin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafPolicy {
    /// Eligible voter selection target (group or sortition jury pool).
    pub target: VoterTarget,
    /// Registered [`crate::plugin::VotingRulePlugin`] ID and canonical CBOR rule config.
    pub rule: PluginSpec,
}

impl LeafPolicy {
    /// Construct a group-targeted leaf policy.
    pub fn group(group: impl Into<GroupId>, rule: PluginSpec) -> Self {
        Self {
            target: VoterTarget::Group(group.into()),
            rule,
        }
    }

    /// Construct a sortition jury leaf policy.
    pub fn sortition(pool: impl Into<GroupId>, k: u32, rule: PluginSpec) -> Self {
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

    /// Validate structural graph references for this leaf (rule config validation is
    /// delegated to `GovernorEngine` via `VotingRulePlugin::validate_config`).
    pub fn validate_structure(&self, graph: &OrgGraph) -> Result<(), GovernorError> {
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
        if self.rule.kind.trim().is_empty() {
            return Err(GovernorError::InvalidPolicy(
                "leaf policy rule.kind must be non-empty".into(),
            ));
        }
        Ok(())
    }
}

/// Composable decision policy tree (bounded to max compound nesting depth 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    /// Immediate passage with no voting (e.g., proposal-routed escalation).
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
    /// Auto-derived deterministic path identifier (e.g. `"leaf"`, `"all.0"`, `"seq.1.wc.0"`).
    pub id: SubPolicyId,
    /// Borrowed leaf policy specification.
    pub leaf: &'a LeafPolicy,
}

impl Policy {
    /// Validate policy structure, max compound nesting depth (<= 2), non-empty compounds,
    /// positive weights in `WeightedCombine`, and leaf graph references.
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
            Self::Leaf(leaf) => leaf.validate_structure(graph),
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

/// Open, plugin-extensible failure outcome returned by a voting rule or policy combinator.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FailureOutcome {
    /// Machine-readable reason code (e.g. `"no_quorum"`, `"threshold_not_met"`, `"block"`).
    pub code: String,
    /// `true` iff failure was driven by blocking/objection ballot(s) (enables revision waivers).
    pub block_driven: bool,
}

impl FailureOutcome {
    /// Construct a non-block-driven failure outcome.
    pub fn non_blocking(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            block_driven: false,
        }
    }

    /// Construct a block-driven failure outcome.
    pub fn blocking(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            block_driven: true,
        }
    }
}

/// Evaluation status of a single leaf or a compound policy node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOutcome {
    /// Decision is still open and awaiting ballots or expiry.
    Pending,
    /// Leaf or compound threshold has been satisfied.
    Passed,
    /// Leaf or compound policy failed with structured reason metadata.
    Failed(FailureOutcome),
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
            leaf_outcomes.get(&id).cloned().ok_or_else(|| {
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
                    PolicyOutcome::Failed(failure) => failed.push(failure),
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
                    PolicyOutcome::Failed(failure) => failed.push(failure),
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
                    return Ok(aggregate_failures(&failed, Some(FAILURE_COMPOUND_NOT_MET)));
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
    failed: &[FailureOutcome],
    non_block_override: Option<&str>,
) -> PolicyOutcome {
    let has_block = failed.iter().any(|f| f.block_driven);
    let has_non_block = failed.iter().any(|f| !f.block_driven);
    let block_driven = has_block && !has_non_block;
    let code = if block_driven {
        failed
            .iter()
            .find(|f| f.block_driven)
            .map(|f| f.code.clone())
            .unwrap_or_else(|| FAILURE_COMPOUND_NOT_MET.to_owned())
    } else {
        non_block_override
            .map(str::to_owned)
            .or_else(|| {
                failed
                    .iter()
                    .find(|f| !f.block_driven)
                    .map(|f| f.code.clone())
            })
            .or_else(|| failed.first().map(|f| f.code.clone()))
            .unwrap_or_else(|| FAILURE_COMPOUND_NOT_MET.to_owned())
    };
    PolicyOutcome::Failed(FailureOutcome { code, block_driven })
}
