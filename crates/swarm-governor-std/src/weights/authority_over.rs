//! `std.authority_over` — scope-filtered `AuthorityOver` organizational weight resolver.
//!
//! Computes snapshotted voter weights from [`OrgGraph::authority_over`] edges targeting the leaf
//! group or its `SubGroupOf` ancestors, fanning out group edges to members and aggregating multiple
//! matching paths by `max` (defaulting to `1.0`).

use std::collections::{BTreeMap, BTreeSet};

use swarm_governor_core::{
    AgentId, AuthorityEdge, AuthoritySource, OrgGraph, Weight, WeightContext, WeightResolver,
};

/// Canonical plugin identifier for [`AuthorityOverWeightResolver`] (`"std.authority_over"`).
pub const WEIGHT_RESOLVER_AUTHORITY_OVER: &str = "std.authority_over";

/// Standard `AuthorityOver` weight resolver:
/// 1. Only weights agents already in `eligible`.
/// 2. Default weight `1.0` (`Weight::ONE`) if no matching `AuthorityOver` edge exists.
/// 3. Matches `AuthorityOver` from the agent or any of its effective groups to `target_group`
///    or any `SubGroupOf` ancestor of `target_group`, iff `edge.scope.is_none() || edge.scope == action_scope`.
/// 4. Group-to-member fan-out (full weight per member, not split).
/// 5. Multipath aggregation via `max`.
#[derive(Debug, Default, Clone, Copy)]
pub struct AuthorityOverWeightResolver;

impl WeightResolver for AuthorityOverWeightResolver {
    fn id(&self) -> &'static str {
        WEIGHT_RESOLVER_AUTHORITY_OVER
    }

    fn resolve_weights(
        &self,
        graph: &OrgGraph,
        ctx: &WeightContext<'_>,
        eligible: &BTreeSet<AgentId>,
    ) -> BTreeMap<AgentId, Weight> {
        let target_ancestors = graph.group_ancestors(ctx.target_group);
        if target_ancestors.is_empty() {
            // Virtual group `all_active` cannot be an `AuthorityOver` target.
            return eligible
                .iter()
                .map(|aid| (aid.clone(), Weight::ONE))
                .collect();
        }

        let relevant_edges: Vec<&AuthorityEdge> = graph
            .authority_over
            .iter()
            .filter(|edge| {
                target_ancestors.contains(&edge.target)
                    && edge
                        .scope
                        .as_deref()
                        .is_none_or(|s| ctx.action_scope == Some(s))
            })
            .collect();

        eligible
            .iter()
            .map(|agent_id| {
                let agent_groups = graph.effective_groups_of_agent(agent_id);
                let weight = relevant_edges
                    .iter()
                    .filter(|edge| match &edge.source {
                        AuthoritySource::Agent(a) => a == agent_id,
                        AuthoritySource::Group(g) => agent_groups.contains(g),
                    })
                    .map(|edge| edge.weight)
                    .max()
                    .unwrap_or(Weight::ONE);
                (agent_id.clone(), weight)
            })
            .collect()
    }
}
