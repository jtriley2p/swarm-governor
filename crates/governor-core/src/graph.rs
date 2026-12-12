//! Organizational Graph (`OrgGraph`), hard structural invariants, `WeightResolver`, and deterministic sortition.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::error::GovernorError;
use crate::math::Weight;
use crate::types::{AgentId, GroupId, Hash, PqcPublicKey, ProposalId, SubPolicyId};

/// Built-in reserved virtual group matching every `Agent` with `status == Active`.
///
/// May be referenced in `proposers` or leaf policies, but cannot appear as a graph node or edge endpoint.
pub const ALL_ACTIVE_GROUP: &str = "all_active";

/// Operational lifecycle status of an `Agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Active,
    Suspended { until: i64 },
    Expelled,
}

impl AgentStatus {
    #[inline]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    #[inline]
    pub const fn is_expelled(self) -> bool {
        matches!(self, Self::Expelled)
    }
}

/// Operational agent node in `OrgGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentNode {
    pub id: AgentId,
    pub pubkey: PqcPublicKey,
    pub status: AgentStatus,
    pub strikes: u32,
    pub metadata: BTreeMap<String, String>,
}

/// Organizational unit kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    Pod,
    Role,
    JuryPool,
    Council,
}

/// Organizational group node in `OrgGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupNode {
    pub id: GroupId,
    pub kind: GroupKind,
    pub metadata: BTreeMap<String, String>,
}

/// Source principal of an `AuthorityOver` edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthoritySource {
    Agent(AgentId),
    Group(GroupId),
}

/// Weighted authority edge `(Agent | Group) -> Group` with optional static constitutional `scope`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AuthorityEdge {
    pub source: AuthoritySource,
    pub target: GroupId,
    pub weight: Weight,
    pub scope: Option<String>,
}

/// Runtime graph mutation permitted only to `HumanRoot` principals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanGraphMutation {
    AddGroup(GroupNode),
    AddMemberOf {
        agent_id: AgentId,
        group_id: GroupId,
    },
    RemoveMemberOf {
        agent_id: AgentId,
        group_id: GroupId,
    },
    AddSubGroupOf {
        child: GroupId,
        parent: GroupId,
    },
    RemoveSubGroupOf {
        child: GroupId,
        parent: GroupId,
    },
    AddAuthorityOver(AuthorityEdge),
    RemoveAuthorityOver(AuthorityEdge),
    AddIsolatedFrom {
        group_a: GroupId,
        group_b: GroupId,
    },
    RemoveIsolatedFrom {
        group_a: GroupId,
        group_b: GroupId,
    },
}

/// Typed directed multigraph representing the swarm's organizational structure.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgGraph {
    pub agents: BTreeMap<AgentId, AgentNode>,
    pub groups: BTreeMap<GroupId, GroupNode>,
    /// `MemberOf`: `Agent -> Set<Group>`.
    pub member_of: BTreeMap<AgentId, BTreeSet<GroupId>>,
    /// `SubGroupOf`: `child Group -> Set<parent Group>` (strict DAG).
    pub sub_group_of: BTreeMap<GroupId, BTreeSet<GroupId>>,
    /// `AuthorityOver`: `(Agent | Group) -> Group` with weight & optional static scope.
    pub authority_over: BTreeSet<AuthorityEdge>,
    /// `IsolatedFrom`: canonical unordered pairs `(min_group, max_group)`.
    pub isolated_from: BTreeSet<(GroupId, GroupId)>,
}

impl OrgGraph {
    /// Create an empty `OrgGraph`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Canonicalize an unordered `IsolatedFrom` pair `(a, b)`.
    pub fn canonical_pair(a: GroupId, b: GroupId) -> Result<(GroupId, GroupId), GovernorError> {
        if a == b {
            return Err(GovernorError::IsolationViolation(format!(
                "IsolatedFrom self-loop forbidden on group `{a}`"
            )));
        }
        if a < b { Ok((a, b)) } else { Ok((b, a)) }
    }

    /// Check if `group_id` is the reserved virtual group `all_active`.
    #[inline]
    pub fn is_all_active(group_id: &GroupId) -> bool {
        group_id.as_str() == ALL_ACTIVE_GROUP
    }

    /// Validate all hard structural invariants on `OrgGraph`:
    /// 1. Reserved `all_active` never appears as a node or edge endpoint.
    /// 2. All edge endpoints refer to existing nodes; agent pubkeys are ML-DSA-65 and unique.
    /// 3. `SubGroupOf` is an acyclic DAG.
    /// 4. `IsolatedFrom` has no self-loops and is canonically ordered; no `Agent` belongs
    ///    (directly via `MemberOf` or transitively via `SubGroupOf`) to two isolated groups.
    /// 5. All `AuthorityOver` weights satisfy `0 < weight <= max_weight`.
    pub fn validate(&self, max_weight: Weight) -> Result<(), GovernorError> {
        // 1. Validate group nodes.
        for (gid, node) in &self.groups {
            if Self::is_all_active(gid) {
                return Err(GovernorError::ReservedGroupName(gid.clone()));
            }
            if gid != &node.id {
                return Err(GovernorError::InvalidConstitution(format!(
                    "group map key `{gid}` mismatches node id `{}`",
                    node.id
                )));
            }
        }

        // 2. Validate agent nodes and public key uniqueness / algorithm.
        let mut seen_pks = BTreeSet::new();
        for (aid, node) in &self.agents {
            if aid != &node.id {
                return Err(GovernorError::InvalidConstitution(format!(
                    "agent map key `{aid}` mismatches node id `{}`",
                    node.id
                )));
            }
            if !matches!(node.pubkey, PqcPublicKey::MlDsa65(_)) {
                return Err(GovernorError::SignatureAlgorithmMismatch);
            }
            if !seen_pks.insert(&node.pubkey) {
                return Err(GovernorError::DuplicateOrRevokedPublicKey);
            }
        }

        // 3. Validate `MemberOf` endpoints.
        for (aid, groups) in &self.member_of {
            if !self.agents.contains_key(aid) {
                return Err(GovernorError::UnknownAgent(aid.clone()));
            }
            for gid in groups {
                if Self::is_all_active(gid) {
                    return Err(GovernorError::ReservedGroupName(gid.clone()));
                }
                if !self.groups.contains_key(gid) {
                    return Err(GovernorError::UnknownGroup(gid.clone()));
                }
            }
        }

        // 4. Validate `SubGroupOf` endpoints and DAG acyclicity (Kahn's algorithm / DFS 3-color).
        for (child, parents) in &self.sub_group_of {
            if Self::is_all_active(child) {
                return Err(GovernorError::ReservedGroupName(child.clone()));
            }
            if !self.groups.contains_key(child) {
                return Err(GovernorError::UnknownGroup(child.clone()));
            }
            for parent in parents {
                if Self::is_all_active(parent) {
                    return Err(GovernorError::ReservedGroupName(parent.clone()));
                }
                if !self.groups.contains_key(parent) {
                    return Err(GovernorError::UnknownGroup(parent.clone()));
                }
                if child == parent {
                    return Err(GovernorError::SubGroupCycle(child.clone()));
                }
            }
        }
        self.check_subgroup_dag()?;

        // 5. Validate `AuthorityOver` endpoints and weight bounds.
        for edge in &self.authority_over {
            match &edge.source {
                AuthoritySource::Agent(aid) => {
                    if !self.agents.contains_key(aid) {
                        return Err(GovernorError::UnknownAgent(aid.clone()));
                    }
                }
                AuthoritySource::Group(gid) => {
                    if Self::is_all_active(gid) {
                        return Err(GovernorError::ReservedGroupName(gid.clone()));
                    }
                    if !self.groups.contains_key(gid) {
                        return Err(GovernorError::UnknownGroup(gid.clone()));
                    }
                }
            }
            if Self::is_all_active(&edge.target) {
                return Err(GovernorError::ReservedGroupName(edge.target.clone()));
            }
            if !self.groups.contains_key(&edge.target) {
                return Err(GovernorError::UnknownGroup(edge.target.clone()));
            }
            if edge.weight == Weight::ZERO || edge.weight > max_weight {
                return Err(GovernorError::WeightOutOfBounds(edge.weight.raw()));
            }
        }

        // 6. Validate `IsolatedFrom` endpoints, no self-loops, canonical ordering, and transitive disjointness.
        for (ga, gb) in &self.isolated_from {
            if Self::is_all_active(ga) {
                return Err(GovernorError::ReservedGroupName(ga.clone()));
            }
            if Self::is_all_active(gb) {
                return Err(GovernorError::ReservedGroupName(gb.clone()));
            }
            if !self.groups.contains_key(ga) {
                return Err(GovernorError::UnknownGroup(ga.clone()));
            }
            if !self.groups.contains_key(gb) {
                return Err(GovernorError::UnknownGroup(gb.clone()));
            }
            if ga == gb {
                return Err(GovernorError::IsolationViolation(format!(
                    "IsolatedFrom self-loop on `{ga}`"
                )));
            }
            if ga > gb {
                return Err(GovernorError::IsolationViolation(format!(
                    "IsolatedFrom pair ({ga}, {gb}) must be canonically ordered"
                )));
            }
        }

        // Check every agent's transitive group membership against every `IsolatedFrom` pair.
        for aid in self.agents.keys() {
            let eff = self.effective_groups_of_agent(aid);
            for (ga, gb) in &self.isolated_from {
                if eff.contains(ga) && eff.contains(gb) {
                    return Err(GovernorError::IsolationViolation(format!(
                        "agent `{aid}` belongs to isolated groups `{ga}` and `{gb}`"
                    )));
                }
            }
        }

        Ok(())
    }

    fn check_subgroup_dag(&self) -> Result<(), GovernorError> {
        // 0 = unvisited, 1 = visiting (on stack), 2 = visited
        let mut color: BTreeMap<&GroupId, u8> = BTreeMap::new();
        for gid in self.groups.keys() {
            if color.get(gid).copied().unwrap_or(0) == 0 {
                self.dfs_cycle(gid, &mut color)?;
            }
        }
        Ok(())
    }

    fn dfs_cycle<'a>(
        &'a self,
        node: &'a GroupId,
        color: &mut BTreeMap<&'a GroupId, u8>,
    ) -> Result<(), GovernorError> {
        color.insert(node, 1);
        if let Some(parents) = self.sub_group_of.get(node) {
            for parent in parents {
                match color.get(parent).copied().unwrap_or(0) {
                    1 => return Err(GovernorError::SubGroupCycle(parent.clone())),
                    0 => self.dfs_cycle(parent, color)?,
                    _ => {}
                }
            }
        }
        color.insert(node, 2);
        Ok(())
    }

    /// Return `group` and all of its transitive `SubGroupOf` ancestors.
    pub fn group_ancestors(&self, group: &GroupId) -> BTreeSet<GroupId> {
        let mut visited = BTreeSet::new();
        if Self::is_all_active(group) || !self.groups.contains_key(group) {
            return visited;
        }
        let mut queue = VecDeque::new();
        visited.insert(group.clone());
        queue.push_back(group.clone());
        while let Some(curr) = queue.pop_front() {
            if let Some(parents) = self.sub_group_of.get(&curr) {
                for p in parents {
                    if visited.insert(p.clone()) {
                        queue.push_back(p.clone());
                    }
                }
            }
        }
        visited
    }

    /// Return all groups an agent belongs to directly (`MemberOf`) or transitively (`SubGroupOf`).
    pub fn effective_groups_of_agent(&self, agent_id: &AgentId) -> BTreeSet<GroupId> {
        let mut result = BTreeSet::new();
        let mut queue = VecDeque::new();
        if let Some(direct) = self.member_of.get(agent_id) {
            for g in direct {
                if result.insert(g.clone()) {
                    queue.push_back(g.clone());
                }
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(parents) = self.sub_group_of.get(&curr) {
                for p in parents {
                    if result.insert(p.clone()) {
                        queue.push_back(p.clone());
                    }
                }
            }
        }
        result
    }

    /// Returns `true` if `group` is a `JuryPool` or has a `JuryPool` ancestor via `SubGroupOf`.
    pub fn is_or_under_jury_pool(&self, group: &GroupId) -> bool {
        for anc in self.group_ancestors(group) {
            if let Some(node) = self.groups.get(&anc)
                && node.kind == GroupKind::JuryPool
            {
                return true;
            }
        }
        false
    }

    /// Returns `true` if `agent_id` is currently `Active` and a member of `group_id`
    /// (including `all_active`, direct `MemberOf`, or transitive `SubGroupOf`).
    pub fn is_active_member_of(&self, agent_id: &AgentId, group_id: &GroupId) -> bool {
        let Some(agent) = self.agents.get(agent_id) else {
            return false;
        };
        if !agent.status.is_active() {
            return false;
        }
        if Self::is_all_active(group_id) {
            return true;
        }
        self.effective_groups_of_agent(agent_id).contains(group_id)
    }

    /// Return all `Active` agents belonging to `group_id` (directly, transitively via `SubGroupOf`,
    /// or via the built-in virtual group `all_active`).
    pub fn active_members_of_group(&self, group_id: &GroupId) -> BTreeSet<AgentId> {
        if Self::is_all_active(group_id) {
            return self
                .agents
                .values()
                .filter(|a| a.status.is_active())
                .map(|a| a.id.clone())
                .collect();
        }
        self.agents
            .values()
            .filter(|a| {
                a.status.is_active() && self.effective_groups_of_agent(&a.id).contains(group_id)
            })
            .map(|a| a.id.clone())
            .collect()
    }

    /// Returns `true` if any agent's current or revoked public key matches `pubkey`.
    pub fn contains_pubkey(&self, pubkey: &PqcPublicKey) -> bool {
        self.agents.values().any(|a| &a.pubkey == pubkey)
    }

    /// Apply a `HumanGraphMutation` atomically (returns an error if any hard invariant would break).
    pub fn apply_human_mutation(
        &mut self,
        mutation: &HumanGraphMutation,
        max_weight: Weight,
    ) -> Result<(), GovernorError> {
        let mut next = self.clone();
        match mutation {
            HumanGraphMutation::AddGroup(group) => {
                if Self::is_all_active(&group.id) {
                    return Err(GovernorError::ReservedGroupName(group.id.clone()));
                }
                if next.groups.contains_key(&group.id) {
                    return Err(GovernorError::DuplicateGroup(group.id.clone()));
                }
                next.groups.insert(group.id.clone(), group.clone());
            }
            HumanGraphMutation::AddMemberOf { agent_id, group_id } => {
                if !next.agents.contains_key(agent_id) {
                    return Err(GovernorError::UnknownAgent(agent_id.clone()));
                }
                if Self::is_all_active(group_id) {
                    return Err(GovernorError::ReservedGroupName(group_id.clone()));
                }
                if !next.groups.contains_key(group_id) {
                    return Err(GovernorError::UnknownGroup(group_id.clone()));
                }
                next.member_of
                    .entry(agent_id.clone())
                    .or_default()
                    .insert(group_id.clone());
            }
            HumanGraphMutation::RemoveMemberOf { agent_id, group_id } => {
                if !next.agents.contains_key(agent_id) {
                    return Err(GovernorError::UnknownAgent(agent_id.clone()));
                }
                if let Some(set) = next.member_of.get_mut(agent_id) {
                    set.remove(group_id);
                    if set.is_empty() {
                        next.member_of.remove(agent_id);
                    }
                }
            }
            HumanGraphMutation::AddSubGroupOf { child, parent } => {
                if Self::is_all_active(child) {
                    return Err(GovernorError::ReservedGroupName(child.clone()));
                }
                if Self::is_all_active(parent) {
                    return Err(GovernorError::ReservedGroupName(parent.clone()));
                }
                if !next.groups.contains_key(child) {
                    return Err(GovernorError::UnknownGroup(child.clone()));
                }
                if !next.groups.contains_key(parent) {
                    return Err(GovernorError::UnknownGroup(parent.clone()));
                }
                next.sub_group_of
                    .entry(child.clone())
                    .or_default()
                    .insert(parent.clone());
            }
            HumanGraphMutation::RemoveSubGroupOf { child, parent } => {
                if let Some(set) = next.sub_group_of.get_mut(child) {
                    set.remove(parent);
                    if set.is_empty() {
                        next.sub_group_of.remove(child);
                    }
                }
            }
            HumanGraphMutation::AddAuthorityOver(edge) => {
                next.authority_over.insert(edge.clone());
            }
            HumanGraphMutation::RemoveAuthorityOver(edge) => {
                next.authority_over.remove(edge);
            }
            HumanGraphMutation::AddIsolatedFrom { group_a, group_b } => {
                let pair = Self::canonical_pair(group_a.clone(), group_b.clone())?;
                next.isolated_from.insert(pair);
            }
            HumanGraphMutation::RemoveIsolatedFrom { group_a, group_b } => {
                let pair = Self::canonical_pair(group_a.clone(), group_b.clone())?;
                next.isolated_from.remove(&pair);
            }
        }
        next.validate(max_weight)?;
        *self = next;
        Ok(())
    }
}

/// Context passed into `WeightResolver` when snapshotting voter weights for a leaf policy.
#[derive(Debug, Clone, Copy)]
pub struct WeightContext<'a> {
    pub target_group: &'a GroupId,
    pub action_scope: Option<&'a str>,
}

/// Pluggable pure trait for resolving snapshotted voter weights over `OrgGraph`.
pub trait WeightResolver {
    fn resolve_weights(
        &self,
        graph: &OrgGraph,
        ctx: &WeightContext<'_>,
        eligible: &BTreeSet<AgentId>,
    ) -> BTreeMap<AgentId, Weight>;
}

/// Default v1 `AuthorityOver` weight resolver per §3 of `sketch.md`:
/// 1. Only weights agents already in `eligible`.
/// 2. Default weight `1.0` (`Weight::ONE`) if no matching `AuthorityOver` edge exists.
/// 3. Matches `AuthorityOver` from the agent or any of its effective groups to `target_group`
///    or any `SubGroupOf` ancestor of `target_group`, iff `edge.scope.is_none() || edge.scope == action_scope`.
/// 4. Group-to-member fan-out (full weight per member, not split).
/// 5. Multipath aggregation via `max`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultWeightResolver;

impl WeightResolver for DefaultWeightResolver {
    fn resolve_weights(
        &self,
        graph: &OrgGraph,
        ctx: &WeightContext<'_>,
        eligible: &BTreeSet<AgentId>,
    ) -> BTreeMap<AgentId, Weight> {
        let target_ancestors = graph.group_ancestors(ctx.target_group);
        let mut weights = BTreeMap::new();

        for agent_id in eligible {
            if target_ancestors.is_empty() {
                // Virtual group `all_active` cannot be an `AuthorityOver` target.
                weights.insert(agent_id.clone(), Weight::ONE);
                continue;
            }
            let agent_groups = graph.effective_groups_of_agent(agent_id);
            let mut best: Option<Weight> = None;

            for edge in &graph.authority_over {
                if !target_ancestors.contains(&edge.target) {
                    continue;
                }
                let scope_matches = match &edge.scope {
                    None => true,
                    Some(s) => ctx.action_scope == Some(s.as_str()),
                };
                if !scope_matches {
                    continue;
                }
                let source_matches = match &edge.source {
                    AuthoritySource::Agent(a) => a == agent_id,
                    AuthoritySource::Group(g) => agent_groups.contains(g),
                };
                if source_matches {
                    best = Some(match best {
                        Some(prev) => prev.max(edge.weight),
                        None => edge.weight,
                    });
                }
            }

            weights.insert(agent_id.clone(), best.unwrap_or(Weight::ONE));
        }

        weights
    }
}

/// Deterministic sortition ranking key:
/// `BLAKE3("governor.sortition.v1" || seed || len(proposal_id) || proposal_id || len(sub_policy_id) || sub_policy_id || len(agent_id) || agent_id)`.
pub fn sortition_rank_hash(
    seed: &[u8; 32],
    proposal_id: &ProposalId,
    sub_policy_id: &SubPolicyId,
    agent_id: &AgentId,
) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"governor.sortition.v1");
    hasher.update(seed);
    let write_len_prefixed = |h: &mut blake3::Hasher, s: &str| {
        h.update(&(s.len() as u64).to_be_bytes());
        h.update(s.as_bytes());
    };
    write_len_prefixed(&mut hasher, proposal_id.as_str());
    write_len_prefixed(&mut hasher, sub_policy_id.as_str());
    write_len_prefixed(&mut hasher, agent_id.as_str());
    *hasher.finalize().as_bytes()
}

/// Rank a set of eligible `Active` sortition candidates in deterministic ascending order
/// by `(sortition_rank_hash, agent_id)`.
pub fn rank_sortition_candidates(
    seed: &[u8; 32],
    proposal_id: &ProposalId,
    sub_policy_id: &SubPolicyId,
    candidates: &BTreeSet<AgentId>,
) -> Vec<AgentId> {
    let mut ranked: Vec<(Hash, AgentId)> = candidates
        .iter()
        .map(|aid| {
            (
                sortition_rank_hash(seed, proposal_id, sub_policy_id, aid),
                aid.clone(),
            )
        })
        .collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    ranked.into_iter().map(|(_, aid)| aid).collect()
}
