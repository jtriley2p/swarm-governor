//! Organizational multigraph ([`OrgGraph`]), structural invariants, [`WeightResolver`], and deterministic sortition.
//!
//! Enforces five hard graph invariants on Genesis and every [`HumanGraphMutation`]: reserved
//! [`ALL_ACTIVE_GROUP`] exclusion, endpoint existence and unique agent pubkeys, acyclic `SubGroupOf`
//! DAG, transitive `IsolatedFrom` disjointness, and bounded `AuthorityOver` weights.
//! Deterministic jury selection uses [`sortition_rank_hash`] and [`rank_sortition_candidates`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::error::GovernorError;
use crate::math::Weight;
use crate::types::{AgentId, GroupId, Hash, ProposalId, PublicKey, SubPolicyId};

/// Built-in reserved virtual group matching every `Agent` with `status == Active`.
///
/// May be referenced in `proposers` or leaf policies, but cannot appear as a graph node or edge endpoint.
pub const ALL_ACTIVE_GROUP: &str = "all_active";

/// Operational lifecycle status of an `Agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    /// Eligible to propose, vote, escalate, and fetch evidence according to group memberships.
    Active,
    /// Temporarily barred from operational mutations until Unix timestamp `until` (seconds).
    Suspended {
        /// Unix timestamp (seconds) when the suspension becomes eligible for lifting.
        until: i64,
    },
    /// Permanently removed from governance with its verifying key revoked.
    Expelled,
}

impl AgentStatus {
    /// Returns `true` iff the agent is [`AgentStatus::Active`].
    #[inline]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Returns `true` iff the agent is [`AgentStatus::Expelled`].
    #[inline]
    pub const fn is_expelled(self) -> bool {
        matches!(self, Self::Expelled)
    }
}

/// Operational agent node in `OrgGraph` (keyed by `AgentId`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentNode {
    /// Active verifying key bound to this agent.
    pub pubkey: PublicKey,
    /// Current operational lifecycle status.
    pub status: AgentStatus,
    /// Cumulative disciplinary strike count (incremented by `std.sanction`, reset by `HumanRoot`).
    pub strikes: u32,
    /// Arbitrary key-value agent metadata.
    pub metadata: BTreeMap<String, String>,
}

/// Organizational unit kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    /// Operational team or working pod.
    Pod,
    /// Functional capability or privilege role.
    Role,
    /// Eligible pool for sortition juror sampling (`HumanRoot`-only membership).
    JuryPool,
    /// Deliberative or oversight council.
    Council,
}

/// Organizational group node in `OrgGraph` (keyed by `GroupId`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupNode {
    /// Structural classification of this group.
    pub kind: GroupKind,
    /// Arbitrary key-value group metadata.
    pub metadata: BTreeMap<String, String>,
}

/// Source principal of an `AuthorityOver` edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthoritySource {
    /// Direct authority granted to a single agent.
    Agent(AgentId),
    /// Authority fanned out to every effective member of a group.
    Group(GroupId),
}

/// Weighted authority edge `(Agent | Group) -> Group` with optional static constitutional `scope`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AuthorityEdge {
    /// Agent or group holding authority.
    pub source: AuthoritySource,
    /// Concrete target group (also applies to its `SubGroupOf` descendants).
    pub target: GroupId,
    /// Fixed-point weight satisfying `0 < weight <= Constitution::max_weight()`.
    pub weight: Weight,
    /// Optional static action scope filter (`None` matches any action scope).
    pub scope: Option<String>,
}

/// Runtime graph mutation permitted only to `HumanRoot` principals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanGraphMutation {
    /// Create a new concrete group node.
    AddGroup {
        /// New unique group identifier (cannot be [`ALL_ACTIVE_GROUP`]).
        id: GroupId,
        /// Group kind and metadata.
        group: GroupNode,
    },
    /// Add a direct `MemberOf` edge for a non-expelled agent.
    AddMemberOf {
        /// Target agent identifier.
        agent_id: AgentId,
        /// Target concrete group identifier.
        group_id: GroupId,
    },
    /// Remove a direct `MemberOf` edge.
    RemoveMemberOf {
        /// Target agent identifier.
        agent_id: AgentId,
        /// Target concrete group identifier.
        group_id: GroupId,
    },
    /// Add a directed `SubGroupOf` edge (`child` inherits into `parent`), enforcing DAG acyclicity.
    AddSubGroupOf {
        /// Subordinate group identifier.
        child: GroupId,
        /// Parent group identifier.
        parent: GroupId,
    },
    /// Remove a directed `SubGroupOf` edge.
    RemoveSubGroupOf {
        /// Subordinate group identifier.
        child: GroupId,
        /// Parent group identifier.
        parent: GroupId,
    },
    /// Add a weighted `AuthorityOver` edge.
    AddAuthorityOver(AuthorityEdge),
    /// Remove an existing `AuthorityOver` edge.
    RemoveAuthorityOver(AuthorityEdge),
    /// Enforce mutual isolation between two concrete groups (rejects if any agent belongs to both).
    AddIsolatedFrom {
        /// First group in the isolated pair.
        group_a: GroupId,
        /// Second group in the isolated pair.
        group_b: GroupId,
    },
    /// Remove an existing `IsolatedFrom` constraint.
    RemoveIsolatedFrom {
        /// First group in the isolated pair.
        group_a: GroupId,
        /// Second group in the isolated pair.
        group_b: GroupId,
    },
}

/// Typed directed multigraph representing the swarm's organizational structure.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgGraph {
    /// Registered agents keyed by [`AgentId`].
    pub agents: BTreeMap<AgentId, AgentNode>,
    /// Concrete organizational groups keyed by [`GroupId`].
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

    /// Ensure `group_id` is a concrete existing group node (not `all_active` and present in `self.groups`).
    pub fn ensure_concrete_group(&self, group_id: &GroupId) -> Result<(), GovernorError> {
        if Self::is_all_active(group_id) {
            return Err(GovernorError::ReservedGroupName(group_id.clone()));
        }
        if !self.groups.contains_key(group_id) {
            return Err(GovernorError::UnknownGroup(group_id.clone()));
        }
        Ok(())
    }

    /// Validate all hard structural invariants on `OrgGraph`:
    /// 1. Reserved `all_active` never appears as a node or edge endpoint.
    /// 2. All edge endpoints refer to existing nodes; agent pubkeys are non-empty and unique.
    /// 3. `SubGroupOf` is an acyclic DAG.
    /// 4. `IsolatedFrom` has no self-loops and is canonically ordered; no `Agent` belongs
    ///    (directly via `MemberOf` or transitively via `SubGroupOf`) to two isolated groups.
    /// 5. All `AuthorityOver` weights satisfy `0 < weight <= max_weight`.
    pub fn validate(&self, max_weight: Weight) -> Result<(), GovernorError> {
        self.validate_graph(max_weight, false).map(|_| ())
    }

    pub(crate) fn validate_graph(
        &self,
        max_weight: Weight,
        allow_deferred: bool,
    ) -> Result<BTreeSet<&PublicKey>, GovernorError> {
        // 1. Validate group nodes.
        for gid in self.groups.keys() {
            if Self::is_all_active(gid) {
                return Err(GovernorError::ReservedGroupName(gid.clone()));
            }
        }

        // 2. Validate agent pubkey structure and uniqueness (scheme/role validation runs on GovernorEngine).
        let mut seen_pks = BTreeSet::new();
        for node in self.agents.values() {
            if allow_deferred && node.pubkey.bytes.is_empty() {
                continue;
            }
            if node.pubkey.alg.trim().is_empty() || node.pubkey.bytes.is_empty() {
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
                self.ensure_concrete_group(gid)?;
            }
        }

        // 4. Validate `SubGroupOf` endpoints and DAG acyclicity (DFS 3-color).
        for (child, parents) in &self.sub_group_of {
            self.ensure_concrete_group(child)?;
            for parent in parents {
                self.ensure_concrete_group(parent)?;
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
                AuthoritySource::Group(gid) => self.ensure_concrete_group(gid)?,
            }
            self.ensure_concrete_group(&edge.target)?;
            if edge.weight == Weight::ZERO || edge.weight > max_weight {
                return Err(GovernorError::WeightOutOfBounds(edge.weight.raw()));
            }
        }

        // 6. Validate `IsolatedFrom` endpoints, no self-loops, canonical ordering, and transitive disjointness.
        for (ga, gb) in &self.isolated_from {
            self.ensure_concrete_group(ga)?;
            self.ensure_concrete_group(gb)?;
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

        Ok(seen_pks)
    }

    fn check_subgroup_dag(&self) -> Result<(), GovernorError> {
        // Iterative 3-color DFS (0 = unvisited, 1 = visiting, 2 = visited) to avoid stack overflow
        // on deep `sub_group_of` chains.
        let mut color: BTreeMap<&GroupId, u8> = BTreeMap::new();
        let mut stack: Vec<(
            &GroupId,
            Option<std::collections::btree_set::Iter<'_, GroupId>>,
        )> = Vec::new();

        for gid in self.groups.keys() {
            if color.get(gid).copied().unwrap_or(0) != 0 {
                continue;
            }
            color.insert(gid, 1);
            stack.push((gid, self.sub_group_of.get(gid).map(|s| s.iter())));

            while let Some((node, iter_opt)) = stack.last_mut() {
                let next_parent = iter_opt.as_mut().and_then(|it| it.next());
                match next_parent {
                    Some(parent) => match color.get(parent).copied().unwrap_or(0) {
                        1 => return Err(GovernorError::SubGroupCycle(parent.clone())),
                        0 => {
                            color.insert(parent, 1);
                            stack.push((parent, self.sub_group_of.get(parent).map(|s| s.iter())));
                        }
                        _ => {}
                    },
                    None => {
                        let finished = *node;
                        stack.pop();
                        color.insert(finished, 2);
                    }
                }
            }
        }
        Ok(())
    }

    fn collect_ancestors(&self, seeds: impl IntoIterator<Item = GroupId>) -> BTreeSet<GroupId> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        for g in seeds {
            if visited.insert(g.clone()) {
                queue.push_back(g);
            }
        }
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

    /// Return `group` and all of its transitive `SubGroupOf` ancestors.
    pub fn group_ancestors(&self, group: &GroupId) -> BTreeSet<GroupId> {
        if Self::is_all_active(group) || !self.groups.contains_key(group) {
            return BTreeSet::new();
        }
        self.collect_ancestors([group.clone()])
    }

    /// Return all groups an agent belongs to directly (`MemberOf`) or transitively (`SubGroupOf`).
    pub fn effective_groups_of_agent(&self, agent_id: &AgentId) -> BTreeSet<GroupId> {
        self.collect_ancestors(self.member_of.get(agent_id).into_iter().flatten().cloned())
    }

    /// Returns `true` if `group` is a `JuryPool` or has a `JuryPool` ancestor via `SubGroupOf`.
    pub fn is_or_under_jury_pool(&self, group: &GroupId) -> bool {
        self.group_ancestors(group).iter().any(|anc| {
            self.groups
                .get(anc)
                .is_some_and(|n| n.kind == GroupKind::JuryPool)
        })
    }

    /// Returns `true` if `agent_id` is currently `Active` and a member of `group_id`
    /// (including `all_active`, direct `MemberOf`, or transitive `SubGroupOf`).
    pub fn is_active_member_of(&self, agent_id: &AgentId, group_id: &GroupId) -> bool {
        self.agents
            .get(agent_id)
            .is_some_and(|a| a.status.is_active())
            && (Self::is_all_active(group_id)
                || self.effective_groups_of_agent(agent_id).contains(group_id))
    }

    /// Return all `Active` agents belonging to `group_id` (directly, transitively via `SubGroupOf`,
    /// or via the built-in virtual group `all_active`).
    pub fn active_members_of_group(&self, group_id: &GroupId) -> BTreeSet<AgentId> {
        let all = Self::is_all_active(group_id);
        self.agents
            .iter()
            .filter(|(id, a)| {
                a.status.is_active()
                    && (all || self.effective_groups_of_agent(id).contains(group_id))
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Returns `true` if any agent's current public key matches `pubkey`.
    pub fn contains_pubkey(&self, pubkey: &PublicKey) -> bool {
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
            HumanGraphMutation::AddGroup { id, group } => {
                if Self::is_all_active(id) {
                    return Err(GovernorError::ReservedGroupName(id.clone()));
                }
                if next.groups.contains_key(id) {
                    return Err(GovernorError::DuplicateGroup(id.clone()));
                }
                next.groups.insert(id.clone(), group.clone());
            }
            HumanGraphMutation::AddMemberOf { agent_id, group_id } => {
                let agent = next
                    .agents
                    .get(agent_id)
                    .ok_or_else(|| GovernorError::UnknownAgent(agent_id.clone()))?;
                if agent.status.is_expelled() {
                    return Err(GovernorError::AgentExpelled(agent_id.clone()));
                }
                next.ensure_concrete_group(group_id)?;
                next.member_of
                    .entry(agent_id.clone())
                    .or_default()
                    .insert(group_id.clone());
            }
            HumanGraphMutation::RemoveMemberOf { agent_id, group_id } => {
                if !next.agents.contains_key(agent_id) {
                    return Err(GovernorError::UnknownAgent(agent_id.clone()));
                }
                next.ensure_concrete_group(group_id)?;
                if let Some(set) = next.member_of.get_mut(agent_id) {
                    set.remove(group_id);
                    if set.is_empty() {
                        next.member_of.remove(agent_id);
                    }
                }
            }
            HumanGraphMutation::AddSubGroupOf { child, parent } => {
                next.ensure_concrete_group(child)?;
                next.ensure_concrete_group(parent)?;
                next.sub_group_of
                    .entry(child.clone())
                    .or_default()
                    .insert(parent.clone());
            }
            HumanGraphMutation::RemoveSubGroupOf { child, parent } => {
                next.ensure_concrete_group(child)?;
                next.ensure_concrete_group(parent)?;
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
                match &edge.source {
                    AuthoritySource::Agent(aid) if !next.agents.contains_key(aid) => {
                        return Err(GovernorError::UnknownAgent(aid.clone()));
                    }
                    AuthoritySource::Group(gid) => next.ensure_concrete_group(gid)?,
                    _ => {}
                }
                next.ensure_concrete_group(&edge.target)?;
                next.authority_over.remove(edge);
            }
            HumanGraphMutation::AddIsolatedFrom { group_a, group_b } => {
                let pair = Self::canonical_pair(group_a.clone(), group_b.clone())?;
                next.isolated_from.insert(pair);
            }
            HumanGraphMutation::RemoveIsolatedFrom { group_a, group_b } => {
                next.ensure_concrete_group(group_a)?;
                next.ensure_concrete_group(group_b)?;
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
    /// Group targeted by the leaf policy (may be [`ALL_ACTIVE_GROUP`]).
    pub target_group: &'a GroupId,
    /// Optional static scope from [`crate::ActionSpec::scope`].
    pub action_scope: Option<&'a str>,
}

/// Pluggable pure trait for resolving snapshotted voter weights over `OrgGraph`.
pub trait WeightResolver: Send + Sync {
    /// Unique identifier for this weight resolver (recorded in `Constitution.plugin_manifest`).
    fn id(&self) -> &'static str;

    /// Plugin version identifier.
    fn version(&self) -> &'static str {
        "1"
    }

    /// Compute positive voter weights for a subset of `eligible` agents (must not return agents outside `eligible`).
    fn resolve_weights(
        &self,
        graph: &OrgGraph,
        ctx: &WeightContext<'_>,
        eligible: &BTreeSet<AgentId>,
    ) -> BTreeMap<AgentId, Weight>;
}

/// Minimal uniform weight resolver (`Weight::ONE` for every eligible voter).
///
/// Used as the default fallback on [`crate::engine::EngineBuilder`]; weighted `AuthorityOver`
/// resolution lives in `swarm-governor-std`'s `AuthorityOverWeightResolver`.
#[derive(Debug, Default, Clone, Copy)]
pub struct UniformWeightResolver;

impl WeightResolver for UniformWeightResolver {
    fn id(&self) -> &'static str {
        "core.uniform"
    }

    fn resolve_weights(
        &self,
        _graph: &OrgGraph,
        _ctx: &WeightContext<'_>,
        eligible: &BTreeSet<AgentId>,
    ) -> BTreeMap<AgentId, Weight> {
        eligible
            .iter()
            .map(|aid| (aid.clone(), Weight::ONE))
            .collect()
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
