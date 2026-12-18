use super::*;

/// Precompute transitive `SubGroupOf` ancestors for every concrete group once (`O(|G| * (|G| + |E|))`).
fn precompute_group_ancestors(graph: &OrgGraph) -> BTreeMap<GroupId, BTreeSet<GroupId>> {
    graph
        .groups
        .keys()
        .map(|gid| (gid.clone(), graph.group_ancestors(gid)))
        .collect()
}

fn effective_groups_fast(
    graph: &OrgGraph,
    ancestors: &BTreeMap<GroupId, BTreeSet<GroupId>>,
    agent_id: &swarm_governor_core::AgentId,
) -> BTreeSet<GroupId> {
    let mut out = BTreeSet::new();
    if let Some(direct) = graph.member_of.get(agent_id) {
        for g in direct {
            if let Some(anc) = ancestors.get(g) {
                out.extend(anc.iter().cloned());
            } else {
                out.insert(g.clone());
            }
        }
    }
    out
}

#[derive(Default)]
struct GroupCounts {
    direct: usize,
    active: usize,
    suspended: usize,
    expelled: usize,
    total_strikes: u64,
}

pub(super) async fn admin_org_summary(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> Json<JsonValue> {
    let snap = runtime.state_snapshot();
    let graph = &snap.org_graph;
    let ancestors = precompute_group_ancestors(graph);

    let mut counts: BTreeMap<&GroupId, GroupCounts> = graph
        .groups
        .keys()
        .map(|gid| (gid, GroupCounts::default()))
        .collect();

    let mut total_active = 0usize;
    let mut total_suspended = 0usize;
    let mut total_expelled = 0usize;
    let mut total_strikes = 0u64;

    for (aid, node) in &graph.agents {
        total_strikes += u64::from(node.strikes);
        match node.status {
            AgentStatus::Active => total_active += 1,
            AgentStatus::Suspended { .. } => total_suspended += 1,
            AgentStatus::Expelled => total_expelled += 1,
        }

        if let Some(direct) = graph.member_of.get(aid) {
            for gid in direct {
                if let Some(entry) = counts.get_mut(gid) {
                    entry.direct += 1;
                }
            }
        }
        let eff = effective_groups_fast(graph, &ancestors, aid);
        for gid in &eff {
            if let Some(entry) = counts.get_mut(gid) {
                match node.status {
                    AgentStatus::Active => entry.active += 1,
                    AgentStatus::Suspended { .. } => entry.suspended += 1,
                    AgentStatus::Expelled => entry.expelled += 1,
                }
                entry.total_strikes += u64::from(node.strikes);
            }
        }
    }

    let constitution = snap.constitution().ok();
    let mut group_active_proposals: BTreeMap<GroupId, usize> = BTreeMap::new();
    let mut all_active_proposals = 0usize;
    for prop in snap.pending_proposals.values() {
        let Some(action_spec) = constitution.and_then(|c| c.actions.get(&prop.action_type)) else {
            continue;
        };
        let mut seen_targets: BTreeSet<&GroupId> = BTreeSet::new();
        for (sub_id, leaf) in prop.active_leaves() {
            if let Some(leaf_spec) = action_spec.policy.find_stage_leaf(leaf.stage_idx, sub_id) {
                seen_targets.insert(leaf_spec.target_group());
            }
        }
        for target_group in seen_targets {
            if OrgGraph::is_all_active(target_group) {
                all_active_proposals += 1;
            } else {
                *group_active_proposals
                    .entry(target_group.clone())
                    .or_default() += 1;
            }
        }
    }

    let mut action_scopes_set: BTreeSet<String> = BTreeSet::new();
    let mut actions_json: Vec<JsonValue> = Vec::new();
    if let Some(c) = constitution {
        for (action_type, spec) in &c.actions {
            if let Some(ref sc) = spec.scope {
                let trimmed = sc.trim();
                if !trimmed.is_empty() {
                    action_scopes_set.insert(trimmed.to_owned());
                }
            }
            actions_json.push(json!({
                "action_type": action_type,
                "scope": spec.scope,
                "proposers": spec.proposers,
            }));
        }
    }
    let action_scopes: Vec<String> = action_scopes_set.into_iter().collect();

    let groups_json: Vec<JsonValue> = graph
        .groups
        .iter()
        .map(|(gid, gnode)| {
            let c = counts.get(gid).unwrap();
            json!({
                "id": gid,
                "kind": gnode.kind,
                "metadata": gnode.metadata,
                "direct_member_count": c.direct,
                "active_proposal_count": group_active_proposals.get(gid).copied().unwrap_or(0),
                "counts": {
                    "active": c.active,
                    "suspended": c.suspended,
                    "expelled": c.expelled,
                    "total_strikes": c.total_strikes,
                }
            })
        })
        .collect();

    let mut sub_group_of = Vec::new();
    for (child, parents) in &graph.sub_group_of {
        for parent in parents {
            sub_group_of.push(json!({
                "child": child,
                "parent": parent,
            }));
        }
    }

    let authority_over: Vec<JsonValue> = graph
        .authority_over
        .iter()
        .map(|edge| {
            let source = match &edge.source {
                AuthoritySource::Agent(a) => json!({ "kind": "agent", "id": a }),
                AuthoritySource::Group(g) => json!({ "kind": "group", "id": g }),
            };
            json!({
                "source": source,
                "target": edge.target,
                "weight": edge.weight.to_string(),
                "weight_raw": edge.weight.raw(),
                "scope": edge.scope,
            })
        })
        .collect();

    let isolated_from: Vec<JsonValue> = graph
        .isolated_from
        .iter()
        .map(|(a, b)| json!([a, b]))
        .collect();

    Json(json!({
        "last_seq": snap.last_seq,
        "totals": {
            "agents": graph.agents.len(),
            "active": total_active,
            "suspended": total_suspended,
            "expelled": total_expelled,
            "total_strikes": total_strikes,
            "groups": graph.groups.len(),
        },
        "all_active": {
            "active": total_active,
            "active_proposal_count": all_active_proposals,
        },
        "action_scopes": action_scopes,
        "actions": actions_json,
        "groups": groups_json,
        "sub_group_of": sub_group_of,
        "authority_over": authority_over,
        "isolated_from": isolated_from,
    }))
}

#[derive(Debug, Deserialize)]
pub(super) struct AgentsQuery {
    group: Option<String>,
    status: Option<String>,
    min_strikes: Option<u32>,
    membership: Option<String>,
    q: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
}

pub(super) async fn admin_agents(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(query): Query<AgentsQuery>,
) -> Json<JsonValue> {
    let snap = runtime.state_snapshot();
    let graph = &snap.org_graph;
    let ancestors = precompute_group_ancestors(graph);
    let now = unix_now_secs();
    let esc_limit = snap
        .constitution()
        .ok()
        .map(|c| c.escalation_rate_limit())
        .unwrap_or_default();

    let group_filter = query
        .group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let min_strikes = query.min_strikes;
    let membership_filter = query
        .membership
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let q_filter = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let cursor = query
        .cursor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = query.limit.unwrap_or(50).clamp(1, 500);

    let mut total_matched = 0usize;
    let mut page: Vec<JsonValue> = Vec::with_capacity(limit.min(100));
    let mut has_more = false;
    let mut last_id: Option<String> = None;

    for (aid, node) in &graph.agents {
        if let Some(min_s) = min_strikes
            && node.strikes < min_s
        {
            continue;
        }

        if let Some(ref st_filter) = status_filter {
            let matches_status = matches!(
                (st_filter.as_str(), node.status),
                ("active", AgentStatus::Active)
                    | ("suspended", AgentStatus::Suspended { .. })
                    | ("expelled", AgentStatus::Expelled)
            );
            if !matches_status {
                continue;
            }
        }

        if let Some(ref q) = q_filter {
            let id_match = aid.as_str().to_ascii_lowercase().contains(q);
            let meta_match = node.metadata.iter().any(|(k, v)| {
                k.to_ascii_lowercase().contains(q) || v.to_ascii_lowercase().contains(q)
            });
            if !id_match && !meta_match {
                continue;
            }
        }

        let eff_groups = effective_groups_fast(graph, &ancestors, aid);
        if let Some(grp) = group_filter {
            let in_group = if grp == swarm_governor_core::ALL_ACTIVE_GROUP {
                node.status.is_active()
            } else {
                let target_gid = GroupId::new(grp);
                let is_direct = graph
                    .member_of
                    .get(aid)
                    .is_some_and(|set| set.contains(&target_gid));
                let is_effective = eff_groups.contains(&target_gid);
                match membership_filter.as_deref() {
                    Some("direct") => is_direct,
                    Some("transitive") => is_effective && !is_direct,
                    _ => is_effective,
                }
            };
            if !in_group {
                continue;
            }
        }

        total_matched += 1;

        if let Some(cur) = cursor
            && aid.as_str() <= cur
        {
            continue;
        }

        if page.len() >= limit {
            has_more = true;
            continue;
        }

        let (status_label, suspended_until) = agent_status_fields(node.status);
        let direct_groups: Vec<&str> = graph
            .member_of
            .get(aid)
            .into_iter()
            .flatten()
            .map(GroupId::as_str)
            .collect();
        let effective_groups: Vec<&str> = eff_groups.iter().map(GroupId::as_str).collect();
        let pubkey_prefix_len = node.pubkey.as_bytes().len().min(16);
        let pubkey_hex_prefix = hex::encode(&node.pubkey.as_bytes()[..pubkey_prefix_len]);
        let esc_in_window = snap
            .escalation_history
            .get(aid)
            .map(|ts_list| {
                ts_list
                    .iter()
                    .filter(|&&t| is_within_escalation_window(t, now, esc_limit.window_secs))
                    .count()
            })
            .unwrap_or(0);

        last_id = Some(aid.as_str().to_owned());
        page.push(json!({
            "id": aid,
            "status": status_label,
            "suspended_until": suspended_until,
            "strikes": node.strikes,
            "pubkey_alg": node.pubkey.alg(),
            "pubkey_bytes_len": node.pubkey.as_bytes().len(),
            "pubkey_hex_prefix": pubkey_hex_prefix,
            "direct_groups": direct_groups,
            "effective_groups": effective_groups,
            "metadata": node.metadata,
            "escalation_count_in_window": esc_in_window,
            "escalation_max_count": esc_limit.max_count,
            "escalation_window_secs": esc_limit.window_secs,
        }));
    }

    Json(json!({
        "agents": page,
        "total_matched": total_matched,
        "next_cursor": if has_more { last_id } else { None },
        "has_more": has_more,
    }))
}

pub(super) async fn admin_agent_detail(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    AxumPath(raw_agent_id): AxumPath<String>,
) -> McpResult<Response> {
    let snap = runtime.state_snapshot();
    let graph = &snap.org_graph;
    let aid = AgentId::new(raw_agent_id);
    let Some(node) = graph.agents.get(&aid) else {
        return Ok((
            StatusCode::NOT_FOUND,
            Json(json!({
                "code": "agent_not_found",
                "error": format!("agent `{aid}` not found"),
            })),
        )
            .into_response());
    };

    let constitution = snap.constitution().ok();
    let now = unix_now_secs();
    let esc_limit = constitution
        .map(|c| c.escalation_rate_limit())
        .unwrap_or_default();

    let (status_label, suspended_until) = agent_status_fields(node.status);

    let direct_groups: Vec<&str> = graph
        .member_of
        .get(&aid)
        .into_iter()
        .flatten()
        .map(GroupId::as_str)
        .collect();
    let eff_set = graph.effective_groups_of_agent(&aid);
    let effective_groups: Vec<&str> = eff_set.iter().map(GroupId::as_str).collect();

    let mut direct_authority_edges: Vec<JsonValue> = Vec::new();
    let mut inherited_authority_edges: Vec<JsonValue> = Vec::new();
    for edge in &graph.authority_over {
        match &edge.source {
            AuthoritySource::Agent(src_aid) if src_aid == &aid => {
                direct_authority_edges.push(json!({
                    "source": { "kind": "agent", "id": src_aid },
                    "target": edge.target,
                    "weight": edge.weight.to_string(),
                    "weight_raw": edge.weight.raw(),
                    "scope": edge.scope,
                }));
            }
            AuthoritySource::Group(src_gid) if eff_set.contains(src_gid) => {
                inherited_authority_edges.push(json!({
                    "source": { "kind": "group", "id": src_gid },
                    "target": edge.target,
                    "weight": edge.weight.to_string(),
                    "weight_raw": edge.weight.raw(),
                    "scope": edge.scope,
                }));
            }
            _ => {}
        }
    }

    let all_esc_timestamps: Vec<i64> = snap
        .escalation_history
        .get(&aid)
        .cloned()
        .unwrap_or_default();
    let recent_esc_timestamps: Vec<i64> = all_esc_timestamps
        .iter()
        .copied()
        .filter(|&t| is_within_escalation_window(t, now, esc_limit.window_secs))
        .collect();

    let mut authored_proposals: Vec<&ProposalState> = snap
        .pending_proposals
        .values()
        .chain(snap.resolved_proposals().map(|(_, p)| p))
        .filter(|p| p.proposer == aid)
        .collect();
    authored_proposals.sort_by_key(|a| std::cmp::Reverse(a.created_seq));
    authored_proposals.truncate(25);
    let recent_proposals: Vec<JsonValue> = authored_proposals
        .into_iter()
        .map(|p| summarize_proposal(&snap, runtime.engine(), constitution, p))
        .collect();

    let exact_author = EventAuthor::Agent(aid.clone());
    let store = Arc::clone(runtime.store());
    let author_str = exact_author.to_string();
    let vote_res = tokio::task::spawn_blocking(move || {
        store.query_events(&EventQuery {
            from_seq: None,
            to_seq: None,
            kind: Some("vote".to_owned()),
            author: None,
            author_exact: Some(author_str),
            proposal_id: None,
            limit: 50,
            descending: true,
        })
    })
    .await
    .map_err(|e| McpError::Storage(format!("agent detail query task failed: {e}")))??;
    let recent_ballots: Vec<JsonValue> = vote_res
        .events
        .iter()
        .filter(|(ev, _)| ev.command.author == exact_author)
        .take(50)
        .map(|(ev, ev_hash)| {
            json!({
                "seq": ev.seq,
                "timestamp": ev.timestamp,
                "proposal_id": extract_event_proposal_id(ev),
                "event_hash_hex": hex::encode(ev_hash),
                "payload": decode_event_payload_json(ev),
            })
        })
        .collect();

    let pubkey_bytes = node.pubkey.as_bytes();
    let pubkey_hash_hex = hex::encode(blake3::hash(pubkey_bytes).as_bytes());

    Ok(Json(json!({
        "id": aid,
        "status": status_label,
        "suspended_until": suspended_until,
        "strikes": node.strikes,
        "pubkey_alg": node.pubkey.alg(),
        "pubkey_bytes_len": pubkey_bytes.len(),
        "pubkey_hex": hex::encode(pubkey_bytes),
        "pubkey_hash_hex": pubkey_hash_hex,
        "direct_groups": direct_groups,
        "effective_groups": effective_groups,
        "metadata": node.metadata,
        "direct_authority_edges": direct_authority_edges,
        "inherited_authority_edges": inherited_authority_edges,
        "escalation": {
            "count_in_window": recent_esc_timestamps.len(),
            "max_count": esc_limit.max_count,
            "window_secs": esc_limit.window_secs,
            "recent_timestamps": recent_esc_timestamps,
            "all_timestamps": all_esc_timestamps,
        },
        "recent_proposals": recent_proposals,
        "recent_ballots": recent_ballots,
        "server_time": now,
    }))
    .into_response())
}

fn agent_status_fields(status: AgentStatus) -> (&'static str, Option<i64>) {
    match status {
        AgentStatus::Active => ("active", None),
        AgentStatus::Suspended { until } => ("suspended", Some(until)),
        AgentStatus::Expelled => ("expelled", None),
    }
}
