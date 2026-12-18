use super::*;

#[derive(Debug, Deserialize)]
pub(super) struct ProposalsQuery {
    status: Option<String>,
    action_type: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
}

fn parse_proposal_cursor(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed
        .strip_prefix("prop-")
        .unwrap_or(trimmed)
        .parse::<u64>()
        .ok()
}

pub(super) fn summarize_proposal(
    snap: &governor_core::State,
    engine: &governor_core::GovernorEngine,
    constitution: Option<&Constitution>,
    prop: &ProposalState,
) -> JsonValue {
    let action_spec: Option<&ActionSpec> =
        constitution.and_then(|c| c.actions.get(&prop.action_type));
    let total_stages = action_spec.map(|s| s.policy.stage_count()).unwrap_or(1);
    let ttl_secs = match (constitution, action_spec) {
        (Some(c), Some(spec)) => Some(c.resolved_ttl(spec)),
        _ => None,
    };
    let t_replace_secs = match (constitution, action_spec) {
        (Some(c), Some(spec)) => Some(c.resolved_t_replace(spec)),
        _ => None,
    };

    let leaves: Vec<JsonValue> = prop
        .leaves
        .iter()
        .map(|(sub_id, leaf)| {
            let leaf_spec =
                action_spec.and_then(|s| s.policy.find_stage_leaf(leaf.stage_idx, sub_id));
            let rule_kind = leaf_spec.map(|ls| ls.rule.kind.as_str());
            let target_group = leaf_spec.map(|ls| ls.target_group().as_str());
            let sortition_k = leaf_spec.and_then(|ls| match &ls.target {
                VoterTarget::Sortition { k, .. } => Some(*k),
                VoterTarget::Group(_) => None,
            });
            let tally_summary = leaf_spec
                .and_then(|ls| {
                    engine
                        .voting_rule(&ls.rule.kind)
                        .and_then(|rule| rule.summarize_tally(&ls.rule.config, &leaf.tally).ok())
                })
                .and_then(|cv| serde_json::to_value(cv).ok());

            let total_weight_raw: u128 = leaf.weights.values().map(|w| w.as_u128()).sum();
            let cast_weight_raw: u128 = leaf.ballots.values().map(|b| b.weight.as_u128()).sum();

            let sortition_json = leaf.sortition.as_ref().map(|sort| {
                let t_rep = t_replace_secs.unwrap_or(0) as i64;
                let seated_jurors: Vec<JsonValue> = leaf
                    .weights
                    .keys()
                    .map(|juror| {
                        let assigned_at = sort
                            .seat_assigned_at
                            .get(juror)
                            .copied()
                            .unwrap_or(prop.stage_opened_at);
                        let has_voted = leaf.ballots.contains_key(juror);
                        let agent_status = snap
                            .org_graph
                            .agents
                            .get(juror)
                            .map(|a| match a.status {
                                AgentStatus::Active => "active",
                                AgentStatus::Suspended { .. } => "suspended",
                                AgentStatus::Expelled => "expelled",
                            })
                            .unwrap_or("unknown");
                        json!({
                            "agent_id": juror,
                            "seat_assigned_at": assigned_at,
                            "replace_at": assigned_at.saturating_add(t_rep),
                            "has_voted": has_voted,
                            "agent_status": agent_status,
                        })
                    })
                    .collect();

                let remaining_reserve_count = leaf_spec.map(|ls| {
                    let mut reserve = snap.org_graph.active_members_of_group(ls.target_group());
                    for ex in &prop.excluded_voters {
                        reserve.remove(ex);
                    }
                    for seated in &sort.ever_seated {
                        reserve.remove(seated);
                    }
                    reserve.len()
                });

                json!({
                    "k": sortition_k,
                    "seated_jurors": seated_jurors,
                    "ever_seated_count": sort.ever_seated.len(),
                    "remaining_reserve_count": remaining_reserve_count,
                })
            });

            json!({
                "sub_policy_id": sub_id,
                "stage_idx": leaf.stage_idx,
                "outcome": leaf.outcome,
                "rule_kind": rule_kind,
                "target_group": target_group,
                "is_sortition": leaf.sortition.is_some(),
                "ballot_count": leaf.ballots.len(),
                "eligible_count": leaf.weights.len(),
                "cast_weight": format_scaled_u128(cast_weight_raw),
                "total_weight": format_scaled_u128(total_weight_raw),
                "tally_summary": tally_summary,
                "sortition": sortition_json,
            })
        })
        .collect();

    let (status_str, outcome_val, resolved_at, resolved_seq) = match &prop.status {
        ProposalStatus::Pending => ("pending", None, None, None),
        ProposalStatus::Resolved {
            outcome,
            resolved_at,
            resolved_seq,
        } => (
            "resolved",
            Some(outcome),
            Some(*resolved_at),
            Some(*resolved_seq),
        ),
    };

    json!({
        "id": prop.id,
        "action_type": prop.action_type,
        "proposer": prop.proposer,
        "created_seq": prop.created_seq,
        "created_at": prop.created_at,
        "active_stage": prop.active_stage,
        "total_stages": total_stages,
        "stage_opened_at": prop.stage_opened_at,
        "stage_expires_at": prop.stage_expires_at,
        "ttl_secs": ttl_secs,
        "t_replace_secs": t_replace_secs,
        "supersedes": prop.supersedes,
        "excluded_voters": prop.excluded_voters,
        "status": status_str,
        "outcome": outcome_val,
        "resolved_at": resolved_at,
        "resolved_seq": resolved_seq,
        "params": typed_params_to_json(&prop.params),
        "leaves": leaves,
    })
}

pub(super) async fn admin_proposals(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(query): Query<ProposalsQuery>,
) -> Json<JsonValue> {
    let snap = runtime.state_snapshot();
    let constitution = snap.constitution().ok();
    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let action_filter = query
        .action_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cursor_seq = query.cursor.as_deref().and_then(parse_proposal_cursor);
    let limit = query.limit.unwrap_or(50).clamp(1, 200);

    let mut matching: Vec<&ProposalState> = Vec::new();
    match status_filter.as_deref() {
        Some("pending") => {
            matching.extend(snap.pending_proposals.values());
        }
        Some("resolved") => {
            matching.extend(snap.resolved_proposals().map(|(_, p)| p));
        }
        _ => {
            matching.extend(snap.pending_proposals.values());
            matching.extend(snap.resolved_proposals().map(|(_, p)| p));
        }
    }

    if let Some(act) = action_filter {
        matching.retain(|p| p.action_type.as_str() == act);
    }

    // Sort newest first (`created_seq DESC`) for Live Ops triage.
    matching.sort_by_key(|a| std::cmp::Reverse(a.created_seq));

    let total_matched = matching.len();
    let mut page: Vec<JsonValue> = Vec::with_capacity(limit.min(matching.len()));
    let mut has_more = false;
    let mut last_seq: Option<u64> = None;

    for prop in matching {
        if let Some(cur) = cursor_seq
            && prop.created_seq >= cur
        {
            continue;
        }
        if page.len() >= limit {
            has_more = true;
            break;
        }
        last_seq = Some(prop.created_seq);
        page.push(summarize_proposal(
            &snap,
            runtime.engine(),
            constitution,
            prop,
        ));
    }

    Json(json!({
        "proposals": page,
        "total_matched": total_matched,
        "next_cursor": if has_more { last_seq.map(|s| s.to_string()) } else { None },
        "has_more": has_more,
        "server_time": unix_now_secs(),
    }))
}
