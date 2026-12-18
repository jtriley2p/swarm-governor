use super::*;

/// Purely build eligible voter/weight snapshots, seated sortition jurors, and initial plugin
/// tallies for `stage_idx` without mutating `proposal`. Committing all leaves together avoids
/// archiving half-initialized stage state if a later leaf fails.
pub(super) fn build_stage_leaves(
    engine: &GovernorEngine,
    graph: &OrgGraph,
    spec: &ActionSpec,
    proposal: &ProposalState,
    stage_idx: usize,
    opened_at: i64,
) -> Result<Vec<(crate::types::SubPolicyId, LeafState)>, GovernorError> {
    let (stage_policy, prefix) = spec
        .policy
        .stage_policy(stage_idx)
        .ok_or_else(|| GovernorError::InvalidPolicy(format!("invalid stage {stage_idx}")))?;

    let mut built_leaves = Vec::new();
    for item in stage_policy.collect_leaves(&prefix) {
        let mut eligible = graph.active_members_of_group(item.leaf.target_group());
        for ex in &proposal.excluded_voters {
            eligible.remove(ex);
        }

        let (weights, sortition) = match &item.leaf.target {
            VoterTarget::Sortition { k, .. } => {
                let k_usize = *k as usize;
                if eligible.len() < k_usize {
                    return Err(GovernorError::InsufficientEligibleVoters(item.id));
                }
                let seed = proposal
                    .sortition_seed
                    .ok_or_else(|| {
                        GovernorError::InvalidServerMeta(
                            "missing sortition_seed for sortition leaf".into(),
                        )
                    })?
                    .0;
                let ranked = rank_sortition_candidates(&seed, &proposal.id, &item.id, &eligible);
                let mut w = BTreeMap::new();
                let mut seat_assigned_at = BTreeMap::new();
                let mut ever_seated = BTreeSet::new();
                for juror in ranked.into_iter().take(k_usize) {
                    w.insert(juror.clone(), Weight::ONE);
                    seat_assigned_at.insert(juror.clone(), opened_at);
                    ever_seated.insert(juror);
                }
                (
                    w,
                    Some(SortitionLeafState {
                        seat_assigned_at,
                        ever_seated,
                    }),
                )
            }
            VoterTarget::Group(group) => {
                let wctx = WeightContext {
                    target_group: group,
                    action_scope: spec.scope.as_deref(),
                };
                let resolved = engine
                    .weight_resolver
                    .resolve_weights(graph, &wctx, &eligible);
                let mut w = BTreeMap::new();
                for (aid, wt) in resolved {
                    if !eligible.contains(&aid) {
                        return Err(GovernorError::InvalidPolicy(format!(
                            "weight resolver returned ineligible voter `{aid}` for leaf `{}`",
                            item.id
                        )));
                    }
                    if wt > Weight::ZERO {
                        w.insert(aid, wt);
                    }
                }
                if w.is_empty() {
                    return Err(GovernorError::InsufficientEligibleVoters(item.id));
                }
                (w, None)
            }
        };

        let mut eligible_weight: u128 = 0;
        for wt in weights.values() {
            eligible_weight = eligible_weight
                .checked_add(wt.as_u128())
                .ok_or(GovernorError::ArithmeticOverflow)?;
        }
        if eligible_weight == 0 {
            return Err(GovernorError::InsufficientEligibleVoters(item.id));
        }

        let rule_plugin = engine.require_voting_rule(&item.leaf.rule.kind)?;
        let tally = rule_plugin.init_tally(&item.leaf.rule.config, &weights)?;

        built_leaves.push((
            item.id,
            LeafState {
                stage_idx,
                weights,
                sortition,
                ballots: BTreeMap::new(),
                tally,
                outcome: PolicyOutcome::Pending,
            },
        ));
    }

    Ok(built_leaves)
}

pub(super) fn apply_juror_replaced(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    payload: JurorReplacedPayload,
) -> Result<(), GovernorError> {
    let proposal = state.require_pending_proposal(&payload.proposal_id)?;
    if ctx.event.timestamp >= proposal.stage_expires_at {
        return Err(GovernorError::InvalidJurorReplacement(format!(
            "proposal `{}` active stage has expired (expires_at {}, now {})",
            payload.proposal_id, proposal.stage_expires_at, ctx.event.timestamp
        )));
    }

    let spec = ctx
        .constitution
        .actions
        .get(&proposal.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(proposal.action_type.clone()))?;

    let leaf_state = proposal.leaves.get(&payload.sub_policy_id).ok_or_else(|| {
        GovernorError::InvalidSubPolicy {
            proposal: payload.proposal_id.clone(),
            sub_policy_id: payload.sub_policy_id.clone(),
        }
    })?;
    if leaf_state.stage_idx != proposal.active_stage {
        return Err(GovernorError::InvalidJurorReplacement(
            "target leaf is not in the currently active stage".into(),
        ));
    }
    if leaf_state.outcome != PolicyOutcome::Pending {
        return Err(GovernorError::InvalidJurorReplacement(
            "target leaf has already finalized".into(),
        ));
    }
    let sortition = leaf_state.sortition.as_ref().ok_or_else(|| {
        GovernorError::InvalidJurorReplacement(
            "JurorReplaced is only valid for sortition leaves".into(),
        )
    })?;
    if !leaf_state.weights.contains_key(&payload.old_juror) {
        return Err(GovernorError::InvalidJurorReplacement(format!(
            "`{}` is not currently seated in `{}`",
            payload.old_juror, payload.sub_policy_id
        )));
    }
    if leaf_state.ballots.contains_key(&payload.old_juror) {
        return Err(GovernorError::InvalidJurorReplacement(format!(
            "`{}` has already voted and cannot be replaced",
            payload.old_juror
        )));
    }

    // Verify replacement trigger condition.
    match payload.reason {
        JurorReplacementReason::SilentTimeout => {
            let assigned_at = sortition.seat_assigned_at[&payload.old_juror];
            let t_replace = ctx.constitution.resolved_t_replace(spec) as i64;
            if ctx.event.timestamp.saturating_sub(assigned_at) < t_replace {
                return Err(GovernorError::InvalidJurorReplacement(format!(
                    "silent timeout T_replace ({t_replace}s) not yet elapsed for `{}`",
                    payload.old_juror
                )));
            }
        }
        JurorReplacementReason::VoterSanctioned => {
            let old_node = state
                .org_graph
                .agents
                .get(&payload.old_juror)
                .ok_or_else(|| GovernorError::UnknownAgent(payload.old_juror.clone()))?;
            if old_node.status.is_active() {
                return Err(GovernorError::InvalidJurorReplacement(format!(
                    "`{}` is still Active (cannot replace with reason VoterSanctioned)",
                    payload.old_juror
                )));
            }
        }
    }

    // Deterministically compute exact #1 reserve candidate from the existing `sortition_seed`.
    let leaf_spec = spec
        .policy
        .find_stage_leaf(proposal.active_stage, &payload.sub_policy_id)
        .ok_or_else(|| GovernorError::InvalidSubPolicy {
            proposal: payload.proposal_id.clone(),
            sub_policy_id: payload.sub_policy_id.clone(),
        })?;

    let mut reserve = state
        .org_graph
        .active_members_of_group(leaf_spec.target_group());
    for ex in &proposal.excluded_voters {
        reserve.remove(ex);
    }
    for seated in &sortition.ever_seated {
        reserve.remove(seated);
    }

    let seed = proposal
        .sortition_seed
        .ok_or_else(|| {
            GovernorError::InvalidServerMeta("missing sortition_seed on sortition proposal".into())
        })?
        .0;
    let ranked = rank_sortition_candidates(&seed, &proposal.id, &payload.sub_policy_id, &reserve);
    let expected_new_juror = ranked.first().ok_or_else(|| {
        GovernorError::InvalidJurorReplacement("no eligible reserve juror remaining".into())
    })?;
    if expected_new_juror != &payload.new_juror {
        return Err(GovernorError::InvalidJurorReplacement(format!(
            "cherry-picked replacement rejected: expected `{expected_new_juror}`, got `{}`",
            payload.new_juror
        )));
    }

    // Perform 1-for-1 uncast seat swap preserving Weight::ONE and total eligible weight.
    let leaf_mut = state
        .pending_proposals
        .get_mut(&payload.proposal_id)
        .expect("checked above")
        .leaves
        .get_mut(&payload.sub_policy_id)
        .expect("checked above");
    leaf_mut.weights.remove(&payload.old_juror);
    leaf_mut
        .weights
        .insert(payload.new_juror.clone(), Weight::ONE);
    let sort_mut = leaf_mut.sortition.as_mut().expect("checked above");
    sort_mut.seat_assigned_at.remove(&payload.old_juror);
    sort_mut
        .seat_assigned_at
        .insert(payload.new_juror.clone(), ctx.event.timestamp);
    sort_mut.ever_seated.insert(payload.new_juror);

    Ok(())
}
