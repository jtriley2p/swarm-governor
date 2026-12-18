use super::*;

pub(super) fn evaluate_and_progress_proposal(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    spec: &ActionSpec,
    proposal_id: &ProposalId,
    is_expired: bool,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let early_finalize = ctx.constitution.resolved_early_finalize(spec);
    let eval_ctx = EvalContext {
        default_quorum: ctx.constitution.default_quorum(),
        early_finalize,
        is_expired,
    };

    let (active_stage, stage_outcome) = {
        let proposal = state
            .pending_proposals
            .get_mut(proposal_id)
            .expect("pending proposal exists");
        let stage_idx = proposal.active_stage;
        let (stage_policy, prefix) = spec
            .policy
            .stage_policy(stage_idx)
            .ok_or_else(|| GovernorError::InvalidPolicy("invalid stage".into()))?;

        let mut leaf_outcomes = BTreeMap::new();
        for item in stage_policy.collect_leaves(&prefix) {
            let ls = proposal
                .leaves
                .get_mut(&item.id)
                .ok_or_else(|| GovernorError::InvalidPolicy("missing leaf state".into()))?;
            let rule_plugin = ctx.engine.require_voting_rule(&item.leaf.rule.kind)?;
            let out = rule_plugin.evaluate(&item.leaf.rule.config, &ls.tally, &eval_ctx)?;
            ls.outcome = out.clone();
            leaf_outcomes.insert(item.id, out);
        }

        let outcome = evaluate_policy_tree(
            stage_policy,
            &prefix,
            &leaf_outcomes,
            early_finalize,
            is_expired,
        )?;
        (stage_idx, outcome)
    };

    match stage_outcome {
        PolicyOutcome::Pending => {
            if is_expired {
                return Err(GovernorError::InvalidPolicy(format!(
                    "voting rule returned Pending on expired proposal `{proposal_id}`"
                )));
            }
            Ok(())
        }
        PolicyOutcome::Passed if active_stage + 1 < spec.policy.stage_count() => {
            // Advance to next Sequential stage purely inside `apply_event`.
            // Build all next-stage leaves before mutating `proposal` so a mid-stage
            // `InsufficientEligibleVoters` error never archives half-initialized stage state.
            let next_stage = active_stage + 1;
            let ttl = ctx.constitution.resolved_ttl(spec) as i64;
            let built_res = {
                let proposal = state
                    .pending_proposals
                    .get(proposal_id)
                    .expect("pending proposal exists");
                build_stage_leaves(
                    ctx.engine,
                    &state.org_graph,
                    spec,
                    proposal,
                    next_stage,
                    ctx.event.timestamp,
                )
            };
            match built_res {
                Ok(next_leaves) => {
                    let proposal = state
                        .pending_proposals
                        .get_mut(proposal_id)
                        .expect("pending proposal exists");
                    proposal.active_stage = next_stage;
                    proposal.stage_opened_at = ctx.event.timestamp;
                    proposal.stage_expires_at = ctx.event.timestamp.saturating_add(ttl);
                    for (id, leaf) in next_leaves {
                        proposal.leaves.insert(id, leaf);
                    }
                    Ok(())
                }
                Err(GovernorError::InsufficientEligibleVoters(sub_id)) => {
                    // Fail-closed: Stage 2+ pool exhaustion resolves Failed and alerts humans.
                    finalize_failed_proposal(
                        state,
                        ctx,
                        spec,
                        proposal_id,
                        FailureOutcome::non_blocking(FAILURE_INSUFFICIENT_ELIGIBLE_VOTERS),
                    )?;
                    effects.push(Effect::HumanAlert {
                        code: "stage_insufficient_eligible_voters".into(),
                        message: format!(
                            "Sequential proposal `{proposal_id}` stage {} leaf `{sub_id}` has insufficient eligible voters",
                            next_stage + 1
                        ),
                        proposal_id: Some(proposal_id.clone()),
                        seq: ctx.event.seq,
                    });
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        PolicyOutcome::Passed => {
            // Final stage passed: run ActionModule::execute and post-execution invariant checks
            // against a staged copy of `(state, effects)`. On domain execution error, discard
            // partial mutations, archive the proposal as `execution_failed`, notify guards, and
            // emit a HumanAlert so a failing execution can never wedge `pending_proposals`.
            let module = ctx.engine.require_action_module(&spec.module.kind)?;
            let mut staged_state = state.clone();
            let mut staged_effects = effects.clone();
            let outcome = ResolvedOutcome::Passed;
            let mut proposal = staged_state
                .pending_proposals
                .remove(proposal_id)
                .expect("pending proposal exists");
            proposal.status = ProposalStatus::Resolved {
                outcome: outcome.clone(),
                resolved_at: ctx.event.timestamp,
                resolved_seq: ctx.event.seq,
            };
            let passed_proposal = staged_state.archive_resolved_proposal(proposal)?;
            let exec_ctx = ExecutionContext {
                constitution: ctx.constitution,
                resolving_seq: ctx.event.seq,
                resolving_event_hash: ctx.ev_hash,
                timestamp: ctx.event.timestamp,
            };
            let before_pubkeys: BTreeMap<AgentId, PublicKey> = staged_state
                .org_graph
                .agents
                .iter()
                .map(|(aid, node)| (aid.clone(), node.pubkey.clone()))
                .collect();
            let exec_result = module
                .execute(
                    &mut staged_state,
                    &exec_ctx,
                    spec,
                    &passed_proposal,
                    &mut staged_effects,
                )
                .and_then(|()| {
                    for (aid, node) in &staged_state.org_graph.agents {
                        let prev_pk = before_pubkeys.get(aid);
                        let changed = prev_pk.map(|prev| prev != &node.pubkey).unwrap_or(true);
                        if changed {
                            ctx.engine.validate_pinned_pubkey_for_role(
                                ctx.constitution,
                                &node.pubkey,
                                KeyRole::Agent,
                            )?;
                            staged_state
                                .validate_agent_pubkey_not_revoked_or_cross_role(&node.pubkey)?;
                            if let Some(prev) = prev_pk
                                && !staged_state.revoked_pubkeys.contains(prev)
                            {
                                return Err(GovernorError::DuplicateOrRevokedPublicKey);
                            }
                        }
                    }
                    staged_state
                        .org_graph
                        .validate(ctx.constitution.max_weight())
                });
            match exec_result {
                Ok(()) => {
                    notify_guards_resolved(
                        &mut staged_state,
                        ctx,
                        spec,
                        &passed_proposal,
                        &outcome,
                    )?;
                    *state = staged_state;
                    *effects = staged_effects;
                    Ok(())
                }
                Err(exec_err) => {
                    finalize_failed_proposal(
                        state,
                        ctx,
                        spec,
                        proposal_id,
                        FailureOutcome::non_blocking(FAILURE_EXECUTION_FAILED),
                    )?;
                    effects.push(Effect::HumanAlert {
                        code: FAILURE_EXECUTION_FAILED.into(),
                        message: format!(
                            "passed proposal `{proposal_id}` ({}) execution failed: {exec_err}",
                            spec.module.kind
                        ),
                        proposal_id: Some(proposal_id.clone()),
                        seq: ctx.event.seq,
                    });
                    Ok(())
                }
            }
        }
        PolicyOutcome::Failed(failure) => {
            finalize_failed_proposal(state, ctx, spec, proposal_id, failure)
        }
    }
}

fn finalize_failed_proposal(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    spec: &ActionSpec,
    proposal_id: &ProposalId,
    failure: FailureOutcome,
) -> Result<(), GovernorError> {
    let outcome = ResolvedOutcome::Failed(failure);
    let mut proposal = state
        .pending_proposals
        .remove(proposal_id)
        .expect("pending proposal exists");
    proposal.status = ProposalStatus::Resolved {
        outcome: outcome.clone(),
        resolved_at: ctx.event.timestamp,
        resolved_seq: ctx.event.seq,
    };
    let failed_proposal = state.archive_resolved_proposal(proposal)?;
    notify_guards_resolved(state, ctx, spec, &failed_proposal, &outcome)
}

pub(super) fn notify_guards_resolved(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    spec: &ActionSpec,
    proposal: &ProposalState,
    outcome: &ResolvedOutcome,
) -> Result<(), GovernorError> {
    let effective_guards = ctx.constitution.effective_guards(spec);
    let resolved_ctx = ProposalResolvedCtx {
        constitution: ctx.constitution,
        spec,
        effective_guards: &effective_guards,
        proposal,
        outcome,
        now: ctx.event.timestamp,
    };
    for g in &effective_guards {
        let guard = ctx.engine.require_proposal_guard(&g.kind)?;
        guard.on_resolved(state, &resolved_ctx, &g.config)?;
    }
    Ok(())
}
