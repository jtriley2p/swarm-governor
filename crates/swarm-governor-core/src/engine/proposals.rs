use super::*;

pub(super) fn apply_proposal(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    proposer: AgentId,
    payload: ProposalPayload,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    // 1. Verify proposer is Active.
    require_active_agent(state, &proposer)?;

    // 2. Lookup action spec in closed Action Registry & verify proposer authorization.
    let spec = ctx
        .constitution
        .actions
        .get(&payload.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(payload.action_type.clone()))?;

    if !state
        .org_graph
        .is_active_member_of(&proposer, &spec.proposers)
    {
        return Err(GovernorError::NotAuthorizedProposer {
            agent: proposer,
            action: payload.action_type,
        });
    }

    // 3. Validate params against schema + payload caps, then action module live validation
    //    and engine-level signature scheme validation for any proposed agent pubkeys.
    validate_action_params(ctx.constitution, spec, &payload.params)?;
    let module = ctx.engine.require_action_module(&spec.module.kind)?;
    module.validate_proposal(state, spec, &proposer, &payload.params)?;
    for pk in module.proposed_agent_pubkeys(state, spec, &payload.params)? {
        ctx.engine
            .validate_pinned_pubkey_for_role(ctx.constitution, &pk, KeyRole::Agent)?;
        state.validate_new_agent_pubkey(&pk)?;
    }

    // 3b. Validate `supersedes` references an existing proposal (prevents unbounded unvalidated
    //     strings from being persisted when no guard inspects `supersedes`).
    if let Some(ref sup_id) = payload.supersedes
        && state.proposal(sup_id).is_none()
    {
        return Err(GovernorError::UnknownProposal(sup_id.clone()));
    }

    // 4. Verify `server_meta` and `sortition_seed` presence strictly matches
    //    `spec.policy.contains_sortition()` (rejects `Some(ServerEventMeta { sortition_seed: None })`
    //    so one `SignedCommand` cannot have two distinct valid `event_hash` encodings).
    let sortition_seed = match (&ctx.event.server_meta, spec.policy.contains_sortition()) {
        (
            Some(ServerEventMeta {
                sortition_seed: Some(seed),
            }),
            true,
        ) => Some(*seed),
        (None, false) => None,
        (None, true)
        | (
            Some(ServerEventMeta {
                sortition_seed: None,
            }),
            true,
        ) => {
            return Err(GovernorError::InvalidServerMeta(
                "sortition policy proposal requires server_meta.sortition_seed".into(),
            ));
        }
        (Some(_), false) => {
            return Err(GovernorError::InvalidServerMeta(
                "non-sortition proposal must not carry server_meta".into(),
            ));
        }
    };

    // 5. Compute deterministic params_hash and proposal_id, then run ProposalGuards.
    let params_hash = compute_params_hash(&payload.params)?;
    let proposal_id = ProposalId::from_seq(ctx.event.seq);
    let effective_guards = ctx.constitution.effective_guards(spec);
    let guard_ctx = ProposalGuardCtx {
        constitution: ctx.constitution,
        action_type: &payload.action_type,
        spec,
        effective_guards: &effective_guards,
        proposal_id: &proposal_id,
        proposer: &proposer,
        params: &payload.params,
        params_hash,
        supersedes: payload.supersedes.as_ref(),
        now: ctx.event.timestamp,
    };
    for g in &effective_guards {
        let guard = ctx.engine.require_proposal_guard(&g.kind)?;
        guard.on_propose(state, &guard_ctx, &g.config)?;
    }

    // 6. Compute excluded voters (constitution rules + module unconditional exclusions).
    let module_exclusions = module.extra_voter_exclusions(spec, &proposer, &payload.params);
    let excluded_voters =
        resolve_excluded_voters(spec, &proposer, &payload.params, module_exclusions);

    let ttl = ctx.constitution.resolved_ttl(spec) as i64;
    let stage_expires_at = ctx.event.timestamp.saturating_add(ttl);

    let mut proposal = ProposalState {
        id: proposal_id.clone(),
        proposer,
        action_type: payload.action_type,
        params: payload.params,
        params_hash: HashBytes(params_hash),
        created_seq: ctx.event.seq,
        created_at: ctx.event.timestamp,
        sortition_seed,
        excluded_voters,
        active_stage: 0,
        stage_opened_at: ctx.event.timestamp,
        stage_expires_at,
        leaves: BTreeMap::new(),
        status: ProposalStatus::Pending,
        supersedes: payload.supersedes,
    };

    // Handle `Policy::Immediate` (e.g. proposal-routed `std.escalate`).
    // Archive the resolved proposal BEFORE executing the module and notifying guards so
    // `state.proposal(&id)` matches the voted `Passed` lifecycle ordering.
    if matches!(spec.policy, Policy::Immediate) {
        let outcome = ResolvedOutcome::Passed;
        proposal.status = ProposalStatus::Resolved {
            outcome: outcome.clone(),
            resolved_at: ctx.event.timestamp,
            resolved_seq: ctx.event.seq,
        };
        let passed_proposal = state.archive_resolved_proposal(proposal)?;
        let exec_ctx = ExecutionContext {
            constitution: ctx.constitution,
            resolving_seq: ctx.event.seq,
            resolving_event_hash: ctx.ev_hash,
            timestamp: ctx.event.timestamp,
        };
        let before_pubkeys: BTreeMap<AgentId, PublicKey> = state
            .org_graph
            .agents
            .iter()
            .map(|(aid, node)| (aid.clone(), node.pubkey.clone()))
            .collect();
        module.execute(state, &exec_ctx, spec, &passed_proposal, effects)?;
        for (aid, node) in &state.org_graph.agents {
            let prev_pk = before_pubkeys.get(aid);
            let changed = prev_pk.map(|prev| prev != &node.pubkey).unwrap_or(true);
            if changed {
                ctx.engine.validate_pinned_pubkey_for_role(
                    ctx.constitution,
                    &node.pubkey,
                    KeyRole::Agent,
                )?;
                state.validate_agent_pubkey_not_revoked_or_cross_role(&node.pubkey)?;
                if let Some(prev) = prev_pk
                    && !state.revoked_pubkeys.contains(prev)
                {
                    return Err(GovernorError::DuplicateOrRevokedPublicKey);
                }
            }
        }
        state.org_graph.validate(ctx.constitution.max_weight())?;
        notify_guards_resolved(state, ctx, spec, &passed_proposal, &outcome)?;
        return Ok(());
    }

    // Open Stage 0 leaves atomically; fail-closed with `InsufficientEligibleVoters` at proposal creation.
    let stage0_leaves = build_stage_leaves(
        ctx.engine,
        &state.org_graph,
        spec,
        &proposal,
        0,
        ctx.event.timestamp,
    )?;
    for (id, leaf) in stage0_leaves {
        proposal.leaves.insert(id, leaf);
    }

    state.pending_proposals.insert(proposal_id, proposal);
    Ok(())
}

pub(super) fn apply_proposal_expired(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    payload: ProposalExpiredPayload,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let proposal = state.require_pending_proposal(&payload.proposal_id)?;
    if ctx.event.timestamp < proposal.stage_expires_at {
        return Err(GovernorError::ProposalNotExpired {
            proposal: payload.proposal_id,
            expires_at: proposal.stage_expires_at,
            now: ctx.event.timestamp,
        });
    }
    let spec = ctx
        .constitution
        .actions
        .get(&proposal.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(proposal.action_type.clone()))?;

    evaluate_and_progress_proposal(state, ctx, spec, &payload.proposal_id, true, effects)
}
