use super::*;

pub(super) fn apply_vote(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    voter: AgentId,
    payload: VotePayload,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    // 1. Live Active gate on new votes.
    require_active_agent(state, &voter)?;

    // 2. Lookup proposal and ensure PENDING and not past stage expiry.
    let proposal = state.require_pending_proposal_mut(&payload.proposal_id)?;
    if let Some(expected_params_hash) = payload.params_hash
        && expected_params_hash != proposal.params_hash
    {
        return Err(GovernorError::InvalidBallot(format!(
            "vote params_hash does not match proposal `{}`",
            payload.proposal_id
        )));
    }
    if ctx.event.timestamp >= proposal.stage_expires_at {
        return Err(GovernorError::InvalidBallot(format!(
            "proposal `{}` active stage has expired (expires_at {}, now {})",
            payload.proposal_id, proposal.stage_expires_at, ctx.event.timestamp
        )));
    }

    let spec = ctx
        .constitution
        .actions
        .get(&proposal.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(proposal.action_type.clone()))?;

    // 3. Resolve target `sub_policy_id`:
    //    Omission is allowed iff voter is eligible in EXACTLY 1 active leaf.
    let target_sub_policy_id = match payload.sub_policy_id {
        Some(id) => {
            let leaf_state = proposal
                .leaves
                .get(&id)
                .filter(|ls| ls.stage_idx == proposal.active_stage)
                .ok_or_else(|| GovernorError::InvalidSubPolicy {
                    proposal: payload.proposal_id.clone(),
                    sub_policy_id: id.clone(),
                })?;
            if !leaf_state.weights.contains_key(&voter) {
                return Err(GovernorError::NotEligibleVoter {
                    voter,
                    proposal: payload.proposal_id,
                });
            }
            id
        }
        None => {
            let eligible_leaves = proposal.eligible_active_leaves(&voter);
            match eligible_leaves.len() {
                0 => {
                    return Err(GovernorError::NotEligibleVoter {
                        voter,
                        proposal: payload.proposal_id,
                    });
                }
                1 => eligible_leaves.into_iter().next().unwrap(),
                _ => {
                    return Err(GovernorError::AmbiguousSubPolicy {
                        voter,
                        proposal: payload.proposal_id,
                    });
                }
            }
        }
    };

    // 4. Lookup leaf voting rule plugin, validate reason bounds + ballot schema.
    let leaf_spec = spec
        .policy
        .find_stage_leaf(proposal.active_stage, &target_sub_policy_id)
        .ok_or_else(|| GovernorError::InvalidSubPolicy {
            proposal: payload.proposal_id.clone(),
            sub_policy_id: target_sub_policy_id.clone(),
        })?;
    let rule_plugin = ctx.engine.require_voting_rule(&leaf_spec.rule.kind)?;
    let schema = rule_plugin.ballot_schema(&leaf_spec.rule.config)?;

    let max_reason = ctx.constitution.payload_caps().max_reason_bytes;
    if let Some(raw_reason) = payload.reason.as_deref()
        && raw_reason.len() > max_reason
    {
        return Err(GovernorError::ReasonTooLong {
            len: raw_reason.len(),
            max: max_reason,
        });
    }
    let trimmed = payload.reason.as_deref().map(str::trim).unwrap_or("");
    match (&schema.payload_kind, &payload.value) {
        (BallotPayloadKind::DiscreteChoice, BallotValue::Choice(tag)) => {
            let choice_spec = schema.find_choice(tag).ok_or_else(|| {
                let allowed: Vec<&str> = schema.choices.iter().map(|c| c.tag.as_str()).collect();
                GovernorError::InvalidBallot(format!(
                    "choice `{tag}` is not permitted for rule `{}` (allowed: {allowed:?})",
                    leaf_spec.rule.kind
                ))
            })?;
            if choice_spec.requires_reason && trimmed.is_empty() {
                return Err(GovernorError::MissingReason(tag.clone()));
            }
        }
        (BallotPayloadKind::DiscreteChoice, BallotValue::Structured(_)) => {
            return Err(GovernorError::InvalidBallot(format!(
                "rule `{}` expects a discrete choice tag, not a structured ballot",
                leaf_spec.rule.kind
            )));
        }
        (BallotPayloadKind::Structured { .. }, BallotValue::Choice(_)) => {
            return Err(GovernorError::InvalidBallot(format!(
                "rule `{}` expects a structured ballot payload, not a discrete choice tag",
                leaf_spec.rule.kind
            )));
        }
        (BallotPayloadKind::Structured { .. }, BallotValue::Structured(_)) => {}
    }
    let validated_reason = (!trimmed.is_empty()).then(|| trimmed.to_owned());

    // 5. Record ballot (checking leaf still pending & no duplicate) and update plugin-owned leaf tally.
    let leaf_state = proposal
        .leaves
        .get_mut(&target_sub_policy_id)
        .expect("checked above");
    if leaf_state.outcome != PolicyOutcome::Pending {
        return Err(GovernorError::InvalidBallot(format!(
            "leaf `{target_sub_policy_id}` on proposal `{}` has already finalized",
            payload.proposal_id
        )));
    }
    if leaf_state.ballots.contains_key(&voter) {
        return Err(GovernorError::DuplicateBallot {
            voter,
            proposal: payload.proposal_id,
            sub_policy_id: target_sub_policy_id,
        });
    }
    let weight = leaf_state.weights[&voter];
    let ballot_input = BallotInput {
        voter: &voter,
        weight,
        value: &payload.value,
        reason: validated_reason.as_deref(),
    };
    let next_tally =
        rule_plugin.record_ballot(&leaf_spec.rule.config, &leaf_state.tally, &ballot_input)?;
    leaf_state.tally = next_tally;
    leaf_state.ballots.insert(
        voter,
        BallotRecord {
            value: payload.value,
            reason: validated_reason,
            cast_at: ctx.event.timestamp,
            weight,
        },
    );

    // 6. Re-evaluate active stage (with is_expired = false) and advance/resolve if decided.
    evaluate_and_progress_proposal(state, ctx, spec, &payload.proposal_id, false, effects)
}
