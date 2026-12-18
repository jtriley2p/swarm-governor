use super::*;

pub(super) fn lift_suspension(
    state: &mut State,
    agent_id: AgentId,
    check_expiry_at: Option<i64>,
) -> Result<(), GovernorError> {
    let agent = state
        .org_graph
        .agents
        .get_mut(&agent_id)
        .ok_or_else(|| GovernorError::UnknownAgent(agent_id.clone()))?;
    match agent.status {
        AgentStatus::Suspended { until } => {
            if let Some(now) = check_expiry_at
                && now < until
            {
                return Err(GovernorError::SuspensionNotExpired {
                    agent: agent_id,
                    until,
                    now,
                });
            }
            agent.status = AgentStatus::Active;
            Ok(())
        }
        AgentStatus::Expelled => Err(GovernorError::AgentExpelled(agent_id)),
        AgentStatus::Active => Err(GovernorError::AgentNotSuspended(agent_id)),
    }
}

pub(super) fn apply_checkpoint(
    prev: &State,
    next: &mut State,
    body: CheckpointBody,
) -> Result<(), GovernorError> {
    let expected_cp_id = prev
        .last_checkpoint_id
        .checked_add(1)
        .ok_or(GovernorError::ArithmeticOverflow)?;
    if body.checkpoint_id != expected_cp_id {
        return Err(GovernorError::InvalidCheckpoint(format!(
            "expected checkpoint_id {expected_cp_id}, got {}",
            body.checkpoint_id
        )));
    }
    if body.covers_seq != prev.last_seq {
        return Err(GovernorError::InvalidCheckpoint(format!(
            "expected covers_seq {}, got {}",
            prev.last_seq, body.covers_seq
        )));
    }
    if body.covers_head_hash != prev.head_hash.0 {
        return Err(GovernorError::InvalidCheckpoint(
            "covers_head_hash does not match current head_hash".into(),
        ));
    }
    if body.state_root_hash != prev.state_root_hash()? {
        return Err(GovernorError::InvalidCheckpoint(
            "state_root_hash mismatch".into(),
        ));
    }
    next.push_checkpoint_hash(canonical_hash(&body)?);
    next.last_checkpoint_id = body.checkpoint_id;
    Ok(())
}

pub(super) fn apply_expel_agent(
    state: &mut State,
    agent_id: &AgentId,
    seq: u64,
) -> Result<Effect, GovernorError> {
    let agent = state
        .org_graph
        .agents
        .get_mut(agent_id)
        .ok_or_else(|| GovernorError::UnknownAgent(agent_id.clone()))?;
    if agent.status.is_expelled() {
        return Err(GovernorError::AgentExpelled(agent_id.clone()));
    }
    agent.status = AgentStatus::Expelled;
    let pk = agent.pubkey.clone();
    state.revoked_pubkeys.insert(pk.clone());
    Ok(Effect::RevokeAgent {
        agent_id: agent_id.clone(),
        pubkey: pk,
        seq,
    })
}

pub(super) fn apply_rotate_agent_key(
    state: &mut State,
    payload: RotateAgentKeyPayload,
    seq: u64,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    state.validate_new_agent_pubkey(&payload.new_pubkey)?;
    let agent = state
        .org_graph
        .agents
        .get_mut(&payload.agent_id)
        .ok_or_else(|| GovernorError::UnknownAgent(payload.agent_id.clone()))?;
    if agent.status.is_expelled() {
        return Err(GovernorError::AgentExpelled(payload.agent_id));
    }
    let old_pubkey = std::mem::replace(&mut agent.pubkey, payload.new_pubkey);
    state.revoked_pubkeys.insert(old_pubkey);
    effects.push(Effect::ForceRehandshake {
        agent_id: payload.agent_id,
        seq,
    });
    Ok(())
}

pub(super) fn apply_escalate(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    agent_id: AgentId,
    payload: EscalatePayload,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    if !ctx.constitution.invariants.always_allow_human_escalation {
        return Err(GovernorError::EscalationDisabled);
    }
    require_active_agent(state, &agent_id)?;

    let caps = ctx.constitution.payload_caps();
    if payload.severity.trim().is_empty() || payload.severity.len() > 64 {
        return Err(GovernorError::InvalidParams(
            "escalation severity must be 1..=64 bytes".into(),
        ));
    }
    if payload.summary.trim().is_empty() || payload.summary.len() > caps.max_summary_bytes {
        return Err(GovernorError::InvalidParams(format!(
            "escalation summary must be non-empty and <= {} bytes",
            caps.max_summary_bytes
        )));
    }
    validate_evidence_refs(&payload.evidence_refs, &caps)?;
    state.record_escalation(&agent_id, ctx.event.timestamp)?;

    let params = TypedParams::from([
        ("proposer".into(), TypedValue::AgentId(agent_id)),
        ("severity".into(), TypedValue::String(payload.severity)),
        ("summary".into(), TypedValue::String(payload.summary)),
        (
            "evidence_refs".into(),
            TypedValue::EvidenceRefList(payload.evidence_refs),
        ),
    ]);
    let params_hash = compute_params_hash(&params)?;
    let cmd = ActionCommand {
        command_id: derive_command_id(ctx.event.seq, ctx.ev_hash, 0)?,
        proposal_id: None,
        action_type: ActionType::new("builtin.escalate"),
        handler_id: "builtin.escalate".into(),
        params,
        params_hash,
        resolving_seq: ctx.event.seq,
        resolving_event_hash: ctx.ev_hash,
    };
    state.pending_effects.insert(
        cmd.command_id,
        PendingEffect {
            command: cmd.clone(),
            emitted_at: ctx.event.timestamp,
        },
    );
    effects.push(Effect::DispatchAction(cmd));
    Ok(())
}

pub(super) fn apply_pause(next: &mut State, timestamp: i64) -> Result<(), GovernorError> {
    if next.mode == GovernanceMode::Paused {
        return Err(GovernorError::SystemPaused);
    }
    next.mode = GovernanceMode::Paused;
    next.paused_at = Some(timestamp);
    Ok(())
}

pub(super) fn apply_resume(next: &mut State, timestamp: i64) -> Result<(), GovernorError> {
    if next.mode != GovernanceMode::Paused {
        return Err(GovernorError::SystemNotPaused);
    }
    let pause_duration = next
        .paused_at
        .map(|t| timestamp.saturating_sub(t).max(0))
        .unwrap_or(0);
    if pause_duration > 0 {
        for proposal in next.pending_proposals.values_mut() {
            proposal.stage_expires_at = proposal.stage_expires_at.saturating_add(pause_duration);
            let active_stage = proposal.active_stage;
            for leaf in proposal.leaves.values_mut() {
                if leaf.stage_idx == active_stage
                    && let Some(ref mut sort) = leaf.sortition
                {
                    for assigned_at in sort.seat_assigned_at.values_mut() {
                        *assigned_at = assigned_at.saturating_add(pause_duration);
                    }
                }
            }
        }
    }
    next.mode = GovernanceMode::Active;
    next.paused_at = None;
    Ok(())
}

pub(super) fn apply_reset_strikes(
    next: &mut State,
    payload: ResetStrikesPayload,
) -> Result<(), GovernorError> {
    let agent = next
        .org_graph
        .agents
        .get_mut(&payload.agent_id)
        .ok_or_else(|| GovernorError::UnknownAgent(payload.agent_id.clone()))?;
    if agent.status.is_expelled() {
        return Err(GovernorError::AgentExpelled(payload.agent_id));
    }
    agent.strikes = 0;
    Ok(())
}

pub(super) fn apply_action_outcome(
    next: &mut State,
    payload: ActionOutcomePayload,
    seq: u64,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let pending = next
        .pending_effects
        .remove(&payload.command_id)
        .ok_or(GovernorError::UnknownPendingEffect(payload.command_id))?;
    if payload.status == ActionOutcomeStatus::PermanentFailure {
        effects.push(Effect::HumanAlert {
            code: "action_permanent_failure".into(),
            message: format!(
                "action `{}` (command {}) failed permanently: {}",
                pending.command.action_type,
                payload.command_id,
                payload.detail.as_deref().unwrap_or("no detail")
            ),
            proposal_id: pending.command.proposal_id,
            seq,
        });
    }
    Ok(())
}
