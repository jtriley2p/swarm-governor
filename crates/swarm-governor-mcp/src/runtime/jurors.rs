use super::*;
use swarm_governor_core::GovernorError;

impl GovernorRuntime {
    pub(super) async fn replace_eligible_jurors(
        self: &Arc<Self>,
        now: i64,
        sanctioned_only: bool,
        summary: &mut SchedulerTickSummary,
    ) -> McpResult<()> {
        let mut failed_alerts = BTreeSet::new();
        let mut skipped: BTreeSet<(ProposalId, SubPolicyId, AgentId)> = BTreeSet::new();

        // Loop because each replacement updates state & `ever_seated`.
        loop {
            let (candidate_seq, next_action) = {
                let st = self.state_snapshot();
                if st.mode == GovernanceMode::Paused {
                    return Ok(());
                }
                let constitution = st.constitution()?;
                let mut alerted = self.exhausted_alerts_sent.lock().unwrap();
                // Prune alert deduplication keys for resolved proposals.
                alerted.retain(|(pid, _)| st.pending_proposals.contains_key(pid));
                let mut excluded = alerted.clone();
                excluded.extend(failed_alerts.iter().cloned());
                (
                    st.last_seq,
                    find_next_juror_replacement(
                        &st,
                        constitution,
                        &self.engine,
                        now,
                        sanctioned_only,
                        &excluded,
                        &skipped,
                    ),
                )
            };

            match next_action {
                NextJurorAction::None => break,
                NextJurorAction::Replace(payload) => {
                    let skip_key = (
                        payload.proposal_id.clone(),
                        payload.sub_policy_id.clone(),
                        payload.old_juror.clone(),
                    );
                    let payload_bytes = CanonicalBytes(to_canonical_cbor(&payload)?);
                    let op_key = Arc::clone(&self.server_op_key);
                    let result = self
                        .commit_then(
                            now,
                            move |st| {
                                // A vote, pause or another replacement may have invalidated the seat.
                                if st.last_seq != candidate_seq {
                                    return Ok(None);
                                }
                                Self::build_server_operational_cmd_bytes(
                                    &op_key,
                                    st,
                                    EventKind::JurorReplaced,
                                    payload_bytes,
                                )
                                .map(Some)
                            },
                            |runtime, outcome| async move {
                                runtime
                                    .maybe_emit_checkpoint_after_event(
                                        outcome.result.event.timestamp,
                                        None,
                                    )
                                    .await
                            },
                        )
                        .await;
                    match result {
                        Ok(Some(cp)) => {
                            summary.jurors_replaced += 1;
                            match cp {
                                Ok(Some(_)) => summary.checkpoints_emitted += 1,
                                Ok(None) => {}
                                Err(e) => {
                                    summary.failures += 1;
                                    warn!(error = %e, "replacement checkpoint failed");
                                }
                            }
                        }
                        Ok(None) => continue,
                        Err(e) if stale_candidate(&e) => {
                            skipped.insert(skip_key);
                        }
                        Err(e) => {
                            summary.failures += 1;
                            warn!(
                                proposal_id = %skip_key.0,
                                sub_policy_id = %skip_key.1,
                                old_juror = %skip_key.2,
                                error = %e,
                                "JurorReplaced submission failed; skipping seat and continuing"
                            );
                            skipped.insert(skip_key);
                        }
                    }
                }
                NextJurorAction::ReserveCheckFailed {
                    proposal_id,
                    sub_policy_id,
                    error,
                } => {
                    summary.failures += 1;
                    warn!(%proposal_id, %sub_policy_id, %error, "reserve evaluation failed");
                    failed_alerts.insert((proposal_id, sub_policy_id));
                }
                NextJurorAction::ReserveExhausted {
                    proposal_id,
                    sub_policy_id,
                    seq,
                } => {
                    let key = (proposal_id.clone(), sub_policy_id.clone());
                    let msg = format!(
                        "Sortition reserve exhausted on proposal `{proposal_id}` leaf `{sub_policy_id}` and remaining active seats cannot reach quorum"
                    );
                    let store = Arc::clone(&self.store);
                    let result = tokio::task::spawn_blocking(move || {
                        let id = store.record_reserve_alert(&proposal_id, &msg, seq, now)?;
                        Ok::<_, McpError>(id.map(|id| StoredHumanAlert {
                            id,
                            code: "sortition_reserve_exhausted".into(),
                            message: msg,
                            proposal_id: Some(proposal_id),
                            seq,
                            created_at: now,
                        }))
                    })
                    .await;
                    match result {
                        Ok(Ok(alert)) => {
                            self.exhausted_alerts_sent.lock().unwrap().insert(key);
                            if let Some(alert) = alert {
                                warn!("{}", alert.message);
                                let _ = self.admin_tx.send(AdminStreamEvent::HumanAlert { alert });
                            }
                        }
                        err => {
                            summary.failures += 1;
                            warn!(proposal_id = %key.0, %sub_policy_id, ?err, "reserve alert failed");
                            failed_alerts.insert(key);
                        }
                    }
                    // Continue scanning so additional exhausted proposals can also raise alerts.
                }
            }
        }

        Ok(())
    }
}
enum NextJurorAction {
    None,
    Replace(JurorReplacedPayload),
    ReserveCheckFailed {
        proposal_id: ProposalId,
        sub_policy_id: SubPolicyId,
        error: GovernorError,
    },
    ReserveExhausted {
        proposal_id: ProposalId,
        sub_policy_id: SubPolicyId,
        seq: u64,
    },
}

fn find_next_juror_replacement(
    state: &State,
    constitution: &swarm_governor_core::Constitution,
    engine: &GovernorEngine,
    now: i64,
    sanctioned_only: bool,
    already_alerted: &BTreeSet<(ProposalId, SubPolicyId)>,
    skipped: &BTreeSet<(ProposalId, SubPolicyId, AgentId)>,
) -> NextJurorAction {
    let mut exhausted: Option<NextJurorAction> = None;

    for proposal in state.pending_proposals.values() {
        if now >= proposal.stage_expires_at {
            continue;
        }
        let Some(spec) = constitution.actions.get(&proposal.action_type) else {
            continue;
        };
        let Some(seed) = proposal.sortition_seed.map(|h| h.0) else {
            continue;
        };
        let t_replace = constitution.resolved_t_replace(spec) as i64;

        for (sub_id, leaf_state) in proposal.active_leaves() {
            if leaf_state.outcome != PolicyOutcome::Pending {
                continue;
            }
            let Some(ref sort) = leaf_state.sortition else {
                continue;
            };
            let Some(leaf_spec) = spec.policy.find_stage_leaf(proposal.active_stage, sub_id) else {
                continue;
            };

            for old_juror in leaf_state.weights.keys() {
                if leaf_state.ballots.contains_key(old_juror)
                    || skipped.contains(&(proposal.id.clone(), sub_id.clone(), old_juror.clone()))
                {
                    continue;
                }
                let reason = match state.org_graph.agents.get(old_juror) {
                    Some(node) if !node.status.is_active() => {
                        Some(JurorReplacementReason::VoterSanctioned)
                    }
                    Some(_) if !sanctioned_only => {
                        let assigned_at =
                            sort.seat_assigned_at.get(old_juror).copied().unwrap_or(now);
                        if now.saturating_sub(assigned_at) >= t_replace {
                            Some(JurorReplacementReason::SilentTimeout)
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                let Some(reason) = reason else {
                    continue;
                };

                let mut reserve = state
                    .org_graph
                    .active_members_of_group(leaf_spec.target_group());
                for ex in &proposal.excluded_voters {
                    reserve.remove(ex);
                }
                for seated in &sort.ever_seated {
                    reserve.remove(seated);
                }

                let ranked = rank_sortition_candidates(&seed, &proposal.id, sub_id, &reserve);
                if let Some(new_juror) = ranked.into_iter().next() {
                    return NextJurorAction::Replace(JurorReplacedPayload {
                        proposal_id: proposal.id.clone(),
                        sub_policy_id: sub_id.clone(),
                        old_juror: old_juror.clone(),
                        new_juror,
                        reason,
                    });
                }
                // Reserves and quorum are shared by every seat in this leaf.
                if exhausted.is_none()
                    && !already_alerted.contains(&(proposal.id.clone(), sub_id.clone()))
                {
                    exhausted = match try_sortition_leaf_can_still_pass(
                        state,
                        engine,
                        spec,
                        sub_id,
                        proposal.active_stage,
                        leaf_state,
                    ) {
                        Ok(true) => None,
                        Ok(false) => Some(NextJurorAction::ReserveExhausted {
                            proposal_id: proposal.id.clone(),
                            sub_policy_id: sub_id.clone(),
                            seq: state.last_seq,
                        }),
                        Err(error) => Some(NextJurorAction::ReserveCheckFailed {
                            proposal_id: proposal.id.clone(),
                            sub_policy_id: sub_id.clone(),
                            error,
                        }),
                    };
                }
                break;
            }
        }
    }

    exhausted.unwrap_or(NextJurorAction::None)
}

/// Check whether a sortition leaf with exhausted reserves can still pass via its
/// registered [`swarm_governor_core::VotingRulePlugin::can_still_pass`].
pub fn sortition_leaf_can_still_pass(
    state: &State,
    engine: &GovernorEngine,
    spec: &ActionSpec,
    sub_policy_id: &SubPolicyId,
    stage_idx: usize,
    leaf_state: &LeafState,
) -> bool {
    try_sortition_leaf_can_still_pass(state, engine, spec, sub_policy_id, stage_idx, leaf_state)
        .unwrap_or_else(|error| {
            warn!(%sub_policy_id, %error, "reserve evaluation failed");
            true
        })
}

fn try_sortition_leaf_can_still_pass(
    state: &State,
    engine: &GovernorEngine,
    spec: &ActionSpec,
    sub_policy_id: &SubPolicyId,
    stage_idx: usize,
    leaf_state: &LeafState,
) -> Result<bool, GovernorError> {
    let constitution = state.constitution()?;
    let leaf_spec = spec
        .policy
        .find_stage_leaf(stage_idx, sub_policy_id)
        .ok_or_else(|| GovernorError::InvalidPolicy(format!("missing leaf {sub_policy_id}")))?;
    let rule = engine
        .voting_rule(&leaf_spec.rule.kind)
        .ok_or_else(|| GovernorError::MissingPlugin(leaf_spec.rule.kind.clone()))?;
    let remaining_active_unvoted_weight: u128 = leaf_state
        .weights
        .iter()
        .filter(|(aid, _)| {
            !leaf_state.ballots.contains_key(*aid)
                && state
                    .org_graph
                    .agents
                    .get(*aid)
                    .is_some_and(|a| a.status.is_active())
        })
        .map(|(_, w)| w.as_u128())
        .sum();
    let ctx = EvalContext {
        default_quorum: constitution.default_quorum(),
        early_finalize: constitution.resolved_early_finalize(spec),
        is_expired: false,
    };
    rule.can_still_pass(
        &leaf_spec.rule.config,
        &leaf_state.tally,
        remaining_active_unvoted_weight,
        &ctx,
    )
}
