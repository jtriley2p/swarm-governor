use super::*;

impl GovernorRuntime {
    // -----------------------------------------------------------------------
    // Background Scheduler (§4.3, §6.2, §9 #4)
    // -----------------------------------------------------------------------

    /// Spawn the background scheduler loop (TTL expiry, juror replacements,
    /// suspension expiry, periodic SLH-DSA checkpoints).
    pub fn spawn_scheduler(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        self.spawn_scheduler_inner(None)
    }

    /// Spawn the background scheduler loop with a cooperative shutdown signal.
    pub fn spawn_scheduler_with_shutdown(
        self: &Arc<Self>,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_scheduler_inner(Some(shutdown_rx))
    }

    fn spawn_scheduler_inner(
        self: &Arc<Self>,
        mut shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        let interval = runtime.scheduler_cfg.tick_interval;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                match shutdown_rx.as_mut() {
                    Some(rx) => {
                        tokio::select! {
                            _ = ticker.tick() => {
                                if *rx.borrow() {
                                    break;
                                }
                            }
                            changed = rx.changed() => {
                                if changed.is_err() || *rx.borrow() {
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                    None => {
                        ticker.tick().await;
                    }
                }
                let now = unix_now_secs();
                if let Err(e) = runtime.scheduler_tick(now).await {
                    warn!(error = %e, "scheduler tick encountered error");
                }
            }
        })
    }

    /// Deterministic single scheduler pass at timestamp `now` (callable directly from tests!).
    pub async fn scheduler_tick(self: &Arc<Self>, now: i64) -> McpResult<SchedulerTickSummary> {
        let mut summary = SchedulerTickSummary::default();

        // 1. Lift expired temporary suspensions (`SuspensionLifted`).
        let expired_suspensions: Vec<AgentId> = {
            let st = self.state_snapshot();
            st.org_graph
                .agents
                .iter()
                .filter_map(|(aid, node)| match node.status {
                    AgentStatus::Suspended { until } if now >= until => Some(aid.clone()),
                    _ => None,
                })
                .collect()
        };
        for agent_id in expired_suspensions {
            match self
                .submit_server_operational(
                    EventKind::SuspensionLifted,
                    &SuspensionLiftedPayload {
                        agent_id: agent_id.clone(),
                    },
                    now,
                )
                .await
            {
                Ok(_) => summary.suspensions_lifted += 1,
                Err(e) if stale_candidate(&e) => {}
                Err(e) => {
                    summary.failures += 1;
                    warn!(%agent_id, error = %e, "SuspensionLifted failed");
                }
            }
        }

        // 2 & 3. Skip juror replacement and proposal expiry while governance is Paused.
        if self.state_snapshot().mode == GovernanceMode::Active {
            // 2. Replace silent or sanctioned unvoted sortition jurors (`JurorReplaced`).
            if let Err(e) = self.replace_eligible_jurors(now, false, &mut summary).await {
                summary.failures += 1;
                warn!(error = %e, "juror scan failed");
            }

            // 3. Expire proposals past `stage_expires_at` (`ProposalExpired`).
            let expired_proposals: Vec<ProposalId> = {
                let st = self.state_snapshot();
                st.pending_proposals
                    .values()
                    .filter(|p| now >= p.stage_expires_at)
                    .map(|p| p.id.clone())
                    .collect()
            };
            for proposal_id in expired_proposals {
                match self
                    .submit_server_operational(
                        EventKind::ProposalExpired,
                        &ProposalExpiredPayload {
                            proposal_id: proposal_id.clone(),
                        },
                        now,
                    )
                    .await
                {
                    Ok(_) => summary.proposals_expired += 1,
                    Err(e) if stale_candidate(&e) => {}
                    Err(e) => {
                        summary.failures += 1;
                        warn!(%proposal_id, error = %e, "ProposalExpired failed");
                    }
                }
            }
        }

        // Reconcile interrupted follow-up even when periodic checkpoints are disabled.
        let resolved = *self.latest_resolution.lock().unwrap();
        let checkpoint = match self
            .maybe_emit_checkpoint_after_event(now, Some(resolved))
            .await
        {
            Ok(None) => self.maybe_emit_periodic_checkpoint(now).await,
            result => result,
        };
        match checkpoint {
            Ok(Some(_)) => summary.checkpoints_emitted += 1,
            Ok(None) => {}
            Err(e) => {
                summary.failures += 1;
                warn!(now, error = %e, "scheduler checkpoint failed");
            }
        }

        self.metrics.record_scheduler_tick(summary.failures);
        Ok(summary)
    }
}
pub(super) fn stale_candidate(error: &McpError) -> bool {
    use swarm_governor_core::GovernorError::*;
    matches!(
        error,
        McpError::Core(
            SystemPaused
                | AgentNotSuspended(_)
                | SuspensionNotExpired { .. }
                | UnknownProposal(_)
                | ProposalNotPending(_)
                | ProposalNotExpired { .. }
        )
    )
}

/// Summary of actions taken during a single `scheduler_tick`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerTickSummary {
    /// Unexpected non-stale commit, evaluation, or alert failures encountered during the tick.
    pub failures: usize,
    /// Number of expired agent suspensions lifted (`SuspensionLifted`).
    pub suspensions_lifted: usize,
    /// Number of silent or sanctioned sortition jurors replaced (`JurorReplaced`).
    pub jurors_replaced: usize,
    /// Number of expired proposal stages finalized (`ProposalExpired`).
    pub proposals_expired: usize,
    /// Number of ledger checkpoints committed (`Checkpoint`).
    pub checkpoints_emitted: usize,
}
