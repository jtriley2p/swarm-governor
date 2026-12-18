use super::*;

struct InFlightGuard {
    set: Arc<Mutex<BTreeSet<CommandId>>>,
    cmd_id: CommandId,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.set.lock().unwrap().remove(&self.cmd_id);
    }
}

impl GovernorRuntime {
    // -----------------------------------------------------------------------
    // Crash Recovery & Pending Effect Dispatch (§7.2)
    // -----------------------------------------------------------------------

    /// Spawn async dispatch tasks for every pending effect still in `State.pending_effects`
    /// (called automatically on server startup and on `EmergencyResume`).
    pub fn spawn_pending_effect_recovery(self: &Arc<Self>) -> usize {
        let st = self.state_snapshot();
        // Staged outcomes can still be committed while paused. The guarded dispatch
        // path checks mode before invoking any external handler.
        let mut spawned = 0;
        for pending in st.pending_effects.values() {
            if self.spawn_action_dispatch(pending.command.clone()) {
                spawned += 1;
            }
        }
        spawned
    }

    fn try_acquire_in_flight(&self, cmd_id: CommandId) -> Option<InFlightGuard> {
        if self.in_flight_dispatches.lock().unwrap().insert(cmd_id) {
            Some(InFlightGuard {
                set: Arc::clone(&self.in_flight_dispatches),
                cmd_id,
            })
        } else {
            None
        }
    }

    pub(super) fn spawn_action_dispatch(self: &Arc<Self>, cmd: ActionCommand) -> bool {
        let Some(guard) = self.try_acquire_in_flight(cmd.command_id) else {
            return false;
        };
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            runtime
                .execute_and_record_action_with_guard(cmd, guard)
                .await;
        });
        true
    }

    /// Execute one pending `ActionCommand` synchronously (awaiting completion and recording `ActionOutcome`).
    /// Acquires `in_flight_dispatches` atomically so direct callers never race with spawned recovery tasks.
    pub async fn execute_and_record_action(self: &Arc<Self>, cmd: ActionCommand) {
        let Some(guard) = self.try_acquire_in_flight(cmd.command_id) else {
            return;
        };
        let runtime = Arc::clone(self);
        if let Err(e) = tokio::spawn(async move {
            runtime
                .execute_and_record_action_with_guard(cmd, guard)
                .await;
        })
        .await
        {
            error!(error = %e, "action task failed");
        }
    }

    async fn execute_and_record_action_with_guard(
        self: &Arc<Self>,
        cmd: ActionCommand,
        in_flight_guard: InFlightGuard,
    ) {
        let cmd_id = cmd.command_id;

        let mut delay = Duration::from_millis(50);
        loop {
            let store = Arc::clone(&self.store);
            match tokio::task::spawn_blocking(move || store.staged_outcome(cmd_id)).await {
                Ok(Ok(Some(payload))) => return self.record_outcome(payload, true).await,
                Ok(Ok(None)) => break,
                err => warn!(%cmd_id, ?err, "cannot check staged outcome"),
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(10));
        }

        // Resume must see a free slot if a pause prevents the first attempt or a retry.
        let mut guard = Some(in_flight_guard);
        let mut eligible = |command: &ActionCommand| {
            let state = self.state.read().unwrap();
            let ready = state.mode == GovernanceMode::Active
                && state
                    .pending_effects
                    .get(&cmd_id)
                    .is_some_and(|p| &p.command == command);
            if !ready {
                // Release before dropping the read lock so resume cannot miss this command.
                drop(guard.take());
            }
            ready
        };
        let Ok(_dispatch_permit) = Arc::clone(&self.dispatch_semaphore).acquire_owned().await
        else {
            return;
        };
        if !eligible(&cmd) {
            return;
        }
        let cached_root = self
            .pending_effect_state_roots
            .lock()
            .unwrap()
            .get(&cmd_id)
            .copied();
        let state_root = match cached_root {
            Some(h) => h,
            None => match self.state_snapshot().state_root_hash() {
                Ok(h) => h,
                Err(e) => {
                    error!(command_id = %cmd_id, error = %e, "failed computing state_root_hash for DispatchProof");
                    return;
                }
            },
        };
        let proof = match DispatchProof::sign(&cmd, state_root, &self.server_op_key) {
            Ok(p) => p,
            Err(e) => {
                error!(command_id = %cmd_id, error = %e, "failed signing DispatchProof");
                return;
            }
        };

        let dispatch = SignedActionDispatch {
            command: cmd,
            dispatch_proof: proof,
        };
        let _ = self.admin_tx.send(AdminStreamEvent::EffectStatus {
            command_id: cmd_id.to_string(),
            proposal_id: dispatch.command.proposal_id.clone(),
            action_type: dispatch.command.action_type.clone(),
            handler_id: dispatch.command.handler_id.clone(),
            status: "dispatching".into(),
            detail: None,
            resolving_seq: dispatch.command.resolving_seq,
            timestamp: unix_now_secs(),
        });
        let Some((status, raw_detail)) =
            dispatch_while_eligible(&self.registry, &dispatch, self.dispatcher_cfg, eligible).await
        else {
            return;
        };
        let detail = raw_detail.map(|d| truncate_utf8_detail(d, MAX_WEBHOOK_ERROR_BODY_BYTES));

        let now = unix_now_secs();
        let status_label = match status {
            ActionOutcomeStatus::Succeeded => {
                self.metrics.record_dispatch_ok();
                "succeeded"
            }
            ActionOutcomeStatus::PermanentFailure => {
                self.metrics.record_dispatch_failed();
                "permanent_failure"
            }
        };
        let _ = self.admin_tx.send(AdminStreamEvent::EffectStatus {
            command_id: cmd_id.to_string(),
            proposal_id: dispatch.command.proposal_id.clone(),
            action_type: dispatch.command.action_type.clone(),
            handler_id: dispatch.command.handler_id.clone(),
            status: status_label.into(),
            detail: detail.clone(),
            resolving_seq: dispatch.command.resolving_seq,
            timestamp: now,
        });
        let outcome_payload = ActionOutcomePayload {
            command_id: cmd_id,
            status,
            detail,
        };

        self.record_outcome(outcome_payload, false).await;
    }

    async fn record_outcome(self: &Arc<Self>, payload: ActionOutcomePayload, mut staged: bool) {
        let id = payload.command_id;
        let mut delay = Duration::from_millis(50);
        while self.state_snapshot().pending_effects.contains_key(&id) {
            if !staged {
                let store = Arc::clone(&self.store);
                let copy = payload.clone();
                match tokio::task::spawn_blocking(move || store.stage_outcome(&copy)).await {
                    Ok(Ok(())) => staged = true,
                    err => warn!(%id, ?err, "cannot stage action outcome"),
                }
            }
            if staged {
                match self
                    .submit_server_operational(EventKind::ActionOutcome, &payload, unix_now_secs())
                    .await
                {
                    Ok(_)
                    | Err(McpError::Core(
                        swarm_governor_core::GovernorError::UnknownPendingEffect(_),
                    )) => {
                        break;
                    }
                    Err(e) => warn!(%id, error = %e, "cannot commit staged action outcome"),
                }
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(10));
        }
        self.pending_effect_state_roots.lock().unwrap().remove(&id);
    }
}
