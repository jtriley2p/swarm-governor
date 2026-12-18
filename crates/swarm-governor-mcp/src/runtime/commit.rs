use super::*;

impl GovernorRuntime {
    // -----------------------------------------------------------------------
    // Atomic Command Ingestion -> Durable Persist -> Apply -> Effects
    // -----------------------------------------------------------------------

    /// Build, validate, durably persist, and apply a single event while holding `commit_lock`.
    /// Passing a builder closure ensures server-authored commands read their `author_nonce` and
    /// `recent_checkpoint` strictly inside `commit_lock` (preventing concurrent server nonce races).
    /// CPU-intensive PQC/SLH-DSA crypto and blocking SQLite fsync run inside `spawn_blocking`
    /// so Tokio worker threads are never blocked.
    ///
    /// Cancel-safe: once `commit_lock` is acquired, the entire SQLite commit + RAM state/session/
    /// effect application runs inside a detached `tokio::spawn` holding the `OwnedMutexGuard`,
    /// so dropping the caller's HTTP future mid-commit can never desync SQLite vs. RAM.
    pub(super) async fn commit_locked(
        self: &Arc<Self>,
        now: i64,
        build_cmd: impl FnOnce(&State) -> McpResult<Option<SignedCommand>> + Send + 'static,
    ) -> McpResult<Option<CommitOutcome>> {
        self.commit_then(now, build_cmd, |_, outcome| async move { outcome })
            .await
    }

    // The task owns both the commit and its continuation. The continuation can safely
    // submit more commands because it runs only after releasing the commit lock.
    pub(super) async fn commit_then<T, F>(
        self: &Arc<Self>,
        now: i64,
        build_cmd: impl FnOnce(&State) -> McpResult<Option<SignedCommand>> + Send + 'static,
        after: impl FnOnce(Arc<Self>, CommitOutcome) -> F + Send + 'static,
    ) -> McpResult<Option<T>>
    where
        T: Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        let guard = Arc::clone(&self.commit_lock).lock_owned().await;
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            let outcome = match this.commit_while_locked(now, build_cmd).await {
                Ok(outcome) => {
                    if outcome.is_some() {
                        let elapsed_us =
                            started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                        this.metrics.record_commit_ok(elapsed_us);
                    }
                    outcome
                }
                Err(e) => {
                    this.metrics.record_commit_err();
                    return Err(e);
                }
            };
            drop(guard);
            match outcome {
                Some(outcome) => Ok(Some(after(this, outcome).await)),
                None => Ok(None),
            }
        })
        .await
        .map_err(|e| McpError::Storage(format!("commit task panicked: {e}")))?
    }

    async fn commit_while_locked(
        self: &Arc<Self>,
        now: i64,
        build_cmd: impl FnOnce(&State) -> McpResult<Option<SignedCommand>> + Send + 'static,
    ) -> McpResult<Option<CommitOutcome>> {
        let current = self.state_snapshot();
        let engine = Arc::clone(&self.engine);
        let store = Arc::clone(&self.store);
        let server_op_key = Arc::clone(&self.server_op_key);
        let current_for_blocking = Arc::clone(&current);

        let prepared = tokio::task::spawn_blocking(move || -> McpResult<Option<_>> {
            let Some(cmd) = build_cmd(&current_for_blocking)? else {
                return Ok(None);
            };
            let effective_now = now.max(current_for_blocking.last_timestamp);
            let entropy = random_bytes::<32>()?;

            // Stage 1 & 2: pure core validation & replay check before persistence.
            let event = engine.ingest(&current_for_blocking, cmd, effective_now, entropy)?;
            let (next_state, effects) = engine.apply_event(&current_for_blocking, &event)?;

            // Prepare updated agent checkpoint header BEFORE WAL append so signing errors cannot diverge WAL/RAM.
            let mut checkpoint_notice: Option<AdminStreamEvent> = None;
            let new_checkpoint = if event.command.kind == EventKind::Checkpoint {
                let body: CheckpointBody = from_cbor(event.command.payload.as_slice())?;
                let cp_hash = canonical_hash(&body)?;
                let header = AgentCheckpointHeader::sign(
                    body.checkpoint_id,
                    cp_hash,
                    event.timestamp,
                    &server_op_key,
                )?;
                checkpoint_notice = Some(AdminStreamEvent::Checkpoint {
                    seq: event.seq,
                    checkpoint_id: body.checkpoint_id,
                    covers_seq: body.covers_seq,
                    state_root_hash_hex: hex::encode(body.state_root_hash),
                    timestamp: event.timestamp,
                });
                Some(CheckpointState {
                    header,
                    checkpoint_event_seq: event.seq,
                    timestamp: event.timestamp,
                })
            } else {
                None
            };

            // Precompute exact state_root_hash at `resolving_seq` for any newly emitted ActionCommands
            // before committing so DispatchProof binds strictly to the resolving state root.
            let dispatch_state_root = if effects
                .iter()
                .any(|e| matches!(e, Effect::DispatchAction(_)))
            {
                Some(next_state.state_root_hash()?)
            } else {
                None
            };

            // Pre-build alerts and pre-sign RevocationReceipts BEFORE persistence so the event,
            // `human_alerts`, and `revocation_receipts` commit atomically in one SQLite transaction.
            let mut pending_alerts = Vec::new();
            if event.command.kind == EventKind::Escalate
                && let Ok(esc) = from_cbor::<EscalatePayload>(event.command.payload.as_slice())
            {
                pending_alerts.push(NewHumanAlert {
                    code: format!("escalation_{}", esc.severity.trim().to_ascii_lowercase()),
                    message: format!("[{}] {}", event.command.author, esc.summary),
                    proposal_id: None,
                    seq: event.seq,
                    created_at: event.timestamp,
                });
            }
            let mut pending_revocations = Vec::new();
            for eff in &effects {
                match eff {
                    Effect::HumanAlert {
                        code,
                        message,
                        proposal_id,
                        seq,
                    } => {
                        pending_alerts.push(NewHumanAlert {
                            code: code.clone(),
                            message: message.clone(),
                            proposal_id: proposal_id.clone(),
                            seq: *seq,
                            created_at: event.timestamp,
                        });
                    }
                    Effect::RevokeAgent {
                        agent_id,
                        pubkey,
                        seq,
                    } => {
                        let receipt = RevocationReceipt::sign(
                            agent_id.clone(),
                            pubkey,
                            *seq,
                            event.timestamp,
                            &server_op_key,
                        )?;
                        pending_revocations.push(receipt);
                    }
                    _ => {}
                }
            }

            let resolved =
                next_state.resolved_proposals_len() > current_for_blocking.resolved_proposals_len();
            let analytics_entry =
                AnalyticsEvent::from_event(&current_for_blocking, &event, resolved);
            // Durable atomic WAL append of event + alerts + revocation receipts BEFORE updating RAM.
            let (ev_hash, stored_alerts) =
                store.append_event_atomic(&event, &pending_alerts, &pending_revocations)?;

            Ok(Some((
                event,
                ev_hash,
                next_state,
                effects,
                new_checkpoint,
                checkpoint_notice,
                dispatch_state_root,
                stored_alerts,
                pending_revocations,
                analytics_entry,
                resolved,
            )))
        })
        .await
        .map_err(|e| McpError::Storage(format!("commit blocking task panicked: {e}")))??;

        let Some((
            event,
            ev_hash,
            next_state,
            effects,
            new_checkpoint,
            checkpoint_notice,
            dispatch_state_root,
            stored_alerts,
            pending_revocations,
            analytics_entry,
            proposal_resolved,
        )) = prepared
        else {
            return Ok(None);
        };

        if proposal_resolved {
            *self.latest_resolution.lock().unwrap() = event.seq;
        }
        let resumed_from_pause =
            current.mode == GovernanceMode::Paused && next_state.mode == GovernanceMode::Active;
        let sanctioned_agents_changed = next_state.org_graph.agents.iter().any(|(aid, na)| {
            current
                .org_graph
                .agents
                .get(aid)
                .is_some_and(|pa| pa.status.is_active() && !na.status.is_active())
        });
        let paused_now = next_state.mode == GovernanceMode::Paused;
        let next_mode = next_state.mode;

        if let Some(cp_state) = new_checkpoint {
            *self.checkpoint.write().unwrap() = cp_state;
        }
        // Publish the timeline and corresponding state together.
        {
            let mut timeline = self.analytics.write().unwrap();
            timeline.record(event.timestamp, analytics_entry);
            *self.state.write().unwrap() = Arc::new(next_state);
        }

        // Emit lightweight admin stream event for every committed ledger event.
        let _ = self.admin_tx.send(AdminStreamEvent::EventCommitted {
            seq: event.seq,
            event_hash_hex: hex::encode(ev_hash),
            timestamp: event.timestamp,
            kind: event.command.kind,
            author: event.command.author.to_string(),
            proposal_id: extract_event_proposal_id(&event),
            mode: next_mode,
        });
        if let Some(cp_event) = checkpoint_notice {
            let _ = self.admin_tx.send(cp_event);
        }

        for alert in stored_alerts {
            warn!(
                code = %alert.code,
                message = %alert.message,
                proposal_id = ?alert.proposal_id,
                seq = alert.seq,
                "HUMAN ALERT recorded"
            );
            let _ = self.admin_tx.send(AdminStreamEvent::HumanAlert { alert });
        }

        for receipt in pending_revocations {
            let _ = self.admin_tx.send(AdminStreamEvent::Revocation { receipt });
        }

        // Handle immediate synchronous in-memory effects (session revocation, re-handshake, dispatch).
        let mut to_dispatch = Vec::new();
        for eff in &effects {
            match eff {
                Effect::RevokeAgent { agent_id, seq, .. } => {
                    let killed = self
                        .sessions
                        .write()
                        .unwrap()
                        .revoke_agent_sessions(agent_id);
                    info!(agent_id = %agent_id, killed_sessions = killed, seq, "revoked expelled agent sessions");
                    let _ = self.lifecycle_tx.send(AgentLifecycleNotice::Expelled {
                        agent_id: agent_id.clone(),
                        seq: *seq,
                    });
                }
                Effect::ForceRehandshake { agent_id, seq } => {
                    let invalidated = self
                        .sessions
                        .write()
                        .unwrap()
                        .force_rehandshake_agent(agent_id);
                    info!(agent_id = %agent_id, invalidated_sessions = invalidated, seq, "forced re-handshake after RotateAgentKey");
                    let _ = self.lifecycle_tx.send(AgentLifecycleNotice::KeyRotated {
                        agent_id: agent_id.clone(),
                        seq: *seq,
                    });
                }
                Effect::HumanAlert { .. } => {}
                Effect::DispatchAction(action_cmd) => {
                    if let Some(root) = dispatch_state_root {
                        self.pending_effect_state_roots
                            .lock()
                            .unwrap()
                            .insert(action_cmd.command_id, root);
                    }
                    let _ = self.admin_tx.send(AdminStreamEvent::EffectStatus {
                        command_id: action_cmd.command_id.to_string(),
                        proposal_id: action_cmd.proposal_id.clone(),
                        action_type: action_cmd.action_type.clone(),
                        handler_id: action_cmd.handler_id.clone(),
                        status: "queued".into(),
                        detail: None,
                        resolving_seq: action_cmd.resolving_seq,
                        timestamp: event.timestamp,
                    });
                    if !paused_now {
                        to_dispatch.push(action_cmd.clone());
                    }
                }
            }
        }

        for action_cmd in to_dispatch {
            self.spawn_action_dispatch(action_cmd);
        }

        Ok(Some(CommitOutcome {
            result: CommitResult {
                event,
                event_hash: ev_hash,
                effects,
            },
            proposal_resolved,
            resumed_from_pause,
            sanctioned_agents_changed,
        }))
    }

    pub(super) fn build_server_operational_cmd_bytes(
        server_op_key: &SigningKeySeed,
        st: &State,
        kind: EventKind,
        payload_bytes: CanonicalBytes,
    ) -> McpResult<SignedCommand> {
        let mut cmd = SignedCommand {
            author: EventAuthor::Server,
            author_nonce: st.checked_expected_next_nonce(&EventAuthor::Server)?,
            recent_checkpoint: st
                .latest_checkpoint_hash()
                .ok_or_else(|| McpError::Storage("missing recent checkpoint".into()))?,
            kind,
            payload: payload_bytes,
            author_sig: server_op_key.empty_signature(),
        };
        server_op_key.sign_command(&mut cmd)?;
        Ok(cmd)
    }

    /// Validate, durably persist, apply, and process effects for any `SignedCommand`
    /// (`Agent`, `HumanRoot`, or `Server`), triggering immediate sanctioned-juror swaps
    /// and post-resolution / periodic SLH-DSA checkpoints.
    pub async fn submit_signed_command(
        self: &Arc<Self>,
        cmd: SignedCommand,
        now: i64,
    ) -> McpResult<CommitResult> {
        self.submit_with_follow_up(now, move |_| Ok(Some(cmd)))
            .await
    }

    async fn submit_with_follow_up(
        self: &Arc<Self>,
        now: i64,
        build: impl FnOnce(&State) -> McpResult<Option<SignedCommand>> + Send + 'static,
    ) -> McpResult<CommitResult> {
        let result = self
            .commit_then(now, build, |runtime, outcome| async move {
                let event = &outcome.result.event;
                if outcome.resumed_from_pause {
                    runtime.spawn_pending_effect_recovery();
                }
                if outcome.resumed_from_pause || outcome.sanctioned_agents_changed {
                    let mut summary = SchedulerTickSummary::default();
                    if let Err(e) = runtime
                        .replace_eligible_jurors(event.timestamp, true, &mut summary)
                        .await
                    {
                        warn!(seq = event.seq, error = %e, "juror follow-up failed");
                    }
                }
                if event.command.kind != EventKind::Checkpoint {
                    let resolved = outcome.proposal_resolved.then_some(event.seq);
                    if let Err(e) = runtime
                        .maybe_emit_checkpoint_after_event(event.timestamp, resolved)
                        .await
                    {
                        warn!(seq = event.seq, error = %e, "checkpoint follow-up failed");
                    }
                }
                outcome.result
            })
            .await?;
        Ok(result.expect("unconditional commit"))
    }

    /// Author and commit a `Server`-signed operational command (ML-DSA-65).
    pub async fn submit_server_operational<T: Serialize>(
        self: &Arc<Self>,
        kind: EventKind,
        payload: &T,
        now: i64,
    ) -> McpResult<CommitResult> {
        let payload_bytes = CanonicalBytes(to_canonical_cbor(payload)?);
        let op_key = Arc::clone(&self.server_op_key);
        self.submit_with_follow_up(now, move |st| {
            Self::build_server_operational_cmd_bytes(&op_key, st, kind, payload_bytes).map(Some)
        })
        .await
    }
}
