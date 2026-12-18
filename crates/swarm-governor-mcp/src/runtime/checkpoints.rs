use super::*;

impl GovernorRuntime {
    fn build_checkpoint_cmd(
        server_cp_key: &SigningKeySeed,
        st: &State,
    ) -> McpResult<SignedCommand> {
        let next_cp_id = st
            .last_checkpoint_id
            .checked_add(1)
            .ok_or(swarm_governor_core::GovernorError::ArithmeticOverflow)?;
        let body = CheckpointBody {
            checkpoint_id: next_cp_id,
            covers_seq: st.last_seq,
            covers_head_hash: st.head_hash.0,
            state_root_hash: st.state_root_hash()?,
        };
        let mut cmd = SignedCommand {
            author: EventAuthor::Server,
            author_nonce: st.checked_expected_next_nonce(&EventAuthor::Server)?,
            recent_checkpoint: st
                .latest_checkpoint_hash()
                .ok_or_else(|| McpError::Storage("missing recent checkpoint".into()))?,
            kind: EventKind::Checkpoint,
            payload: CanonicalBytes(to_canonical_cbor(&body)?),
            author_sig: server_cp_key.empty_signature(),
        };
        server_cp_key.sign_command(&mut cmd)?;
        Ok(cmd)
    }

    /// Re-check checkpoint need strictly inside `commit_lock` to prevent concurrent tasks from
    /// emitting duplicate SLH-DSA checkpoints covering the same events.
    pub(super) async fn maybe_emit_checkpoint_after_event(
        self: &Arc<Self>,
        now: i64,
        resolved_event_seq: Option<u64>,
    ) -> McpResult<Option<CommitResult>> {
        let every_n = self.scheduler_cfg.checkpoint_every_n_events;
        let cp_key = Arc::clone(&self.server_cp_key);
        let rt = Arc::clone(self);
        let outcome = self
            .commit_locked(now, move |st| {
                let last_cp_seq = rt.checkpoint.read().unwrap().checkpoint_event_seq;
                if st.last_seq <= last_cp_seq {
                    return Ok(None);
                }
                let delta = st.last_seq.saturating_sub(last_cp_seq);
                let resolved_uncovered = resolved_event_seq.is_some_and(|seq| seq > last_cp_seq);
                let threshold_reached = every_n > 0 && delta >= every_n;
                if !resolved_uncovered && !threshold_reached {
                    return Ok(None);
                }
                Self::build_checkpoint_cmd(&cp_key, st).map(Some)
            })
            .await?;
        Ok(outcome.map(|o| o.result))
    }

    pub(super) async fn maybe_emit_periodic_checkpoint(
        self: &Arc<Self>,
        now: i64,
    ) -> McpResult<Option<CommitResult>> {
        let interval = self.scheduler_cfg.checkpoint_interval_secs;
        if interval <= 0 {
            return Ok(None);
        }
        let cp_key = Arc::clone(&self.server_cp_key);
        let rt = Arc::clone(self);
        let outcome = self
            .commit_locked(now, move |st| {
                let (last_cp_seq, last_cp_at) = {
                    let cp = rt.checkpoint.read().unwrap();
                    (cp.checkpoint_event_seq, cp.timestamp)
                };
                if st.last_seq <= last_cp_seq || now.saturating_sub(last_cp_at) < interval {
                    return Ok(None);
                }
                Self::build_checkpoint_cmd(&cp_key, st).map(Some)
            })
            .await?;
        Ok(outcome.map(|o| o.result))
    }

    /// Author and commit a `Server`-signed `Checkpoint` event.
    pub async fn emit_checkpoint(self: &Arc<Self>, now: i64) -> McpResult<CommitResult> {
        let cp_key = Arc::clone(&self.server_cp_key);
        let outcome = self
            .commit_locked(now, move |st| {
                Self::build_checkpoint_cmd(&cp_key, st).map(Some)
            })
            .await?
            .expect("unconditional checkpoint commit");
        Ok(outcome.result)
    }
}
/// Helper: extract all `Checkpoint` events with raw `covers_seq`/`state_root_hash` for the admin/auditor API.
pub fn extract_raw_checkpoints(events: &[Event]) -> McpResult<Vec<AdminCheckpointRecord>> {
    let mut out = Vec::new();
    for ev in events {
        if ev.command.kind == EventKind::Checkpoint {
            let body: CheckpointBody = from_cbor(ev.command.payload.as_slice())?;
            let cp_hash = canonical_hash(&body)?;
            out.push(AdminCheckpointRecord {
                seq: ev.seq,
                timestamp: ev.timestamp,
                checkpoint_id: body.checkpoint_id,
                covers_seq: body.covers_seq,
                covers_head_hash_hex: hex::encode(body.covers_head_hash),
                state_root_hash_hex: hex::encode(body.state_root_hash),
                checkpoint_hash_hex: hex::encode(cp_hash),
                event_hash_hex: hex::encode(event_hash(ev)?),
            });
        }
    }
    Ok(out)
}

/// Auditor-facing view of a committed `EventKind::Checkpoint` record returned by `/admin/checkpoints`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCheckpointRecord {
    /// Ledger sequence number of the checkpoint event itself.
    pub seq: u64,
    /// Checkpoint event timestamp (Unix seconds).
    pub timestamp: i64,
    /// Sequential checkpoint identifier (`1..`).
    pub checkpoint_id: u64,
    /// Highest ledger sequence number covered by this checkpoint.
    pub covers_seq: u64,
    /// Hex-encoded `event_hash` at `covers_seq`.
    pub covers_head_hash_hex: String,
    /// Hex-encoded deterministic `state_root_hash` at `covers_seq`.
    pub state_root_hash_hex: String,
    /// Hex-encoded canonical hash of `CheckpointBody` (used for `recent_checkpoint` binding).
    pub checkpoint_hash_hex: String,
    /// Hex-encoded `event_hash` of the checkpoint event.
    pub event_hash_hex: String,
}
