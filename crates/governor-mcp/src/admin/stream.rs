use super::*;

// ---------------------------------------------------------------------------
// SSE Stream Endpoint (`GET /admin/stream`)
// ---------------------------------------------------------------------------

struct ChannelStream<T>(mpsc::Receiver<T>);

impl<T> Stream for ChannelStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct StreamQuery {
    after_seq: Option<u64>,
}

/// Composite SSE cursor (`"{seq}:{alert_id}:{rev_seq}"`) preventing shared-`seq` frame drops
/// and making out-of-band alerts (such as `sortition_reserve_exhausted`) strictly replayable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SseCursor {
    seq: u64,
    /// Highest delivered `human_alerts.id` (`-1` when parsed from a legacy numeric `seq`-only cursor).
    alert_id: i64,
    /// Highest delivered `revocation_receipts.revoked_seq`.
    rev_seq: u64,
}

impl SseCursor {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let mut parts = trimmed.split(':');
        let first = parts.next()?;
        let seq = first.parse::<u64>().ok()?;
        match (parts.next(), parts.next(), parts.next()) {
            (None, None, None) => Some(Self {
                seq,
                alert_id: -1,
                rev_seq: seq,
            }),
            (Some(a), Some(r), None) => {
                let alert_id = a.parse::<i64>().ok()?;
                let rev_seq = r.parse::<u64>().ok()?;
                Some(Self {
                    seq,
                    alert_id,
                    rev_seq,
                })
            }
            _ => None,
        }
    }

    fn encode(self) -> String {
        format!("{}:{}:{}", self.seq, self.alert_id.max(0), self.rev_seq)
    }
}

fn admin_stream_event_to_sse(
    notice: &AdminStreamEvent,
    cursor: &mut SseCursor,
) -> Option<SseEvent> {
    let data = serde_json::to_string(notice).ok()?;
    let mut ev = SseEvent::default()
        .event(notice.sse_event_name())
        .data(data);
    match notice {
        AdminStreamEvent::EventCommitted { seq, kind, .. } => {
            // For Checkpoint events, a paired `Checkpoint` frame immediately follows at the same `seq`;
            // withhold advancing the cursor `seq` until the trailing `Checkpoint` frame is delivered.
            if *kind != EventKind::Checkpoint {
                cursor.seq = cursor.seq.max(*seq);
                ev = ev.id(cursor.encode());
            }
        }
        AdminStreamEvent::Checkpoint { seq, .. } => {
            cursor.seq = cursor.seq.max(*seq);
            ev = ev.id(cursor.encode());
        }
        AdminStreamEvent::HumanAlert { alert } => {
            cursor.alert_id = cursor.alert_id.max(alert.id);
            ev = ev.id(cursor.encode());
        }
        AdminStreamEvent::Revocation { receipt } => {
            cursor.rev_seq = cursor.rev_seq.max(receipt.revoked_seq);
            ev = ev.id(cursor.encode());
        }
        AdminStreamEvent::EffectStatus { .. } => {}
    }
    Some(ev)
}

pub(super) async fn admin_stream(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    axum::Extension(sse_permits): axum::Extension<Arc<Semaphore>>,
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
) -> Response {
    let permit: OwnedSemaphorePermit = match sse_permits.try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "code": "too_many_streams",
                    "error": "maximum concurrent admin SSE streams reached"
                })),
            )
                .into_response();
        }
    };

    // Subscribe BEFORE querying catch-up rows so no live events are missed in the gap.
    let mut rx = runtime.subscribe_admin_events();

    let requested_cursor = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(SseCursor::parse)
        .or_else(|| {
            query.after_seq.map(|seq| SseCursor {
                seq,
                alert_id: -1,
                rev_seq: seq,
            })
        });
    let after_seq = requested_cursor.map(|c| c.seq);

    let (tx, stream_rx) = mpsc::channel::<Result<SseEvent, Infallible>>(256);

    tokio::spawn(async move {
        let _sse_permit = permit;
        let snap = runtime.state_snapshot();
        let store = Arc::clone(runtime.store());
        let snap_last_seq = snap.last_seq;
        let (snap_alert_id, snap_rev_seq, legacy_base_alert_id, snap_store_err) =
            tokio::task::spawn_blocking(move || {
                let (snap_alert_id, alert_snap_err) =
                    match store.latest_alert_id_up_to_seq(snap_last_seq) {
                        Ok(id) => (id, false),
                        Err(_) => (0, true),
                    };
                let (snap_rev_seq, rev_snap_err) =
                    match store.latest_revocation_seq_up_to_seq(snap_last_seq) {
                        Ok(seq) => (seq, false),
                        Err(_) => (0, true),
                    };
                let mut err = alert_snap_err || rev_snap_err;
                let legacy_base_alert_id = match requested_cursor {
                    Some(c) if c.alert_id < 0 => match store.latest_alert_id_up_to_seq(c.seq) {
                        Ok(id) => id,
                        Err(_) => {
                            err = true;
                            0
                        }
                    },
                    Some(c) => c.alert_id,
                    None => snap_alert_id,
                };
                (snap_alert_id, snap_rev_seq, legacy_base_alert_id, err)
            })
            .await
            .unwrap_or((0, 0, 0, true));

        let ahead = requested_cursor.is_some_and(|c| {
            c.seq > snap.last_seq
                || (c.alert_id >= 0 && (c.alert_id > snap_alert_id || c.rev_seq > snap_rev_seq))
        });
        let catchup_pending = match requested_cursor {
            Some(c) => {
                snap_store_err
                    || ahead
                    || snap.last_seq > c.seq
                    || snap_alert_id > legacy_base_alert_id
                    || snap_rev_seq > c.rev_seq
            }
            None => false,
        };

        let mut cursor = match requested_cursor {
            Some(c) => SseCursor {
                seq: c.seq,
                alert_id: legacy_base_alert_id.max(0),
                rev_seq: c.rev_seq.min(snap_rev_seq),
            },
            None => SseCursor {
                seq: snap.last_seq,
                alert_id: snap_alert_id,
                rev_seq: snap_rev_seq,
            },
        };

        let sync_payload = json!({
            "type": "sync",
            "last_seq": snap.last_seq,
            "last_checkpoint_id": snap.last_checkpoint_id,
            "mode": snap.mode,
            "caught_up_from": after_seq,
            "catchup_pending": catchup_pending,
            "server_time": unix_now_secs(),
        });
        // Do NOT attach `id:` to `sync` while catch-up replay is pending so a disconnect mid-replay
        // cannot advance the client's Last-Event-ID past unreceived catch-up frames.
        let mut sync_ev = SseEvent::default()
            .event("sync")
            .data(sync_payload.to_string());
        if !catchup_pending {
            sync_ev = sync_ev.id(cursor.encode());
        }
        if tx.send(Ok(sync_ev)).await.is_err() {
            return;
        }

        let mut replayed_seq = if let Some(c) = requested_cursor {
            c.seq
        } else {
            snap.last_seq
        };
        let mut replayed_alert_id = if requested_cursor.is_some() {
            legacy_base_alert_id
        } else {
            snap_alert_id
        };
        let mut replayed_rev_seq = if let Some(c) = requested_cursor {
            c.rev_seq
        } else {
            snap_rev_seq
        };
        let mut replayed_alert_ids = BTreeSet::new();
        let mut replayed_revocation_seqs = BTreeSet::new();

        if let Some(req_cursor) = requested_cursor {
            let mut need_resync_reason: Option<&'static str> = snap_store_err
                .then_some("catchup_watermark_read_error")
                .or_else(|| ahead.then_some("cursor_ahead"));

            if need_resync_reason.is_none() && snap.last_seq > req_cursor.seq {
                let store = Arc::clone(runtime.store());
                let after = req_cursor.seq;
                let events_res = tokio::task::spawn_blocking(move || {
                    store.load_events_after(after, MAX_SSE_CATCHUP_EVENTS + 1)
                })
                .await
                .unwrap_or_else(|_| Err(McpError::Storage("sse catchup task failed".into())));
                match events_res {
                    Ok(rows) if rows.len() > MAX_SSE_CATCHUP_EVENTS => {
                        need_resync_reason = Some("catchup_limit_exceeded");
                    }
                    Ok(rows) => {
                        for (ev, ev_hash) in rows {
                            replayed_seq = replayed_seq.max(ev.seq);
                            let committed = AdminStreamEvent::EventCommitted {
                                seq: ev.seq,
                                event_hash_hex: hex::encode(ev_hash),
                                timestamp: ev.timestamp,
                                kind: ev.command.kind,
                                author: ev.command.author.to_string(),
                                proposal_id: extract_event_proposal_id(&ev),
                                mode: snap.mode,
                            };
                            if let Some(sse) = admin_stream_event_to_sse(&committed, &mut cursor)
                                && tx.send(Ok(sse)).await.is_err()
                            {
                                return;
                            }
                            if ev.command.kind == EventKind::Checkpoint
                                && let Ok(body) =
                                    from_cbor::<CheckpointBody>(ev.command.payload.as_slice())
                            {
                                let cp = AdminStreamEvent::Checkpoint {
                                    seq: ev.seq,
                                    checkpoint_id: body.checkpoint_id,
                                    covers_seq: body.covers_seq,
                                    state_root_hash_hex: hex::encode(body.state_root_hash),
                                    timestamp: ev.timestamp,
                                };
                                if let Some(sse) = admin_stream_event_to_sse(&cp, &mut cursor)
                                    && tx.send(Ok(sse)).await.is_err()
                                {
                                    return;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        need_resync_reason = Some("catchup_read_error");
                    }
                }
            }

            if need_resync_reason.is_none() {
                let store = Arc::clone(runtime.store());
                let alerts_res = tokio::task::spawn_blocking(move || {
                    if req_cursor.alert_id >= 0 {
                        store.list_alerts_after_id(req_cursor.alert_id, MAX_SSE_CATCHUP_EVENTS + 1)
                    } else {
                        store.list_alerts_after_seq(req_cursor.seq, MAX_SSE_CATCHUP_EVENTS + 1)
                    }
                })
                .await
                .unwrap_or_else(|_| Err(McpError::Storage("sse alert catchup task failed".into())));
                match alerts_res {
                    Ok(alerts) if alerts.len() > MAX_SSE_CATCHUP_EVENTS => {
                        need_resync_reason = Some("catchup_alerts_limit_exceeded");
                    }
                    Ok(alerts) => {
                        for alert in alerts {
                            replayed_alert_id = replayed_alert_id.max(alert.id);
                            replayed_alert_ids.insert(alert.id);
                            let notice = AdminStreamEvent::HumanAlert { alert };
                            if let Some(sse) = admin_stream_event_to_sse(&notice, &mut cursor)
                                && tx.send(Ok(sse)).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        need_resync_reason = Some("catchup_alerts_read_error");
                    }
                }
            }

            if need_resync_reason.is_none() {
                let store = Arc::clone(runtime.store());
                let rev_seq = req_cursor.rev_seq;
                let rev_res = tokio::task::spawn_blocking(move || {
                    store.list_revocations_after_seq(rev_seq, MAX_SSE_CATCHUP_EVENTS + 1)
                })
                .await
                .unwrap_or_else(|_| Err(McpError::Storage("sse rev catchup task failed".into())));
                match rev_res {
                    Ok(receipts) if receipts.len() > MAX_SSE_CATCHUP_EVENTS => {
                        need_resync_reason = Some("catchup_revocations_limit_exceeded");
                    }
                    Ok(receipts) => {
                        for receipt in receipts {
                            replayed_rev_seq = replayed_rev_seq.max(receipt.revoked_seq);
                            replayed_revocation_seqs.insert(receipt.revoked_seq);
                            let notice = AdminStreamEvent::Revocation { receipt };
                            if let Some(sse) = admin_stream_event_to_sse(&notice, &mut cursor)
                                && tx.send(Ok(sse)).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        need_resync_reason = Some("catchup_revocations_read_error");
                    }
                }
            }

            if let Some(reason) = need_resync_reason {
                let cur = runtime.state_snapshot();
                let store = Arc::clone(runtime.store());
                let cur_last_seq = cur.last_seq;
                let (alert_wm, rev_wm) = tokio::task::spawn_blocking(move || {
                    (
                        store
                            .latest_alert_id_up_to_seq(cur_last_seq)
                            .unwrap_or(snap_alert_id),
                        store
                            .latest_revocation_seq_up_to_seq(cur_last_seq)
                            .unwrap_or(snap_rev_seq),
                    )
                })
                .await
                .unwrap_or((snap_alert_id, snap_rev_seq));
                cursor = SseCursor {
                    seq: cur.last_seq,
                    alert_id: alert_wm,
                    rev_seq: rev_wm,
                };
                replayed_seq = cursor.seq;
                replayed_alert_id = cursor.alert_id;
                replayed_rev_seq = cursor.rev_seq;
                let resync_ev = SseEvent::default()
                    .event("resync_required")
                    .id(cursor.encode())
                    .data(
                        json!({
                            "type": "resync_required",
                            "reason": reason,
                            "after_seq": req_cursor.seq,
                            "last_seq": cur.last_seq,
                        })
                        .to_string(),
                    );
                if tx.send(Ok(resync_ev)).await.is_err() {
                    return;
                }
            }
        }

        loop {
            tokio::select! {
                _ = tx.closed() => break,
                recv = rx.recv() => {
                    match recv {
                        Ok(notice) => {
                            let duplicate = match &notice {
                                AdminStreamEvent::EventCommitted { seq, .. }
                                | AdminStreamEvent::Checkpoint { seq, .. } => {
                                    *seq <= replayed_seq
                                }
                                AdminStreamEvent::HumanAlert { alert } => {
                                    alert.id <= replayed_alert_id
                                        || replayed_alert_ids.contains(&alert.id)
                                }
                                AdminStreamEvent::Revocation { receipt } => {
                                    receipt.revoked_seq <= replayed_rev_seq
                                        || replayed_revocation_seqs.contains(&receipt.revoked_seq)
                                }
                                AdminStreamEvent::EffectStatus { .. } => false,
                            };
                            if duplicate {
                                continue;
                            }
                            if let Some(sse) = admin_stream_event_to_sse(&notice, &mut cursor)
                                && tx.send(Ok(sse)).await.is_err()
                            {
                                break;
                            }
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            let cur = runtime.state_snapshot();
                            let store = Arc::clone(runtime.store());
                            let cur_last_seq = cur.last_seq;
                            let prev_alert_id = cursor.alert_id;
                            let prev_rev_seq = cursor.rev_seq;
                            let (latest_alert, latest_rev) =
                                tokio::task::spawn_blocking(move || {
                                    (
                                        store
                                            .latest_alert_id_up_to_seq(cur_last_seq)
                                            .unwrap_or(prev_alert_id),
                                        store
                                            .latest_revocation_seq_up_to_seq(cur_last_seq)
                                            .unwrap_or(prev_rev_seq),
                                    )
                                })
                                .await
                                .unwrap_or((prev_alert_id, prev_rev_seq));
                            cursor = SseCursor {
                                seq: cur.last_seq,
                                alert_id: latest_alert,
                                rev_seq: latest_rev,
                            };
                            replayed_seq = cursor.seq;
                            replayed_alert_id = cursor.alert_id;
                            replayed_rev_seq = cursor.rev_seq;
                            let resync = SseEvent::default()
                                .event("resync_required")
                                .id(cursor.encode())
                                .data(json!({
                                    "type": "resync_required",
                                    "reason": "broadcast_lagged",
                                    "skipped": skipped,
                                    "last_seq": cur.last_seq,
                                }).to_string());
                            if tx.send(Ok(resync)).await.is_err() {
                                break;
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    Sse::new(ChannelStream(stream_rx))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("heartbeat"),
        )
        .into_response()
}
