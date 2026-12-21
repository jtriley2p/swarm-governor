use super::*;

#[derive(Debug, Deserialize)]
pub(super) struct EventsQueryParams {
    from_seq: Option<u64>,
    to_seq: Option<u64>,
    kind: Option<String>,
    author: Option<String>,
    #[serde(default)]
    exact_author: bool,
    proposal_id: Option<String>,
    limit: Option<usize>,
    order: Option<String>,
    #[serde(default)]
    include_cbor: bool,
}

pub(super) fn decode_event_payload_json(ev: &Event) -> JsonValue {
    let raw = ev.command.payload.as_slice();
    match ev.command.kind {
        EventKind::Genesis => match from_cbor::<GenesisPayload>(raw) {
            Ok(p) => json!({
                "constitution_version": p.constitution.constitution_version,
                "group_count": p.constitution.swarm_graph_genesis.groups.len(),
                "agent_count": p.constitution.swarm_graph_genesis.agents.len(),
                "action_types": p.constitution.actions.keys().collect::<Vec<_>>(),
                "human_roots": p.constitution.human_root_pubkeys.keys().collect::<Vec<_>>(),
                "defaults": p.constitution.defaults,
                "invariants": p.constitution.invariants,
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::EmergencyPause | EventKind::EmergencyResume => {
            decode_or_err::<ReasonPayload>(raw)
        }
        EventKind::RegisterAgent => match from_cbor::<RegisterAgentPayload>(raw) {
            Ok(p) => json!({
                "agent_id": p.agent_id,
                "pubkey_alg": p.pubkey.alg(),
                "pubkey_hex_prefix": hex::encode(&p.pubkey.as_bytes()[..p.pubkey.as_bytes().len().min(16)]),
                "groups": p.groups,
                "metadata": p.metadata,
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::Expel | EventKind::LiftSanction | EventKind::ResetStrikes => {
            decode_or_err::<AgentReasonPayload>(raw)
        }
        EventKind::RotateAgentKey => match from_cbor::<RotateAgentKeyPayload>(raw) {
            Ok(p) => json!({
                "agent_id": p.agent_id,
                "new_pubkey_alg": p.new_pubkey.alg(),
                "new_pubkey_hex_prefix": hex::encode(&p.new_pubkey.as_bytes()[..p.new_pubkey.as_bytes().len().min(16)]),
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::HumanGraphMutation => decode_or_err::<HumanGraphMutationPayload>(raw),
        EventKind::Proposal => match from_cbor::<ProposalPayload>(raw) {
            Ok(p) => json!({
                "proposal_id": ProposalId::from_seq(ev.seq),
                "action_type": p.action_type,
                "params": typed_params_to_json(&p.params),
                "supersedes": p.supersedes,
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::Vote => decode_or_err::<VotePayload>(raw),
        EventKind::Escalate => match from_cbor::<EscalatePayload>(raw) {
            Ok(p) => json!({
                "severity": p.severity,
                "summary": p.summary,
                "evidence_refs": p.evidence_refs.iter().map(evidence_ref_to_json).collect::<Vec<_>>(),
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::ProposalExpired => decode_or_err::<ProposalExpiredPayload>(raw),
        EventKind::JurorReplaced => decode_or_err::<JurorReplacedPayload>(raw),
        EventKind::SuspensionLifted => decode_or_err::<SuspensionLiftedPayload>(raw),
        EventKind::ActionOutcome => match from_cbor::<ActionOutcomePayload>(raw) {
            Ok(p) => json!({
                "command_id": p.command_id.to_string(),
                "status": p.status,
                "detail": p.detail,
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::Checkpoint => match from_cbor::<CheckpointBody>(raw) {
            Ok(body) => json!({
                "checkpoint_id": body.checkpoint_id,
                "covers_seq": body.covers_seq,
                "covers_head_hash_hex": hex::encode(body.covers_head_hash),
                "state_root_hash_hex": hex::encode(body.state_root_hash),
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
    }
}

fn decode_or_err<T: serde::de::DeserializeOwned + serde::Serialize>(raw: &[u8]) -> JsonValue {
    match from_cbor::<T>(raw) {
        Ok(val) => serde_json::to_value(val).unwrap_or(JsonValue::Null),
        Err(e) => json!({ "decode_error": e.to_string() }),
    }
}

pub(super) async fn admin_events(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(params): Query<EventsQueryParams>,
) -> McpResult<Json<JsonValue>> {
    let descending = params
        .order
        .as_deref()
        .is_some_and(|o| o.eq_ignore_ascii_case("desc"));
    let limit = params.limit.unwrap_or(200).clamp(1, 1000);

    let (author, author_exact) = if params.exact_author {
        (None, params.author)
    } else {
        (params.author, None)
    };
    let query = EventQuery {
        from_seq: params.from_seq,
        to_seq: params.to_seq,
        kind: params.kind,
        author,
        author_exact,
        proposal_id: params.proposal_id,
        limit,
        descending,
    };
    let store = Arc::clone(runtime.store());
    let res = tokio::task::spawn_blocking(move || store.query_events(&query))
        .await
        .map_err(|e| McpError::Storage(format!("events query task failed: {e}")))??;

    let mut next_from_seq: Option<u64> = None;
    let mut next_to_seq: Option<u64> = None;
    if res.has_more
        && let Some((last_ev, _)) = res.events.last()
    {
        if descending {
            next_to_seq = last_ev.seq.checked_sub(1);
        } else {
            next_from_seq = last_ev.seq.checked_add(1);
        }
    }

    let include_cbor = params.include_cbor;
    let items: Vec<JsonValue> = res
        .events
        .iter()
        .map(|(ev, ev_hash)| {
            let sig_bytes = ev.command.author_sig.as_bytes();
            let sig_prefix = hex::encode(&sig_bytes[..sig_bytes.len().min(24)]);
            let mut sig_obj = json!({
                "alg": ev.command.author_sig.alg(),
                "bytes_len": sig_bytes.len(),
                "hex_prefix": sig_prefix,
            });
            if include_cbor {
                sig_obj["hex"] = json!(hex::encode(sig_bytes));
            }
            let mut item = json!({
                "seq": ev.seq,
                "event_hash_hex": hex::encode(ev_hash),
                "prev_hash_hex": hex::encode(ev.prev_hash),
                "timestamp": ev.timestamp,
                "author": ev.command.author.to_string(),
                "author_nonce": ev.command.author_nonce,
                "recent_checkpoint_hex": hex::encode(ev.command.recent_checkpoint),
                "kind": ev.command.kind,
                "proposal_id": extract_event_proposal_id(ev),
                "signature": sig_obj,
                "payload": decode_event_payload_json(ev),
            });
            if include_cbor {
                let cbor_hex = to_canonical_cbor(ev).map(hex::encode).unwrap_or_default();
                item["cbor_hex"] = json!(cbor_hex);
            }
            item
        })
        .collect();

    Ok(Json(json!({
        "events": items,
        "total_ledger_events": res.total_ledger_events,
        "has_more": res.has_more,
        "next_from_seq": next_from_seq,
        "next_to_seq": next_to_seq,
    })))
}

// ---------------------------------------------------------------------------
// Existing Admin Endpoints (Preserved + Enriched)
// ---------------------------------------------------------------------------

pub(super) async fn admin_state(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> McpResult<Json<JsonValue>> {
    let snap = runtime.state_snapshot();
    // Project `State` into JSON-safe maps (converting non-string map keys `EventAuthor` and
    // `CommandId` into canonical string keys so `serde_json` succeeds on every initialized state).
    let author_nonces: BTreeMap<String, u64> = snap
        .author_nonces
        .iter()
        .map(|(author, &nonce)| (author.to_string(), nonce))
        .collect();
    let pending_effects: BTreeMap<String, &swarm_governor_core::PendingEffect> = snap
        .pending_effects
        .iter()
        .map(|(cmd_id, eff)| (cmd_id.to_string(), eff))
        .collect();
    let resolved_proposals: BTreeMap<String, &swarm_governor_core::ProposalState> = snap
        .resolved_proposals()
        .map(|(pid, prop)| (pid.as_str().to_owned(), prop))
        .collect();
    let recent_checkpoints: Vec<String> = snap
        .recent_checkpoints
        .iter()
        .map(|h| hex::encode(h.0))
        .collect();
    let module_state: BTreeMap<String, String> = snap
        .module_state
        .iter()
        .map(|(k, v)| (k.clone(), hex::encode(v.as_slice())))
        .collect();
    let state_root_hash_hex = snap.state_root_hash().map(hex::encode).unwrap_or_default();

    Ok(Json(json!({
        "last_seq": snap.last_seq,
        "head_hash_hex": hex::encode(snap.head_hash.0),
        "state_root_hash_hex": state_root_hash_hex,
        "last_timestamp": snap.last_timestamp,
        "mode": snap.mode,
        "paused_at": snap.paused_at,
        "constitution": snap.constitution().ok(),
        "constitution_hash_hex": snap.constitution_hash().map(hex::encode),
        "org_graph": snap.org_graph,
        "revoked_pubkeys": snap.revoked_pubkeys,
        "author_nonces": author_nonces,
        "recent_checkpoints": recent_checkpoints,
        "last_checkpoint_id": snap.last_checkpoint_id,
        "pending_proposals": snap.pending_proposals,
        "resolved_proposals": resolved_proposals,
        "resolved_proposals_digest_hex": hex::encode(snap.resolved_proposals_digest()),
        "escalation_history": snap.escalation_history,
        "pending_effects": pending_effects,
        "module_state_cbor_hex": module_state,
    })))
}

#[derive(Debug, Deserialize)]
pub(super) struct PaginatedListQuery {
    limit: Option<usize>,
    offset: Option<usize>,
    order: Option<String>,
}

pub(super) async fn admin_checkpoints(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(query): Query<PaginatedListQuery>,
) -> McpResult<Json<JsonValue>> {
    let limit = query.limit.unwrap_or(200).clamp(1, 1000);
    let offset = query.offset.unwrap_or(0);
    let descending = query
        .order
        .as_deref()
        .is_some_and(|o| o.eq_ignore_ascii_case("desc"));
    let store = Arc::clone(runtime.store());
    let (events, total, has_more) = tokio::task::spawn_blocking(move || {
        store.load_events_by_kind_paginated("checkpoint", limit, offset, descending)
    })
    .await
    .map_err(|e| McpError::Storage(format!("checkpoints query task failed: {e}")))??;
    let cps = extract_raw_checkpoints(&events)?;
    Ok(Json(json!({
        "checkpoints": cps,
        "total": total,
        "has_more": has_more,
        "limit": limit,
        "offset": offset,
    })))
}

pub(super) async fn admin_verify(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> McpResult<Json<crate::store::VerificationReport>> {
    let store = Arc::clone(runtime.store());
    let engine = Arc::clone(runtime.engine());
    let report = tokio::task::spawn_blocking(move || store.verify_ledger(&engine))
        .await
        .map_err(|e| McpError::Storage(format!("verify_ledger task failed: {e}")))??;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
pub(super) struct AlertsQuery {
    limit: Option<usize>,
}

pub(super) async fn admin_alerts(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(query): Query<AlertsQuery>,
) -> McpResult<Json<JsonValue>> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let store = Arc::clone(runtime.store());
    let (alerts, total) = tokio::task::spawn_blocking(move || store.alert_page(limit))
        .await
        .map_err(|e| McpError::Storage(format!("alerts query task failed: {e}")))??;
    let snap = runtime.state_snapshot();
    let esc_limit = snap
        .constitution()
        .ok()
        .map(|c| c.escalation_rate_limit())
        .unwrap_or_default();
    let now = unix_now_secs();

    let mut agent_saturation: BTreeMap<String, JsonValue> = BTreeMap::new();
    for (aid, timestamps) in &snap.escalation_history {
        let recent: Vec<i64> = timestamps
            .iter()
            .copied()
            .filter(|&t| is_within_escalation_window(t, now, esc_limit.window_secs))
            .collect();
        if !recent.is_empty() {
            agent_saturation.insert(
                aid.as_str().to_owned(),
                json!({
                    "used": recent.len(),
                    "max_count": esc_limit.max_count,
                    "window_secs": esc_limit.window_secs,
                    "recent_timestamps": recent,
                }),
            );
        }
    }

    Ok(Json(json!({
        "alerts": alerts,
        "total": total,
        "escalation_rate_limit": esc_limit,
        "agent_saturation": agent_saturation,
        "server_time": now,
    })))
}

pub(super) async fn admin_revocations(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(query): Query<PaginatedListQuery>,
) -> McpResult<Json<JsonValue>> {
    let limit = query.limit.unwrap_or(200).clamp(1, 1000);
    let offset = query.offset.unwrap_or(0);
    let descending = query
        .order
        .as_deref()
        .is_some_and(|o| o.eq_ignore_ascii_case("desc"));
    let store = Arc::clone(runtime.store());
    let (receipts, total, has_more) = tokio::task::spawn_blocking(move || {
        store.list_revocation_receipts_paginated(limit, offset, descending)
    })
    .await
    .map_err(|e| McpError::Storage(format!("revocations query task failed: {e}")))??;
    Ok(Json(json!({
        "revocations": receipts,
        "total": total,
        "has_more": has_more,
        "limit": limit,
        "offset": offset,
    })))
}
