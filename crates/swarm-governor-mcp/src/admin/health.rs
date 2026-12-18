use super::*;

pub(super) async fn probe_livez() -> Json<JsonValue> {
    Json(json!({ "status": "ok" }))
}

pub(super) async fn probe_readyz(AxumState(runtime): AxumState<Arc<GovernorRuntime>>) -> Response {
    let snap = runtime.state_snapshot();
    if snap.is_initialized() {
        (StatusCode::OK, Json(json!({ "status": "ready" }))).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "not_ready" })),
        )
            .into_response()
    }
}

pub(super) async fn admin_metrics(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    axum::Extension(sse_permits): axum::Extension<Arc<Semaphore>>,
) -> Response {
    let active_sse = MAX_ADMIN_SSE_STREAMS.saturating_sub(sse_permits.available_permits());
    let body = runtime.render_prometheus_metrics(active_sse);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

pub(super) async fn admin_health(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> Json<JsonValue> {
    let snap = runtime.state_snapshot();
    Json(health_response(&snap, unix_now_secs()))
}

pub(super) fn health_response(snap: &swarm_governor_core::State, now: i64) -> JsonValue {
    let root = snap.state_root_hash().map(hex::encode).unwrap_or_default();
    let esc_limit = snap.constitution().ok().map(|c| c.escalation_rate_limit());
    json!({
        "mode": snap.mode,
        "paused_at": snap.paused_at,
        "last_seq": snap.last_seq,
        "last_timestamp": snap.last_timestamp,
        "head_hash_hex": hex::encode(snap.head_hash.0),
        "state_root_hash_hex": root,
        "last_checkpoint_id": snap.last_checkpoint_id,
        "agent_count": snap.org_graph.agents.len(),
        "group_count": snap.org_graph.groups.len(),
        "proposal_count": snap.proposal_count(),
        "pending_proposals_count": snap.pending_proposals.len(),
        "resolved_proposals_count": snap.resolved_proposals_len(),
        "pending_effects_count": snap.pending_effects.len(),
        "escalation_rate_limit": esc_limit,
        "server_time": now,
    })
}
