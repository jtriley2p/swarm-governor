use super::*;

pub(super) async fn admin_effects(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> McpResult<Json<JsonValue>> {
    let snap = runtime.state_snapshot();
    let in_flight = runtime.in_flight_command_ids();

    let mut pending: Vec<JsonValue> = snap
        .pending_effects
        .iter()
        .map(|(cmd_id, eff)| {
            json!({
                "command_id": cmd_id.to_string(),
                "proposal_id": eff.command.proposal_id,
                "action_type": eff.command.action_type,
                "handler_id": eff.command.handler_id,
                "resolving_seq": eff.command.resolving_seq,
                "emitted_at": eff.emitted_at,
                "in_flight": in_flight.contains(cmd_id),
                "params": typed_params_to_json(&eff.command.params),
            })
        })
        .collect();
    pending.sort_by_key(|v| v.get("emitted_at").and_then(JsonValue::as_i64).unwrap_or(0));

    let store = Arc::clone(runtime.store());
    let outcome_events =
        tokio::task::spawn_blocking(move || store.load_recent_events_by_kind("action_outcome", 50))
            .await
            .map_err(|e| McpError::Storage(format!("effects query task failed: {e}")))??;
    let recent_outcomes: Vec<JsonValue> = outcome_events
        .iter()
        .filter_map(|ev| {
            let p: ActionOutcomePayload = from_cbor(ev.command.payload.as_slice()).ok()?;
            Some(json!({
                "seq": ev.seq,
                "timestamp": ev.timestamp,
                "command_id": p.command_id.to_string(),
                "status": p.status,
                "detail": p.detail,
            }))
        })
        .collect();

    Ok(Json(json!({
        "pending_effects": pending,
        "recent_outcomes": recent_outcomes,
    })))
}
