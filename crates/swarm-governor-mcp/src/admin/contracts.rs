use super::*;

pub(super) fn typed_params_to_json(params: &TypedParams) -> BTreeMap<String, JsonValue> {
    let mut out = BTreeMap::new();
    for (k, v) in params {
        let jv = match v {
            TypedValue::String(s) => json!(s),
            TypedValue::StringList(xs) => json!(xs),
            TypedValue::Bytes(b) => json!({ "encoding": "hex", "hex": hex::encode(b) }),
            TypedValue::U64(n) => json!(n),
            TypedValue::Bool(b) => json!(b),
            TypedValue::AgentId(a) => json!(a.as_str()),
            TypedValue::AgentIdList(xs) => {
                json!(xs.iter().map(|a| a.as_str()).collect::<Vec<_>>())
            }
            TypedValue::EvidenceRefList(refs) => {
                json!(refs.iter().map(evidence_ref_to_json).collect::<Vec<_>>())
            }
            TypedValue::Enum(e) => json!(e),
        };
        out.insert(k.clone(), jv);
    }
    out
}

pub(super) fn evidence_ref_to_json(ev: &EvidenceRef) -> JsonValue {
    json!({
        "uri": ev.uri,
        "digest_alg": ev.digest_alg,
        "digest_hex": hex::encode(ev.digest),
        "media_type": ev.media_type,
        "label": ev.label,
    })
}

#[test]
fn dashboard_wire_contract() {
    use swarm_governor_core::{ActionType, GovernanceMode, State};
    let fixture = json!({
        "health": health_response(&State::uninitialized(), 123),
        "events": [
            AdminStreamEvent::EventCommitted {
                seq: 1, event_hash_hex: "ab".repeat(32), timestamp: 124,
                kind: EventKind::Proposal, author: "agent:a".into(),
                proposal_id: Some(ProposalId::from_seq(1)), mode: GovernanceMode::Active,
            },
            AdminStreamEvent::EffectStatus {
                command_id: "cmd-1".into(), proposal_id: None, action_type: ActionType::new("notify"),
                handler_id: "local".into(), status: "pending".into(), detail: None,
                resolving_seq: 2, timestamp: 125,
            },
        ],
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../web/src/api/dashboard.fixture.json"
    );
    if std::env::var_os("UPDATE_DASHBOARD_FIXTURE").is_some() {
        std::fs::write(path, serde_json::to_string_pretty(&fixture).unwrap() + "\n").unwrap();
    }
    let expected: JsonValue =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(fixture, expected);
}
