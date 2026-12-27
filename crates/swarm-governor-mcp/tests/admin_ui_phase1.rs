//! Phase 1 Admin Streaming API, Scale-Safe Pagination, CORS, and Static UI Hosting integration tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value as JsonValue;
use swarm_governor_core::crypto::MockSignatureScheme;
use swarm_governor_core::payloads::{
    EscalatePayload, ExpelPayload, GenesisPayload, ProposalPayload, VotePayload,
};
use swarm_governor_core::{
    ActionSpec, ActionType, AgentId, AgentNode, AgentStatus, AuthorityEdge, AuthoritySource,
    BallotValue, CanonicalBytes, Constitution, ConstitutionDefaults, ConstitutionInvariants,
    EscalationRateLimit, EventAuthor, EventKind, GroupId, GroupKind, GroupNode, KeyId, LeafPolicy,
    OrgGraph, ParamFieldSpec, ParamType, PluginSpec, Policy, ProposalId, SignedCommand,
    TypedParams, TypedValue, Weight, to_canonical_cbor,
};
use swarm_governor_mcp::{
    AdminRouterConfig, DispatcherConfig, EcdsaP384Seed, EventStore, EvidenceSource, FileKeyBackend,
    GovernorRuntime, HandlerRegistry, KeyBackend, SchedulerConfig, SigningKeySeed,
    build_admin_router_with_config, default_engine, init_workspace, standard_builder,
    unix_now_secs,
};
use tempfile::TempDir;
use tokio::net::TcpListener;

const ADMIN_TOKEN: &str = "phase1-test-admin-token";

fn rich_constitution_yaml() -> &'static str {
    r#"constitution_version: 2
signature_suite: ecdsa-p384

swarm_graph_genesis:
  groups:
    - id: org_all
      kind: council
    - id: workers
      kind: pod
    - id: sub_workers
      kind: pod
    - id: independent_jury
      kind: jury_pool
  sub_group_of:
    - child: workers
      parent: org_all
    - child: sub_workers
      parent: workers
  authority_over:
    - source: { group: org_all }
      target: workers
      weight: "2.5"
      scope: ops
  agents:
    - id: worker_1
      groups: [sub_workers]
    - id: worker_2
      groups: [workers]
    - id: juror_1
      groups: [independent_jury]
    - id: juror_2
      groups: [independent_jury]
    - id: juror_3
      groups: [independent_jury]
    - id: juror_4
      groups: [independent_jury]
  isolated_from:
    - [workers, independent_jury]

defaults:
  ttl: 300
  quorum: "1/2"
  ballot_visibility_after_close: tally_only
  early_finalize: true
  t_replace: 45
  max_weight: "10.0"
  escalation_rate_limit:
    max_count: 3
    window_secs: 600

invariants:
  mutable_constitution: false
  always_allow_human_escalation: true
  protected_rules:
    - "No ledger tampering."

modules:
  std.sanction:
    max_strikes: 3
    suspend_duration_bounds: [60, 3600]
  std.typed_kv:
    keys:
      max_jobs:
        type: { u64: { min: 1, max: 100 } }
        initial: 10

actions:
  update_jobs:
    module: std.typed_kv
    module_config:
      allowed_keys: ["max_jobs"]
    scope: ops
    proposers: all_active
    policy:
      type: sortition
      pool: independent_jury
      k: 2
      rule:
        kind: std.relative_majority
        threshold: "2/3"
    exclude_voters: ["proposer"]
    params_schema:
      key: "enum(max_jobs)"
      u64_value: "optional<u64>"
"#
}

fn sign_agent_cmd<T: serde::Serialize>(
    runtime: &GovernorRuntime,
    keys: &FileKeyBackend,
    agent_id: &str,
    kind: EventKind,
    payload: &T,
) -> SignedCommand {
    let st = runtime.state_snapshot();
    let aid = AgentId::new(agent_id);
    let seed = keys.get_agent_key(&aid).unwrap();
    let mut cmd = SignedCommand {
        author: EventAuthor::Agent(aid.clone()),
        author_nonce: st.expected_next_nonce(&EventAuthor::Agent(aid)),
        recent_checkpoint: st.latest_checkpoint_hash().unwrap(),
        kind,
        payload: CanonicalBytes(to_canonical_cbor(payload).unwrap()),
        author_sig: seed.empty_signature(),
    };
    seed.sign_command(&mut cmd).unwrap();
    cmd
}

fn sign_root_cmd<T: serde::Serialize>(
    runtime: &GovernorRuntime,
    keys: &FileKeyBackend,
    root_id: &str,
    kind: EventKind,
    payload: &T,
) -> SignedCommand {
    let st = runtime.state_snapshot();
    let kid = KeyId::new(root_id);
    let seed = keys.get_human_root_key(&kid).unwrap();
    let mut cmd = SignedCommand {
        author: EventAuthor::HumanRoot(kid.clone()),
        author_nonce: st.expected_next_nonce(&EventAuthor::HumanRoot(kid)),
        recent_checkpoint: st.latest_checkpoint_hash().unwrap(),
        kind,
        payload: CanonicalBytes(to_canonical_cbor(payload).unwrap()),
        author_sig: seed.empty_signature(),
    };
    seed.sign_command(&mut cmd).unwrap();
    cmd
}

async fn setup_workspace(
    ui_dir: Option<std::path::PathBuf>,
    cors_origins: Vec<String>,
) -> (TempDir, Arc<GovernorRuntime>, FileKeyBackend, String) {
    let tmp = TempDir::new().unwrap();
    let const_path = tmp.path().join("constitution.yaml");
    let data_dir = tmp.path().join(".governor");
    fs::write(&const_path, rich_constitution_yaml()).unwrap();

    let engine = default_engine();
    let now = unix_now_secs();
    init_workspace(
        &const_path,
        &data_dir,
        "http://127.0.0.1:8787",
        "http://127.0.0.1:8789",
        now,
        &engine,
    )
    .unwrap();

    let store = Arc::new(EventStore::open(data_dir.join("ledger.db")).unwrap());
    let keys = FileKeyBackend::new(data_dir.join("keys")).unwrap();
    let server_op = keys.get_server_operational_key().unwrap();
    let server_cp = keys.get_server_checkpoint_key().unwrap();
    let registry = Arc::new(HandlerRegistry::with_builtins(None, None));
    let runtime = GovernorRuntime::open(
        engine,
        store,
        server_op,
        server_cp,
        registry,
        DispatcherConfig {
            max_attempts: 2,
            initial_backoff: Duration::from_millis(5),
            ..DispatcherConfig::default()
        },
        SchedulerConfig {
            checkpoint_every_n_events: 0,
            checkpoint_interval_secs: 0,
            tick_interval: Duration::from_secs(60),
        },
        EvidenceSource::from_options(None, None).unwrap(),
    )
    .unwrap();

    let router = build_admin_router_with_config(
        Arc::clone(&runtime),
        AdminRouterConfig {
            admin_token: Some(ADMIN_TOKEN.into()),
            cors_origins,
            ui_dir,
            ..Default::default()
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    (tmp, runtime, keys, format!("http://{addr}"))
}

#[tokio::test]
async fn phase1_admin_endpoints_and_sse_streaming() {
    let (_tmp, runtime, keys, admin_url) = setup_workspace(None, vec![]).await;
    let client = reqwest::Client::new();

    // 1. Auth enforcement on /admin/stream and /admin/org/summary
    let unauth = client
        .get(format!("{admin_url}/admin/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. Open live SSE stream BEFORE submitting mutations
    let mut sse_resp = client
        .get(format!("{admin_url}/admin/stream"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    // First chunk should contain initial `event: sync`
    let first_chunk = tokio::time::timeout(Duration::from_secs(2), sse_resp.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first_text = String::from_utf8_lossy(&first_chunk);
    assert!(first_text.contains("event: sync"), "got: {first_text}");

    // 3. Submit Proposal, Escalation, Votes (which resolves & triggers checkpoint), and Expel
    let now = unix_now_secs();
    let prop_payload = ProposalPayload {
        action_type: ActionType::new("update_jobs"),
        params: TypedParams::from([
            ("key".into(), TypedValue::Enum("max_jobs".into())),
            ("u64_value".into(), TypedValue::U64(42)),
        ]),
        supersedes: None,
    };
    let prop_cmd = sign_agent_cmd(
        &runtime,
        &keys,
        "worker_1",
        EventKind::Proposal,
        &prop_payload,
    );
    let prop_commit = runtime.submit_signed_command(prop_cmd, now).await.unwrap();
    let pid = ProposalId::from_seq(prop_commit.event.seq);

    let esc_cmd = sign_agent_cmd(
        &runtime,
        &keys,
        "worker_1",
        EventKind::Escalate,
        &EscalatePayload {
            severity: "high".into(),
            summary: "anomalous retry spike detected".into(),
            evidence_refs: vec![],
        },
    );
    runtime
        .submit_signed_command(esc_cmd, now + 1)
        .await
        .unwrap();

    // Verify /admin/proposals?status=pending shows sortition jurors & replace_at
    let pending_json: JsonValue = client
        .get(format!("{admin_url}/admin/proposals?status=pending"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proposals = pending_json["proposals"].as_array().unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0]["id"], pid.as_str());
    assert_eq!(proposals[0]["t_replace_secs"], 45);
    let leaf = &proposals[0]["leaves"][0];
    assert_eq!(leaf["is_sortition"], true);
    let seated = leaf["sortition"]["seated_jurors"].as_array().unwrap();
    assert_eq!(seated.len(), 2);
    assert_eq!(leaf["sortition"]["remaining_reserve_count"], 2);
    let juror_ids: Vec<String> = seated
        .iter()
        .map(|j| j["agent_id"].as_str().unwrap().to_owned())
        .collect();

    // Cast both juror votes to pass proposal -> triggers post-resolution SLH-DSA Checkpoint!
    for (idx, juror) in juror_ids.iter().enumerate() {
        let vote_cmd = sign_agent_cmd(
            &runtime,
            &keys,
            juror,
            EventKind::Vote,
            &VotePayload {
                proposal_id: pid.clone(),
                sub_policy_id: None,
                value: BallotValue::Choice("approve".into()),
                reason: Some("looks safe".into()),
                params_hash: None,
            },
        );
        runtime
            .submit_signed_command(vote_cmd, now + 2 + idx as i64)
            .await
            .unwrap();
    }

    // Expel worker_2 via HumanRoot to trigger RevocationReceipt
    let root_id = runtime
        .state_snapshot()
        .constitution()
        .unwrap()
        .human_root_pubkeys
        .keys()
        .next()
        .unwrap()
        .as_str()
        .to_owned();
    let expel_cmd = sign_root_cmd(
        &runtime,
        &keys,
        &root_id,
        EventKind::Expel,
        &ExpelPayload {
            agent_id: AgentId::new("worker_2"),
            reason: Some("compromised key".into()),
        },
    );
    runtime
        .submit_signed_command(expel_cmd, now + 10)
        .await
        .unwrap();

    // Collect live SSE frames until we see event_committed, checkpoint, human_alert, revocation, effect_status
    let mut sse_buf = String::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if sse_buf.contains("event: event_committed")
            && sse_buf.contains("event: checkpoint")
            && sse_buf.contains("event: human_alert")
            && sse_buf.contains("event: revocation")
            && sse_buf.contains("event: effect_status")
        {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(250), sse_resp.chunk()).await {
            Ok(Ok(Some(bytes))) => sse_buf.push_str(&String::from_utf8_lossy(&bytes)),
            _ => break,
        }
    }
    assert!(
        sse_buf.contains("event: event_committed"),
        "missing event_committed: {sse_buf}"
    );
    assert!(
        sse_buf.contains("event: checkpoint"),
        "missing checkpoint: {sse_buf}"
    );
    assert!(
        sse_buf.contains("event: human_alert"),
        "missing human_alert: {sse_buf}"
    );
    assert!(
        sse_buf.contains("event: revocation"),
        "missing revocation: {sse_buf}"
    );
    assert!(
        sse_buf.contains("event: effect_status"),
        "missing effect_status: {sse_buf}"
    );

    // 4. Test SSE catch-up via Last-Event-ID header
    let mut catchup_resp = client
        .get(format!("{admin_url}/admin/stream"))
        .bearer_auth(ADMIN_TOKEN)
        .header("Last-Event-ID", "0")
        .send()
        .await
        .unwrap();
    let mut catchup_buf = String::new();
    let catchup_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < catchup_deadline {
        if catchup_buf.contains("event: revocation") && catchup_buf.contains("event: checkpoint") {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(200), catchup_resp.chunk()).await {
            Ok(Ok(Some(bytes))) => catchup_buf.push_str(&String::from_utf8_lossy(&bytes)),
            _ => break,
        }
    }
    assert!(
        catchup_buf.contains("\"caught_up_from\":0"),
        "expected caught_up_from=0 in catchup sync: {catchup_buf}"
    );
    assert!(
        catchup_buf.contains("event: checkpoint"),
        "catchup missing checkpoint"
    );
    assert!(
        catchup_buf.contains("event: human_alert"),
        "catchup missing human_alert"
    );
    assert!(
        catchup_buf.contains("event: revocation"),
        "catchup missing revocation"
    );

    // 5. Verify /admin/org/summary (including transitive SubGroupOf counts & exact weight strings)
    let org: JsonValue = client
        .get(format!("{admin_url}/admin/org/summary"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(org["totals"]["agents"], 6);
    assert_eq!(org["totals"]["active"], 5);
    assert_eq!(org["totals"]["expelled"], 1);
    let org_all = org["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == "org_all")
        .unwrap();
    // worker_1 (sub_workers -> workers -> org_all) is active; worker_2 (workers -> org_all) is expelled
    assert_eq!(org_all["counts"]["active"], 1);
    assert_eq!(org_all["counts"]["expelled"], 1);
    assert_eq!(org["authority_over"][0]["weight"], "2.5");
    assert_eq!(org["authority_over"][0]["weight_raw"], 2_500_000);

    // 6. Verify /admin/agents filtering & cursor pagination
    let agents_p1: JsonValue = client
        .get(format!(
            "{admin_url}/admin/agents?group=independent_jury&limit=2"
        ))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(agents_p1["total_matched"], 4);
    assert_eq!(agents_p1["agents"].as_array().unwrap().len(), 2);
    assert_eq!(agents_p1["has_more"], true);
    let cursor = agents_p1["next_cursor"].as_str().unwrap();

    let agents_p2: JsonValue = client
        .get(format!(
            "{admin_url}/admin/agents?group=independent_jury&limit=2&cursor={cursor}"
        ))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(agents_p2["agents"].as_array().unwrap().len(), 2);
    assert_eq!(agents_p2["has_more"], false);

    let expelled_agents: JsonValue = client
        .get(format!("{admin_url}/admin/agents?status=expelled&q=worker"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(expelled_agents["total_matched"], 1);
    assert_eq!(expelled_agents["agents"][0]["id"], "worker_2");

    // 7. Verify /admin/events filtering, order, decoded JSON, and opt-in include_cbor
    let prop_events: JsonValue = client
        .get(format!(
            "{admin_url}/admin/events?proposal_id={pid}&order=asc"
        ))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let evs = prop_events["events"].as_array().unwrap();
    assert_eq!(evs.len(), 3, "expected 1 Proposal + 2 Vote events: {evs:?}");
    assert!(
        evs[0].get("cbor_hex").is_none(),
        "cbor_hex should be opt-in"
    );
    assert_eq!(evs[0]["payload"]["action_type"], "update_jobs");

    for (filter, count) in [
        ("author=agent:worker", 2),
        ("author=agent:worker&exact_author=true", 0),
        ("author=agent:worker_1&exact_author=true", 2),
    ] {
        let page: JsonValue = client
            .get(format!("{admin_url}/admin/events?{filter}"))
            .bearer_auth(ADMIN_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page["events"].as_array().unwrap().len(), count, "{filter}");
    }

    let ev_with_cbor: JsonValue = client
        .get(format!(
            "{admin_url}/admin/events?from_seq=1&to_seq=1&include_cbor=true"
        ))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        ev_with_cbor["events"][0]["cbor_hex"]
            .as_str()
            .unwrap()
            .len()
            > 20
    );
    assert!(
        ev_with_cbor["events"][0]["signature"]["hex"]
            .as_str()
            .unwrap()
            .len()
            > 20
    );

    // 8. Verify /admin/alerts includes escalation alert & per-agent rate-limit saturation
    let alerts_json: JsonValue = client
        .get(format!("{admin_url}/admin/alerts"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        alerts_json["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["code"] == "escalation_high")
    );
    assert_eq!(alerts_json["escalation_rate_limit"]["max_count"], 3);
    assert_eq!(alerts_json["agent_saturation"]["worker_1"]["used"], 1);

    let report = admin_json(&admin_url, "analytics?window=24h&action_type=update_jobs").await;
    let latest = report["buckets"].as_array().unwrap().last().unwrap();
    assert_eq!(latest["opened"], 1);
    assert_eq!(latest["resolved"], 1);
    assert_eq!(latest["passed"], 1);
    assert_eq!(latest["resolved_ids"][0], pid.as_str());
    assert_eq!(report["p50_secs"], 3);
    assert_eq!(report["jury"]["responses"], 2);
    assert_eq!(report["jury"]["response_p50_secs"], 2);
    assert_eq!(report["participation"][0]["cast_weight"], "2");
    assert_eq!(report["participation"][0]["eligible_weight"], "2");
    let empty = admin_json(&admin_url, "analytics?window=7d&action_type=absent").await;
    assert!(empty["p50_secs"].is_null());
    assert_eq!(empty["jury"]["responses"], 0);
    assert_eq!(empty["participation"], serde_json::json!([]));

    // 9. Verify /admin/effects returns structured queue & outcomes
    let effects_json: JsonValue = client
        .get(format!("{admin_url}/admin/effects"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(effects_json["pending_effects"].is_array());
    assert!(effects_json["recent_outcomes"].is_array());
}

#[tokio::test]
async fn phase1_cors_allowlist_and_static_ui_hosting() {
    let ui_tmp = TempDir::new().unwrap();
    fs::write(
        ui_tmp.path().join("index.html"),
        "<!doctype html><html><body>Swarm Governor UI</body></html>",
    )
    .unwrap();
    fs::create_dir_all(ui_tmp.path().join("assets")).unwrap();
    fs::write(
        ui_tmp.path().join("assets/app.js"),
        "console.log('governor');",
    )
    .unwrap();

    let (_tmp, _runtime, _keys, admin_url) = setup_workspace(
        Some(ui_tmp.path().to_path_buf()),
        vec!["http://localhost:5173".into()],
    )
    .await;
    let client = reqwest::Client::new();

    // 1. CORS preflight for allowed origin succeeds WITHOUT bearer token
    let preflight = client
        .request(
            reqwest::Method::OPTIONS,
            format!("{admin_url}/admin/health"),
        )
        .header("Origin", "http://localhost:5173")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "http://localhost:5173"
    );

    // 2. Disallowed origin receives no Access-Control-Allow-Origin header
    let bad_origin = client
        .get(format!("{admin_url}/admin/health"))
        .bearer_auth(ADMIN_TOKEN)
        .header("Origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), reqwest::StatusCode::OK);
    assert!(
        bad_origin
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );

    // 3. Static UI root & SPA routes are accessible without admin bearer token
    let root_resp = client.get(format!("{admin_url}/")).send().await.unwrap();
    assert_eq!(root_resp.status(), reqwest::StatusCode::OK);
    assert!(
        root_resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/html")
    );
    assert!(
        root_resp
            .text()
            .await
            .unwrap()
            .contains("Swarm Governor UI")
    );

    let asset_resp = client
        .get(format!("{admin_url}/assets/app.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(asset_resp.status(), reqwest::StatusCode::OK);
    assert!(
        asset_resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("javascript")
    );

    let spa_route = client
        .get(format!("{admin_url}/ledger"))
        .send()
        .await
        .unwrap();
    assert_eq!(spa_route.status(), reqwest::StatusCode::OK);
    assert!(
        spa_route
            .text()
            .await
            .unwrap()
            .contains("Swarm Governor UI")
    );

    // 4. Unknown `/admin/*` endpoint must return 404 JSON, never index.html
    let missing_admin = client
        .get(format!("{admin_url}/admin/does-not-exist"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_admin.status(), reqwest::StatusCode::NOT_FOUND);

    // 5. Missing static file with extension returns 404 (not index.html)
    let missing_asset = client
        .get(format!("{admin_url}/assets/nope.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_asset.status(), reqwest::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn phase1_thousand_agent_org_summary_and_pagination_performance() {
    // Build a synthetic 1,000-agent OrgGraph with fast mock agent pubkeys and verify
    // `/admin/org/summary` stays tiny and sub-second, and `/admin/agents` paginates cleanly.
    let engine = Arc::new(
        standard_builder()
            .with_signature_scheme(Arc::new(MockSignatureScheme::new(
                "mock-agent",
                false,
                false,
                false,
                true,
            )))
            .build(),
    );
    let root_seed: SigningKeySeed = EcdsaP384Seed::generate().unwrap().into();
    let server_op: SigningKeySeed = EcdsaP384Seed::generate().unwrap().into();
    let server_cp: SigningKeySeed = EcdsaP384Seed::generate().unwrap().into();

    let mut graph = OrgGraph::new();
    graph.groups.insert(
        GroupId::new("org_root"),
        GroupNode {
            kind: GroupKind::Council,
            metadata: BTreeMap::new(),
        },
    );
    for pod_idx in 0..10 {
        let pod_id = GroupId::new(format!("pod_{pod_idx}"));
        graph.groups.insert(
            pod_id.clone(),
            GroupNode {
                kind: GroupKind::Pod,
                metadata: BTreeMap::new(),
            },
        );
        graph
            .sub_group_of
            .entry(pod_id)
            .or_default()
            .insert(GroupId::new("org_root"));
    }
    graph.authority_over.insert(AuthorityEdge {
        source: AuthoritySource::Group(GroupId::new("org_root")),
        target: GroupId::new("pod_0"),
        weight: Weight::parse_decimal("3.25").unwrap(),
        scope: Some("ops".into()),
    });

    for i in 0..1000 {
        let aid = AgentId::new(format!("agent_{i:04}"));
        graph.agents.insert(
            aid.clone(),
            AgentNode {
                pubkey: MockSignatureScheme::pubkey("mock-agent", aid.as_str()),
                status: AgentStatus::Active,
                strikes: (i % 3) as u32,
                metadata: BTreeMap::from([("tier".into(), format!("t{}", i % 4))]),
            },
        );
        graph.member_of.insert(
            aid,
            BTreeSet::from([GroupId::new(format!("pod_{}", i % 10))]),
        );
    }

    let mut actions = BTreeMap::new();
    actions.insert(
        ActionType::new("noop_kv"),
        ActionSpec {
            module: PluginSpec {
                kind: "std.typed_kv".into(),
                config: CanonicalBytes(
                    to_canonical_cbor(&serde_json::json!({ "allowed_keys": ["k"] })).unwrap(),
                ),
            },
            scope: Some("ops".into()),
            proposers: GroupId::new("org_root"),
            policy: Policy::Leaf(LeafPolicy::group(
                "org_root",
                swarm_governor_std::RelativeMajorityConfig::spec(
                    swarm_governor_core::Ratio::new(1, 2).unwrap(),
                    None,
                )
                .unwrap(),
            )),
            exclude_voters: vec![],
            guards: vec![],
            params_schema: BTreeMap::from([(
                "key".into(),
                ParamFieldSpec {
                    ty: ParamType::Enum {
                        variants: vec!["k".into()],
                    },
                    required: true,
                },
            )]),
            overrides: Default::default(),
        },
    );

    let mut constitution = Constitution {
        constitution_version: 2,
        plugin_manifest: Default::default(),
        human_root_pubkeys: BTreeMap::from([(KeyId::new("root_1"), root_seed.public_key())]),
        server_pubkey: server_op.public_key(),
        server_checkpoint_pubkey: server_cp.public_key(),
        swarm_graph_genesis: graph,
        defaults: ConstitutionDefaults {
            escalation_rate_limit: Some(EscalationRateLimit::default()),
            ..Default::default()
        },
        invariants: ConstitutionInvariants::default(),
        module_genesis: BTreeMap::from([(
            "std.typed_kv".into(),
            CanonicalBytes(
                to_canonical_cbor(&serde_json::json!({
                    "keys": {
                        "k": { "type": { "u64": { "min": 0, "max": 100 } }, "initial": { "u64": 1 } }
                    }
                }))
                .unwrap(),
            ),
        )]),
        default_guards: vec![],
        actions,
    };
    engine.populate_manifest(&mut constitution).unwrap();

    let mut genesis_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root_1")),
        author_nonce: 0,
        recent_checkpoint: swarm_governor_core::ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap()),
        author_sig: root_seed.empty_signature(),
    };
    root_seed.sign_command(&mut genesis_cmd).unwrap();

    let uninit = swarm_governor_core::State::uninitialized();
    let genesis_ev = engine
        .ingest(&uninit, genesis_cmd, unix_now_secs(), [7u8; 32])
        .unwrap();
    let store = Arc::new(EventStore::open_in_memory().unwrap());
    store.append_event(&genesis_ev).unwrap();

    let runtime = GovernorRuntime::open(
        engine,
        store,
        server_op,
        server_cp,
        Arc::new(HandlerRegistry::with_builtins(None, None)),
        DispatcherConfig::default(),
        SchedulerConfig::default(),
        EvidenceSource::from_options(None, None).unwrap(),
    )
    .unwrap();

    let router = build_admin_router_with_config(
        runtime,
        AdminRouterConfig {
            admin_token: None,
            cors_origins: vec![],
            ui_dir: None,
            ..Default::default()
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let client = reqwest::Client::new();
    let t0 = Instant::now();
    let summary_bytes = client
        .get(format!("http://{addr}/admin/org/summary"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let elapsed = t0.elapsed();
    assert!(
        summary_bytes.len() < 8_192,
        "org summary should stay compact (<8KB) even at 1,000 agents, got {} bytes",
        summary_bytes.len()
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "org summary took too long: {elapsed:?}"
    );
    let summary: JsonValue = serde_json::from_slice(&summary_bytes).unwrap();
    assert_eq!(summary["totals"]["agents"], 1000);
    assert_eq!(summary["totals"]["active"], 1000);

    let page: JsonValue = client
        .get(format!("http://{addr}/admin/agents?group=pod_3&limit=25"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page["total_matched"], 100);
    assert_eq!(page["agents"].as_array().unwrap().len(), 25);
    assert_eq!(page["has_more"], true);
}

async fn admin_json(base: &str, resource: &str) -> JsonValue {
    reqwest::Client::new()
        .get(format!("{base}/admin/{resource}"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn deadline_pagination_and_jury_analytics_survive_replay() {
    let (_tmp, runtime, keys, url) = setup_workspace(None, vec![]).await;
    let now = unix_now_secs();
    let mut ids = Vec::new();
    for value in [20, 21] {
        let cmd = sign_agent_cmd(
            &runtime,
            &keys,
            "worker_1",
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("update_jobs"),
                params: TypedParams::from([
                    ("key".into(), TypedValue::Enum("max_jobs".into())),
                    ("u64_value".into(), TypedValue::U64(value)),
                ]),
                supersedes: None,
            },
        );
        ids.push(ProposalId::from_seq(
            runtime
                .submit_signed_command(cmd, now)
                .await
                .unwrap()
                .event
                .seq,
        ));
    }
    let path = "proposals?status=pending&order=deadline&limit=1";
    let first = admin_json(&url, path).await;
    assert_eq!(first["proposals"][0]["id"], ids[0].as_str());
    let cursor = first["next_cursor"].as_str().unwrap();
    let second = admin_json(&url, &format!("{path}&cursor={cursor}")).await;
    assert_eq!(second["proposals"][0]["id"], ids[1].as_str());
    assert_eq!(second["has_more"], false);
    runtime.scheduler_tick(now + 46).await.unwrap();
    let live = admin_json(&url, "analytics?window=1h").await;
    assert_eq!(live["pending"], 2);
    assert_eq!(live["jury"]["active"], 2);
    assert_eq!(live["jury"]["silent"], 4);
    assert_eq!(live["jury"]["no_reserve"], 2);
    assert!(live["p95_secs"].is_null());
    runtime.scheduler_tick(now + 301).await.unwrap();
    let report = admin_json(&url, "analytics?window=1h").await;
    assert_eq!(report["failures"]["no_quorum"], 2);
    assert_eq!(report["p95_secs"], 301);
    assert_eq!(report["pending"], 0);
    assert_eq!(report["participation"][0]["seats"], 4);
    assert_eq!(report["participation"][0]["ballots"], 0);
    let replay = GovernorRuntime::open(
        default_engine(),
        runtime.store().clone(),
        keys.get_server_operational_key().unwrap(),
        keys.get_server_checkpoint_key().unwrap(),
        Arc::new(HandlerRegistry::with_builtins(None, None)),
        DispatcherConfig::default(),
        SchedulerConfig::default(),
        EvidenceSource::from_options(None, None).unwrap(),
    )
    .unwrap();
    let router = build_admin_router_with_config(
        replay,
        AdminRouterConfig {
            admin_token: Some(ADMIN_TOKEN.into()),
            ..Default::default()
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let replayed = admin_json(&format!("http://{addr}"), "analytics?window=1h").await;
    assert_eq!(report, replayed);
    for i in 0..3 {
        runtime
            .store()
            .record_alert("test", &format!("alert {i}"), None, 1, now)
            .unwrap();
    }
    let alerts = admin_json(&url, "alerts?limit=1").await;
    assert_eq!(alerts["alerts"].as_array().unwrap().len(), 1);
    assert!(alerts["total"].as_u64().unwrap() >= 3);
}
