//! Targeted regression tests for `B1`–`B9` edge cases & bug fixes.

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::get;
use governor_core::payloads::{ExpelPayload, RotateAgentKeyPayload};
use governor_core::{
    AgentId, CanonicalBytes, DigestAlg, EventAuthor, EventKind, EvidenceRef, KeyId, ProposalId,
    PublicKey, Signature, SignedCommand, TypedParams, TypedValue, blake3_hash,
    to_canonical_cbor,
};
use governor_mcp::mcp::{HEADER_CHECKPOINT, HEADER_CHECKPOINT_ID};
use governor_mcp::{
    AgentCheckpointHeader, ALG_ECDSA_P384, DispatchProof, DispatcherConfig, EcdsaP384Seed,
    EventStore, EvidenceSource, FileKeyBackend, GovernorRuntime, HandlerRegistry,
    InMemoryKeyBackend, KeyBackend, MultiplexedSigner, SchedulerConfig, SigningClient,
    build_admin_router, build_agent_router, default_engine, init_workspace,
    parse_constitution_yaml, parse_server_pubkey, unix_now_secs,
};
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;

fn regression_constitution_yaml() -> &'static str {
    r#"constitution_version: 2

swarm_graph_genesis:
  groups:
    - id: workers
      kind: pod
    - id: jury
      kind: jury_pool
  agents:
    - id: worker_1
      groups: [workers]
    - id: worker_2
      groups: [workers]
    - id: juror_1
      groups: [jury]
    - id: juror_2
      groups: [jury]
    - id: juror_3
      groups: [jury]

defaults:
  ttl: 300
  quorum: "1/1"
  ballot_visibility_after_close: tally_only
  early_finalize: true
  t_replace: 30

invariants:
  mutable_constitution: false
  always_allow_human_escalation: true

modules:
  std.sanction:
    max_strikes: 3
    suspend_duration_bounds: [60, 86400]

actions:
  immediate_hook:
    module: std.external_handler
    module_config:
      handler_id: "builtin.escalate"
    proposers: workers
    policy:
      type: immediate
    params_schema:
      tag: string

  immediate_sanction:
    module: std.sanction
    proposers: workers
    policy:
      type: immediate
    params_schema:
      target_agent: AgentId
      mode: "enum(admonish, suspend, expel)"
      duration_secs: "optional<u64>"

  jury_review:
    module: std.external_handler
    module_config:
      handler_id: "builtin.escalate"
    proposers: workers
    policy:
      type: sortition
      pool: jury
      k: 3
      rule:
        kind: std.relative_majority
        threshold: "2/3"
    params_schema:
      item: string
      evidence_refs: "optional<list<EvidenceRef>>"
"#
}

async fn boot_test_env(
    evidence: EvidenceSource,
) -> (
    TempDir,
    Arc<GovernorRuntime>,
    FileKeyBackend,
    PublicKey,
    String,
    String,
) {
    let dir = TempDir::new().unwrap();
    let const_path = dir.path().join("constitution.yaml");
    std::fs::write(&const_path, regression_constitution_yaml()).unwrap();

    let engine = default_engine();
    let data_dir = dir.path().join("data");
    let now = unix_now_secs();
    let summary = init_workspace(
        &const_path,
        &data_dir,
        "http://127.0.0.1:0",
        "http://127.0.0.1:0",
        now,
        &engine,
    )
    .unwrap();

    let keys = FileKeyBackend::new(&summary.keys_dir).unwrap();
    let store = Arc::new(EventStore::open(&summary.ledger_path).unwrap());
    let server_op = keys.get_server_operational_key().unwrap();
    let server_cp = keys.get_server_checkpoint_key().unwrap();
    let server_pk = server_op.public_key();

    // Disable automatic event-count/interval checkpoints to keep regression tests snappy.
    let scheduler_cfg = SchedulerConfig {
        checkpoint_every_n_events: 0,
        checkpoint_interval_secs: 0,
        tick_interval: Duration::from_secs(60),
    };
    let runtime = GovernorRuntime::open(
        engine,
        store,
        server_op,
        server_cp,
        Arc::new(HandlerRegistry::with_builtins(None, None)),
        DispatcherConfig {
            max_attempts: 2,
            initial_backoff: Duration::from_millis(1),
        },
        scheduler_cfg,
        evidence,
    )
    .unwrap();

    let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_addr = agent_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let agent_router = build_agent_router(Arc::clone(&runtime));
    let admin_router = build_admin_router(Arc::clone(&runtime), Some("test-admin".into()));
    tokio::spawn(async move { axum::serve(agent_listener, agent_router).await.unwrap() });
    tokio::spawn(async move { axum::serve(admin_listener, admin_router).await.unwrap() });

    (
        dir,
        runtime,
        keys,
        server_pk,
        format!("http://{agent_addr}"),
        format!("http://{admin_addr}"),
    )
}

async fn submit_root_cmd<T: serde::Serialize>(
    runtime: &Arc<GovernorRuntime>,
    keys: &FileKeyBackend,
    kind: EventKind,
    payload: &T,
    now: i64,
) {
    let root_id = KeyId::new("root_1");
    let root_seed = keys.get_human_root_key(&root_id).unwrap();
    let snap = runtime.state_snapshot();
    let mut cmd = SignedCommand {
        author: EventAuthor::HumanRoot(root_id.clone()),
        author_nonce: snap.expected_next_nonce(&EventAuthor::HumanRoot(root_id)),
        recent_checkpoint: snap.latest_checkpoint_hash().unwrap(),
        kind,
        payload: CanonicalBytes(to_canonical_cbor(payload).unwrap()),
        author_sig: Signature::empty("slh-dsa-sha2-128s"),
    };
    root_seed.sign_command(&mut cmd).unwrap();
    runtime.submit_signed_command(cmd, now).await.unwrap();
}

/// B1: Concurrent server-authored `ActionOutcome` commits must serialize cleanly inside `commit_lock`
/// without racing on `EventAuthor::Server` nonces or leaving effects stuck in `pending_effects`.
#[tokio::test]
async fn b1_concurrent_server_commits_serialize_nonces() {
    let (_dir, runtime, keys, server_pk, agent_url, _admin_url) =
        boot_test_env(EvidenceSource::None).await;

    // Submit 4 immediate proposals that all emit ActionCommands concurrently.
    let w1 = SigningClient::new(
        AgentId::new("worker_1"),
        &agent_url,
        server_pk.clone(),
        Arc::new(keys.clone()),
    )
    .unwrap();
    w1.connect_and_authenticate().await.unwrap();

    for i in 0..4 {
        w1.call_tool(
            "gov_propose",
            json!({
                "action_type": "immediate_hook",
                "params": { "tag": format!("burst-{i}") }
            }),
        )
        .await
        .unwrap();
    }

    // All 4 async `execute_and_record_action` tasks race to commit `ActionOutcome`;
    // every one must succeed and drain `pending_effects` completely.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if runtime.state_snapshot().pending_effects.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        runtime.state_snapshot().pending_effects.is_empty(),
        "pending_effects should be empty after concurrent ActionOutcome commits"
    );

    let report = runtime.store().verify_ledger(runtime.engine()).unwrap();
    assert!(report.verified);
}

/// B2: When multiple PENDING sortition proposals exhaust their reserves and become quorum-unreachable,
/// EVERY exhausted proposal must raise a human alert (not starve behind the first one).
#[tokio::test]
async fn b2_multiple_exhausted_sortition_proposals_all_emit_alerts() {
    let (_dir, runtime, keys, server_pk, agent_url, _admin_url) =
        boot_test_env(EvidenceSource::None).await;

    let w1 = SigningClient::new(
        AgentId::new("worker_1"),
        &agent_url,
        server_pk,
        Arc::new(keys.clone()),
    )
    .unwrap();
    w1.connect_and_authenticate().await.unwrap();

    let p1 = w1
        .call_tool(
            "gov_propose",
            json!({ "action_type": "jury_review", "params": { "item": "A" } }),
        )
        .await
        .unwrap();
    let p2 = w1
        .call_tool(
            "gov_propose",
            json!({ "action_type": "jury_review", "params": { "item": "B" } }),
        )
        .await
        .unwrap();
    let pid1 = ProposalId::new(p1["proposal_id"].as_str().unwrap());
    let pid2 = ProposalId::new(p2["proposal_id"].as_str().unwrap());

    // Expel juror_1 so both 3-of-3 proposals (quorum 1/1, zero reserve) become unreachable.
    let now = unix_now_secs() + 5;
    submit_root_cmd(
        &runtime,
        &keys,
        EventKind::Expel,
        &ExpelPayload {
            agent_id: AgentId::new("juror_1"),
            reason: Some("test exhaustion".into()),
        },
        now,
    )
    .await;

    // A single scheduler tick (plus the immediate sanctioned-juror pass triggered on Expel)
    // must alert for BOTH pid1 and pid2.
    runtime.scheduler_tick(now + 1).await.unwrap();
    let alerts = runtime.store().list_alerts(20).unwrap();
    let alerted_pids: Vec<_> = alerts
        .iter()
        .filter(|a| a.code == "sortition_reserve_exhausted")
        .filter_map(|a| a.proposal_id.as_ref())
        .collect();
    assert!(alerted_pids.contains(&&pid1), "missing alert for {pid1}: {alerts:?}");
    assert!(alerted_pids.contains(&&pid2), "missing alert for {pid2}: {alerts:?}");
    assert_eq!(alerted_pids.len(), 2);

    // Subsequent tick must not duplicate alerts.
    runtime.scheduler_tick(now + 2).await.unwrap();
    let alerts_after = runtime.store().list_alerts(20).unwrap();
    assert_eq!(alerts_after.len(), alerts.len());
}

/// B4: Standalone `MultiplexedSigner` (no in-process lifecycle channel) reactively zeroizes
/// an expelled agent's key on `expelled: true`, does NOT zeroize a `Suspended` agent on a
/// forbidden tool call, and cleans up old tokens when re-registering an agent.
#[tokio::test]
async fn b4_reactive_expel_zeroization_suspended_safety_and_reregister_cleanup() {
    let (_dir, runtime, keys, server_pk, agent_url, _admin_url) =
        boot_test_env(EvidenceSource::None).await;

    let pool = Arc::new(InMemoryKeyBackend::new());
    let signer = MultiplexedSigner::new(&agent_url, server_pk, Arc::clone(&pool));

    let w1_seed = keys.get_agent_key(&AgentId::new("worker_1")).unwrap();
    let w2_seed = keys.get_agent_key(&AgentId::new("worker_2")).unwrap();

    // Register worker_1, then re-register with a new token; old token must be invalidated.
    signer
        .register_agent(AgentId::new("worker_1"), w1_seed.clone(), Some("old-tok".into()), None)
        .unwrap();
    signer
        .register_agent(AgentId::new("worker_1"), w1_seed, Some("new-tok".into()), None)
        .unwrap();
    signer
        .register_agent(AgentId::new("worker_2"), w2_seed, Some("w2-tok".into()), None)
        .unwrap();

    let signer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signer_addr = signer_listener.local_addr().unwrap();
    let router = Arc::clone(&signer).build_http_router();
    tokio::spawn(async move { axum::serve(signer_listener, router).await.unwrap() });

    let http = reqwest::Client::new();
    let status_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "gov_status", "arguments": {} }
    });

    // Old token for re-registered worker_1 must be rejected.
    let old_resp = http
        .post(format!("http://{signer_addr}/mcp"))
        .bearer_auth("old-tok")
        .json(&status_req)
        .send()
        .await
        .unwrap();
    assert_eq!(old_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Warm up sessions for both agents.
    for tok in ["new-tok", "w2-tok"] {
        let r = http
            .post(format!("http://{signer_addr}/mcp"))
            .bearer_auth(tok)
            .json(&status_req)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
    }

    // 1. Suspend worker_1 (via worker_2 proposing immediate_sanction) and have worker_1 call
    //    a forbidden tool (`gov_propose`): must return ERR_FORBIDDEN WITHOUT `expelled: true`
    //    and must NOT zeroize worker_1's key!
    let suspend_w1_req = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "gov_propose",
            "arguments": {
                "action_type": "immediate_sanction",
                "params": {
                    "target_agent": "worker_1",
                    "mode": "suspend",
                    "duration_secs": 600
                }
            }
        }
    });
    let suspend_resp: serde_json::Value = http
        .post(format!("http://{signer_addr}/mcp"))
        .bearer_auth("w2-tok")
        .json(&suspend_w1_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(suspend_resp["error"].is_null(), "suspend failed: {suspend_resp}");

    let propose_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "gov_propose",
            "arguments": { "action_type": "immediate_hook", "params": { "tag": "blocked" } }
        }
    });
    let susp_resp: serde_json::Value = http
        .post(format!("http://{signer_addr}/mcp"))
        .bearer_auth("new-tok")
        .json(&propose_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(susp_resp["error"]["code"].as_i64(), Some(-32003));
    assert!(susp_resp["error"]["data"]["expelled"].is_null());
    assert!(
        pool.get_agent_key(&AgentId::new("worker_1")).is_ok(),
        "suspended agent key must NOT be zeroized on tool denial"
    );

    // 2. Expel worker_2 (NO in-process lifecycle hook wired to `signer`): on next call,
    //    server returns `expelled: true` and `signer` reactively zeroizes worker_2's key!
    let now = unix_now_secs() + 10;
    submit_root_cmd(
        &runtime,
        &keys,
        EventKind::Expel,
        &ExpelPayload {
            agent_id: AgentId::new("worker_2"),
            reason: Some("test reactive expel".into()),
        },
        now + 1,
    )
    .await;

    let exp_resp: serde_json::Value = http
        .post(format!("http://{signer_addr}/mcp"))
        .bearer_auth("w2-tok")
        .json(&status_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exp_resp["error"]["data"]["expelled"].as_bool(), Some(true));
    assert!(
        pool.get_agent_key(&AgentId::new("worker_2")).is_err(),
        "expelled agent key must be reactively zeroized in RAM"
    );
    assert!(signer.client_for(&AgentId::new("worker_2")).is_none());
}

/// B6: `evidence://<relpath>` and benign `..`-in-filename paths resolve against `--evidence-base-url`,
/// while `file://`, path traversal, and userinfo URLs are rejected.
#[tokio::test]
async fn b6_evidence_scheme_and_confinement_over_http() {
    let payload = b"clean evidence body";
    let digest = blake3_hash(payload);
    let digest_hex = hex::encode(digest);

    let mock_router = Router::new()
        .route("/bucket/runs/diff..v2.txt", get(|| async { "clean evidence body" }))
        .route("/secret.txt", get(|| async { "top secret" }));
    let ev_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ev_addr = ev_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(ev_listener, mock_router).await.unwrap() });

    let src = EvidenceSource::from_options(None, Some(format!("http://{ev_addr}/bucket"))).unwrap();
    let (_dir, runtime, keys, server_pk, agent_url, _admin_url) = boot_test_env(src).await;

    let w1 = SigningClient::new(
        AgentId::new("worker_1"),
        &agent_url,
        server_pk.clone(),
        Arc::new(keys.clone()),
    )
    .unwrap();
    w1.connect_and_authenticate().await.unwrap();

    // Create a jury_review proposal referencing `evidence://runs/diff..v2.txt`.
    let prop = w1
        .call_tool(
            "gov_propose",
            json!({
                "action_type": "jury_review",
                "params": {
                    "item": "check-evidence",
                    "evidence_refs": [{
                        "uri": "evidence://runs/diff..v2.txt",
                        "digest_alg": "blake3",
                        "digest": digest_hex
                    }]
                }
            }),
        )
        .await
        .unwrap();
    let pid = ProposalId::new(prop["proposal_id"].as_str().unwrap());

    // Eligible juror fetches `evidence://runs/diff..v2.txt` via `--evidence-base-url`.
    let snap = runtime.state_snapshot();
    let fetched = runtime
        .evidence_source()
        .fetch_for_voter(&snap, &AgentId::new("juror_1"), &pid, &digest_hex)
        .await
        .unwrap();
    assert!(fetched.digest_verified);
    assert_eq!(fetched.untrusted_content.content, "clean evidence body");

    // Verify unsafe URIs (`file://`, traversal, userinfo) are rejected by HTTP source.
    let mut bad_state = (*snap).clone();
    for bad_uri in [
        "file://runs/diff..v2.txt",
        "evidence://../secret.txt",
        &format!("http://user:pass@{ev_addr}/bucket/runs/diff..v2.txt"),
    ] {
        let mut params = TypedParams::new();
        params.insert("item".into(), TypedValue::String("bad".into()));
        params.insert(
            "evidence_refs".into(),
            TypedValue::EvidenceRefList(vec![EvidenceRef {
                uri: bad_uri.to_owned(),
                digest_alg: DigestAlg::Blake3,
                digest,
                media_type: None,
                label: None,
            }]),
        );
        bad_state.pending_proposals.get_mut(&pid).unwrap().params = params;
        let err = runtime
            .evidence_source()
            .fetch_for_voter(&bad_state, &AgentId::new("juror_1"), &pid, &digest_hex)
            .await
            .unwrap_err();
        assert!(
            matches!(err, governor_mcp::McpError::Evidence(_)),
            "expected Evidence rejection for `{bad_uri}`, got: {err}"
        );
    }
}

/// B9: `governor serve` must refuse to bind `--admin-bind` to a non-loopback address without `--admin-token`.
#[test]
fn b9_cli_refuses_non_loopback_admin_bind_without_token() {
    let dir = TempDir::new().unwrap();
    let const_path = dir.path().join("constitution.yaml");
    std::fs::write(&const_path, regression_constitution_yaml()).unwrap();
    let data_dir = dir.path().join("data");
    init_workspace(
        &const_path,
        &data_dir,
        "http://127.0.0.1:0",
        "http://127.0.0.1:0",
        unix_now_secs(),
        &default_engine(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_governor");
    let out = Command::new(bin)
        .env_remove("GOVERNOR_ADMIN_TOKEN")
        .args([
            "serve",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--admin-bind",
            "0.0.0.0:18788",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing to bind admin API on non-loopback address"),
        "unexpected stderr: {stderr}"
    );
}

/// O1: Canonical YAML v2 syntax compiles cleanly while dropped redundant aliases are rejected.
#[test]
fn o1_canonical_yaml_v2_accepts_canonical_and_rejects_dropped_aliases() {
    let engine = default_engine();
    let canonical_yaml = r#"constitution_version: 2

swarm_graph_genesis:
  groups:
    - id: workers
      kind: pod
    - id: council
      kind: council
  agents:
    - id: worker_1
      groups: [workers]
    - id: lead_1
      groups: [council]
  authority_over:
    - source: { agent: lead_1 }
      target: workers
      weight: "2.0"
    - source: { group: council }
      target: workers
      weight: "3.0"
      scope: deploy

defaults:
  ttl: 300
  quorum: "1/2"
  t_replace: 45

actions:
  canonical_action:
    module: std.external_handler
    module_config:
      handler_id: "builtin.escalate"
    scope: deploy
    proposers: workers
    t_replace: 30
    policy:
      type: weighted_combine
      children:
        - weight: "1.0"
          policy:
            type: leaf
            group: workers
            rule:
              kind: std.relative_majority
              threshold: "1/2"
    params_schema:
      tags: "list<string>"
      owner: AgentId
      reviewers: "list<AgentId>"
      evidence_refs: "list<EvidenceRef>"
"#;

    let keys = InMemoryKeyBackend::new();
    let (constitution, _) = parse_constitution_yaml(canonical_yaml, &keys, &engine)
        .expect("canonical YAML v2 must compile");
    assert_eq!(constitution.swarm_graph_genesis.authority_over.len(), 2);

    // Every dropped legacy alias must now fail compilation.
    let legacy_cases: [(&str, &str); 9] = [
        (
            "flat authority_over.agent",
            "    - agent: lead_1\n      target: workers\n      weight: \"2.0\"",
        ),
        (
            "flat authority_over.group",
            "    - group: council\n      target: workers\n      weight: \"3.0\"",
        ),
        ("object proposers", "    proposers: { group: workers }"),
        (
            "tagged module map",
            "    module:\n      kind: std.external_handler\n      handler_id: \"builtin.escalate\"",
        ),
        ("uppercase T_replace", "  T_replace: 45"),
        ("weighted_combine.policies", "      policies:"),
        ("string_list alias", "      tags: string_list"),
        ("agent_id alias", "      owner: agent_id"),
        ("evidence_ref_list alias", "      evidence_refs: evidence_ref_list"),
    ];

    let replacements = [
        ("    - source: { agent: lead_1 }\n      target: workers\n      weight: \"2.0\"", legacy_cases[0]),
        ("    - source: { group: council }\n      target: workers\n      weight: \"3.0\"", legacy_cases[1]),
        ("    proposers: workers", legacy_cases[2]),
        ("    module: std.external_handler\n    module_config:\n      handler_id: \"builtin.escalate\"", legacy_cases[3]),
        ("  t_replace: 45", legacy_cases[4]),
        ("      children:", legacy_cases[5]),
        ("      tags: \"list<string>\"", legacy_cases[6]),
        ("      owner: AgentId", legacy_cases[7]),
        ("      evidence_refs: \"list<EvidenceRef>\"", legacy_cases[8]),
    ];

    for (needle, (label, replacement)) in replacements {
        assert!(canonical_yaml.contains(needle), "test setup missing `{needle}`");
        let mutated = canonical_yaml.replacen(needle, replacement, 1);
        let keys = InMemoryKeyBackend::new();
        assert!(
            parse_constitution_yaml(&mutated, &keys, &engine).is_err(),
            "legacy alias `{label}` should be rejected"
        );
    }
}

/// O2: Handshake takes 2 RTTs (no `/agent/schema`), steady-state `gov_status` and mutations take
/// 1 RTT each (no `/agent/checkpoint`), and new checkpoints piggyback via `x-governor-checkpoint`.
#[tokio::test]
async fn o2_reduced_http_round_trips_and_checkpoint_header_piggyback() {
    let (_dir, runtime, keys, server_pk, _raw_agent_url, _admin_url) =
        boot_test_env(EvidenceSource::None).await;

    #[derive(Default)]
    struct Counters {
        paths: BTreeMap<String, usize>,
        cp_headers_seen: usize,
        last_cp_header_len: usize,
        saw_client_cp_id_header: bool,
    }
    let counters = Arc::new(Mutex::new(Counters::default()));
    let counters_mw = Arc::clone(&counters);

    let instrumented = build_agent_router(Arc::clone(&runtime)).layer(middleware::from_fn(
        move |req: Request, next: Next| {
            let counters = Arc::clone(&counters_mw);
            async move {
                let path = req.uri().path().to_owned();
                let had_client_cp_id = req.headers().contains_key(HEADER_CHECKPOINT_ID);
                let resp: Response = next.run(req).await;
                let mut guard = counters.lock().unwrap();
                *guard.paths.entry(path).or_default() += 1;
                if had_client_cp_id {
                    guard.saw_client_cp_id_header = true;
                }
                if let Some(val) = resp.headers().get(HEADER_CHECKPOINT) {
                    guard.cp_headers_seen += 1;
                    guard.last_cp_header_len = val.len();
                }
                resp
            }
        },
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, instrumented).await.unwrap() });

    let w1 = SigningClient::new(
        AgentId::new("worker_1"),
        format!("http://{addr}"),
        server_pk.clone(),
        Arc::new(keys.clone()),
    )
    .unwrap();

    // 1. Handshake must take exactly 2 HTTP calls (/auth/challenge + /auth/verify), 0 schema calls.
    w1.connect_and_authenticate().await.unwrap();
    {
        let c = counters.lock().unwrap();
        assert_eq!(c.paths.get("/auth/challenge"), Some(&1));
        assert_eq!(c.paths.get("/auth/verify"), Some(&1));
        assert_eq!(c.paths.get("/agent/schema"), None);
        assert_eq!(c.paths.get("/agent/checkpoint"), None);
    }

    // 2. `gov_status` takes 1 HTTP call (/mcp), no checkpoint header needed (unchanged id=0).
    let st0 = w1.call_tool("gov_status", json!({})).await.unwrap();
    assert_eq!(st0["governor_health"]["checkpoint_id"].as_u64(), Some(0));
    assert_eq!(
        st0["governor_health"]["checkpoint_verified"].as_bool(),
        Some(true)
    );
    {
        let c = counters.lock().unwrap();
        assert_eq!(c.paths.get("/mcp"), Some(&1));
        assert_eq!(c.paths.get("/agent/checkpoint"), None);
        assert_eq!(c.cp_headers_seen, 0);
        assert!(c.saw_client_cp_id_header);
    }

    // 3. Mutation (`gov_propose`) takes 1 HTTP call (/mcp), 0 `/agent/checkpoint` calls.
    let prop = w1
        .call_tool(
            "gov_propose",
            json!({ "action_type": "immediate_hook", "params": { "tag": "o2-single-rtt" } }),
        )
        .await
        .unwrap();
    assert_eq!(prop["accepted"].as_bool(), Some(true));
    {
        let c = counters.lock().unwrap();
        assert_eq!(c.paths.get("/mcp"), Some(&2));
        assert_eq!(c.paths.get("/agent/checkpoint"), None);
    }

    // 4. Emit a new checkpoint on the server; next `gov_status` receives and verifies the
    //    piggybacked `x-governor-checkpoint` header in 1 RTT (compact < 5 KB ASCII).
    runtime.emit_checkpoint(unix_now_secs() + 5).await.unwrap();
    let st1 = w1.call_tool("gov_status", json!({})).await.unwrap();
    assert_eq!(st1["governor_health"]["checkpoint_id"].as_u64(), Some(1));
    assert_eq!(
        st1["governor_health"]["checkpoint_verified"].as_bool(),
        Some(true)
    );
    {
        let c = counters.lock().unwrap();
        assert_eq!(c.paths.get("/mcp"), Some(&3));
        assert_eq!(c.paths.get("/agent/checkpoint"), None);
        assert_eq!(c.cp_headers_seen, 1);
        assert!(
            c.last_cp_header_len > 100 && c.last_cp_header_len < 5000,
            "unexpected compact checkpoint header size: {}",
            c.last_cp_header_len
        );
    }

    // 5. Subsequent `gov_status` omits `x-governor-checkpoint` again since checkpoint_id=1 matches.
    let st2 = w1.call_tool("gov_status", json!({})).await.unwrap();
    assert_eq!(st2["governor_health"]["checkpoint_id"].as_u64(), Some(1));
    assert_eq!(counters.lock().unwrap().cp_headers_seen, 1);

    // 6. Direct compact header round-trip & tamper rejection sanity check.
    let hdr = runtime.agent_checkpoint_header();
    let encoded = hdr.encode_header_value().unwrap();
    let mut decoded = AgentCheckpointHeader::decode_header_value(&encoded).unwrap();
    assert_eq!(decoded, hdr);
    decoded.verify(&server_pk).unwrap();
    decoded.checkpoint_id += 1;
    assert!(decoded.verify(&server_pk).is_err());
}

#[tokio::test]
async fn ecdsa_p384_signature_suite_end_to_end_mcp_and_audit() {
    let dir = TempDir::new().unwrap();
    let const_path = dir.path().join("constitution.yaml");
    let yaml = regression_constitution_yaml().replacen(
        "constitution_version: 2",
        "constitution_version: 2\nsignature_suite: ecdsa-p384",
        1,
    );
    std::fs::write(&const_path, yaml).unwrap();

    let engine = default_engine();
    let data_dir = dir.path().join("data");
    let now = unix_now_secs();
    let summary = init_workspace(
        &const_path,
        &data_dir,
        "http://127.0.0.1:0",
        "http://127.0.0.1:0",
        now,
        &engine,
    )
    .unwrap();
    assert_eq!(summary.server_pubkey_alg, ALG_ECDSA_P384);

    // Pinned `server_pubkey.hex` parses cleanly as a 49-byte SEC1 compressed ECDSA P-384 key.
    let raw_pk_file = std::fs::read_to_string(&summary.server_pubkey_path).unwrap();
    assert!(raw_pk_file.starts_with("ecdsa-p384:"));
    let server_pk = parse_server_pubkey(&raw_pk_file).unwrap();
    assert_eq!(server_pk.alg(), ALG_ECDSA_P384);
    assert_eq!(server_pk.as_bytes().len(), 49);

    let keys = FileKeyBackend::new(&summary.keys_dir).unwrap();
    let store = Arc::new(EventStore::open(&summary.ledger_path).unwrap());
    let server_op = keys.get_server_operational_key().unwrap();
    let server_cp = keys.get_server_checkpoint_key().unwrap();
    assert_eq!(server_op.alg_name(), ALG_ECDSA_P384);
    assert_eq!(server_cp.alg_name(), ALG_ECDSA_P384);

    let runtime = GovernorRuntime::open(
        Arc::clone(&engine),
        Arc::clone(&store),
        server_op.clone(),
        server_cp,
        Arc::new(HandlerRegistry::with_builtins(None, None)),
        DispatcherConfig {
            max_attempts: 2,
            initial_backoff: Duration::from_millis(1),
        },
        SchedulerConfig {
            checkpoint_every_n_events: 0,
            checkpoint_interval_secs: 0,
            tick_interval: Duration::from_secs(60),
        },
        EvidenceSource::None,
    )
    .unwrap();

    let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_addr = agent_listener.local_addr().unwrap();
    let agent_router = build_agent_router(Arc::clone(&runtime));
    tokio::spawn(async move {
        let _ = axum::serve(agent_listener, agent_router).await;
    });

    let server_url = format!("http://{agent_addr}");
    let w1 = SigningClient::new(
        AgentId::new("worker_1"),
        server_url.clone(),
        server_pk.clone(),
        Arc::new(keys.clone()),
    )
    .unwrap();
    w1.connect_and_authenticate().await.unwrap();

    // Compact P-384 checkpoint header is tiny (< 300 chars base64 vs ~4.5 KB for ML-DSA-65).
    let hdr = runtime.agent_checkpoint_header();
    let encoded_hdr = hdr.encode_header_value().unwrap();
    assert!(
        encoded_hdr.len() < 300,
        "expected compact ECDSA P-384 checkpoint header, got {} bytes",
        encoded_hdr.len()
    );
    AgentCheckpointHeader::decode_header_value(&encoded_hdr)
        .unwrap()
        .verify(&server_pk)
        .unwrap();

    // Propose an immediate action signed with worker_1's ECDSA P-384 key.
    let prop = w1
        .call_tool(
            "gov_propose",
            json!({ "action_type": "immediate_hook", "params": { "tag": "p384-live" } }),
        )
        .await
        .unwrap();
    assert_eq!(prop["accepted"].as_bool(), Some(true));

    // Verify P-384 DispatchProof signing & verification.
    let st_snap = runtime.state_snapshot();
    let pending_cmd = st_snap
        .pending_effects
        .values()
        .next()
        .map(|pe| pe.command.clone());
    if let Some(cmd) = pending_cmd {
        let proof = DispatchProof::sign(&cmd, st_snap.state_root_hash().unwrap(), &server_op).unwrap();
        proof.verify(&cmd, &server_pk).unwrap();
    }

    // Rotate worker_1's key to a fresh ECDSA P-384 key via HumanRoot P-384 command and verify seamless re-handshake.
    let new_w1_seed = EcdsaP384Seed::generate().unwrap();
    let root_seed = keys.get_human_root_key(&KeyId::new("root_1")).unwrap();
    let mut rot_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root_1")),
        author_nonce: 1,
        recent_checkpoint: runtime.state_snapshot().latest_checkpoint_hash().unwrap(),
        kind: EventKind::RotateAgentKey,
        payload: CanonicalBytes(
            to_canonical_cbor(&RotateAgentKeyPayload {
                agent_id: AgentId::new("worker_1"),
                new_pubkey: new_w1_seed.public_key(),
            })
            .unwrap(),
        ),
        author_sig: root_seed.empty_signature(),
    };
    root_seed.sign_command(&mut rot_cmd).unwrap();
    runtime
        .submit_signed_command(rot_cmd, unix_now_secs() + 1)
        .await
        .unwrap();
    keys.set_agent_key(&AgentId::new("worker_1"), new_w1_seed.into())
        .unwrap();

    // SigningClient automatically re-handshakes with the rotated P-384 key.
    let status = w1.call_tool("gov_status", json!({})).await.unwrap();
    assert_eq!(
        status["governor_health"]["checkpoint_verified"].as_bool(),
        Some(true)
    );

    // Emit a P-384 checkpoint and run full offline ledger verification.
    runtime.emit_checkpoint(unix_now_secs() + 2).await.unwrap();
    let report = store.verify_ledger(&engine).unwrap();
    assert!(report.event_count >= 4);
}
