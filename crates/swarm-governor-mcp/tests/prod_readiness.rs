//! Production-readiness tests covering:
//! - Strict `yaml-rust2` constitution parsing (floats, duplicate keys, anchors/aliases, tags)
//! - Unauthenticated `/livez` & `/readyz` probes and authenticated Prometheus `/admin/metrics`
//! - `VotePayload::params_hash` cryptographic parameter binding
//! - Standalone `MultiplexedSigner` reactive key-rotation reload on `ERR_REHANDSHAKE_REQUIRED`
//! - SQLite `PRAGMA user_version`, WAL checkpointing, and `VACUUM INTO` online backup verification

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use swarm_governor_core::payloads::{ProposalPayload, RotateAgentKeyPayload, VotePayload};
use swarm_governor_core::{
    ActionType, AgentId, BallotValue, CanonicalBytes, EventAuthor, EventKind, HashBytes, KeyId,
    ProposalId, SignedCommand, TypedParams, TypedValue, compute_params_hash, to_canonical_cbor,
};
use swarm_governor_mcp::{
    AdminRouterConfig, AgentRouterConfig, DispatcherConfig, EcdsaP384Seed, EventStore,
    EvidenceSource, FileKeyBackend, GovernorRuntime, HandlerRegistry, InMemoryKeyBackend,
    KeyBackend, LEDGER_SCHEMA_VERSION, MultiplexedSigner, SchedulerConfig, SigningKeySeed,
    build_admin_router_with_config, build_agent_router_with_config, default_constitution_template,
    default_engine, init_workspace, parse_constitution_yaml, unix_now_secs,
};
use tempfile::TempDir;
use tokio::net::TcpListener;

const ADMIN_TOKEN: &str = "prod-readiness-test-token";

fn minimal_ecdsa_constitution() -> &'static str {
    r#"constitution_version: 2
signature_suite: ecdsa-p384

swarm_graph_genesis:
  groups:
    - id: workers
      kind: pod
  agents:
    - id: worker_1
      groups: [workers]
    - id: worker_2
      groups: [workers]

defaults:
  ttl: 300
  quorum: "1/2"
  ballot_visibility_after_close: public
  early_finalize: true

invariants:
  mutable_constitution: false
  always_allow_human_escalation: true

modules:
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
    proposers: all_active
    policy:
      type: leaf
      group: workers
      rule:
        kind: std.relative_majority
        threshold: "1/2"
    exclude_voters: ["proposer"]
    params_schema:
      key: "enum(max_jobs)"
      u64_value: "optional<u64>"
"#
}

#[test]
fn strict_yaml_rejects_floats_duplicates_anchors_and_tags() {
    let engine = default_engine();
    let keys = InMemoryKeyBackend::new();

    // Starter template parses cleanly.
    parse_constitution_yaml(default_constitution_template(), &keys, &engine)
        .expect("default constitution template should compile");

    // Bare float rejected.
    let bad_float = minimal_ecdsa_constitution().replace("ttl: 300", "ttl: 300.5");
    let err = parse_constitution_yaml(&bad_float, &keys, &engine).unwrap_err();
    assert!(
        err.to_string().contains("floating-point"),
        "expected float rejection, got: {err}"
    );

    // Duplicate key rejected.
    let bad_dup = format!("{}\n  ttl: 600\n", minimal_ecdsa_constitution());
    let dup_yaml = minimal_ecdsa_constitution().replace("ttl: 300", "ttl: 300\n  ttl: 600");
    let err = parse_constitution_yaml(&dup_yaml, &keys, &engine).unwrap_err();
    assert!(
        err.to_string().contains("duplicate YAML key"),
        "expected duplicate key rejection, got: {err}"
    );
    let _ = bad_dup;

    // Anchors/aliases rejected (anti-billion-laughs).
    let bad_anchor = minimal_ecdsa_constitution().replace("ttl: 300", "ttl: &a 300");
    let err = parse_constitution_yaml(&bad_anchor, &keys, &engine).unwrap_err();
    assert!(
        err.to_string().contains("anchor"),
        "expected anchor rejection, got: {err}"
    );

    // Explicit YAML tags rejected.
    let bad_tag = minimal_ecdsa_constitution().replace("ttl: 300", "ttl: !!int 300");
    let err = parse_constitution_yaml(&bad_tag, &keys, &engine).unwrap_err();
    assert!(
        err.to_string().contains("tag"),
        "expected tag rejection, got: {err}"
    );
}

#[test]
fn read_only_backup_includes_live_wal_and_rejects_source_writes() {
    let tmp = TempDir::new().unwrap();
    let ledger = tmp.path().join("ledger.db");
    let snapshot = tmp.path().join("snapshot.db");
    let writer = EventStore::open(&ledger).unwrap();
    let reader = EventStore::open_read_only(&ledger).unwrap();
    writer.record_alert("test", "live", None, 1, 1).unwrap();

    reader.backup_to(&snapshot).unwrap();
    assert!(
        reader
            .record_alert("test", "forbidden", None, 2, 2)
            .is_err()
    );
    let copy = EventStore::open_read_only(&snapshot).unwrap();
    assert_eq!(copy.list_alerts(1).unwrap()[0].message, "live");
    assert_eq!(writer.list_alerts(2).unwrap().len(), 1);
}

#[tokio::test]
async fn probes_prometheus_metrics_and_online_backup() {
    let tmp = TempDir::new().unwrap();
    let const_path = tmp.path().join("constitution.yaml");
    std::fs::write(&const_path, minimal_ecdsa_constitution()).unwrap();
    let data_dir = tmp.path().join(".governor");

    let engine = default_engine();
    init_workspace(
        &const_path,
        &data_dir,
        "http://127.0.0.1:0",
        "http://127.0.0.1:0",
        unix_now_secs(),
        &engine,
    )
    .unwrap();

    let store = Arc::new(EventStore::open(data_dir.join("ledger.db")).unwrap());
    assert_eq!(store.schema_version().unwrap(), LEDGER_SCHEMA_VERSION);

    let keys = FileKeyBackend::new(data_dir.join("keys")).unwrap();
    let runtime = GovernorRuntime::open(
        Arc::clone(&engine),
        Arc::clone(&store),
        keys.get_server_operational_key().unwrap(),
        keys.get_server_checkpoint_key().unwrap(),
        Arc::new(HandlerRegistry::with_builtins(None, None)),
        DispatcherConfig::default(),
        SchedulerConfig::default(),
        EvidenceSource::None,
    )
    .unwrap();

    let admin_router = build_admin_router_with_config(
        Arc::clone(&runtime),
        AdminRouterConfig {
            admin_token: Some(ADMIN_TOKEN.into()),
            cors_origins: Vec::new(),
            ui_dir: None,
            allowed_hosts: Vec::new(),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, admin_router).await.unwrap();
    });

    let http = reqwest::Client::new();

    // Unauthenticated /livez and /readyz return 200 without bearer token.
    let live = http
        .get(format!("http://{addr}/livez"))
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), reqwest::StatusCode::OK);
    let live_body: serde_json::Value = live.json().await.unwrap();
    assert_eq!(live_body["status"], "ok");

    let ready = http
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready.status(), reqwest::StatusCode::OK);
    let ready_body: serde_json::Value = ready.json().await.unwrap();
    assert_eq!(ready_body["status"], "ready");

    // /admin/metrics requires bearer token.
    let unauth_metrics = http
        .get(format!("http://{addr}/admin/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_metrics.status(), reqwest::StatusCode::UNAUTHORIZED);

    let metrics_resp = http
        .get(format!("http://{addr}/admin/metrics"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), reqwest::StatusCode::OK);
    let ct = metrics_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.starts_with("text/plain; version=0.0.4"));
    let metrics_text = metrics_resp.text().await.unwrap();
    assert!(metrics_text.contains("governor_governance_paused 0"));
    assert!(metrics_text.contains("governor_agents_total 2"));
    assert!(metrics_text.contains("governor_commits_total 0"));

    // Consistent online backup via VACUUM INTO + offline verification.
    let backup_path = tmp.path().join("backups").join("ledger-snap.db");
    store.backup_to(&backup_path).unwrap();
    assert!(backup_path.exists());
    // Refuses to overwrite existing backup.
    assert!(store.backup_to(&backup_path).is_err());

    let ro = EventStore::open_read_only(&backup_path).unwrap();
    let report = ro.verify_ledger(&engine).unwrap();
    assert!(report.verified);
    assert_eq!(report.event_count, 1);

    // WAL checkpoint succeeds cleanly.
    store.checkpoint_wal().unwrap();

    server.abort();
}

#[tokio::test]
async fn vote_params_hash_binding_enforced_by_kernel() {
    let tmp = TempDir::new().unwrap();
    let const_path = tmp.path().join("constitution.yaml");
    std::fs::write(&const_path, minimal_ecdsa_constitution()).unwrap();
    let data_dir = tmp.path().join(".governor");

    let engine = default_engine();
    init_workspace(
        &const_path,
        &data_dir,
        "http://127.0.0.1:0",
        "http://127.0.0.1:0",
        unix_now_secs(),
        &engine,
    )
    .unwrap();

    let store = Arc::new(EventStore::open(data_dir.join("ledger.db")).unwrap());
    let keys = FileKeyBackend::new(data_dir.join("keys")).unwrap();
    let runtime = GovernorRuntime::open(
        Arc::clone(&engine),
        store,
        keys.get_server_operational_key().unwrap(),
        keys.get_server_checkpoint_key().unwrap(),
        Arc::new(HandlerRegistry::with_builtins(None, None)),
        DispatcherConfig::default(),
        SchedulerConfig::default(),
        EvidenceSource::None,
    )
    .unwrap();

    let now = unix_now_secs();
    let mut params = TypedParams::new();
    params.insert("key".into(), TypedValue::Enum("max_jobs".into()));
    params.insert("u64_value".into(), TypedValue::U64(42));
    let expected_params_hash = compute_params_hash(&params).unwrap();

    // worker_1 proposes
    let w1_key = keys.get_agent_key(&AgentId::new("worker_1")).unwrap();
    let st = runtime.state_snapshot();
    let mut prop_cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("worker_1")),
        author_nonce: 1,
        recent_checkpoint: st.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(
            to_canonical_cbor(&ProposalPayload {
                action_type: ActionType::new("update_jobs"),
                params,
                supersedes: None,
            })
            .unwrap(),
        ),
        author_sig: w1_key.empty_signature(),
    };
    w1_key.sign_command(&mut prop_cmd).unwrap();
    let commit = runtime.submit_signed_command(prop_cmd, now).await.unwrap();
    let proposal_id = ProposalId::from_seq(commit.event.seq);

    // worker_2 votes with wrong params_hash -> rejected.
    let w2_key = keys.get_agent_key(&AgentId::new("worker_2")).unwrap();
    let st = runtime.state_snapshot();
    let mut bad_vote = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("worker_2")),
        author_nonce: 1,
        recent_checkpoint: st.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: proposal_id.clone(),
                sub_policy_id: None,
                value: BallotValue::Choice("approve".into()),
                reason: None,
                params_hash: Some(HashBytes([0xAA; 32])),
            })
            .unwrap(),
        ),
        author_sig: w2_key.empty_signature(),
    };
    w2_key.sign_command(&mut bad_vote).unwrap();
    let err = runtime
        .submit_signed_command(bad_vote, now + 1)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("params_hash"),
        "expected params_hash mismatch error, got: {err}"
    );

    // worker_2 votes with exact matching params_hash -> accepted and resolves proposal.
    let mut good_vote = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("worker_2")),
        author_nonce: 1,
        recent_checkpoint: st.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id,
                sub_policy_id: None,
                value: BallotValue::Choice("approve".into()),
                reason: None,
                params_hash: Some(HashBytes(expected_params_hash)),
            })
            .unwrap(),
        ),
        author_sig: w2_key.empty_signature(),
    };
    w2_key.sign_command(&mut good_vote).unwrap();
    runtime
        .submit_signed_command(good_vote, now + 2)
        .await
        .unwrap();
    assert_eq!(runtime.state_snapshot().resolved_proposals_len(), 1);
}

#[tokio::test]
async fn standalone_signer_reloads_rotated_agent_key_on_rehandshake() {
    let tmp = TempDir::new().unwrap();
    let const_path = tmp.path().join("constitution.yaml");
    std::fs::write(&const_path, minimal_ecdsa_constitution()).unwrap();
    let data_dir = tmp.path().join(".governor");

    let engine = default_engine();
    let summary = init_workspace(
        &const_path,
        &data_dir,
        "http://127.0.0.1:0",
        "http://127.0.0.1:0",
        unix_now_secs(),
        &engine,
    )
    .unwrap();

    let store = Arc::new(EventStore::open(data_dir.join("ledger.db")).unwrap());
    let keys = FileKeyBackend::new(data_dir.join("keys")).unwrap();
    let runtime = GovernorRuntime::open(
        Arc::clone(&engine),
        store,
        keys.get_server_operational_key().unwrap(),
        keys.get_server_checkpoint_key().unwrap(),
        Arc::new(HandlerRegistry::with_builtins(None, None)),
        DispatcherConfig::default(),
        SchedulerConfig::default(),
        EvidenceSource::None,
    )
    .unwrap();

    let agent_router = build_agent_router_with_config(
        Arc::clone(&runtime),
        AgentRouterConfig {
            request_timeout: Duration::from_secs(30),
            max_concurrent_requests: 64,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            agent_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // Boot standalone MultiplexedSigner (no in-process lifecycle channel).
    let server_pk = keys.get_server_operational_key().unwrap().public_key();
    let pool = Arc::new(InMemoryKeyBackend::new());
    let signer = MultiplexedSigner::new(format!("http://{addr}"), server_pk, pool);
    signer.set_on_disk_keys_dir(data_dir.join("keys"));
    let w1_id = AgentId::new("worker_1");
    let initial_seed = keys.get_agent_key(&w1_id).unwrap();
    signer
        .register_agent(w1_id.clone(), initial_seed, Some("tok-w1".into()), None)
        .unwrap();

    // First call authenticates with the initial key.
    let client = signer.client_for(&w1_id).unwrap();
    let res1 = client.call_tool("gov_status", json!({})).await.unwrap();
    assert!(res1.get("governor_health").is_some());

    // Rotate worker_1's key on disk AND in the ledger (HumanRoot command).
    let new_seed: SigningKeySeed = EcdsaP384Seed::generate().unwrap().into();
    let new_pk = new_seed.public_key();
    keys.set_agent_key(&w1_id, new_seed).unwrap();

    let root_id = summary.human_root_ids[0].clone();
    let root_key = keys.get_human_root_key(&root_id).unwrap();
    let st = runtime.state_snapshot();
    let next_root_nonce = st.last_nonce(&EventAuthor::HumanRoot(root_id.clone())) + 1;
    let mut rot_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new(root_id.as_str())),
        author_nonce: next_root_nonce,
        recent_checkpoint: st.latest_checkpoint_hash().unwrap(),
        kind: EventKind::RotateAgentKey,
        payload: CanonicalBytes(
            to_canonical_cbor(&RotateAgentKeyPayload {
                agent_id: w1_id.clone(),
                new_pubkey: new_pk.clone(),
            })
            .unwrap(),
        ),
        author_sig: root_key.empty_signature(),
    };
    root_key.sign_command(&mut rot_cmd).unwrap();
    runtime
        .submit_signed_command(rot_cmd, unix_now_secs() + 1)
        .await
        .unwrap();

    // Next MCP call receives ERR_REHANDSHAKE_REQUIRED -> standalone signer reloads key from disk
    // and transparently re-authenticates with the rotated key!
    let res2 = client.call_tool("gov_status", json!({})).await.unwrap();
    assert!(res2.get("governor_health").is_some());
    assert_eq!(signer.registered_agent_pubkey(&w1_id), Some(new_pk));

    signer.shutdown_all();
    server.abort();
}
