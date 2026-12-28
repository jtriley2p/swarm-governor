//! Phase 2 Admin API integration tests:
//! - Enriched `/admin/org/summary` (`active_proposal_count`, `all_active`, `action_scopes`, `actions`)
//! - Scale-safe `/admin/agents` filters (`min_strikes`, `membership=direct|transitive`)
//! - Full `/admin/agents/{agent_id}` inspector detail (pubkey, authority edges, escalation history,
//!   recent proposals, recent ballots, 404 on unknown agent).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value as JsonValue;
use swarm_governor_core::payloads::{EscalatePayload, ProposalPayload, VotePayload};
use swarm_governor_core::{
    ActionType, AgentId, BallotValue, CanonicalBytes, EventAuthor, EventKind, ProposalId,
    SignedCommand, TypedParams, TypedValue, to_canonical_cbor,
};
use swarm_governor_mcp::{
    AdminRouterConfig, DispatcherConfig, EventStore, EvidenceSource, FileKeyBackend,
    GovernorRuntime, HandlerRegistry, KeyBackend, SchedulerConfig, build_admin_router_with_config,
    default_engine, init_workspace, unix_now_secs,
};
use tempfile::TempDir;
use tokio::net::TcpListener;

const ADMIN_TOKEN: &str = "phase2-test-admin-token";

fn multi_tier_constitution_yaml() -> &'static str {
    r#"constitution_version: 2
signature_suite: ecdsa-p384

swarm_graph_genesis:
  groups:
    - id: executive_council
      kind: council
      metadata:
        tier: "0"
    - id: ops_division
      kind: pod
    - id: alpha_pod
      kind: pod
    - id: security_leads
      kind: role
    - id: independent_jury
      kind: jury_pool
  sub_group_of:
    - child: ops_division
      parent: executive_council
    - child: alpha_pod
      parent: ops_division
  authority_over:
    - source: { group: executive_council }
      target: ops_division
      weight: "2.5"
      scope: ops
    - source: { group: security_leads }
      target: alpha_pod
      weight: "3.0"
      scope: security
    - source: { agent: worker_1 }
      target: alpha_pod
      weight: "1.75"
  agents:
    - id: worker_1
      groups: [alpha_pod, security_leads]
      metadata:
        region: us-east
    - id: worker_2
      groups: [ops_division]
    - id: worker_10
      groups: [alpha_pod]
    - id: juror_1
      groups: [independent_jury]
    - id: juror_2
      groups: [independent_jury]
    - id: juror_3
      groups: [independent_jury]
  isolated_from:
    - [ops_division, independent_jury]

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
      audit_level:
        type: { u64: { min: 1, max: 5 } }
        initial: 1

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
  set_audit_level:
    module: std.typed_kv
    module_config:
      allowed_keys: ["audit_level"]
    scope: security
    proposers: security_leads
    policy:
      type: leaf
      group: all_active
      rule:
        kind: std.relative_majority
        threshold: "1/2"
    exclude_voters: []
    params_schema:
      key: "enum(audit_level)"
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

async fn spawn_test_server() -> (TempDir, Arc<GovernorRuntime>, FileKeyBackend, String) {
    let tmp = TempDir::new().unwrap();
    let cpath = tmp.path().join("constitution.yaml");
    std::fs::write(&cpath, multi_tier_constitution_yaml()).unwrap();
    let ws = tmp.path().join(".governor");
    let engine = default_engine();
    let now = unix_now_secs();
    init_workspace(
        &cpath,
        &ws,
        "http://127.0.0.1:8787",
        "http://127.0.0.1:8789",
        now,
        &engine,
    )
    .unwrap();

    let store = Arc::new(EventStore::open(ws.join("ledger.db")).unwrap());
    let keys = FileKeyBackend::new(ws.join("keys")).unwrap();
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
            admin_token: Some(ADMIN_TOKEN.to_owned()),
            cors_origins: Vec::new(),
            ui_dir: None,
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
async fn phase2_org_summary_agents_filters_and_agent_detail() {
    let (_tmp, runtime, keys, base_url) = spawn_test_server().await;
    let client = reqwest::Client::new();
    let now = unix_now_secs();

    // 1. Submit a proposal targeting `independent_jury` (sortition) authored by `worker_1`.
    let mut params1: TypedParams = BTreeMap::new();
    params1.insert("key".to_owned(), TypedValue::Enum("max_jobs".to_owned()));
    params1.insert("u64_value".to_owned(), TypedValue::U64(42));
    let prop_cmd_1 = sign_agent_cmd(
        &runtime,
        &keys,
        "worker_1",
        EventKind::Proposal,
        &ProposalPayload {
            action_type: ActionType::new("update_jobs"),
            params: params1,
            supersedes: None,
        },
    );
    let prop1_commit = runtime
        .submit_signed_command(prop_cmd_1, now)
        .await
        .unwrap();
    let prop1_id = ProposalId::from_seq(prop1_commit.event.seq);

    // 2. Submit a proposal targeting virtual group `all_active` authored by `worker_1`.
    let mut params2: TypedParams = BTreeMap::new();
    params2.insert("key".to_owned(), TypedValue::Enum("audit_level".to_owned()));
    params2.insert("u64_value".to_owned(), TypedValue::U64(3));
    let prop_cmd_2 = sign_agent_cmd(
        &runtime,
        &keys,
        "worker_1",
        EventKind::Proposal,
        &ProposalPayload {
            action_type: ActionType::new("set_audit_level"),
            params: params2,
            supersedes: None,
        },
    );
    let prop2_commit = runtime
        .submit_signed_command(prop_cmd_2, now + 1)
        .await
        .unwrap();
    let prop2_id = ProposalId::from_seq(prop2_commit.event.seq);

    // 3. `worker_1` casts a vote on `prop2` AND `worker_10` casts a vote on `prop2`
    //    (verifying exact-author filtering doesn't confuse `worker_1` with `worker_10`).
    let vote1 = sign_agent_cmd(
        &runtime,
        &keys,
        "worker_1",
        EventKind::Vote,
        &VotePayload {
            proposal_id: prop2_id.clone(),
            sub_policy_id: None,
            value: BallotValue::Choice("approve".to_owned()),
            reason: Some("looks good".to_owned()),
            params_hash: None,
        },
    );
    runtime.submit_signed_command(vote1, now + 2).await.unwrap();

    let vote10 = sign_agent_cmd(
        &runtime,
        &keys,
        "worker_10",
        EventKind::Vote,
        &VotePayload {
            proposal_id: prop2_id.clone(),
            sub_policy_id: None,
            value: BallotValue::Choice("reject".to_owned()),
            reason: Some("prefer lower audit".to_owned()),
            params_hash: None,
        },
    );
    runtime
        .submit_signed_command(vote10, now + 3)
        .await
        .unwrap();

    // 4. `worker_1` submits a human escalation so escalation history is populated.
    let esc_cmd = sign_agent_cmd(
        &runtime,
        &keys,
        "worker_1",
        EventKind::Escalate,
        &EscalatePayload {
            severity: "high".to_owned(),
            summary: "anomalous behavior in pod".to_owned(),
            evidence_refs: Vec::new(),
        },
    );
    runtime
        .submit_signed_command(esc_cmd, now + 4)
        .await
        .unwrap();

    // Check enriched `/admin/org/summary`.
    let summary: JsonValue = client
        .get(format!("{base_url}/admin/org/summary"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let scopes: Vec<&str> = summary["action_scopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(scopes, vec!["ops", "security"]);
    assert_eq!(summary["actions"].as_array().unwrap().len(), 2);
    assert_eq!(summary["all_active"]["active"].as_u64().unwrap(), 6);
    assert_eq!(
        summary["all_active"]["active_proposal_count"]
            .as_u64()
            .unwrap(),
        1
    );

    let jury_group = summary["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == "independent_jury")
        .unwrap();
    assert_eq!(jury_group["active_proposal_count"].as_u64().unwrap(), 1);

    // Check `/admin/agents` with `membership=direct` vs `membership=transitive` on `ops_division`.
    let direct_ops: JsonValue = client
        .get(format!(
            "{base_url}/admin/agents?group=ops_division&membership=direct"
        ))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let direct_ids: Vec<&str> = direct_ops["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert_eq!(direct_ids, vec!["worker_2"]);

    let trans_ops: JsonValue = client
        .get(format!(
            "{base_url}/admin/agents?group=ops_division&membership=transitive"
        ))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let trans_ids: Vec<&str> = trans_ops["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert_eq!(trans_ids, vec!["worker_1", "worker_10"]);

    // Check `min_strikes` filter (no agents have strikes >= 1 yet).
    let struck: JsonValue = client
        .get(format!("{base_url}/admin/agents?min_strikes=1"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(struck["total_matched"].as_u64().unwrap(), 0);

    // Check `/admin/agents/worker_1` inspector detail.
    let detail: JsonValue = client
        .get(format!("{base_url}/admin/agents/worker_1"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(detail["id"], "worker_1");
    assert_eq!(detail["status"], "active");
    assert_eq!(detail["metadata"]["region"], "us-east");
    assert!(!detail["pubkey_hex"].as_str().unwrap().is_empty());
    assert_eq!(detail["pubkey_hash_hex"].as_str().unwrap().len(), 64);

    // Direct vs inherited authority edges:
    // - Direct: `agent:worker_1 -> alpha_pod (1.75, unscoped)`
    // - Inherited: `group:executive_council -> ops_division (2.5, ops)` and `group:security_leads -> alpha_pod (3.0, security)`
    assert_eq!(
        detail["direct_authority_edges"].as_array().unwrap().len(),
        1
    );
    assert_eq!(detail["direct_authority_edges"][0]["weight"], "1.75");
    assert_eq!(
        detail["inherited_authority_edges"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Escalation rate-limit history
    assert_eq!(detail["escalation"]["count_in_window"].as_u64().unwrap(), 1);
    assert_eq!(detail["escalation"]["max_count"].as_u64().unwrap(), 3);
    assert_eq!(detail["escalation"]["window_secs"].as_u64().unwrap(), 600);
    assert_eq!(
        detail["escalation"]["all_timestamps"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Recent proposals authored by `worker_1`
    let props = detail["recent_proposals"].as_array().unwrap();
    assert_eq!(props.len(), 2);
    let prop_ids: Vec<&str> = props.iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert!(prop_ids.contains(&prop1_id.as_str()));
    assert!(prop_ids.contains(&prop2_id.as_str()));

    // Recent ballots: ONLY `worker_1`'s ballot, NOT `worker_10`'s!
    let ballots = detail["recent_ballots"].as_array().unwrap();
    assert_eq!(ballots.len(), 1);
    assert_eq!(ballots[0]["payload"]["reason"], "looks good");

    // Unknown agent returns 404.
    let not_found = client
        .get(format!("{base_url}/admin/agents/does_not_exist"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(not_found.status(), reqwest::StatusCode::NOT_FOUND);
}
