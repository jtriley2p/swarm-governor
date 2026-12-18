//! Criterion benchmarks for `swarm-governor-mcp` runtime, storage, projections, and concurrent MCP load:
//! - `gov_status` read projection (`build_agent_status_projection` & `visible_tools_for_agent`)
//!   latency & payload bytes vs. proposal history
//! - On-disk SQLite WAL (`synchronous = FULL`) `append_event` and full `verify_ledger` replay
//! - End-to-end concurrent swarm MCP cycles (`gov_propose` -> concurrent `gov_vote`s -> resolution)
//!   and concurrent `gov_status` polling over live localhost HTTP + `SigningClient`s (no LLMs!)
//! - Concurrent agent authentication handshake bursts (`sessions.write()` contention)
//! - Background `scheduler_tick` (idle vs. proposal expiry burst)
//!
//! Run with: `cargo bench -p swarm-governor-mcp --bench runtime`

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group};
use serde_json::json;
use swarm_governor_core::payloads::{GenesisPayload, ProposalPayload, VotePayload};
use swarm_governor_core::{
    ActionOverrides, ActionSpec, ActionType, AgentId, AgentNode, AgentStatus, BallotValue,
    BallotVisibility, CONSTITUTION_VERSION, CanonicalBytes, Constitution, ConstitutionDefaults,
    ConstitutionInvariants, Event, EventAuthor, EventKind, GroupId, GroupKind, GroupNode, KeyId,
    LeafPolicy, OrgGraph, ParamFieldSpec, ParamType, PluginManifest, Policy, ProposalId, Ratio,
    SignedCommand, State, TypedParams, TypedValue, ZERO_HASH, to_canonical_cbor,
};
use swarm_governor_mcp::{
    ActionHandler, DispatchError, DispatcherConfig, EcdsaP384Seed, EventStore, EvidenceSource,
    GovernorRuntime, HandlerRegistry, InMemoryKeyBackend, JsonRpcRequest, KeyBackend, MlDsa65Seed,
    SchedulerConfig, SignedActionDispatch, SigningClient, SigningKeySeed, SlhDsaSeed,
    build_agent_router, build_agent_status_projection, default_engine, visible_tools_for_agent,
};
use swarm_governor_std::{ExternalHandlerConfig, RelativeMajorityConfig};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

// ---------------------------------------------------------------------------
// Helpers & fixtures
// ---------------------------------------------------------------------------

struct NoopHandler;

#[async_trait]
impl ActionHandler for NoopHandler {
    async fn execute(
        &self,
        _dispatch: &SignedActionDispatch,
    ) -> Result<Option<String>, DispatchError> {
        Ok(Some("ok".into()))
    }
}

#[derive(Clone, Copy)]
enum CryptoSuite {
    EcdsaP384,
    Pqc,
}

impl CryptoSuite {
    fn label(self) -> &'static str {
        match self {
            Self::EcdsaP384 => "ecdsa_p384",
            Self::Pqc => "pqc",
        }
    }

    fn gen_agent(self) -> SigningKeySeed {
        match self {
            Self::EcdsaP384 => EcdsaP384Seed::generate().unwrap().into(),
            Self::Pqc => MlDsa65Seed::generate().unwrap().into(),
        }
    }

    fn gen_root(self) -> SigningKeySeed {
        match self {
            Self::EcdsaP384 => EcdsaP384Seed::generate().unwrap().into(),
            Self::Pqc => SlhDsaSeed::generate().unwrap().into(),
        }
    }

    fn gen_server_cp(self) -> SigningKeySeed {
        match self {
            Self::EcdsaP384 => EcdsaP384Seed::generate().unwrap().into(),
            Self::Pqc => SlhDsaSeed::generate().unwrap().into(),
        }
    }
}

struct SeededCluster {
    _tempdir: TempDir,
    store: Arc<EventStore>,
    state: State,
    srv_op_seed: SigningKeySeed,
    srv_cp_seed: SigningKeySeed,
    agent_seeds: Vec<(AgentId, SigningKeySeed)>,
    next_ts: i64,
}

fn build_cluster(
    suite: CryptoSuite,
    agent_count: usize,
    seed_proposals: usize,
    early_finalize: bool,
    ttl_secs: u64,
    include_sortition: bool,
) -> SeededCluster {
    seed_ledger(
        suite,
        agent_count,
        seed_proposals,
        early_finalize,
        ttl_secs,
        include_sortition,
        0,
    )
}
fn seed_ledger(
    suite: CryptoSuite,
    agent_count: usize,
    seed_proposals: usize,
    early_finalize: bool,
    ttl_secs: u64,
    include_sortition: bool,
    checkpoint_stride: usize,
) -> SeededCluster {
    let engine = default_engine();
    let tempdir = TempDir::new().unwrap();
    let db_path = tempdir.path().join("ledger.db");
    let store = Arc::new(EventStore::open(&db_path).unwrap());

    let root_seed = suite.gen_root();
    let srv_op_seed = suite.gen_agent();
    let srv_cp_seed = suite.gen_server_cp();

    let mut graph = OrgGraph::new();
    graph.groups.insert(
        GroupId::new("pod"),
        GroupNode {
            kind: GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );
    if include_sortition {
        graph.groups.insert(
            GroupId::new("jury_pool"),
            GroupNode {
                kind: GroupKind::JuryPool,
                metadata: BTreeMap::new(),
            },
        );
    }

    let mut agent_seeds = Vec::with_capacity(agent_count);
    for i in 0..agent_count {
        let aid = AgentId::new(format!("agent_{i:03}"));
        let seed = suite.gen_agent();
        graph.agents.insert(
            aid.clone(),
            AgentNode {
                pubkey: seed.public_key(),
                status: AgentStatus::Active,
                strikes: 0,
                metadata: BTreeMap::new(),
            },
        );
        let mut groups = [GroupId::new("pod")]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        if include_sortition && i % 2 == 1 {
            groups.insert(GroupId::new("jury_pool"));
        }
        graph.member_of.insert(aid.clone(), groups);
        agent_seeds.push((aid, seed));
    }

    let schema = BTreeMap::from([
        (
            "doc".into(),
            ParamFieldSpec {
                ty: ParamType::String {
                    max_bytes: Some(256),
                },
                required: true,
            },
        ),
        (
            "summary".into(),
            ParamFieldSpec {
                ty: ParamType::String {
                    max_bytes: Some(512),
                },
                required: false,
            },
        ),
    ]);

    let mut actions = BTreeMap::new();
    actions.insert(
        ActionType::new("approve_doc"),
        ActionSpec {
            module: ExternalHandlerConfig::spec("bench.approve").unwrap(),
            scope: None,
            proposers: GroupId::new("pod"),
            policy: Policy::Leaf(LeafPolicy::group(
                "pod",
                RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
            )),
            exclude_voters: vec![],
            guards: vec![],
            params_schema: schema.clone(),
            overrides: ActionOverrides {
                ttl: Some(ttl_secs),
                ballot_visibility_after_close: Some(BallotVisibility::Public),
                early_finalize: Some(early_finalize),
                ..Default::default()
            },
        },
    );
    actions.insert(
        ActionType::new("secret_review"),
        ActionSpec {
            module: ExternalHandlerConfig::spec("bench.secret").unwrap(),
            scope: None,
            proposers: GroupId::new("pod"),
            policy: Policy::Leaf(LeafPolicy::group(
                "pod",
                RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
            )),
            exclude_voters: vec![],
            guards: vec![],
            params_schema: schema.clone(),
            overrides: ActionOverrides {
                ttl: Some(ttl_secs),
                ballot_visibility_after_close: Some(BallotVisibility::TallyOnly),
                early_finalize: Some(early_finalize),
                ..Default::default()
            },
        },
    );
    actions.insert(
        ActionType::new("auditor_only_op"),
        ActionSpec {
            module: ExternalHandlerConfig::spec("bench.audit").unwrap(),
            scope: None,
            proposers: GroupId::new("pod"),
            policy: Policy::Leaf(LeafPolicy::group(
                "pod",
                RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
            )),
            exclude_voters: vec![],
            guards: vec![],
            params_schema: schema.clone(),
            overrides: ActionOverrides {
                ttl: Some(ttl_secs),
                ballot_visibility_after_close: Some(BallotVisibility::AuditorOnly),
                early_finalize: Some(early_finalize),
                ..Default::default()
            },
        },
    );
    if include_sortition {
        actions.insert(
            ActionType::new("jury_case"),
            ActionSpec {
                module: ExternalHandlerConfig::spec("bench.jury").unwrap(),
                scope: None,
                proposers: GroupId::new("pod"),
                policy: Policy::Leaf(LeafPolicy::sortition(
                    "jury_pool",
                    2,
                    RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
                )),
                exclude_voters: vec![],
                guards: vec![],
                params_schema: schema,
                overrides: ActionOverrides {
                    ttl: Some(ttl_secs),
                    ballot_visibility_after_close: Some(BallotVisibility::TallyOnly),
                    early_finalize: Some(true),
                    t_replace: Some(60),
                },
            },
        );
    }

    let mut constitution = Constitution {
        constitution_version: CONSTITUTION_VERSION,
        plugin_manifest: PluginManifest::new(),
        human_root_pubkeys: BTreeMap::from([(KeyId::new("root"), root_seed.public_key())]),
        server_pubkey: srv_op_seed.public_key(),
        server_checkpoint_pubkey: srv_cp_seed.public_key(),
        swarm_graph_genesis: graph,
        defaults: ConstitutionDefaults::default(),
        invariants: ConstitutionInvariants {
            mutable_constitution: false,
            always_allow_human_escalation: true,
            protected_rules: vec!["Bench invariant".into()],
        },
        module_genesis: BTreeMap::new(),
        default_guards: vec![],
        actions,
    };
    engine.populate_manifest(&mut constitution).unwrap();

    let mut state = State::uninitialized();
    let mut ts = 1_700_000_000i64;

    // Genesis #0
    let mut gen_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap()),
        author_sig: root_seed.empty_signature(),
    };
    root_seed.sign_command(&mut gen_cmd).unwrap();
    let ev0 = engine.ingest(&state, gen_cmd, ts, [0u8; 32]).unwrap();
    store.append_event(&ev0).unwrap();
    let (next, _) = engine.apply_event(&state, &ev0).unwrap();
    state = next;
    ts += 1;

    let votes_to_resolve = (agent_count / 2) + 1;
    for p in 0..seed_proposals {
        let (proposer_id, proposer_seed) = &agent_seeds[p % agent_count];
        let action_name = if include_sortition && p % 4 == 3 {
            "jury_case"
        } else {
            match p % 3 {
                0 => "approve_doc",
                1 => "secret_review",
                _ => "auditor_only_op",
            }
        };
        let mut params = TypedParams::new();
        params.insert("doc".into(), TypedValue::String(format!("doc-{p:05}")));
        params.insert(
            "summary".into(),
            TypedValue::String(format!("Proposal summary payload for item #{p}")),
        );

        let mut prop_cmd = SignedCommand {
            author: EventAuthor::Agent(proposer_id.clone()),
            author_nonce: state.expected_next_nonce(&EventAuthor::Agent(proposer_id.clone())),
            recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
            kind: EventKind::Proposal,
            payload: CanonicalBytes(
                to_canonical_cbor(&ProposalPayload {
                    action_type: ActionType::new(action_name),
                    params,
                    supersedes: None,
                })
                .unwrap(),
            ),
            author_sig: proposer_seed.empty_signature(),
        };
        proposer_seed.sign_command(&mut prop_cmd).unwrap();
        let ev = engine
            .ingest(&state, prop_cmd, ts, [(p & 0xFF) as u8; 32])
            .unwrap();
        let pid = ProposalId::from_seq(ev.seq);
        store.append_event(&ev).unwrap();
        let (next, _) = engine.apply_event(&state, &ev).unwrap();
        state = next;
        ts += 1;

        // Resolve ~75% of non-sortition proposals so projections see both pending & resolved states.
        if action_name != "jury_case" && p % 4 != 0 && early_finalize {
            for (voter_id, voter_seed) in agent_seeds.iter().take(votes_to_resolve) {
                let mut vcmd = SignedCommand {
                    author: EventAuthor::Agent(voter_id.clone()),
                    author_nonce: state.expected_next_nonce(&EventAuthor::Agent(voter_id.clone())),
                    recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
                    kind: EventKind::Vote,
                    payload: CanonicalBytes(
                        to_canonical_cbor(&VotePayload {
                            proposal_id: pid.clone(),
                            sub_policy_id: None,
                            value: BallotValue::Choice("approve".into()),
                            reason: None,
                            params_hash: None,
                        })
                        .unwrap(),
                    ),
                    author_sig: voter_seed.empty_signature(),
                };
                voter_seed.sign_command(&mut vcmd).unwrap();
                let ev = engine.ingest(&state, vcmd, ts, [0u8; 32]).unwrap();
                store.append_event(&ev).unwrap();
                let (next, _) = engine.apply_event(&state, &ev).unwrap();
                state = next;
                ts += 1;
            }
        }
        if checkpoint_stride != 0 && (p + 1).is_multiple_of(checkpoint_stride) {
            let body = swarm_governor_core::CheckpointBody {
                checkpoint_id: state.last_checkpoint_id + 1,
                covers_seq: state.last_seq,
                covers_head_hash: state.head_hash.0,
                state_root_hash: state.state_root_hash().unwrap(),
            };
            let mut cmd = SignedCommand {
                author: EventAuthor::Server,
                author_nonce: state.expected_next_nonce(&EventAuthor::Server),
                recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
                kind: EventKind::Checkpoint,
                payload: CanonicalBytes(to_canonical_cbor(&body).unwrap()),
                author_sig: srv_cp_seed.empty_signature(),
            };
            srv_cp_seed.sign_command(&mut cmd).unwrap();
            let event = engine.ingest(&state, cmd, ts, [0; 32]).unwrap();
            store.append_event(&event).unwrap();
            state = engine.apply_event(&state, &event).unwrap().0;
            ts += 1;
        }
    }

    SeededCluster {
        _tempdir: tempdir,
        store,
        state,
        srv_op_seed,
        srv_cp_seed,
        agent_seeds,
        next_ts: ts,
    }
}

fn build_handler_registry() -> Arc<HandlerRegistry> {
    let mut reg = HandlerRegistry::with_builtins(None, None);
    reg.register("bench.approve", Arc::new(NoopHandler));
    reg.register("bench.secret", Arc::new(NoopHandler));
    reg.register("bench.audit", Arc::new(NoopHandler));
    reg.register("bench.jury", Arc::new(NoopHandler));
    Arc::new(reg)
}

fn open_runtime(cluster: &SeededCluster, scheduler_cfg: SchedulerConfig) -> Arc<GovernorRuntime> {
    GovernorRuntime::open(
        default_engine(),
        Arc::clone(&cluster.store),
        cluster.srv_op_seed.clone(),
        cluster.srv_cp_seed.clone(),
        build_handler_registry(),
        DispatcherConfig {
            max_attempts: 1,
            initial_backoff: Duration::from_millis(1),
            ..DispatcherConfig::default()
        },
        scheduler_cfg,
        EvidenceSource::None,
    )
    .unwrap()
}

async fn spawn_agent_server(runtime: Arc<GovernorRuntime>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_agent_router(runtime);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

fn rpc_tool_call(id: u64, name: &str, arguments: serde_json::Value) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(id)),
        method: "tools/call".into(),
        params: Some(json!({
            "name": name,
            "arguments": arguments,
        })),
    }
}

// ---------------------------------------------------------------------------
// 1. `gov_status` read projection & tool visibility
// ---------------------------------------------------------------------------

fn bench_gov_status_projection(c: &mut Criterion) {
    let engine = default_engine();
    let mut group = c.benchmark_group("mcp/gov_status_projection");
    group.sample_size(25);

    for proposal_count in [20usize, 200, 1_000] {
        let cluster = build_cluster(
            CryptoSuite::EcdsaP384,
            6,
            proposal_count,
            true,
            3_600,
            false,
        );
        let viewer = cluster.agent_seeds[0].0.clone();

        let sample = build_agent_status_projection(&cluster.state, &engine, &viewer).unwrap();
        let json_len = serde_json::to_vec(&sample).unwrap().len() as u64;
        group.throughput(Throughput::Bytes(json_len));

        group.bench_with_input(
            BenchmarkId::new("build_and_serialize", format!("{proposal_count}_proposals")),
            &cluster.state,
            |b, state| {
                b.iter(|| {
                    let proj =
                        build_agent_status_projection(black_box(state), &engine, &viewer).unwrap();
                    black_box(serde_json::to_vec(&proj).unwrap())
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("visible_tools", format!("{proposal_count}_proposals")),
            &cluster.state,
            |b, state| {
                b.iter(|| black_box(visible_tools_for_agent(black_box(state), &viewer, true)));
            },
        );
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// 2. On-disk SQLite WAL persistence & full ledger verification
// ---------------------------------------------------------------------------

fn bench_sqlite_store(c: &mut Criterion) {
    let engine = default_engine();

    // 2a. Real on-disk WAL + synchronous=FULL append_event latency
    {
        let mut group = c.benchmark_group("mcp/sqlite_append_event");
        group.sample_size(40);
        let tempdir = TempDir::new().unwrap();
        let store = EventStore::open(tempdir.path().join("append.db")).unwrap();

        let agent_seed: SigningKeySeed = EcdsaP384Seed::generate().unwrap().into();
        let mut seq = 0u64;
        let mut prev_hash = ZERO_HASH;

        let mut base_cmd = SignedCommand {
            author: EventAuthor::Agent(AgentId::new("agent_000")),
            author_nonce: 1,
            recent_checkpoint: [0x11; 32],
            kind: EventKind::Vote,
            payload: CanonicalBytes(
                to_canonical_cbor(&VotePayload {
                    proposal_id: ProposalId::from_seq(1),
                    sub_policy_id: None,
                    value: BallotValue::Choice("approve".into()),
                    reason: None,
                    params_hash: None,
                })
                .unwrap(),
            ),
            author_sig: agent_seed.empty_signature(),
        };
        agent_seed.sign_command(&mut base_cmd).unwrap();

        group.throughput(Throughput::Elements(1));
        group.bench_function("wal_synchronous_full_disk", |b| {
            b.iter(|| {
                let ev = Event {
                    seq,
                    prev_hash,
                    timestamp: 1_700_000_000 + seq as i64,
                    server_meta: None,
                    command: base_cmd.clone(),
                };
                let h = store.append_event(black_box(&ev)).unwrap();
                prev_hash = h;
                seq += 1;
                black_box(h)
            });
        });
        group.finish();
    }

    // 2b. Full on-disk ledger replay & verification (`governor verify`)
    {
        let mut group = c.benchmark_group("mcp/sqlite_verify_ledger");
        group.sample_size(10);
        group.warm_up_time(Duration::from_millis(500));
        group.measurement_time(Duration::from_secs(5));

        for suite in [CryptoSuite::EcdsaP384, CryptoSuite::Pqc] {
            for seed_props in [25usize, 100] {
                let cluster = build_cluster(suite, 5, seed_props, true, 3_600, false);
                let ev_count = cluster.store.event_count().unwrap() as u64;
                group.throughput(Throughput::Elements(ev_count));

                group.bench_with_input(
                    BenchmarkId::new(suite.label(), format!("{ev_count}_events")),
                    &cluster.store,
                    |b, store| {
                        b.iter(|| black_box(store.verify_ledger(&engine).unwrap()));
                    },
                );
            }
        }
        group.finish();
    }
}

// ---------------------------------------------------------------------------
// 3. End-to-end concurrent MCP swarm cycles & concurrent gov_status polling
// ---------------------------------------------------------------------------

fn bench_e2e_mcp_swarm(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    // 3a. Full propose -> K concurrent votes -> resolution cycle over live HTTP + SigningClient
    {
        let mut group = c.benchmark_group("mcp/e2e_swarm_cycle");
        group.sample_size(10);
        group.warm_up_time(Duration::from_millis(500));
        group.measurement_time(Duration::from_secs(6));

        for (suite, agent_count) in [
            (CryptoSuite::EcdsaP384, 3usize),
            (CryptoSuite::EcdsaP384, 12usize),
            (CryptoSuite::Pqc, 3usize),
        ] {
            // `early_finalize = false` ensures all K concurrent votes land before resolution.
            let cluster = build_cluster(suite, agent_count, 0, false, 3_600, false);
            let runtime = open_runtime(
                &cluster,
                SchedulerConfig {
                    checkpoint_every_n_events: 50,
                    checkpoint_interval_secs: 0,
                    tick_interval: Duration::from_secs(60),
                },
            );
            let server_url = rt.block_on(spawn_agent_server(Arc::clone(&runtime)));
            let server_pk = cluster.srv_op_seed.public_key();

            let keypool = Arc::new(InMemoryKeyBackend::new());
            let mut clients = Vec::with_capacity(agent_count);
            for (aid, seed) in &cluster.agent_seeds {
                keypool.set_agent_key(aid, seed.clone()).unwrap();
                let client = Arc::new(
                    SigningClient::new(
                        aid.clone(),
                        server_url.clone(),
                        server_pk.clone(),
                        Arc::clone(&keypool) as Arc<dyn KeyBackend>,
                    )
                    .unwrap(),
                );
                rt.block_on(client.connect_and_authenticate()).unwrap();
                clients.push(client);
            }

            let counter = AtomicU64::new(1);
            // 1 propose + K concurrent votes = K + 1 signed mutations per cycle.
            group.throughput(Throughput::Elements((agent_count + 1) as u64));

            group.bench_function(
                BenchmarkId::new(suite.label(), format!("{agent_count}_agents")),
                |b| {
                    b.to_async(&rt).iter(|| {
                        let seq = counter.fetch_add(1, Ordering::Relaxed);
                        let clients = &clients;
                        async move {
                            // 1. Agent 0 submits proposal
                            let prop_resp = clients[0]
                                .handle_jsonrpc(rpc_tool_call(
                                    seq * 100,
                                    "gov_propose",
                                    json!({
                                        "action_type": "approve_doc",
                                        "params": { "doc": format!("cycle-{seq}") }
                                    }),
                                ))
                                .await;
                            let pid = prop_resp
                                .result
                                .as_ref()
                                .and_then(|r| r.get("structuredContent"))
                                .and_then(|s| s.get("proposal_id"))
                                .and_then(|v| v.as_str())
                                .expect("gov_propose returned proposal_id")
                                .to_owned();

                            // 2. All K agents cast votes concurrently
                            let mut set = JoinSet::new();
                            for (idx, client) in clients.iter().enumerate() {
                                let c = Arc::clone(client);
                                let pid_clone = pid.clone();
                                set.spawn(async move {
                                    let resp = c
                                        .handle_jsonrpc(rpc_tool_call(
                                            seq * 100 + idx as u64 + 1,
                                            "gov_vote",
                                            json!({
                                                "proposal_id": pid_clone,
                                                "choice": "approve"
                                            }),
                                        ))
                                        .await;
                                    assert!(resp.error.is_none(), "vote failed: {:?}", resp.error);
                                    resp
                                });
                            }
                            while let Some(res) = set.join_next().await {
                                black_box(res.unwrap());
                            }
                        }
                    });
                },
            );
        }
        group.finish();
    }

    // 3b. Concurrent `gov_status` HTTP read throughput
    {
        let mut group = c.benchmark_group("mcp/e2e_concurrent_gov_status");
        group.sample_size(20);

        let cluster = build_cluster(CryptoSuite::EcdsaP384, 32, 50, true, 3_600, false);
        let runtime = open_runtime(&cluster, SchedulerConfig::default());
        let server_url = rt.block_on(spawn_agent_server(Arc::clone(&runtime)));
        let server_pk = cluster.srv_op_seed.public_key();

        let keypool = Arc::new(InMemoryKeyBackend::new());
        let mut clients = Vec::with_capacity(32);
        for (aid, seed) in &cluster.agent_seeds {
            keypool.set_agent_key(aid, seed.clone()).unwrap();
            let client = Arc::new(
                SigningClient::new(
                    aid.clone(),
                    server_url.clone(),
                    server_pk.clone(),
                    Arc::clone(&keypool) as Arc<dyn KeyBackend>,
                )
                .unwrap(),
            );
            rt.block_on(client.connect_and_authenticate()).unwrap();
            clients.push(client);
        }

        for concurrency in [1usize, 8, 32] {
            group.throughput(Throughput::Elements(concurrency as u64));
            group.bench_with_input(
                BenchmarkId::new("parallel_readers_50_proposals", concurrency),
                &concurrency,
                |b, &k| {
                    b.to_async(&rt).iter(|| {
                        let slice = &clients[..k];
                        async move {
                            let mut set = JoinSet::new();
                            for (i, client) in slice.iter().enumerate() {
                                let c = Arc::clone(client);
                                set.spawn(async move {
                                    c.handle_jsonrpc(rpc_tool_call(
                                        i as u64,
                                        "gov_status",
                                        json!({}),
                                    ))
                                    .await
                                });
                            }
                            while let Some(res) = set.join_next().await {
                                black_box(res.unwrap());
                            }
                        }
                    });
                },
            );
        }

        group.finish();
    }
}

// ---------------------------------------------------------------------------
// 4. Concurrent session authentication handshake bursts
// ---------------------------------------------------------------------------

fn bench_auth_handshake_burst(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let mut group = c.benchmark_group("mcp/auth_handshake_burst");
    group.sample_size(15);
    group.warm_up_time(Duration::from_millis(500));

    for suite in [CryptoSuite::EcdsaP384, CryptoSuite::Pqc] {
        let cluster = build_cluster(suite, 32, 0, true, 3_600, false);
        let runtime = open_runtime(&cluster, SchedulerConfig::default());
        let server_url = rt.block_on(spawn_agent_server(Arc::clone(&runtime)));
        let server_pk = cluster.srv_op_seed.public_key();

        let keypool = Arc::new(InMemoryKeyBackend::new());
        let mut clients = Vec::with_capacity(32);
        for (aid, seed) in &cluster.agent_seeds {
            keypool.set_agent_key(aid, seed.clone()).unwrap();
            clients.push(Arc::new(
                SigningClient::new(
                    aid.clone(),
                    server_url.clone(),
                    server_pk.clone(),
                    Arc::clone(&keypool) as Arc<dyn KeyBackend>,
                )
                .unwrap(),
            ));
        }

        for burst_size in [1usize, 16, 32] {
            group.throughput(Throughput::Elements(burst_size as u64));
            group.bench_with_input(
                BenchmarkId::new(suite.label(), format!("{burst_size}_agents")),
                &burst_size,
                |b, &k| {
                    b.to_async(&rt).iter(|| {
                        let slice = &clients[..k];
                        async move {
                            let mut set = JoinSet::new();
                            for client in slice {
                                let c = Arc::clone(client);
                                set.spawn(async move {
                                    c.connect_and_authenticate().await.unwrap();
                                });
                            }
                            while let Some(res) = set.join_next().await {
                                res.unwrap();
                            }
                        }
                    });
                },
            );
        }
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// 5. Background scheduler_tick (idle vs. proposal expiry burst)
// ---------------------------------------------------------------------------

fn bench_scheduler_tick(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let mut group = c.benchmark_group("mcp/scheduler_tick");
    group.sample_size(20);

    // 5a. Idle tick with many pending proposals (including sortition leaves)
    for pending_count in [50usize, 300] {
        let cluster = build_cluster(
            CryptoSuite::EcdsaP384,
            10,
            pending_count,
            false,
            3_600,
            true,
        );
        let runtime = open_runtime(
            &cluster,
            SchedulerConfig {
                checkpoint_every_n_events: 0,
                checkpoint_interval_secs: 0,
                tick_interval: Duration::from_secs(60),
            },
        );
        // Timestamp still well before TTL and sortition T_replace.
        let now = cluster.next_ts + 5;

        group.bench_with_input(
            BenchmarkId::new("idle", format!("{pending_count}_pending")),
            &now,
            |b, &ts| {
                b.to_async(&rt).iter(|| async {
                    let summary = runtime.scheduler_tick(ts).await.unwrap();
                    debug_assert_eq!(summary.proposals_expired, 0);
                    black_box(summary)
                });
            },
        );
    }

    // 5b. Expiry burst tick expiring 10 pending proposals on disk
    group.sample_size(10);
    group.bench_function("expiry_burst_10_proposals", |b| {
        b.to_async(&rt).iter_batched(
            || {
                let cluster = build_cluster(CryptoSuite::EcdsaP384, 6, 10, false, 60, false);
                let runtime = open_runtime(
                    &cluster,
                    SchedulerConfig {
                        checkpoint_every_n_events: 0,
                        checkpoint_interval_secs: 0,
                        tick_interval: Duration::from_secs(60),
                    },
                );
                let expire_ts = cluster.next_ts + 120;
                (cluster, runtime, expire_ts)
            },
            |(_cluster, runtime, expire_ts)| async move {
                let summary = runtime.scheduler_tick(expire_ts).await.unwrap();
                assert_eq!(summary.proposals_expired, 10);
                black_box(summary)
            },
            BatchSize::PerIteration,
        );
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_gov_status_projection,
    bench_sqlite_store,
    bench_e2e_mcp_swarm,
    bench_auth_handshake_burst,
    bench_scheduler_tick
);

#[derive(Default)]
struct Probe {
    delay: u64,
    retry_every: usize,
    calls: std::sync::Mutex<BTreeMap<swarm_governor_core::CommandId, usize>>,
    active: AtomicU64,
    peak: AtomicU64,
}
#[async_trait]
impl ActionHandler for Probe {
    async fn execute(&self, d: &SignedActionDispatch) -> Result<Option<String>, DispatchError> {
        let retry = {
            let mut calls = self.calls.lock().unwrap();
            let index = calls.len();
            let count = calls.entry(d.command.command_id).or_default();
            *count += 1;
            *count == 1 && self.retry_every != 0 && index.is_multiple_of(self.retry_every)
        };
        self.peak.fetch_max(
            self.active.fetch_add(1, Ordering::Relaxed) + 1,
            Ordering::Relaxed,
        );
        tokio::time::sleep(Duration::from_millis(self.delay)).await;
        self.active.fetch_sub(1, Ordering::Relaxed);
        if retry {
            Err(DispatchError::Transient("fixture".into()))
        } else {
            Ok(None)
        }
    }
}

async fn scale(case: &str, n: usize, variant: usize) {
    let recovery = case == "recovery";
    let replay = case == "replay";
    assert!(replay || recovery || case == "tick");
    let cluster = seed_ledger(
        CryptoSuite::EcdsaP384,
        10,
        n,
        recovery,
        3600,
        case == "tick" && variant == 2,
        if replay { variant } else { 0 },
    );
    let cfg = SchedulerConfig {
        checkpoint_every_n_events: 0,
        checkpoint_interval_secs: 0,
        ..Default::default()
    };
    if replay {
        let start = std::time::Instant::now();
        let rt = open_runtime(&cluster, cfg);
        let elapsed = start.elapsed();
        let events = cluster.state.next_seq();
        assert_eq!(
            rt.state_snapshot().state_root_hash().unwrap(),
            cluster.state.state_root_hash().unwrap()
        );
        println!(
            "events={events} us={} eps={:.0}",
            elapsed.as_micros(),
            events as f64 / elapsed.as_secs_f64()
        );
    } else if recovery {
        let probe = Arc::new(Probe {
            delay: if variant == 0 { 1 } else { 20 },
            retry_every: if variant == 2 { 4 } else { 0 },
            ..Default::default()
        });
        let mut handlers = HandlerRegistry::new();
        for id in ["bench.approve", "bench.audit", "bench.secret"] {
            handlers.register(id, probe.clone());
        }
        let rt = GovernorRuntime::open(
            default_engine(),
            cluster.store.clone(),
            cluster.srv_op_seed.clone(),
            cluster.srv_cp_seed.clone(),
            Arc::new(handlers),
            DispatcherConfig {
                max_attempts: 2,
                initial_backoff: Duration::from_millis(1),
                ..DispatcherConfig::default()
            },
            cfg,
            EvidenceSource::None,
        )
        .unwrap();
        let pending = rt.state_snapshot().pending_effects.len();
        assert!(pending > 0);
        let start = std::time::Instant::now();
        assert_eq!(rt.spawn_pending_effect_recovery(), pending);
        tokio::time::timeout(Duration::from_secs(30), async {
            while !rt.state_snapshot().pending_effects.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        let elapsed = start.elapsed();
        let calls = probe.calls.lock().unwrap();
        assert_eq!(calls.len(), pending);
        let retries = if variant == 2 { pending.div_ceil(4) } else { 0 };
        let duplicates = calls.values().sum::<usize>() - pending - retries;
        println!(
            "pending={pending} peak={} retries={retries} duplicates={duplicates} us={}",
            probe.peak.load(Ordering::Relaxed),
            elapsed.as_micros()
        );
    } else {
        let rt = open_runtime(&cluster, cfg);
        let now = match variant {
            1 => cluster.next_ts + 3600 - n as i64 / 2 - 1,
            3 => cluster.next_ts + 3600,
            _ => cluster.next_ts,
        };
        let before = rt.state_snapshot().last_seq;
        let start = std::time::Instant::now();
        let summary = rt.scheduler_tick(now).await.unwrap();
        let elapsed = start.elapsed();
        assert_eq!(summary.failures, 0);
        let after = rt.state_snapshot();
        println!(
            "us={} commits={} backlog={} expired={}",
            elapsed.as_micros(),
            after.last_seq - before,
            after.pending_proposals.len(),
            summary.proposals_expired
        );
    }
}
fn main() {
    if let Ok(case) = std::env::var("SCALE_CASE") {
        let n = std::env::var("SIZE").unwrap().parse().unwrap();
        let variant = std::env::var("VARIANT").unwrap().parse().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        for _ in 0..3 {
            rt.block_on(scale(&case, n, variant));
        }
    } else {
        benches();
        Criterion::default().configure_from_args().final_summary();
    }
}
