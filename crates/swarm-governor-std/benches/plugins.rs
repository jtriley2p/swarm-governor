//! Criterion benchmarks for `swarm-governor-std` standard plugins:
//! - `AuthorityOverWeightResolver::resolve_weights` across voter count, edges, and DAG depth
//! - Voting rules (`relative_majority`, `absolute_threshold`, `consensus`, `sociocracy`) across ballot counts
//! - Compound policy tree evaluation (`All`, `Any`, `WeightedCombine`)
//! - Proposal guards (`active_proposal_cap`, `dedup_key`, `cooldown_and_revisions`) & `std.typed_kv`
//!   module-state CBOR churn as active proposals / keys grow
//!
//! Run with: `cargo bench -p swarm-governor-std --bench plugins`

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use swarm_governor_core::crypto::MockSignatureScheme;
use swarm_governor_core::payloads::{GenesisPayload, ProposalPayload, VotePayload};
use swarm_governor_core::{
    ActionOverrides, ActionSpec, ActionType, AgentId, AgentNode, AgentStatus, AuthorityEdge,
    AuthoritySource, BallotInput, BallotValue, BallotVisibility, CONSTITUTION_VERSION,
    CanonicalBytes, Constitution, ConstitutionDefaults, ConstitutionInvariants, EvalContext,
    EventAuthor, EventKind, GovernorEngine, GroupId, GroupKind, GroupNode, KeyId, LeafPolicy,
    OrgGraph, ParamFieldSpec, ParamType, PluginManifest, Policy, PolicyOutcome, ProposalId, Ratio,
    Signature, SignedCommand, State, SubPolicyId, TypedParams, TypedValue, VotingRulePlugin,
    Weight, WeightContext, WeightResolver, ZERO_HASH, evaluate_policy_tree, to_canonical_cbor,
};
use swarm_governor_std::{
    ACTION_TYPED_KV, AbsoluteThresholdConfig, AbsoluteThresholdRule, ActiveProposalCapConfig,
    AuthorityOverWeightResolver, ConsensusConfig, ConsensusRule, CooldownAndRevisionsConfig,
    DedupKeyConfig, ExternalHandlerConfig, RelativeMajorityConfig, RelativeMajorityRule,
    SociocracyConfig, SociocracyRule, TypedKvActionConfig, TypedKvGenesisConfig, TypedKvKeySpec,
    TypedKvKeyType, TypedKvValue, register_std_plugins,
};

fn mock_std_engine() -> GovernorEngine {
    register_std_plugins(MockSignatureScheme::register_all(GovernorEngine::builder())).build()
}

// ---------------------------------------------------------------------------
// 1. AuthorityOverWeightResolver
// ---------------------------------------------------------------------------

fn build_weighted_graph(
    agent_count: usize,
    edge_count: usize,
    dag_depth: usize,
) -> (OrgGraph, GroupId, BTreeSet<AgentId>) {
    let mut graph = OrgGraph::new();
    for d in 0..dag_depth {
        let gid = GroupId::new(format!("tier_{d}"));
        graph.groups.insert(
            gid.clone(),
            GroupNode {
                kind: if d == 0 {
                    GroupKind::Pod
                } else {
                    GroupKind::Council
                },
                metadata: BTreeMap::new(),
            },
        );
        if d > 0 {
            graph
                .sub_group_of
                .entry(GroupId::new(format!("tier_{}", d - 1)))
                .or_default()
                .insert(gid);
        }
    }
    graph.groups.insert(
        GroupId::new("leads"),
        GroupNode {
            kind: GroupKind::Role,
            metadata: BTreeMap::new(),
        },
    );

    let mut eligible = BTreeSet::new();
    for i in 0..agent_count {
        let aid = AgentId::new(format!("a{i:04}"));
        graph.agents.insert(
            aid.clone(),
            AgentNode {
                pubkey: MockSignatureScheme::ml_dsa_pubkey(&format!("a{i:04}")),
                status: AgentStatus::Active,
                strikes: 0,
                metadata: BTreeMap::new(),
            },
        );
        let mut groups = BTreeSet::from([GroupId::new("tier_0")]);
        if i % 4 == 0 {
            groups.insert(GroupId::new("leads"));
        }
        graph.member_of.insert(aid.clone(), groups);
        eligible.insert(aid);
    }

    for e in 0..edge_count {
        let target = GroupId::new(format!("tier_{}", e % dag_depth));
        let source = if e % 2 == 0 {
            AuthoritySource::Agent(AgentId::new(format!("a{:04}", e % agent_count)))
        } else {
            AuthoritySource::Group(GroupId::new("leads"))
        };
        let scope = if e % 3 == 0 {
            Some("ops".to_owned())
        } else {
            None
        };
        graph.authority_over.insert(AuthorityEdge {
            source,
            target,
            weight: Weight::from_int(((e % 5) + 1) as u64).unwrap(),
            scope,
        });
    }

    (graph, GroupId::new("tier_0"), eligible)
}

fn bench_authority_over_weights(c: &mut Criterion) {
    let mut group = c.benchmark_group("std/authority_over_weights");
    let resolver = AuthorityOverWeightResolver;

    for (voters, edges, depth) in [(10usize, 8usize, 2usize), (50, 25, 4), (200, 60, 6)] {
        let (graph, target, eligible) = build_weighted_graph(voters, edges, depth);
        let ctx = WeightContext {
            target_group: &target,
            action_scope: Some("ops"),
        };
        group.throughput(Throughput::Elements(voters as u64));
        group.bench_with_input(
            BenchmarkId::new("resolve", format!("{voters}v_{edges}e_d{depth}")),
            &(&graph, &eligible),
            |b, (g, elig)| {
                b.iter(|| black_box(resolver.resolve_weights(g, &ctx, elig)));
            },
        );
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// 2. Voting rules & compound policy tree evaluation
// ---------------------------------------------------------------------------

fn bench_voting_rules(c: &mut Criterion) {
    let mut group = c.benchmark_group("std/voting_rules");

    let rel_cfg = RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF))
        .unwrap()
        .config;
    let abs_cfg = AbsoluteThresholdConfig::spec(Ratio::new(2, 3).unwrap())
        .unwrap()
        .config;
    let con_cfg = ConsensusConfig::spec(Some(Ratio::HALF), Ratio::HALF)
        .unwrap()
        .config;
    let soc_cfg = SociocracyConfig::spec(Some(Ratio::HALF)).unwrap().config;

    let eval_ctx = EvalContext {
        default_quorum: Ratio::HALF,
        early_finalize: true,
        is_expired: false,
    };

    for voter_count in [5usize, 50, 200] {
        let weights: BTreeMap<AgentId, Weight> = (0..voter_count)
            .map(|i| (AgentId::new(format!("v{i:04}")), Weight::ONE))
            .collect();
        let voters: Vec<AgentId> = weights.keys().cloned().collect();

        group.throughput(Throughput::Elements(voter_count as u64));

        // RelativeMajority
        group.bench_with_input(
            BenchmarkId::new("relative_majority", voter_count),
            &voters,
            |b, vs| {
                let choice = BallotValue::Choice("approve".into());
                b.iter(|| {
                    let mut tally = RelativeMajorityRule.init_tally(&rel_cfg, &weights).unwrap();
                    for v in vs {
                        let input = BallotInput {
                            voter: v,
                            weight: Weight::ONE,
                            value: &choice,
                            reason: None,
                        };
                        tally = RelativeMajorityRule
                            .record_ballot(&rel_cfg, &tally, &input)
                            .unwrap();
                    }
                    black_box(
                        RelativeMajorityRule
                            .evaluate(&rel_cfg, &tally, &eval_ctx)
                            .unwrap(),
                    )
                });
            },
        );

        // AbsoluteThreshold
        group.bench_with_input(
            BenchmarkId::new("absolute_threshold", voter_count),
            &voters,
            |b, vs| {
                let choice = BallotValue::Choice("approve".into());
                b.iter(|| {
                    let mut tally = AbsoluteThresholdRule
                        .init_tally(&abs_cfg, &weights)
                        .unwrap();
                    for v in vs {
                        let input = BallotInput {
                            voter: v,
                            weight: Weight::ONE,
                            value: &choice,
                            reason: None,
                        };
                        tally = AbsoluteThresholdRule
                            .record_ballot(&abs_cfg, &tally, &input)
                            .unwrap();
                    }
                    black_box(
                        AbsoluteThresholdRule
                            .evaluate(&abs_cfg, &tally, &eval_ctx)
                            .unwrap(),
                    )
                });
            },
        );

        // Consensus
        group.bench_with_input(
            BenchmarkId::new("consensus", voter_count),
            &voters,
            |b, vs| {
                let choice = BallotValue::Choice("support".into());
                b.iter(|| {
                    let mut tally = ConsensusRule.init_tally(&con_cfg, &weights).unwrap();
                    for v in vs {
                        let input = BallotInput {
                            voter: v,
                            weight: Weight::ONE,
                            value: &choice,
                            reason: None,
                        };
                        tally = ConsensusRule
                            .record_ballot(&con_cfg, &tally, &input)
                            .unwrap();
                    }
                    black_box(ConsensusRule.evaluate(&con_cfg, &tally, &eval_ctx).unwrap())
                });
            },
        );

        // Sociocracy
        group.bench_with_input(
            BenchmarkId::new("sociocracy", voter_count),
            &voters,
            |b, vs| {
                let choice = BallotValue::Choice("consent".into());
                b.iter(|| {
                    let mut tally = SociocracyRule.init_tally(&soc_cfg, &weights).unwrap();
                    for v in vs {
                        let input = BallotInput {
                            voter: v,
                            weight: Weight::ONE,
                            value: &choice,
                            reason: None,
                        };
                        tally = SociocracyRule
                            .record_ballot(&soc_cfg, &tally, &input)
                            .unwrap();
                    }
                    black_box(
                        SociocracyRule
                            .evaluate(&soc_cfg, &tally, &eval_ctx)
                            .unwrap(),
                    )
                });
            },
        );
    }

    // Compound policy tree evaluation (`WeightedCombine` of `All` + `Any` + `Leaf`)
    let rule = RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap();
    let compound = Policy::WeightedCombine(vec![
        (
            Policy::All(vec![
                Policy::Leaf(LeafPolicy::group("g1", rule.clone())),
                Policy::Leaf(LeafPolicy::group("g2", rule.clone())),
            ]),
            Weight::from_int(3).unwrap(),
        ),
        (
            Policy::Any(vec![
                Policy::Leaf(LeafPolicy::group("g3", rule.clone())),
                Policy::Leaf(LeafPolicy::group("g4", rule.clone())),
            ]),
            Weight::from_int(2).unwrap(),
        ),
        (
            Policy::Leaf(LeafPolicy::group("g5", rule)),
            Weight::from_int(2).unwrap(),
        ),
    ]);
    let leaf_outcomes: BTreeMap<SubPolicyId, PolicyOutcome> = compound
        .collect_leaves("")
        .into_iter()
        .enumerate()
        .map(|(i, leaf)| {
            let outcome = if i % 3 == 0 {
                PolicyOutcome::Pending
            } else {
                PolicyOutcome::Passed
            };
            (leaf.id, outcome)
        })
        .collect();

    group.bench_function("compound_policy_tree_eval", |b| {
        b.iter(|| {
            black_box(
                evaluate_policy_tree(
                    black_box(&compound),
                    "",
                    black_box(&leaf_outcomes),
                    true,
                    false,
                )
                .unwrap(),
            )
        });
    });

    group.finish();
}

// ---------------------------------------------------------------------------
// 3. Guards & TypedKv module-state CBOR churn
// ---------------------------------------------------------------------------

struct GuardFixture {
    engine: GovernorEngine,
    state: State,
    agent_pks: Vec<(AgentId, swarm_governor_core::PublicKey)>,
    next_ts: i64,
}

fn build_guards_and_kv_fixture(active_proposals: usize, kv_key_count: usize) -> GuardFixture {
    let engine = mock_std_engine();
    let root_pk = MockSignatureScheme::slh_dsa_pubkey("root");
    let server_op_pk = MockSignatureScheme::ml_dsa_pubkey("srv_op");
    let server_cp_pk = MockSignatureScheme::slh_dsa_pubkey("srv_cp");

    let mut graph = OrgGraph::new();
    graph.groups.insert(
        GroupId::new("workers"),
        GroupNode {
            kind: GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );
    let mut agent_pks = Vec::new();
    for i in 0..5 {
        let aid = AgentId::new(format!("w{i}"));
        let pk = MockSignatureScheme::ml_dsa_pubkey(&format!("w{i}"));
        graph.agents.insert(
            aid.clone(),
            AgentNode {
                pubkey: pk.clone(),
                status: AgentStatus::Active,
                strikes: 0,
                metadata: BTreeMap::new(),
            },
        );
        graph
            .member_of
            .insert(aid.clone(), [GroupId::new("workers")].into_iter().collect());
        agent_pks.push((aid, pk));
    }

    // Populate `kv_key_count` typed_kv keys.
    let mut kv_keys = BTreeMap::new();
    let mut allowed_keys = BTreeSet::new();
    for k in 0..kv_key_count {
        let name = format!("param_{k:04}");
        kv_keys.insert(
            name.clone(),
            TypedKvKeySpec {
                ty: TypedKvKeyType::U64 {
                    min: Some(0),
                    max: Some(1_000_000),
                },
                initial: TypedKvValue::U64(k as u64),
            },
        );
        allowed_keys.insert(name);
    }
    let kv_genesis = TypedKvGenesisConfig { keys: kv_keys };

    let guarded_schema = BTreeMap::from([(
        "item_id".into(),
        ParamFieldSpec {
            ty: ParamType::String {
                max_bytes: Some(128),
            },
            required: true,
        },
    )]);
    let kv_schema = BTreeMap::from([
        (
            "key".into(),
            ParamFieldSpec {
                ty: ParamType::String {
                    max_bytes: Some(64),
                },
                required: true,
            },
        ),
        (
            "value".into(),
            ParamFieldSpec {
                ty: ParamType::U64 {
                    min: Some(0),
                    max: Some(1_000_000),
                },
                required: true,
            },
        ),
    ]);

    let actions = BTreeMap::from([
        (
            ActionType::new("guarded_op"),
            ActionSpec {
                module: ExternalHandlerConfig::spec("ops.run").unwrap(),
                scope: None,
                proposers: GroupId::new("workers"),
                policy: Policy::Leaf(LeafPolicy::group(
                    "workers",
                    RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
                )),
                exclude_voters: vec![],
                guards: vec![DedupKeyConfig::spec(vec!["item_id".into()]).unwrap()],
                params_schema: guarded_schema,
                overrides: ActionOverrides {
                    ttl: Some(3_600),
                    ballot_visibility_after_close: Some(BallotVisibility::Public),
                    early_finalize: Some(true),
                    ..Default::default()
                },
            },
        ),
        (
            ActionType::new("set_kv"),
            ActionSpec {
                module: TypedKvActionConfig::spec(allowed_keys).unwrap(),
                scope: None,
                proposers: GroupId::new("workers"),
                policy: Policy::Immediate,
                exclude_voters: vec![],
                guards: vec![],
                params_schema: kv_schema,
                overrides: ActionOverrides::default(),
            },
        ),
    ]);

    let mut constitution = Constitution {
        constitution_version: CONSTITUTION_VERSION,
        plugin_manifest: PluginManifest::new(),
        human_root_pubkeys: BTreeMap::from([(KeyId::new("root"), root_pk.clone())]),
        server_pubkey: server_op_pk,
        server_checkpoint_pubkey: server_cp_pk,
        swarm_graph_genesis: graph,
        defaults: ConstitutionDefaults::default(),
        invariants: ConstitutionInvariants {
            mutable_constitution: false,
            always_allow_human_escalation: true,
            protected_rules: vec![],
        },
        module_genesis: BTreeMap::from([(
            ACTION_TYPED_KV.to_owned(),
            kv_genesis.to_bytes().unwrap(),
        )]),
        default_guards: vec![
            ActiveProposalCapConfig::spec(10_000).unwrap(),
            CooldownAndRevisionsConfig::spec(300, 3, 900).unwrap(),
        ],
        actions,
    };
    engine.populate_manifest(&mut constitution).unwrap();

    let mut state = State::uninitialized();
    let mut ts = 1_000i64;

    let mut gen_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap()),
        author_sig: Signature::empty("slh-dsa-sha2-128s"),
    };
    MockSignatureScheme::sign_command(&mut gen_cmd, &root_pk).unwrap();
    let ev0 = engine.ingest(&state, gen_cmd, ts, [0u8; 32]).unwrap();
    let (next, _) = engine.apply_event(&state, &ev0).unwrap();
    state = next;
    ts += 1;

    // Seed `active_proposals` pending proposals (populates active_proposal_cap & dedup_key state).
    for i in 0..active_proposals {
        let (aid, pk) = &agent_pks[i % agent_pks.len()];
        let mut params = TypedParams::new();
        params.insert("item_id".into(), TypedValue::String(format!("item-{i:05}")));
        let mut cmd = SignedCommand {
            author: EventAuthor::Agent(aid.clone()),
            author_nonce: state.expected_next_nonce(&EventAuthor::Agent(aid.clone())),
            recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
            kind: EventKind::Proposal,
            payload: CanonicalBytes(
                to_canonical_cbor(&ProposalPayload {
                    action_type: ActionType::new("guarded_op"),
                    params,
                    supersedes: None,
                })
                .unwrap(),
            ),
            author_sig: Signature::empty("ml-dsa-65"),
        };
        MockSignatureScheme::sign_command(&mut cmd, pk).unwrap();
        let ev = engine.ingest(&state, cmd, ts, [0u8; 32]).unwrap();
        let (next, _) = engine.apply_event(&state, &ev).unwrap();
        state = next;
        ts += 1;
    }

    // Also fail a few proposals to populate `cooldown_and_revisions` state.
    for i in 0..5usize.min(active_proposals) {
        let pid = ProposalId::from_seq((i + 1) as u64);
        for (vid, vpk) in agent_pks.iter().take(3) {
            let mut vcmd = SignedCommand {
                author: EventAuthor::Agent(vid.clone()),
                author_nonce: state.expected_next_nonce(&EventAuthor::Agent(vid.clone())),
                recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
                kind: EventKind::Vote,
                payload: CanonicalBytes(
                    to_canonical_cbor(&VotePayload {
                        proposal_id: pid.clone(),
                        sub_policy_id: None,
                        value: BallotValue::Choice("reject".into()),
                        reason: None,
                        params_hash: None,
                    })
                    .unwrap(),
                ),
                author_sig: Signature::empty("ml-dsa-65"),
            };
            MockSignatureScheme::sign_command(&mut vcmd, vpk).unwrap();
            let ev = engine.ingest(&state, vcmd, ts, [0u8; 32]).unwrap();
            let (next, _) = engine.apply_event(&state, &ev).unwrap();
            state = next;
            ts += 1;
        }
    }

    GuardFixture {
        engine,
        state,
        agent_pks,
        next_ts: ts,
    }
}

fn bench_guards_and_kv(c: &mut Criterion) {
    let mut group = c.benchmark_group("std/guards_and_kv");
    group.sample_size(25);

    for active_count in [10usize, 100, 300] {
        let fx = build_guards_and_kv_fixture(active_count, 10);
        let (aid, pk) = &fx.agent_pks[0];
        let mut params = TypedParams::new();
        params.insert(
            "item_id".into(),
            TypedValue::String("fresh-unique-item".into()),
        );
        let mut cmd = SignedCommand {
            author: EventAuthor::Agent(aid.clone()),
            author_nonce: fx
                .state
                .expected_next_nonce(&EventAuthor::Agent(aid.clone())),
            recent_checkpoint: fx.state.latest_checkpoint_hash().unwrap(),
            kind: EventKind::Proposal,
            payload: CanonicalBytes(
                to_canonical_cbor(&ProposalPayload {
                    action_type: ActionType::new("guarded_op"),
                    params,
                    supersedes: None,
                })
                .unwrap(),
            ),
            author_sig: Signature::empty("ml-dsa-65"),
        };
        MockSignatureScheme::sign_command(&mut cmd, pk).unwrap();

        group.bench_with_input(
            BenchmarkId::new("propose_with_3_guards", format!("{active_count}_active")),
            &cmd,
            |b, c| {
                b.iter_batched(
                    || c.clone(),
                    |cmd| {
                        let ev = fx
                            .engine
                            .ingest(&fx.state, cmd, fx.next_ts, [0u8; 32])
                            .unwrap();
                        black_box(fx.engine.apply_event(&fx.state, &ev).unwrap())
                    },
                    BatchSize::SmallInput,
                );
            },
        );
    }

    for kv_keys in [5usize, 50, 200] {
        let fx = build_guards_and_kv_fixture(5, kv_keys);
        let (aid, pk) = &fx.agent_pks[0];
        let mut params = TypedParams::new();
        params.insert("key".into(), TypedValue::String("param_0000".into()));
        params.insert("value".into(), TypedValue::U64(42_000));
        let mut cmd = SignedCommand {
            author: EventAuthor::Agent(aid.clone()),
            author_nonce: fx
                .state
                .expected_next_nonce(&EventAuthor::Agent(aid.clone())),
            recent_checkpoint: fx.state.latest_checkpoint_hash().unwrap(),
            kind: EventKind::Proposal,
            payload: CanonicalBytes(
                to_canonical_cbor(&ProposalPayload {
                    action_type: ActionType::new("set_kv"),
                    params,
                    supersedes: None,
                })
                .unwrap(),
            ),
            author_sig: Signature::empty("ml-dsa-65"),
        };
        MockSignatureScheme::sign_command(&mut cmd, pk).unwrap();

        group.bench_with_input(
            BenchmarkId::new("typed_kv_immediate_mutate", format!("{kv_keys}_keys")),
            &cmd,
            |b, c| {
                b.iter_batched(
                    || c.clone(),
                    |cmd| {
                        let ev = fx
                            .engine
                            .ingest(&fx.state, cmd, fx.next_ts, [0u8; 32])
                            .unwrap();
                        black_box(fx.engine.apply_event(&fx.state, &ev).unwrap())
                    },
                    BatchSize::SmallInput,
                );
            },
        );
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_authority_over_weights,
    bench_voting_rules,
    bench_guards_and_kv
);
criterion_main!(benches);
