//! Criterion benchmarks for `swarm-governor-core` pure kernel hot paths:
//! - Canonical CBOR & `State::state_root_hash()` scaling vs. proposal history
//! - `GovernorEngine::ingest` + `apply_event` latency across event kinds & state sizes
//! - `GovernorEngine::verify_event_chain` full-ledger replay throughput
//! - `OrgGraph` validation, transitive membership, and sortition ranking scaling
//!
//! Uses `MockSignatureScheme` to isolate pure kernel/CBOR/graph overhead from asymmetric crypto.
//!
//! Run with: `cargo bench -p swarm-governor-core --bench kernel`

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;

use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group};
use serde::{Deserialize, Serialize};
use swarm_governor_core::crypto::MockSignatureScheme;
use swarm_governor_core::payloads::{
    GenesisPayload, ProposalPayload, RegisterAgentPayload, VotePayload,
};
use swarm_governor_core::{
    ActionModule, ActionOverrides, ActionSpec, ActionType, AgentId, AgentNode, AgentStatus,
    BallotChoiceSpec, BallotInput, BallotSchema, BallotValue, BallotVisibility,
    CONSTITUTION_VERSION, CanonicalBytes, CanonicalValue, CheckpointBody, Constitution,
    ConstitutionDefaults, ConstitutionInvariants, Effect, EvalContext, Event, EventAuthor,
    EventKind, ExecutionContext, GovernorEngine, GovernorError, GroupId, GroupKind, GroupNode,
    KeyId, LeafPolicy, OrgGraph, ParamFieldSpec, ParamType, PluginManifest, PluginSpec, Policy,
    PolicyOutcome, ProposalId, ProposalState, PublicKey, Signature, SignedCommand, State,
    SubPolicyId, TypedParams, TypedValue, VotingRulePlugin, Weight, ZERO_HASH, from_cbor,
    rank_sortition_candidates, to_canonical_cbor,
};

// ---------------------------------------------------------------------------
// Minimal pure-core plugins (keeps `swarm-governor-core` free of `swarm-governor-std`)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
struct BenchTally {
    eligible: u128,
    approve: u128,
    reject: u128,
}

struct BenchMajorityRule;

impl VotingRulePlugin for BenchMajorityRule {
    fn id(&self) -> &'static str {
        "bench.majority"
    }

    fn compile_config(&self, _raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        Ok(CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?))
    }

    fn validate_config(&self, _cfg: &CanonicalBytes) -> Result<(), GovernorError> {
        Ok(())
    }

    fn ballot_schema(&self, _cfg: &CanonicalBytes) -> Result<BallotSchema, GovernorError> {
        Ok(BallotSchema::discrete(vec![
            BallotChoiceSpec::simple("approve"),
            BallotChoiceSpec::simple("reject"),
        ]))
    }

    fn init_tally(
        &self,
        _cfg: &CanonicalBytes,
        weights: &BTreeMap<AgentId, Weight>,
    ) -> Result<CanonicalBytes, GovernorError> {
        let eligible: u128 = weights.values().map(|w| u128::from(w.raw())).sum();
        Ok(CanonicalBytes(to_canonical_cbor(&BenchTally {
            eligible,
            approve: 0,
            reject: 0,
        })?))
    }

    fn record_ballot(
        &self,
        _cfg: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
        ballot: &BallotInput<'_>,
    ) -> Result<CanonicalBytes, GovernorError> {
        let mut tally: BenchTally = from_cbor(tally_bytes.as_slice())?;
        let w = u128::from(ballot.weight.raw());
        match ballot.value.as_choice() {
            Some("approve") => tally.approve += w,
            Some("reject") => tally.reject += w,
            _ => return Err(GovernorError::InvalidBallot("unknown choice".into())),
        }
        Ok(CanonicalBytes(to_canonical_cbor(&tally)?))
    }

    fn evaluate(
        &self,
        _cfg: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
        ctx: &EvalContext,
    ) -> Result<PolicyOutcome, GovernorError> {
        let tally: BenchTally = from_cbor(tally_bytes.as_slice())?;
        if ctx.early_finalize && tally.approve * 2 > tally.eligible {
            return Ok(PolicyOutcome::Passed);
        }
        if ctx.is_expired || tally.approve + tally.reject >= tally.eligible {
            if tally.approve * 2 > tally.eligible {
                Ok(PolicyOutcome::Passed)
            } else {
                Ok(PolicyOutcome::Failed(
                    swarm_governor_core::FailureOutcome::non_blocking("not_met"),
                ))
            }
        } else {
            Ok(PolicyOutcome::Pending)
        }
    }

    fn can_still_pass(
        &self,
        _cfg: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
        remaining_active_weight: u128,
        _ctx: &EvalContext,
    ) -> Result<bool, GovernorError> {
        let tally: BenchTally = from_cbor(tally_bytes.as_slice())?;
        Ok((tally.approve + remaining_active_weight) * 2 > tally.eligible)
    }

    fn summarize_tally(
        &self,
        _cfg: &CanonicalBytes,
        tally_bytes: &CanonicalBytes,
    ) -> Result<CanonicalValue, GovernorError> {
        let tally: BenchTally = from_cbor(tally_bytes.as_slice())?;
        CanonicalValue::from_serialize(&tally)
    }
}

struct BenchNoopAction;

impl ActionModule for BenchNoopAction {
    fn id(&self) -> &'static str {
        "bench.noop"
    }

    fn compile_action_config(
        &self,
        _raw: &CanonicalValue,
    ) -> Result<CanonicalBytes, GovernorError> {
        Ok(CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?))
    }

    fn validate_action_spec(
        &self,
        _constitution: &Constitution,
        _action_type: &ActionType,
        _spec: &ActionSpec,
    ) -> Result<(), GovernorError> {
        Ok(())
    }

    fn validate_proposal(
        &self,
        _state: &State,
        _spec: &ActionSpec,
        _proposer: &AgentId,
        _params: &TypedParams,
    ) -> Result<(), GovernorError> {
        Ok(())
    }

    fn execute(
        &self,
        state: &mut State,
        ctx: &ExecutionContext<'_>,
        _spec: &ActionSpec,
        proposal: &ProposalState,
        effects: &mut Vec<Effect>,
    ) -> Result<(), GovernorError> {
        ctx.emit_proposal_action(state, proposal, "bench.handler", 0, effects)
    }
}

fn bench_engine() -> GovernorEngine {
    MockSignatureScheme::register_all(GovernorEngine::builder())
        .with_voting_rule(Arc::new(BenchMajorityRule))
        .with_action_module(Arc::new(BenchNoopAction))
        .build()
}

// ---------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------

struct KernelFixture {
    engine: GovernorEngine,
    state: State,
    events: Vec<Event>,
    root_pk: PublicKey,
    server_cp_pk: PublicKey,
    agent_pks: Vec<(AgentId, PublicKey)>,
    next_ts: i64,
}

fn build_layered_org_graph(agent_count: usize, dag_depth: usize) -> OrgGraph {
    let mut graph = OrgGraph::new();
    // Create two isolated chains of length `dag_depth` + a jury pool.
    for chain in ["alpha", "beta"] {
        for d in 0..dag_depth {
            let gid = GroupId::new(format!("{chain}_l{d}"));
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
                let child = GroupId::new(format!("{chain}_l{}", d - 1));
                graph.sub_group_of.entry(child).or_default().insert(gid);
            }
        }
    }
    graph.groups.insert(
        GroupId::new("jury_pool"),
        GroupNode {
            kind: GroupKind::JuryPool,
            metadata: BTreeMap::new(),
        },
    );
    graph.isolated_from.insert(
        OrgGraph::canonical_pair(GroupId::new("alpha_l0"), GroupId::new("beta_l0")).unwrap(),
    );
    graph.isolated_from.insert(
        OrgGraph::canonical_pair(
            GroupId::new(format!("alpha_l{}", dag_depth - 1)),
            GroupId::new(format!("beta_l{}", dag_depth - 1)),
        )
        .unwrap(),
    );

    for i in 0..agent_count {
        let aid = AgentId::new(format!("agent_{i:04}"));
        let pk = MockSignatureScheme::ml_dsa_pubkey(&format!("agent_{i:04}"));
        graph.agents.insert(
            aid.clone(),
            AgentNode {
                pubkey: pk,
                status: AgentStatus::Active,
                strikes: 0,
                metadata: BTreeMap::new(),
            },
        );
        let group = if i % 3 == 0 {
            GroupId::new("jury_pool")
        } else if i % 2 == 0 {
            GroupId::new("alpha_l0")
        } else {
            GroupId::new("beta_l0")
        };
        graph.member_of.entry(aid).or_default().insert(group);
    }

    graph
}

fn build_fixture(
    agent_count: usize,
    proposal_count: usize,
    checkpoint_every: usize,
) -> KernelFixture {
    let engine = bench_engine();
    let root_pk = MockSignatureScheme::slh_dsa_pubkey("root");
    let server_op_pk = MockSignatureScheme::ml_dsa_pubkey("server_op");
    let server_cp_pk = MockSignatureScheme::slh_dsa_pubkey("server_cp");

    let mut graph = OrgGraph::new();
    graph.groups.insert(
        GroupId::new("pod"),
        GroupNode {
            kind: GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );
    let mut agent_pks = Vec::with_capacity(agent_count);
    for i in 0..agent_count {
        let aid = AgentId::new(format!("a{i:04}"));
        let pk = MockSignatureScheme::ml_dsa_pubkey(&format!("a{i:04}"));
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
            .insert(aid.clone(), [GroupId::new("pod")].into_iter().collect());
        agent_pks.push((aid, pk));
    }

    let schema = BTreeMap::from([(
        "doc".into(),
        ParamFieldSpec {
            ty: ParamType::String {
                max_bytes: Some(256),
            },
            required: true,
        },
    )]);
    let actions = BTreeMap::from([(
        ActionType::new("approve_doc"),
        ActionSpec {
            module: PluginSpec::empty("bench.noop"),
            scope: None,
            proposers: GroupId::new("pod"),
            policy: Policy::Leaf(LeafPolicy::group(
                "pod",
                PluginSpec::empty("bench.majority"),
            )),
            exclude_voters: vec![],
            guards: vec![],
            params_schema: schema,
            overrides: ActionOverrides {
                ttl: Some(3_600),
                ballot_visibility_after_close: Some(BallotVisibility::Public),
                early_finalize: Some(true),
                ..Default::default()
            },
        },
    )]);

    let mut constitution = Constitution {
        constitution_version: CONSTITUTION_VERSION,
        plugin_manifest: PluginManifest::new(),
        human_root_pubkeys: BTreeMap::from([(KeyId::new("root"), root_pk.clone())]),
        server_pubkey: server_op_pk,
        server_checkpoint_pubkey: server_cp_pk.clone(),
        swarm_graph_genesis: graph,
        defaults: ConstitutionDefaults::default(),
        invariants: ConstitutionInvariants {
            mutable_constitution: false,
            always_allow_human_escalation: true,
            protected_rules: vec![],
        },
        module_genesis: BTreeMap::new(),
        default_guards: vec![],
        actions,
    };
    engine.populate_manifest(&mut constitution).unwrap();

    let mut state = State::uninitialized();
    let mut events = Vec::new();
    let mut ts = 1_000i64;

    // Genesis #0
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
    events.push(ev0);
    ts += 1;

    // Majority needed for early_finalize with uniform weights.
    let votes_to_pass = (agent_count / 2) + 1;

    for p in 0..proposal_count {
        let (proposer_id, proposer_pk) = &agent_pks[p % agent_count];
        let mut params = TypedParams::new();
        params.insert("doc".into(), TypedValue::String(format!("rfc-{p:05}")));
        let mut prop_cmd = SignedCommand {
            author: EventAuthor::Agent(proposer_id.clone()),
            author_nonce: state.expected_next_nonce(&EventAuthor::Agent(proposer_id.clone())),
            recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
            kind: EventKind::Proposal,
            payload: CanonicalBytes(
                to_canonical_cbor(&ProposalPayload {
                    action_type: ActionType::new("approve_doc"),
                    params,
                    supersedes: None,
                })
                .unwrap(),
            ),
            author_sig: Signature::empty("ml-dsa-65"),
        };
        MockSignatureScheme::sign_command(&mut prop_cmd, proposer_pk).unwrap();
        let ev = engine.ingest(&state, prop_cmd, ts, [0u8; 32]).unwrap();
        let pid = ProposalId::from_seq(ev.seq);
        let (next, _) = engine.apply_event(&state, &ev).unwrap();
        state = next;
        events.push(ev);
        ts += 1;

        // Resolve most proposals; leave the last one pending with 1 uncast majority vote so
        // vote benchmarks can target it cleanly.
        let target_votes = if p + 1 == proposal_count {
            votes_to_pass.saturating_sub(1)
        } else {
            votes_to_pass
        };
        for (voter_id, voter_pk) in agent_pks.iter().take(target_votes) {
            let mut vote_cmd = SignedCommand {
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
                author_sig: Signature::empty("ml-dsa-65"),
            };
            MockSignatureScheme::sign_command(&mut vote_cmd, voter_pk).unwrap();
            let ev = engine.ingest(&state, vote_cmd, ts, [0u8; 32]).unwrap();
            let (next, _) = engine.apply_event(&state, &ev).unwrap();
            state = next;
            events.push(ev);
            ts += 1;
        }

        if checkpoint_every > 0 && events.len() % checkpoint_every < (votes_to_pass + 2) {
            let body = CheckpointBody {
                checkpoint_id: state.last_checkpoint_id + 1,
                covers_seq: state.last_seq,
                covers_head_hash: state.head_hash.0,
                state_root_hash: state.state_root_hash().unwrap(),
            };
            let mut cp_cmd = SignedCommand {
                author: EventAuthor::Server,
                author_nonce: state.expected_next_nonce(&EventAuthor::Server),
                recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
                kind: EventKind::Checkpoint,
                payload: CanonicalBytes(to_canonical_cbor(&body).unwrap()),
                author_sig: Signature::empty("slh-dsa-sha2-128s"),
            };
            MockSignatureScheme::sign_command(&mut cp_cmd, &server_cp_pk).unwrap();
            let ev = engine.ingest(&state, cp_cmd, ts, [0u8; 32]).unwrap();
            let (next, _) = engine.apply_event(&state, &ev).unwrap();
            state = next;
            events.push(ev);
            ts += 1;
        }
    }

    KernelFixture {
        engine,
        state,
        events,
        root_pk,
        server_cp_pk,
        agent_pks,
        next_ts: ts,
    }
}

// ---------------------------------------------------------------------------
// Benchmarks
// ---------------------------------------------------------------------------

fn bench_canonical_and_state_root(c: &mut Criterion) {
    let mut group = c.benchmark_group("core/state_root_and_cbor");
    group.sample_size(20);

    for proposal_count in [10usize, 100, 500] {
        let fx = build_fixture(5, proposal_count, 0);
        let state_bytes = to_canonical_cbor(&fx.state).unwrap().len() as u64;

        group.throughput(Throughput::Bytes(state_bytes));
        group.bench_with_input(
            BenchmarkId::new("state_root_hash", format!("{proposal_count}_proposals")),
            &fx.state,
            |b, state| {
                b.iter(|| black_box(state.state_root_hash().unwrap()));
            },
        );
    }

    let fx_small = build_fixture(5, 5, 0);
    let sample_event = fx_small.events.last().unwrap().clone();
    let sample_event_cbor = to_canonical_cbor(&sample_event).unwrap();
    group.throughput(Throughput::Bytes(sample_event_cbor.len() as u64));
    group.bench_function("event_to_canonical_cbor", |b| {
        b.iter(|| black_box(to_canonical_cbor(black_box(&sample_event)).unwrap()));
    });
    group.bench_function("event_from_cbor", |b| {
        b.iter(|| black_box(from_cbor::<Event>(black_box(&sample_event_cbor)).unwrap()));
    });

    group.finish();
}

fn bench_engine_transitions(c: &mut Criterion) {
    let mut group = c.benchmark_group("core/engine_transition");
    group.sample_size(30);

    for proposal_count in [10usize, 100, 500] {
        let fx = build_fixture(5, proposal_count, 0);
        let (proposer_id, proposer_pk) = &fx.agent_pks[0];

        // 1. Proposal ingest + apply
        let mut params = TypedParams::new();
        params.insert("doc".into(), TypedValue::String("bench-new-doc".into()));
        let mut prop_cmd = SignedCommand {
            author: EventAuthor::Agent(proposer_id.clone()),
            author_nonce: fx
                .state
                .expected_next_nonce(&EventAuthor::Agent(proposer_id.clone())),
            recent_checkpoint: fx.state.latest_checkpoint_hash().unwrap(),
            kind: EventKind::Proposal,
            payload: CanonicalBytes(
                to_canonical_cbor(&ProposalPayload {
                    action_type: ActionType::new("approve_doc"),
                    params,
                    supersedes: None,
                })
                .unwrap(),
            ),
            author_sig: Signature::empty("ml-dsa-65"),
        };
        MockSignatureScheme::sign_command(&mut prop_cmd, proposer_pk).unwrap();

        group.bench_with_input(
            BenchmarkId::new("proposal", format!("{proposal_count}_proposals")),
            &prop_cmd,
            |b, cmd| {
                b.iter_batched(
                    || cmd.clone(),
                    |c| {
                        let ev = fx
                            .engine
                            .ingest(&fx.state, c, fx.next_ts, [7u8; 32])
                            .unwrap();
                        black_box(fx.engine.apply_event(&fx.state, &ev).unwrap())
                    },
                    BatchSize::SmallInput,
                );
            },
        );

        // 2. Resolving Vote ingest + apply (targets the last pending proposal)
        let vote_cmd = resolving_vote(&fx);
        group.bench_with_input(
            BenchmarkId::new("vote_resolve", format!("{proposal_count}_proposals")),
            &vote_cmd,
            |b, cmd| {
                b.iter_batched(
                    || cmd.clone(),
                    |c| {
                        let ev = fx
                            .engine
                            .ingest(&fx.state, c, fx.next_ts, [0u8; 32])
                            .unwrap();
                        black_box(fx.engine.apply_event(&fx.state, &ev).unwrap())
                    },
                    BatchSize::SmallInput,
                );
            },
        );

        // 3. Checkpoint ingest + apply (note: verifies state_root_hash internally)
        let cp_body = CheckpointBody {
            checkpoint_id: fx.state.last_checkpoint_id + 1,
            covers_seq: fx.state.last_seq,
            covers_head_hash: fx.state.head_hash.0,
            state_root_hash: fx.state.state_root_hash().unwrap(),
        };
        let mut cp_cmd = SignedCommand {
            author: EventAuthor::Server,
            author_nonce: fx.state.expected_next_nonce(&EventAuthor::Server),
            recent_checkpoint: fx.state.latest_checkpoint_hash().unwrap(),
            kind: EventKind::Checkpoint,
            payload: CanonicalBytes(to_canonical_cbor(&cp_body).unwrap()),
            author_sig: Signature::empty("slh-dsa-sha2-128s"),
        };
        MockSignatureScheme::sign_command(&mut cp_cmd, &fx.server_cp_pk).unwrap();

        group.bench_with_input(
            BenchmarkId::new("checkpoint", format!("{proposal_count}_proposals")),
            &cp_cmd,
            |b, cmd| {
                b.iter_batched(
                    || cmd.clone(),
                    |c| {
                        let ev = fx
                            .engine
                            .ingest(&fx.state, c, fx.next_ts, [0u8; 32])
                            .unwrap();
                        black_box(fx.engine.apply_event(&fx.state, &ev).unwrap())
                    },
                    BatchSize::SmallInput,
                );
            },
        );
    }

    // 4. RegisterAgent across swarm sizes
    for agent_count in [10usize, 100, 300] {
        let fx = build_fixture(agent_count, 1, 0);
        let new_pk = MockSignatureScheme::ml_dsa_pubkey("brand_new_agent");
        let mut reg_cmd = SignedCommand {
            author: EventAuthor::HumanRoot(KeyId::new("root")),
            author_nonce: fx
                .state
                .expected_next_nonce(&EventAuthor::HumanRoot(KeyId::new("root"))),
            recent_checkpoint: fx.state.latest_checkpoint_hash().unwrap(),
            kind: EventKind::RegisterAgent,
            payload: CanonicalBytes(
                to_canonical_cbor(&RegisterAgentPayload {
                    agent_id: AgentId::new("brand_new_agent"),
                    pubkey: new_pk,
                    groups: [GroupId::new("pod")].into_iter().collect(),
                    metadata: BTreeMap::new(),
                })
                .unwrap(),
            ),
            author_sig: Signature::empty("slh-dsa-sha2-128s"),
        };
        MockSignatureScheme::sign_command(&mut reg_cmd, &fx.root_pk).unwrap();

        group.bench_with_input(
            BenchmarkId::new("register_agent", format!("{agent_count}_agents")),
            &reg_cmd,
            |b, cmd| {
                b.iter_batched(
                    || cmd.clone(),
                    |c| {
                        let ev = fx
                            .engine
                            .ingest(&fx.state, c, fx.next_ts, [0u8; 32])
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

fn bench_verify_event_chain(c: &mut Criterion) {
    let mut group = c.benchmark_group("core/verify_event_chain");
    group.sample_size(15);
    group.measurement_time(Duration::from_secs(6));

    // Each proposal generates 1 Proposal + 3 Votes = 4 events (with 5 agents, majority = 3).
    for proposal_count in [25usize, 125] {
        let fx = build_fixture(5, proposal_count, 50);
        let ev_count = fx.events.len() as u64;
        group.throughput(Throughput::Elements(ev_count));
        group.bench_with_input(
            BenchmarkId::new("replay_mock_sigs", format!("{ev_count}_events")),
            &fx.events,
            |b, events| {
                b.iter(|| black_box(fx.engine.verify_event_chain(events).unwrap()));
            },
        );
    }

    group.finish();
}

fn bench_org_graph(c: &mut Criterion) {
    let mut group = c.benchmark_group("core/org_graph");

    for agent_count in [10usize, 100, 500] {
        let graph = build_layered_org_graph(agent_count, 4);
        let top_alpha = GroupId::new("alpha_l3");
        let jury_pool = GroupId::new("jury_pool");
        let candidates: BTreeSet<AgentId> = graph.active_members_of_group(&jury_pool);
        let seed = [0x42u8; 32];
        let pid = ProposalId::from_seq(42);
        let sub_id = SubPolicyId::new("leaf_0");

        group.bench_with_input(
            BenchmarkId::new("validate_dag4", agent_count),
            &graph,
            |b, g| {
                b.iter(|| g.validate(Weight::from_int(10).unwrap()).unwrap());
            },
        );

        group.bench_with_input(
            BenchmarkId::new("active_members_transitive", agent_count),
            &graph,
            |b, g| {
                b.iter(|| black_box(g.active_members_of_group(&top_alpha)));
            },
        );

        group.bench_with_input(
            BenchmarkId::new("rank_sortition_candidates", candidates.len()),
            &candidates,
            |b, cands| {
                b.iter(|| black_box(rank_sortition_candidates(&seed, &pid, &sub_id, cands)));
            },
        );
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_canonical_and_state_root,
    bench_engine_transitions,
    bench_verify_event_chain,
    bench_org_graph
);
fn resolving_vote(fx: &KernelFixture) -> SignedCommand {
    let pending_pid = fx
        .state
        .pending_proposals
        .values()
        .next_back()
        .unwrap()
        .id
        .clone();
    let (voter_id, voter_pk) = fx.agent_pks.last().unwrap();
    let mut vote_cmd = SignedCommand {
        author: EventAuthor::Agent(voter_id.clone()),
        author_nonce: fx
            .state
            .expected_next_nonce(&EventAuthor::Agent(voter_id.clone())),
        recent_checkpoint: fx.state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: pending_pid,
                sub_policy_id: None,
                value: BallotValue::Choice("approve".into()),
                reason: None,
                params_hash: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut vote_cmd, voter_pk).unwrap();

    vote_cmd
}

#[cfg(feature = "allocation-stats")]
#[global_allocator]
static ALLOC: &stats_alloc::StatsAlloc<std::alloc::System> = &stats_alloc::INSTRUMENTED_SYSTEM;

fn main() {
    let Ok(size) = std::env::var("ARCHIVE_SIZE") else {
        benches();
        return Criterion::default().configure_from_args().final_summary();
    };
    let count: usize = size.parse().unwrap();
    let mut fx = build_fixture(5, 2, 0);
    fx.state.seed_archive(count);
    let ev = fx
        .engine
        .ingest(&fx.state, resolving_vote(&fx), fx.next_ts, [0; 32])
        .unwrap();
    for _ in 0..7 {
        #[cfg(feature = "allocation-stats")]
        let region = stats_alloc::Region::new(ALLOC);
        let start = std::time::Instant::now();
        let (next, effects) = fx.engine.apply_event(&fx.state, &ev).unwrap();
        let elapsed = start.elapsed();
        #[cfg(feature = "allocation-stats")]
        print!("bytes={} ", region.change().bytes_allocated);
        assert_eq!(next.resolved_proposals_len(), count + 1);
        assert_eq!(fx.state.resolved_proposals_len(), count);
        println!("archive={count} ns={}", elapsed.as_nanos());
        black_box(effects);
    }
}
