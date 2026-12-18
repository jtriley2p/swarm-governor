//! Criterion benchmarks comparing PQ (`ML-DSA-65`, `SLH-DSA-SHA2-128s`) vs. `ECDSA P-384`
//! keygen, signing (seed vs. cached key), verification, and 6-event governance build/replay.
//!
//! Run with: `cargo bench -p swarm-governor-mcp --bench signatures`

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use ml_dsa::Signer as _;
use p384::ecdsa::Signature as P384Signature;
use swarm_governor_core::payloads::{GenesisPayload, ProposalPayload, VotePayload};
use swarm_governor_core::{
    ActionOverrides, ActionSpec, ActionType, AgentId, AgentNode, AgentStatus, BallotValue,
    BallotVisibility, CONSTITUTION_VERSION, CanonicalBytes, CheckpointBody, Constitution,
    ConstitutionDefaults, ConstitutionInvariants, Event, EventAuthor, EventKind, GroupId,
    GroupKind, GroupNode, KeyId, LeafPolicy, OrgGraph, ParamFieldSpec, ParamType, PluginManifest,
    Policy, ProposalId, Ratio, Signature, SignatureScheme, SignedCommand, State, TypedParams,
    TypedValue, ZERO_HASH, command_signing_bytes, to_canonical_cbor,
};
use swarm_governor_mcp::{
    ALG_ECDSA_P384, ALG_ML_DSA_65, ALG_SLH_DSA, AgentCheckpointHeader, EcdsaP384Seed, MlDsa65Seed,
    SigningKeySeed, SlhDsaSeed,
};
use swarm_governor_std::{
    EcdsaP384Scheme, ExternalHandlerConfig, MlDsa65Scheme, RelativeMajorityConfig, SlhDsaScheme,
    standard_engine,
};

fn sample_vote_command() -> SignedCommand {
    SignedCommand {
        author: EventAuthor::Agent(AgentId::new("worker_1")),
        author_nonce: 42,
        recent_checkpoint: [0xAB; 32],
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: ProposalId::from_seq(7),
                sub_policy_id: None,
                value: BallotValue::Choice("approve".into()),
                reason: Some("looks good".into()),
                params_hash: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty(ALG_ECDSA_P384),
    }
}

fn build_e2e_ledger(
    root_seed: &SigningKeySeed,
    srv_op_seed: &SigningKeySeed,
    srv_cp_seed: &SigningKeySeed,
    agent_seeds: &[SigningKeySeed],
) -> Vec<Event> {
    let engine = standard_engine();

    let mut graph = OrgGraph::new();
    graph.groups.insert(
        GroupId::new("pod"),
        GroupNode {
            kind: GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );
    for (i, seed) in agent_seeds.iter().enumerate() {
        let aid = AgentId::new(format!("a{}", i + 1));
        graph.agents.insert(
            aid.clone(),
            AgentNode {
                pubkey: seed.public_key(),
                status: AgentStatus::Active,
                strikes: 0,
                metadata: BTreeMap::new(),
            },
        );
        graph
            .member_of
            .insert(aid, [GroupId::new("pod")].into_iter().collect());
    }

    let schema = BTreeMap::from([(
        "doc".into(),
        ParamFieldSpec {
            ty: ParamType::String {
                max_bytes: Some(128),
            },
            required: true,
        },
    )]);
    let actions = BTreeMap::from([(
        ActionType::new("approve_doc"),
        ActionSpec {
            module: ExternalHandlerConfig::spec("docs.approve").unwrap(),
            scope: None,
            proposers: GroupId::new("pod"),
            policy: Policy::Leaf(LeafPolicy::group(
                "pod",
                RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
            )),
            exclude_voters: vec![],
            guards: vec![],
            params_schema: schema,
            overrides: ActionOverrides {
                ttl: Some(300),
                ballot_visibility_after_close: Some(BallotVisibility::Public),
                early_finalize: Some(false),
                ..Default::default()
            },
        },
    )]);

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
            protected_rules: vec![],
        },
        module_genesis: BTreeMap::new(),
        default_guards: vec![],
        actions,
    };
    engine.populate_manifest(&mut constitution).unwrap();

    let mut log = Vec::with_capacity(6);
    let state = State::uninitialized();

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
    let ev0 = engine.ingest(&state, gen_cmd, 1_000, [0u8; 32]).unwrap();
    let (mut state, _) = engine.apply_event(&state, &ev0).unwrap();
    log.push(ev0);

    // 1 Proposal by a1
    let mut params = TypedParams::new();
    params.insert("doc".into(), TypedValue::String("rfc-42".into()));
    let mut prop_cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 1,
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
        author_sig: agent_seeds[0].empty_signature(),
    };
    agent_seeds[0].sign_command(&mut prop_cmd).unwrap();
    let ev1 = engine.ingest(&state, prop_cmd, 1_001, [0u8; 32]).unwrap();
    let (next, _) = engine.apply_event(&state, &ev1).unwrap();
    state = next;
    log.push(ev1);

    // 3 Votes by a1, a2, a3
    let pid = ProposalId::from_seq(1);
    for (idx, seed) in agent_seeds.iter().enumerate() {
        let mut vote = SignedCommand {
            author: EventAuthor::Agent(AgentId::new(format!("a{}", idx + 1))),
            author_nonce: if idx == 0 { 2 } else { 1 },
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
            author_sig: seed.empty_signature(),
        };
        seed.sign_command(&mut vote).unwrap();
        let ev = engine
            .ingest(&state, vote, 1_002 + idx as i64, [0u8; 32])
            .unwrap();
        let (next, _) = engine.apply_event(&state, &ev).unwrap();
        state = next;
        log.push(ev);
    }

    // 1 Checkpoint by server_cp
    let cp_body = CheckpointBody {
        checkpoint_id: 1,
        covers_seq: state.last_seq,
        covers_head_hash: state.head_hash.0,
        state_root_hash: state.state_root_hash().unwrap(),
    };
    let mut cp_cmd = SignedCommand {
        author: EventAuthor::Server,
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Checkpoint,
        payload: CanonicalBytes(to_canonical_cbor(&cp_body).unwrap()),
        author_sig: srv_cp_seed.empty_signature(),
    };
    srv_cp_seed.sign_command(&mut cp_cmd).unwrap();
    let ev_cp = engine.ingest(&state, cp_cmd, 1_010, [0u8; 32]).unwrap();
    let (_state, _) = engine.apply_event(&state, &ev_cp).unwrap();
    log.push(ev_cp);

    log
}

fn bench_fast_primitives(c: &mut Criterion) {
    let sample_cmd = sample_vote_command();
    let preimage = command_signing_bytes(&sample_cmd).unwrap();

    let ml_seed = MlDsa65Seed::generate().unwrap();
    let ml_sk = ml_seed.signing_key();
    let ml_pk = ml_seed.public_key();
    let ml_sig = Signature::new(ALG_ML_DSA_65, ml_seed.sign_raw(&preimage));

    let p384_seed = EcdsaP384Seed::generate().unwrap();
    let p384_sk = p384_seed.signing_key();
    let p384_pk = p384_seed.public_key();
    let p384_sig = Signature::new(ALG_ECDSA_P384, p384_seed.sign_raw(&preimage));

    let slh_seed = SlhDsaSeed::generate().unwrap();
    let slh_pk = slh_seed.public_key();
    let slh_sig = Signature::new(ALG_SLH_DSA, slh_seed.sign_raw(&preimage));

    // Print wire-size summary once for reference alongside Criterion's timing output.
    let mut vote_ml = sample_cmd.clone();
    ml_seed.sign_command(&mut vote_ml).unwrap();
    let mut vote_slh = sample_cmd.clone();
    slh_seed.sign_command(&mut vote_slh).unwrap();
    let mut vote_p384 = sample_cmd;
    p384_seed.sign_command(&mut vote_p384).unwrap();
    let ml_hdr = AgentCheckpointHeader::sign(1, [0x11; 32], 1_700_000_000, &ml_seed.clone().into())
        .unwrap()
        .encode_header_value()
        .unwrap()
        .len();
    let p384_hdr =
        AgentCheckpointHeader::sign(1, [0x11; 32], 1_700_000_000, &p384_seed.clone().into())
            .unwrap()
            .encode_header_value()
            .unwrap()
            .len();
    eprintln!(
        "\n[wire sizes] preimage={}B | ML-DSA-65 pk={}B sig={}B vote={}B cp_hdr={}B | SLH-DSA pk={}B sig={}B vote={}B | P-384 pk={}B sig={}B vote={}B cp_hdr={}B\n",
        preimage.len(),
        ml_pk.as_bytes().len(),
        ml_sig.as_bytes().len(),
        to_canonical_cbor(&vote_ml).unwrap().len(),
        ml_hdr,
        slh_pk.as_bytes().len(),
        slh_sig.as_bytes().len(),
        to_canonical_cbor(&vote_slh).unwrap().len(),
        p384_pk.as_bytes().len(),
        p384_sig.as_bytes().len(),
        to_canonical_cbor(&vote_p384).unwrap().len(),
        p384_hdr,
    );

    // Keygen + PK
    {
        let mut group = c.benchmark_group("signatures/keygen");
        group.bench_function("ml_dsa_65", |b| {
            b.iter(|| {
                let s = MlDsa65Seed::generate().unwrap();
                black_box(s.public_key())
            });
        });
        group.bench_function("ecdsa_p384", |b| {
            b.iter(|| {
                let s = EcdsaP384Seed::generate().unwrap();
                black_box(s.public_key())
            });
        });
        group.finish();
    }

    // Sign (seed expansion path vs. cached signing key)
    {
        let mut group = c.benchmark_group("signatures/sign");
        group.bench_function("ml_dsa_65/seed", |b| {
            b.iter(|| black_box(ml_seed.sign_raw(black_box(&preimage))));
        });
        group.bench_function("ml_dsa_65/cached_sk", |b| {
            b.iter(|| black_box(ml_sk.sign(black_box(&preimage)).encode()));
        });
        group.bench_function("ecdsa_p384/seed", |b| {
            b.iter(|| black_box(p384_seed.sign_raw(black_box(&preimage))));
        });
        group.bench_function("ecdsa_p384/cached_sk", |b| {
            b.iter(|| {
                let sig: P384Signature = p384_sk.sign(black_box(&preimage));
                black_box(sig.normalize_s().to_bytes())
            });
        });
        group.finish();
    }

    // Verify (all three schemes — SLH-DSA verify is fast!)
    {
        let mut group = c.benchmark_group("signatures/verify");
        group.bench_function("ml_dsa_65", |b| {
            b.iter(|| {
                MlDsa65Scheme
                    .verify(
                        black_box(ml_pk.as_bytes()),
                        black_box(&preimage),
                        black_box(ml_sig.as_bytes()),
                    )
                    .unwrap();
            });
        });
        group.bench_function("slh_dsa_sha2_128s", |b| {
            b.iter(|| {
                SlhDsaScheme
                    .verify(
                        black_box(slh_pk.as_bytes()),
                        black_box(&preimage),
                        black_box(slh_sig.as_bytes()),
                    )
                    .unwrap();
            });
        });
        group.bench_function("ecdsa_p384", |b| {
            b.iter(|| {
                EcdsaP384Scheme
                    .verify(
                        black_box(p384_pk.as_bytes()),
                        black_box(&preimage),
                        black_box(p384_sig.as_bytes()),
                    )
                    .unwrap();
            });
        });
        group.finish();
    }
}

fn bench_slh_dsa_slow_ops(c: &mut Criterion) {
    let sample_cmd = sample_vote_command();
    let preimage = command_signing_bytes(&sample_cmd).unwrap();
    let slh_seed = SlhDsaSeed::generate().unwrap();
    let slh_sk = slh_seed.signing_key();

    // SLH-DSA-SHA2-128s keygen & signing take tens to hundreds of ms, so keep sample size minimal.
    let mut group = c.benchmark_group("signatures/slh_dsa_slow");
    group.sample_size(10);
    group.warm_up_time(Duration::from_millis(500));
    group.measurement_time(Duration::from_secs(5));

    group.bench_function("keygen", |b| {
        b.iter(|| {
            let s = SlhDsaSeed::generate().unwrap();
            black_box(s.public_key())
        });
    });
    group.bench_function("sign_seed", |b| {
        b.iter(|| black_box(slh_seed.sign_raw(black_box(&preimage))));
    });
    group.bench_function("sign_cached_sk", |b| {
        b.iter(|| black_box(slh_sk.sign(black_box(&preimage))));
    });

    group.finish();
}

fn bench_e2e_6_event_cycle(c: &mut Criterion) {
    let engine = standard_engine();

    let pqc_agents: Vec<SigningKeySeed> = (0..3)
        .map(|_| MlDsa65Seed::generate().unwrap().into())
        .collect();
    let pqc_root: SigningKeySeed = SlhDsaSeed::generate().unwrap().into();
    let pqc_op: SigningKeySeed = MlDsa65Seed::generate().unwrap().into();
    let pqc_cp: SigningKeySeed = SlhDsaSeed::generate().unwrap().into();

    let p384_agents: Vec<SigningKeySeed> = (0..3)
        .map(|_| EcdsaP384Seed::generate().unwrap().into())
        .collect();
    let p384_root: SigningKeySeed = EcdsaP384Seed::generate().unwrap().into();
    let p384_op: SigningKeySeed = EcdsaP384Seed::generate().unwrap().into();
    let p384_cp: SigningKeySeed = EcdsaP384Seed::generate().unwrap().into();

    let pqc_log = build_e2e_ledger(&pqc_root, &pqc_op, &pqc_cp, &pqc_agents);
    let hybrid_log = build_e2e_ledger(&pqc_root, &p384_op, &p384_cp, &p384_agents);
    let p384_log = build_e2e_ledger(&p384_root, &p384_op, &p384_cp, &p384_agents);

    {
        let mut group = c.benchmark_group("signatures/e2e_6_event_build");
        group.sample_size(10);
        group.warm_up_time(Duration::from_millis(500));
        group.measurement_time(Duration::from_secs(5));
        group.throughput(Throughput::Elements(6));

        group.bench_function("pqc_ml_dsa_and_slh_dsa", |b| {
            b.iter(|| black_box(build_e2e_ledger(&pqc_root, &pqc_op, &pqc_cp, &pqc_agents)));
        });
        group.bench_function("hybrid_slh_root_and_p384", |b| {
            b.iter(|| {
                black_box(build_e2e_ledger(
                    &pqc_root,
                    &p384_op,
                    &p384_cp,
                    &p384_agents,
                ))
            });
        });
        group.bench_function("ecdsa_p384_all_roles", |b| {
            b.iter(|| {
                black_box(build_e2e_ledger(
                    &p384_root,
                    &p384_op,
                    &p384_cp,
                    &p384_agents,
                ))
            });
        });
        group.finish();
    }

    {
        let mut group = c.benchmark_group("signatures/e2e_6_event_replay");
        group.throughput(Throughput::Elements(6));

        group.bench_function("pqc_ml_dsa_and_slh_dsa", |b| {
            b.iter(|| black_box(engine.verify_event_chain(black_box(&pqc_log)).unwrap()));
        });
        group.bench_function("hybrid_slh_root_and_p384", |b| {
            b.iter(|| black_box(engine.verify_event_chain(black_box(&hybrid_log)).unwrap()));
        });
        group.bench_function("ecdsa_p384_all_roles", |b| {
            b.iter(|| black_box(engine.verify_event_chain(black_box(&p384_log)).unwrap()));
        });
        group.finish();
    }
}

criterion_group!(
    benches,
    bench_fast_primitives,
    bench_slh_dsa_slow_ops,
    bench_e2e_6_event_cycle
);
criterion_main!(benches);
