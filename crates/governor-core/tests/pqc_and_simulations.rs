//! Real NIST PQC (`ML-DSA-65` + `SLH-DSA-SHA2-128s`) end-to-end verification tests
//! and in-memory paper scenario simulations (Phase 1 Milestone #6).

use std::collections::{BTreeMap, BTreeSet};

use governor_core::crypto::MockPqcVerifier;
use governor_core::payloads::*;
use governor_core::*;
use ml_dsa::{KeyExport, Keypair, MlDsa65, Seed, Signer as MlSigner, SigningKey as MlSigningKey};
use slh_dsa::{Sha2_128s, SigningKey as SlhSigningKey};

fn sign_ml_dsa(cmd: &mut SignedCommand, sk: &MlSigningKey<MlDsa65>) {
    let msg = command_signing_bytes(cmd).unwrap();
    let sig = sk.sign(&msg);
    cmd.author_sig = PqcSignature::MlDsa65(sig.encode().to_vec());
}

fn sign_slh_dsa(cmd: &mut SignedCommand, sk: &SlhSigningKey<Sha2_128s>) {
    let msg = command_signing_bytes(cmd).unwrap();
    let sig = sk.sign(&msg);
    cmd.author_sig = PqcSignature::SlhDsa(sig.to_vec());
}

#[test]
fn real_nist_pqc_ml_dsa_65_and_slh_dsa_end_to_end() {
    // Deterministically generate real FIPS-205 SLH-DSA-SHA2-128s keys (HumanRoot & Server Checkpoint)
    // and real FIPS-204 ML-DSA-65 keys (Server Operational & 3 Agents).
    let root_sk =
        SlhSigningKey::<Sha2_128s>::slh_keygen_internal(&[1u8; 16], &[2u8; 16], &[3u8; 16]);
    let root_pk = PqcPublicKey::SlhDsa(root_sk.verifying_key().to_vec());

    let srv_cp_sk =
        SlhSigningKey::<Sha2_128s>::slh_keygen_internal(&[4u8; 16], &[5u8; 16], &[6u8; 16]);
    let srv_cp_pk = PqcPublicKey::SlhDsa(srv_cp_sk.verifying_key().to_vec());

    let srv_sk = MlSigningKey::<MlDsa65>::from_seed(&Seed::from([10u8; 32]));
    let srv_pk = PqcPublicKey::MlDsa65(srv_sk.verifying_key().to_bytes().to_vec());

    let a1_sk = MlSigningKey::<MlDsa65>::from_seed(&Seed::from([11u8; 32]));
    let a1_pk = PqcPublicKey::MlDsa65(a1_sk.verifying_key().to_bytes().to_vec());
    let a2_sk = MlSigningKey::<MlDsa65>::from_seed(&Seed::from([12u8; 32]));
    let a2_pk = PqcPublicKey::MlDsa65(a2_sk.verifying_key().to_bytes().to_vec());

    let mut graph = OrgGraph::new();
    graph.groups.insert(
        GroupId::new("pod"),
        GroupNode {
            id: GroupId::new("pod"),
            kind: GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );
    for (id, pk) in [("a1", a1_pk.clone()), ("a2", a2_pk.clone())] {
        let aid = AgentId::new(id);
        graph.agents.insert(
            aid.clone(),
            AgentNode {
                id: aid.clone(),
                pubkey: pk,
                status: AgentStatus::Active,
                strikes: 0,
                metadata: BTreeMap::new(),
            },
        );
        graph
            .member_of
            .insert(aid, BTreeSet::from([GroupId::new("pod")]));
    }

    let mut schema = ParamsSchema::new();
    schema.insert(
        "doc".into(),
        ParamFieldSpec {
            ty: ParamType::String {
                max_bytes: Some(128),
            },
            required: true,
        },
    );
    let mut actions = BTreeMap::new();
    actions.insert(
        ActionType::new("approve_doc"),
        ActionSpec {
            kind: ActionKind::ExternalHandler {
                handler_id: "docs.approve".into(),
            },
            scope: None,
            proposers: ProposerPolicy::Group(GroupId::new("pod")),
            policy: Policy::Leaf(LeafPolicy::RelativeMajority {
                group: GroupId::new("pod"),
                threshold: Ratio::HALF,
                quorum: Some(Ratio::HALF),
            }),
            exclude_voters: vec![],
            dedup_fields: vec![],
            params_schema: schema,
            ttl: Some(300),
            ballot_visibility_after_close: Some(BallotVisibility::Public),
            early_finalize: Some(true),
            cooldown: None,
            max_revisions: None,
            revision_window: None,
            t_replace: None,
            max_active_proposals_per_agent: None,
        },
    );

    let constitution = Constitution {
        constitution_version: 1,
        human_root_pubkeys: BTreeMap::from([(KeyId::new("root"), root_pk)]),
        server_pubkey: srv_pk,
        server_checkpoint_pubkey: srv_cp_pk,
        swarm_graph_genesis: graph,
        defaults: ConstitutionDefaults::default(),
        invariants: ConstitutionInvariants {
            mutable_constitution: false,
            always_allow_human_escalation: true,
            protected_rules: vec![],
        },
        operational_params_genesis: OperationalParams::default(),
        actions,
    };

    let verifier = RealPqcVerifier;
    let mut log = Vec::new();
    let state = State::uninitialized();

    // 1. Genesis #0 signed with real SLH-DSA-SHA2-128s.
    let mut gen_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap()),
        author_sig: PqcSignature::SlhDsa(vec![]),
    };
    sign_slh_dsa(&mut gen_cmd, &root_sk);
    let ev0 = ingest(&state, gen_cmd, 1_000, [0u8; 32], &verifier).unwrap();
    let (state, _) = apply_event(&state, &ev0, &verifier).unwrap();
    log.push(ev0);

    // 2. Proposal signed with real ML-DSA-65 by a1.
    let mut prop_params = TypedParams::new();
    prop_params.insert("doc".into(), TypedValue::String("rfc-001".into()));
    let mut prop_cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(
            to_canonical_cbor(&ProposalPayload {
                action_type: ActionType::new("approve_doc"),
                params: prop_params,
                supersedes: None,
            })
            .unwrap(),
        ),
        author_sig: PqcSignature::MlDsa65(vec![]),
    };
    sign_ml_dsa(&mut prop_cmd, &a1_sk);

    // Verify tampered signature is rejected by RealPqcVerifier.
    let mut tampered = prop_cmd.clone();
    if let PqcSignature::MlDsa65(ref mut bytes) = tampered.author_sig {
        bytes[0] ^= 0xff;
    }
    assert!(matches!(
        ingest(&state, tampered, 1_001, [0u8; 32], &verifier),
        Err(GovernorError::InvalidSignature(_))
    ));

    // Verify algorithm confusion (SLH-DSA signature on Agent command) is rejected.
    let mut confused = prop_cmd.clone();
    sign_slh_dsa(&mut confused, &root_sk);
    assert!(matches!(
        ingest(&state, confused, 1_001, [0u8; 32], &verifier),
        Err(GovernorError::SignatureAlgorithmMismatch)
    ));

    let ev1 = ingest(&state, prop_cmd, 1_001, [0u8; 32], &verifier).unwrap();
    let (state, _) = apply_event(&state, &ev1, &verifier).unwrap();
    log.push(ev1);
    let prop_id = ProposalId::new("prop-1");

    // 3. Both a1 and a2 cast ML-DSA-65 Approve ballots -> passes & emits ActionCommand.
    let mut v1 = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 2,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: prop_id.clone(),
                sub_policy_id: None,
                choice: BallotChoice::Approve,
                reason: None,
            })
            .unwrap(),
        ),
        author_sig: PqcSignature::MlDsa65(vec![]),
    };
    sign_ml_dsa(&mut v1, &a1_sk);
    let ev2 = ingest(&state, v1, 1_002, [0u8; 32], &verifier).unwrap();
    let (state, _) = apply_event(&state, &ev2, &verifier).unwrap();
    log.push(ev2);

    let mut v2 = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a2")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: prop_id.clone(),
                sub_policy_id: None,
                choice: BallotChoice::Approve,
                reason: None,
            })
            .unwrap(),
        ),
        author_sig: PqcSignature::MlDsa65(vec![]),
    };
    sign_ml_dsa(&mut v2, &a2_sk);
    let ev3 = ingest(&state, v2, 1_003, [0u8; 32], &verifier).unwrap();
    let (state, effs) = apply_event(&state, &ev3, &verifier).unwrap();
    log.push(ev3);
    let cmd_id = match &effs[0] {
        Effect::DispatchAction(c) => c.command_id,
        other => panic!("expected DispatchAction, got {other:?}"),
    };

    // 4. Server ActionOutcome signed with ML-DSA-65.
    let mut out_cmd = SignedCommand {
        author: EventAuthor::Server,
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::ActionOutcome,
        payload: CanonicalBytes(
            to_canonical_cbor(&ActionOutcomePayload {
                command_id: cmd_id,
                status: ActionOutcomeStatus::Succeeded,
                detail: Some("dispatched".into()),
            })
            .unwrap(),
        ),
        author_sig: PqcSignature::MlDsa65(vec![]),
    };
    sign_ml_dsa(&mut out_cmd, &srv_sk);
    let ev4 = ingest(&state, out_cmd, 1_004, [0u8; 32], &verifier).unwrap();
    let (state, _) = apply_event(&state, &ev4, &verifier).unwrap();
    log.push(ev4);

    // 5. Server Checkpoint signed with SLH-DSA-SHA2-128s.
    let cp_body = CheckpointBody {
        checkpoint_id: 1,
        covers_seq: state.last_seq,
        covers_head_hash: state.head_hash.0,
        state_root_hash: state.state_root_hash().unwrap(),
    };
    let mut cp_cmd = SignedCommand {
        author: EventAuthor::Server,
        author_nonce: 2,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Checkpoint,
        payload: CanonicalBytes(to_canonical_cbor(&cp_body).unwrap()),
        author_sig: PqcSignature::SlhDsa(vec![]),
    };
    sign_slh_dsa(&mut cp_cmd, &srv_cp_sk);
    let ev5 = ingest(&state, cp_cmd, 1_005, [0u8; 32], &verifier).unwrap();
    let (state, _) = apply_event(&state, &ev5, &verifier).unwrap();
    log.push(ev5);

    // Full chain replay under RealPqcVerifier must match state_root_hash identically!
    let replayed = verify_event_chain(&log, &verifier).unwrap();
    assert_eq!(
        replayed.state_root_hash().unwrap(),
        state.state_root_hash().unwrap()
    );
}

/// Paper Scenario A (Sec. 5.1–5.3):
/// Compare a flat peer jury vs. an `IsolatedFrom` sequestered `JuryPool` under a 50% coordinated
/// malicious worker coalition attempting to protect an exploiter from expulsion.
#[test]
fn paper_scenario_coalition_capture_vs_independent_sequestered_jury() {
    let root_id = KeyId::new("root");
    let root_pk = MockPqcVerifier::slh_dsa_pubkey("root");
    let srv_pk = MockPqcVerifier::ml_dsa_pubkey("srv");
    let srv_cp_pk = MockPqcVerifier::slh_dsa_pubkey("srv-cp");

    let mut graph = OrgGraph::new();
    for (gid, kind) in [
        ("workers", GroupKind::Pod),
        ("independent_jury", GroupKind::JuryPool),
    ] {
        graph.groups.insert(
            GroupId::new(gid),
            GroupNode {
                id: GroupId::new(gid),
                kind,
                metadata: BTreeMap::new(),
            },
        );
    }
    graph.isolated_from.insert(
        OrgGraph::canonical_pair(GroupId::new("workers"), GroupId::new("independent_jury"))
            .unwrap(),
    );

    // 10 workers: 5 honest (h0..h4) + 5 coordinated coalition exploiters (m0..m4) = 50% coalition.
    // 7 independent sequestered jurors (j0..j6) isolated from workers.
    let mut pks = BTreeMap::new();
    for i in 0..5 {
        for prefix in ["h", "m"] {
            let id = AgentId::new(format!("{prefix}{i}"));
            let pk = MockPqcVerifier::ml_dsa_pubkey(id.as_str());
            pks.insert(id.clone(), pk.clone());
            graph.agents.insert(
                id.clone(),
                AgentNode {
                    id: id.clone(),
                    pubkey: pk,
                    status: AgentStatus::Active,
                    strikes: 0,
                    metadata: BTreeMap::new(),
                },
            );
            graph
                .member_of
                .insert(id, BTreeSet::from([GroupId::new("workers")]));
        }
    }
    for i in 0..7 {
        let id = AgentId::new(format!("j{i}"));
        let pk = MockPqcVerifier::ml_dsa_pubkey(id.as_str());
        pks.insert(id.clone(), pk.clone());
        graph.agents.insert(
            id.clone(),
            AgentNode {
                id: id.clone(),
                pubkey: pk,
                status: AgentStatus::Active,
                strikes: 0,
                metadata: BTreeMap::new(),
            },
        );
        graph
            .member_of
            .insert(id, BTreeSet::from([GroupId::new("independent_jury")]));
    }

    let mut sanction_schema = ParamsSchema::new();
    sanction_schema.insert(
        "target_agent".into(),
        ParamFieldSpec {
            ty: ParamType::AgentId,
            required: true,
        },
    );
    sanction_schema.insert(
        "mode".into(),
        ParamFieldSpec {
            ty: ParamType::Enum {
                variants: vec!["admonish".into(), "suspend".into(), "expel".into()],
            },
            required: true,
        },
    );

    let mut actions = BTreeMap::new();
    // Flat peer jury over `workers` (3/5 supermajority).
    actions.insert(
        ActionType::new("peer_sanction"),
        ActionSpec {
            kind: ActionKind::BuiltinSanction,
            scope: None,
            proposers: ProposerPolicy::Group(GroupId::new("workers")),
            policy: Policy::Leaf(LeafPolicy::RelativeMajority {
                group: GroupId::new("workers"),
                threshold: Ratio::new(3, 5).unwrap(),
                quorum: Some(Ratio::HALF),
            }),
            exclude_voters: vec![VoterExclusion::Proposer],
            dedup_fields: vec!["target_agent".into()],
            params_schema: sanction_schema.clone(),
            ttl: Some(300),
            ballot_visibility_after_close: Some(BallotVisibility::TallyOnly),
            early_finalize: Some(true),
            cooldown: Some(0),
            max_revisions: None,
            revision_window: None,
            t_replace: None,
            max_active_proposals_per_agent: None,
        },
    );
    // Independent sequestered sortition jury (k=5, 3/5).
    actions.insert(
        ActionType::new("independent_sanction"),
        ActionSpec {
            kind: ActionKind::BuiltinSanction,
            scope: None,
            proposers: ProposerPolicy::Group(GroupId::new("workers")),
            policy: Policy::Leaf(LeafPolicy::Sortition {
                pool: GroupId::new("independent_jury"),
                k: 5,
                rule: SortitionRule::RelativeMajority {
                    threshold: Ratio::new(3, 5).unwrap(),
                    quorum: Some(Ratio::new(3, 5).unwrap()),
                },
            }),
            exclude_voters: vec![VoterExclusion::Proposer],
            dedup_fields: vec!["target_agent".into()],
            params_schema: sanction_schema,
            ttl: Some(300),
            ballot_visibility_after_close: Some(BallotVisibility::TallyOnly),
            early_finalize: Some(true),
            cooldown: Some(0),
            max_revisions: None,
            revision_window: None,
            t_replace: None,
            max_active_proposals_per_agent: None,
        },
    );

    let constitution = Constitution {
        constitution_version: 1,
        human_root_pubkeys: BTreeMap::from([(root_id.clone(), root_pk.clone())]),
        server_pubkey: srv_pk,
        server_checkpoint_pubkey: srv_cp_pk,
        swarm_graph_genesis: graph,
        defaults: ConstitutionDefaults::default(),
        invariants: ConstitutionInvariants {
            mutable_constitution: false,
            always_allow_human_escalation: true,
            protected_rules: vec![],
        },
        operational_params_genesis: OperationalParams::default(),
        actions,
    };

    let verifier = MockPqcVerifier;
    let mut genesis_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(root_id),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap()),
        author_sig: PqcSignature::SlhDsa(vec![]),
    };
    MockPqcVerifier::sign_command(&mut genesis_cmd, &root_pk).unwrap();
    let ev0 = ingest(
        &State::uninitialized(),
        genesis_cmd,
        100,
        [0u8; 32],
        &verifier,
    )
    .unwrap();
    let (mut state, _) = apply_event(&State::uninitialized(), &ev0, &verifier).unwrap();
    let mut log = vec![ev0];
    let mut now = 100i64;

    let submit_agent = |st: &mut State,
                        log: &mut Vec<Event>,
                        t: &mut i64,
                        aid: &str,
                        kind: EventKind,
                        payload: Vec<u8>,
                        entropy: [u8; 32]| {
        *t += 1;
        let author = EventAuthor::Agent(AgentId::new(aid));
        let mut cmd = SignedCommand {
            author: author.clone(),
            author_nonce: st.expected_next_nonce(&author),
            recent_checkpoint: st.latest_checkpoint_hash().unwrap(),
            kind,
            payload: CanonicalBytes(payload),
            author_sig: PqcSignature::MlDsa65(vec![]),
        };
        MockPqcVerifier::sign_command(&mut cmd, &pks[&AgentId::new(aid)]).unwrap();
        let ev = ingest(st, cmd, *t, entropy, &verifier).unwrap();
        let (next, effs) = apply_event(st, &ev, &verifier).unwrap();
        *st = next;
        log.push(ev.clone());
        (ev, effs)
    };

    // 1. Flat peer jury: h0 proposes expelling m0. Remaining eligible workers = 4 honest (h1..h4) + 4 coalition (m1..m4).
    //    Coordinated coalition votes Reject (4/8 = 50%), blocking the 3/5 (60%) sanction!
    let mut expel_m0 = TypedParams::new();
    expel_m0.insert(
        "target_agent".into(),
        TypedValue::AgentId(AgentId::new("m0")),
    );
    expel_m0.insert("mode".into(), TypedValue::Enum("expel".into()));
    let (peer_ev, _) = submit_agent(
        &mut state,
        &mut log,
        &mut now,
        "h0",
        EventKind::Proposal,
        to_canonical_cbor(&ProposalPayload {
            action_type: ActionType::new("peer_sanction"),
            params: expel_m0.clone(),
            supersedes: None,
        })
        .unwrap(),
        [0u8; 32],
    );
    let peer_pid = ProposalId::new(format!("prop-{}", peer_ev.seq));
    for m in ["m1", "m2", "m3", "m4"] {
        submit_agent(
            &mut state,
            &mut log,
            &mut now,
            m,
            EventKind::Vote,
            to_canonical_cbor(&VotePayload {
                proposal_id: peer_pid.clone(),
                sub_policy_id: None,
                choice: BallotChoice::Reject,
                reason: None,
            })
            .unwrap(),
            [0u8; 32],
        );
    }
    // Coalition successfully blocked peer sanction (best possible honest approve is 4/8 < 3/5 -> early-failed!).
    assert!(matches!(
        state.proposals[&peer_pid].status,
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Failed {
                reason: FailureReason::ThresholdNotMet,
                ..
            },
            ..
        }
    ));
    assert_eq!(
        state.org_graph.agents[&AgentId::new("m0")].status,
        AgentStatus::Active
    );

    // 2. Adjudication Separation: h0 proposes expelling m0 via sequestered `independent_jury` (sortition k=5, 3/5).
    let (ind_ev, _) = submit_agent(
        &mut state,
        &mut log,
        &mut now,
        "h0",
        EventKind::Proposal,
        to_canonical_cbor(&ProposalPayload {
            action_type: ActionType::new("independent_sanction"),
            params: expel_m0,
            supersedes: None,
        })
        .unwrap(),
        [42u8; 32],
    );
    let ind_pid = ProposalId::new(format!("prop-{}", ind_ev.seq));
    let seated: Vec<AgentId> = state.proposals[&ind_pid].leaves[&SubPolicyId::new("leaf")]
        .weights
        .keys()
        .cloned()
        .collect();
    assert_eq!(seated.len(), 5);
    assert!(seated.iter().all(|j| j.as_str().starts_with('j')));

    // 3 independent jurors audit evidence and vote Approve -> m0 is reliably Expelled!
    let mut revoked = false;
    for juror in seated.iter().take(3) {
        let (_, effs) = submit_agent(
            &mut state,
            &mut log,
            &mut now,
            juror.as_str(),
            EventKind::Vote,
            to_canonical_cbor(&VotePayload {
                proposal_id: ind_pid.clone(),
                sub_policy_id: None,
                choice: BallotChoice::Approve,
                reason: None,
            })
            .unwrap(),
            [0u8; 32],
        );
        if effs.iter().any(|e| matches!(e, Effect::RevokeAgent { agent_id, .. } if agent_id == &AgentId::new("m0"))) {
            revoked = true;
        }
    }
    assert!(revoked);
    assert_eq!(
        state.org_graph.agents[&AgentId::new("m0")].status,
        AgentStatus::Expelled
    );

    // Full linear ledger replays identically.
    let replayed = verify_event_chain(&log, &verifier).unwrap();
    assert_eq!(replayed, state);
}

/// Paper Scenario B:
/// Federated sociocratic pods (`WeightedCombine` of 3 pods + lazy-consensus zero-ballot TTL passage
/// + single-pod objection clamped so it cannot veto the federation).
#[test]
fn paper_scenario_sociocratic_pod_federation_and_lazy_consent() {
    let root_id = KeyId::new("root");
    let root_pk = MockPqcVerifier::slh_dsa_pubkey("root");
    let srv_pk = MockPqcVerifier::ml_dsa_pubkey("srv");
    let srv_cp_pk = MockPqcVerifier::slh_dsa_pubkey("srv-cp");

    let mut graph = OrgGraph::new();
    let mut pks = BTreeMap::new();
    for pod in ["pod1", "pod2", "pod3"] {
        graph.groups.insert(
            GroupId::new(pod),
            GroupNode {
                id: GroupId::new(pod),
                kind: GroupKind::Pod,
                metadata: BTreeMap::new(),
            },
        );
        for m in 0..2 {
            let id = AgentId::new(format!("{pod}_a{m}"));
            let pk = MockPqcVerifier::ml_dsa_pubkey(id.as_str());
            pks.insert(id.clone(), pk.clone());
            graph.agents.insert(
                id.clone(),
                AgentNode {
                    id: id.clone(),
                    pubkey: pk,
                    status: AgentStatus::Active,
                    strikes: 0,
                    metadata: BTreeMap::new(),
                },
            );
            graph
                .member_of
                .insert(id, BTreeSet::from([GroupId::new(pod)]));
        }
    }

    let mut schema = ParamsSchema::new();
    schema.insert(
        "policy_doc".into(),
        ParamFieldSpec {
            ty: ParamType::String {
                max_bytes: Some(256),
            },
            required: true,
        },
    );

    let mut actions = BTreeMap::new();
    actions.insert(
        ActionType::new("federated_consent"),
        ActionSpec {
            kind: ActionKind::ExternalHandler {
                handler_id: "federation.adopt".into(),
            },
            scope: None,
            proposers: ProposerPolicy::Group(GroupId::new(ALL_ACTIVE_GROUP)),
            policy: Policy::WeightedCombine(vec![
                (
                    Policy::Leaf(LeafPolicy::Sociocracy {
                        group: GroupId::new("pod1"),
                        quorum: None, // lazy consensus 0/1
                    }),
                    Weight::ONE,
                ),
                (
                    Policy::Leaf(LeafPolicy::Sociocracy {
                        group: GroupId::new("pod2"),
                        quorum: None,
                    }),
                    Weight::ONE,
                ),
                (
                    Policy::Leaf(LeafPolicy::Sociocracy {
                        group: GroupId::new("pod3"),
                        quorum: None,
                    }),
                    Weight::ONE,
                ),
            ]),
            exclude_voters: vec![],
            dedup_fields: vec![],
            params_schema: schema,
            ttl: Some(300),
            ballot_visibility_after_close: Some(BallotVisibility::Public),
            early_finalize: Some(true),
            cooldown: None,
            max_revisions: None,
            revision_window: None,
            t_replace: None,
            max_active_proposals_per_agent: None,
        },
    );

    let constitution = Constitution {
        constitution_version: 1,
        human_root_pubkeys: BTreeMap::from([(root_id.clone(), root_pk.clone())]),
        server_pubkey: srv_pk.clone(),
        server_checkpoint_pubkey: srv_cp_pk,
        swarm_graph_genesis: graph,
        defaults: ConstitutionDefaults::default(),
        invariants: ConstitutionInvariants {
            mutable_constitution: false,
            always_allow_human_escalation: true,
            protected_rules: vec![],
        },
        operational_params_genesis: OperationalParams::default(),
        actions,
    };

    let verifier = MockPqcVerifier;
    let mut genesis_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(root_id),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap()),
        author_sig: PqcSignature::SlhDsa(vec![]),
    };
    MockPqcVerifier::sign_command(&mut genesis_cmd, &root_pk).unwrap();
    let ev0 = ingest(
        &State::uninitialized(),
        genesis_cmd,
        1_000,
        [0u8; 32],
        &verifier,
    )
    .unwrap();
    let (mut state, _) = apply_event(&State::uninitialized(), &ev0, &verifier).unwrap();
    let mut log = vec![ev0];

    // Propose federated_consent.
    let mut params = TypedParams::new();
    params.insert("policy_doc".into(), TypedValue::String("rfc-fed-1".into()));
    let mut prop = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("pod1_a0")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(
            to_canonical_cbor(&ProposalPayload {
                action_type: ActionType::new("federated_consent"),
                params,
                supersedes: None,
            })
            .unwrap(),
        ),
        author_sig: PqcSignature::MlDsa65(vec![]),
    };
    MockPqcVerifier::sign_command(&mut prop, &pks[&AgentId::new("pod1_a0")]).unwrap();
    let ev1 = ingest(&state, prop, 1_000, [0u8; 32], &verifier).unwrap();
    let (next, _) = apply_event(&state, &ev1, &verifier).unwrap();
    state = next;
    log.push(ev1);
    let pid = ProposalId::new("prop-1");

    // pod3_a0 files a ParamountObjection (failing wc.2), while pod1 and pod2 stay silent (lazy consent!).
    let mut obj = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("pod3_a0")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: pid.clone(),
                sub_policy_id: None,
                choice: BallotChoice::ParamountObjection,
                reason: Some("Pod 3 prefers different cadence".into()),
            })
            .unwrap(),
        ),
        author_sig: PqcSignature::MlDsa65(vec![]),
    };
    MockPqcVerifier::sign_command(&mut obj, &pks[&AgentId::new("pod3_a0")]).unwrap();
    let ev2 = ingest(&state, obj, 1_010, [0u8; 32], &verifier).unwrap();
    let (next, _) = apply_event(&state, &ev2, &verifier).unwrap();
    state = next;
    log.push(ev2);

    // Proposal stays PENDING because pod1 + pod2 (weight 2/3) have not expired yet!
    assert!(state.proposals[&pid].status.is_pending());

    // At TTL expiry (t=1300), pod1 & pod2 pass via lazy consensus (0 ballots cast, 0 objections),
    // giving pass_weight = 2/3 > 1/2 -> federation ADOPTS proposal despite single-pod objection!
    let mut exp = SignedCommand {
        author: EventAuthor::Server,
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::ProposalExpired,
        payload: CanonicalBytes(
            to_canonical_cbor(&ProposalExpiredPayload {
                proposal_id: pid.clone(),
            })
            .unwrap(),
        ),
        author_sig: PqcSignature::MlDsa65(vec![]),
    };
    MockPqcVerifier::sign_command(&mut exp, &srv_pk).unwrap();
    let ev3 = ingest(&state, exp, 1_300, [0u8; 32], &verifier).unwrap();
    let (next, effs) = apply_event(&state, &ev3, &verifier).unwrap();
    state = next;
    log.push(ev3);

    assert!(matches!(
        state.proposals[&pid].status,
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Passed,
            ..
        }
    ));
    assert_eq!(effs.len(), 1);
    assert_eq!(verify_event_chain(&log, &verifier).unwrap(), state);
}
