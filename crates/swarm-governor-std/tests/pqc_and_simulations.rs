//! Real NIST PQC (`ML-DSA-65` + `SLH-DSA-SHA2-128s`) end-to-end verification tests
//! and in-memory paper scenario simulations running through `swarm_governor_std::standard_engine`.

mod common;

use std::collections::BTreeMap;

use common::{TestHarness, add_agent, add_group, sanction_schema};
use ml_dsa::{KeyExport, Keypair, MlDsa65, Seed, Signer as MlSigner, SigningKey as MlSigningKey};
use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
use slh_dsa::{Sha2_128s, SigningKey as SlhSigningKey};
use swarm_governor_core::crypto::MockSignatureScheme;
use swarm_governor_core::payloads::*;
use swarm_governor_core::*;
use swarm_governor_std::*;

fn sign_ml_dsa(cmd: &mut SignedCommand, sk: &MlSigningKey<MlDsa65>) {
    let msg = command_signing_bytes(cmd).unwrap();
    let sig = sk.sign(&msg);
    cmd.author_sig = Signature::new(ALG_ML_DSA_65, sig.encode().to_vec());
}

fn sign_slh_dsa(cmd: &mut SignedCommand, sk: &SlhSigningKey<Sha2_128s>) {
    let msg = command_signing_bytes(cmd).unwrap();
    let sig = sk.sign(&msg);
    cmd.author_sig = Signature::new(ALG_SLH_DSA, sig.to_vec());
}

fn sign_ecdsa_p384(cmd: &mut SignedCommand, sk: &P384SigningKey) {
    let msg = command_signing_bytes(cmd).unwrap();
    let sig: P384Signature = sk.sign(&msg);
    cmd.author_sig = Signature::new(ALG_ECDSA_P384, sig.normalize_s().to_bytes().to_vec());
}

fn p384_pubkey(sk: &P384SigningKey) -> PublicKey {
    PublicKey::new(
        ALG_ECDSA_P384,
        sk.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
    )
}

#[test]
fn real_ecdsa_p384_scheme_canonical_pubkey_low_s_and_alg_binding() {
    use p384::elliptic_curve::ops::Neg;

    let sk = P384SigningKey::from_slice(&[7u8; 48]).unwrap();
    let vk = sk.verifying_key();
    let compressed_pk = vk.to_sec1_point(true).as_bytes().to_vec();
    let uncompressed_pk = vk.to_sec1_point(false).as_bytes().to_vec();
    assert_eq!(compressed_pk.len(), ECDSA_P384_COMPRESSED_PUBKEY_LEN);
    assert_eq!(uncompressed_pk.len(), 97);

    let msg = b"governor.ecdsa.p384.test";
    let raw_sig: P384Signature = sk.sign(msg);
    let low_s_sig = raw_sig.normalize_s();
    let sig_bytes = low_s_sig.to_bytes().to_vec();
    assert_eq!(sig_bytes.len(), ECDSA_P384_SIGNATURE_LEN);

    let scheme = EcdsaP384Scheme;
    scheme.validate_pubkey(&compressed_pk).unwrap();
    scheme.verify(&compressed_pk, msg, &sig_bytes).unwrap();

    // Uncompressed 97-byte SEC1 pubkey is rejected to guarantee a single canonical key encoding.
    assert!(matches!(
        scheme.validate_pubkey(&uncompressed_pk),
        Err(GovernorError::InvalidSignature(_))
    ));
    assert!(matches!(
        scheme.verify(&uncompressed_pk, msg, &sig_bytes),
        Err(GovernorError::InvalidSignature(_))
    ));

    // Tampered message fails.
    assert!(matches!(
        scheme.verify(&compressed_pk, b"tampered", &sig_bytes),
        Err(GovernorError::InvalidSignature(_))
    ));

    // High-S malleable twin `(r, -s mod n)` is strictly rejected.
    let (r, s) = low_s_sig.split_scalars();
    let high_s = s.neg();
    let high_s_sig = P384Signature::from_scalars(*r, *high_s).unwrap();
    assert_ne!(high_s_sig.normalize_s(), high_s_sig);
    assert!(matches!(
        scheme.verify(&compressed_pk, msg, &high_s_sig.to_bytes()),
        Err(GovernorError::InvalidSignature(_))
    ));
}

#[test]
fn real_nist_pqc_ml_dsa_65_and_slh_dsa_end_to_end() {
    let root_sk =
        SlhSigningKey::<Sha2_128s>::slh_keygen_internal(&[1u8; 16], &[2u8; 16], &[3u8; 16]);
    let root_pk = PublicKey::new(ALG_SLH_DSA, root_sk.verifying_key().to_vec());

    let srv_cp_sk =
        SlhSigningKey::<Sha2_128s>::slh_keygen_internal(&[4u8; 16], &[5u8; 16], &[6u8; 16]);
    let srv_cp_pk = PublicKey::new(ALG_SLH_DSA, srv_cp_sk.verifying_key().to_vec());

    let srv_sk = MlSigningKey::<MlDsa65>::from_seed(&Seed::from([10u8; 32]));
    let srv_pk = PublicKey::new(ALG_ML_DSA_65, srv_sk.verifying_key().to_bytes().to_vec());

    let a1_sk = MlSigningKey::<MlDsa65>::from_seed(&Seed::from([11u8; 32]));
    let a1_pk = PublicKey::new(ALG_ML_DSA_65, a1_sk.verifying_key().to_bytes().to_vec());
    let a2_sk = MlSigningKey::<MlDsa65>::from_seed(&Seed::from([12u8; 32]));
    let a2_pk = PublicKey::new(ALG_ML_DSA_65, a2_sk.verifying_key().to_bytes().to_vec());

    let mut graph = OrgGraph::new();
    add_group(&mut graph, "pod", GroupKind::Pod);
    add_agent(&mut graph, "a1", a1_pk, &["pod"]);
    add_agent(&mut graph, "a2", a2_pk, &["pod"]);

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
                early_finalize: Some(true),
                ..Default::default()
            },
        },
    )]);

    let engine = standard_engine();
    let mut constitution = Constitution {
        constitution_version: CONSTITUTION_VERSION,
        plugin_manifest: PluginManifest::new(),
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
        module_genesis: BTreeMap::new(),
        default_guards: vec![],
        actions,
    };
    engine.populate_manifest(&mut constitution).unwrap();

    let mut log = Vec::new();
    let state = State::uninitialized();

    // 1. Genesis #0 signed with real SLH-DSA-SHA2-128s.
    let mut gen_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap()),
        author_sig: Signature::empty(ALG_SLH_DSA),
    };
    sign_slh_dsa(&mut gen_cmd, &root_sk);
    let ev0 = engine.ingest(&state, gen_cmd, 1_000, [0u8; 32]).unwrap();
    let (state, _) = engine.apply_event(&state, &ev0).unwrap();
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
        author_sig: Signature::empty(ALG_ML_DSA_65),
    };
    sign_ml_dsa(&mut prop_cmd, &a1_sk);

    // Verify tampered signature is rejected by MlDsa65Scheme.
    let mut tampered = prop_cmd.clone();
    tampered.author_sig.bytes[0] ^= 0xff;
    assert!(matches!(
        engine.ingest(&state, tampered, 1_001, [0u8; 32]),
        Err(GovernorError::InvalidSignature(_))
    ));

    // Verify algorithm confusion (SLH-DSA signature on Agent command) is rejected.
    let mut confused = prop_cmd.clone();
    sign_slh_dsa(&mut confused, &root_sk);
    assert!(matches!(
        engine.ingest(&state, confused, 1_001, [0u8; 32]),
        Err(GovernorError::SignatureAlgorithmMismatch)
    ));

    let ev1 = engine.ingest(&state, prop_cmd, 1_001, [0u8; 32]).unwrap();
    let (state, _) = engine.apply_event(&state, &ev1).unwrap();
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
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty(ALG_ML_DSA_65),
    };
    sign_ml_dsa(&mut v1, &a1_sk);
    let ev2 = engine.ingest(&state, v1, 1_002, [0u8; 32]).unwrap();
    let (state, _) = engine.apply_event(&state, &ev2).unwrap();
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
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty(ALG_ML_DSA_65),
    };
    sign_ml_dsa(&mut v2, &a2_sk);
    let ev3 = engine.ingest(&state, v2, 1_003, [0u8; 32]).unwrap();
    let (state, effs) = engine.apply_event(&state, &ev3).unwrap();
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
        author_sig: Signature::empty(ALG_ML_DSA_65),
    };
    sign_ml_dsa(&mut out_cmd, &srv_sk);
    let ev4 = engine.ingest(&state, out_cmd, 1_004, [0u8; 32]).unwrap();
    let (state, _) = engine.apply_event(&state, &ev4).unwrap();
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
        author_sig: Signature::empty(ALG_SLH_DSA),
    };
    sign_slh_dsa(&mut cp_cmd, &srv_cp_sk);
    let ev5 = engine.ingest(&state, cp_cmd, 1_005, [0u8; 32]).unwrap();
    let (state, _) = engine.apply_event(&state, &ev5).unwrap();
    log.push(ev5);

    // Full chain replay under RealSignatureVerifier must match state_root_hash identically!
    let replayed = engine.verify_event_chain(&log).unwrap();
    assert_eq!(
        replayed.state_root_hash().unwrap(),
        state.state_root_hash().unwrap()
    );
}

#[test]
fn real_ecdsa_p384_end_to_end_and_register_agent() {
    let root_sk = P384SigningKey::from_slice(&[1u8; 48]).unwrap();
    let srv_cp_sk = P384SigningKey::from_slice(&[2u8; 48]).unwrap();
    let srv_sk = P384SigningKey::from_slice(&[3u8; 48]).unwrap();
    let a1_sk = P384SigningKey::from_slice(&[4u8; 48]).unwrap();
    let a2_sk = P384SigningKey::from_slice(&[5u8; 48]).unwrap();
    let a3_sk = P384SigningKey::from_slice(&[6u8; 48]).unwrap();

    let mut graph = OrgGraph::new();
    add_group(&mut graph, "pod", GroupKind::Pod);
    add_agent(&mut graph, "a1", p384_pubkey(&a1_sk), &["pod"]);
    add_agent(&mut graph, "a2", p384_pubkey(&a2_sk), &["pod"]);

    let reg_schema = BTreeMap::from([
        (
            "agent_id".into(),
            ParamFieldSpec {
                ty: ParamType::AgentId,
                required: true,
            },
        ),
        (
            "pubkey".into(),
            ParamFieldSpec {
                ty: ParamType::Bytes {
                    max_bytes: Some(2048),
                },
                required: true,
            },
        ),
        (
            "pubkey_alg".into(),
            ParamFieldSpec {
                ty: ParamType::String {
                    max_bytes: Some(32),
                },
                required: false,
            },
        ),
        (
            "groups".into(),
            ParamFieldSpec {
                ty: ParamType::StringList {
                    max_items: Some(8),
                    max_item_bytes: Some(64),
                },
                required: false,
            },
        ),
    ]);
    let actions = BTreeMap::from([(
        ActionType::new("onboard_agent"),
        ActionSpec {
            module: RegisterAgentActionConfig::spec([GroupId::new("pod")].into()).unwrap(),
            scope: None,
            proposers: GroupId::new("pod"),
            policy: Policy::Leaf(LeafPolicy::group(
                "pod",
                RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
            )),
            exclude_voters: vec![],
            guards: vec![],
            params_schema: reg_schema,
            overrides: ActionOverrides {
                ttl: Some(300),
                ballot_visibility_after_close: Some(BallotVisibility::Public),
                early_finalize: Some(true),
                ..Default::default()
            },
        },
    )]);

    let engine = standard_engine();
    let mut constitution = Constitution {
        constitution_version: CONSTITUTION_VERSION,
        plugin_manifest: PluginManifest::new(),
        human_root_pubkeys: BTreeMap::from([(KeyId::new("root"), p384_pubkey(&root_sk))]),
        server_pubkey: p384_pubkey(&srv_sk),
        server_checkpoint_pubkey: p384_pubkey(&srv_cp_sk),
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

    let mut log = Vec::new();
    let state = State::uninitialized();

    // 1. Genesis #0 signed with ECDSA P-384.
    let mut gen_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap()),
        author_sig: Signature::empty(ALG_ECDSA_P384),
    };
    sign_ecdsa_p384(&mut gen_cmd, &root_sk);
    let ev0 = engine.ingest(&state, gen_cmd, 1_000, [0u8; 32]).unwrap();
    let (state, _) = engine.apply_event(&state, &ev0).unwrap();
    log.push(ev0);

    // 2. Agent-governed registration proposal for a3 with ECDSA P-384 key.
    let mut prop_params = TypedParams::new();
    prop_params.insert("agent_id".into(), TypedValue::AgentId(AgentId::new("a3")));
    prop_params.insert(
        "pubkey".into(),
        TypedValue::Bytes(p384_pubkey(&a3_sk).as_bytes().to_vec()),
    );
    prop_params.insert("pubkey_alg".into(), TypedValue::String("ecdsa-p384".into()));
    prop_params.insert("groups".into(), TypedValue::StringList(vec!["pod".into()]));

    let mut prop_cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(
            to_canonical_cbor(&ProposalPayload {
                action_type: ActionType::new("onboard_agent"),
                params: prop_params,
                supersedes: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty(ALG_ECDSA_P384),
    };
    sign_ecdsa_p384(&mut prop_cmd, &a1_sk);

    // Tampered P-384 signature must be rejected.
    let mut tampered = prop_cmd.clone();
    tampered.author_sig.bytes[0] ^= 0xff;
    assert!(matches!(
        engine.ingest(&state, tampered, 1_001, [0u8; 32]),
        Err(GovernorError::InvalidSignature(_))
    ));

    let ev1 = engine.ingest(&state, prop_cmd, 1_001, [0u8; 32]).unwrap();
    let (state, _) = engine.apply_event(&state, &ev1).unwrap();
    log.push(ev1);

    // 3. Both agents vote `approve` with ECDSA P-384 -> registers a3.
    let pid = ProposalId::from_seq(1);
    let mut v1 = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 2,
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
        author_sig: Signature::empty(ALG_ECDSA_P384),
    };
    sign_ecdsa_p384(&mut v1, &a1_sk);
    let ev2 = engine.ingest(&state, v1, 1_002, [0u8; 32]).unwrap();
    let (state, _) = engine.apply_event(&state, &ev2).unwrap();
    log.push(ev2);

    let mut v2 = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a2")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: pid,
                sub_policy_id: None,
                value: BallotValue::Choice("approve".into()),
                reason: None,
                params_hash: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty(ALG_ECDSA_P384),
    };
    sign_ecdsa_p384(&mut v2, &a2_sk);
    let ev3 = engine.ingest(&state, v2, 1_003, [0u8; 32]).unwrap();
    let (state, _) = engine.apply_event(&state, &ev3).unwrap();
    log.push(ev3);

    assert_eq!(
        state.org_graph.agents[&AgentId::new("a3")].pubkey,
        p384_pubkey(&a3_sk)
    );

    // 4. Newly registered a3 signs an Escalate event with its ECDSA P-384 key.
    let mut esc = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a3")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Escalate,
        payload: CanonicalBytes(
            to_canonical_cbor(&EscalatePayload {
                severity: "low".into(),
                summary: "hello from p384 agent".into(),
                evidence_refs: vec![],
            })
            .unwrap(),
        ),
        author_sig: Signature::empty(ALG_ECDSA_P384),
    };
    sign_ecdsa_p384(&mut esc, &a3_sk);
    let ev4 = engine.ingest(&state, esc, 1_004, [0u8; 32]).unwrap();
    let (state, _) = engine.apply_event(&state, &ev4).unwrap();
    log.push(ev4);

    // 5. Server Checkpoint signed with ECDSA P-384.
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
        author_sig: Signature::empty(ALG_ECDSA_P384),
    };
    sign_ecdsa_p384(&mut cp_cmd, &srv_cp_sk);
    let ev5 = engine.ingest(&state, cp_cmd, 1_005, [0u8; 32]).unwrap();
    let (state, _) = engine.apply_event(&state, &ev5).unwrap();
    log.push(ev5);

    let replayed = engine.verify_event_chain(&log).unwrap();
    assert_eq!(
        replayed.state_root_hash().unwrap(),
        state.state_root_hash().unwrap()
    );
}

/// Paper Scenario A:
/// Compare a flat peer jury vs. an `IsolatedFrom` sequestered `JuryPool` under a 50% coordinated
/// malicious worker coalition attempting to protect an exploiter from expulsion.
#[test]
fn paper_scenario_coalition_capture_vs_independent_sequestered_jury() {
    let mut graph = OrgGraph::new();
    add_group(&mut graph, "workers", GroupKind::Pod);
    add_group(&mut graph, "independent_jury", GroupKind::JuryPool);
    graph.isolated_from.insert(
        OrgGraph::canonical_pair(GroupId::new("workers"), GroupId::new("independent_jury"))
            .unwrap(),
    );

    for i in 0..5 {
        for prefix in ["h", "m"] {
            let id = format!("{prefix}{i}");
            add_agent(
                &mut graph,
                &id,
                MockSignatureScheme::ml_dsa_pubkey(&id),
                &["workers"],
            );
        }
    }
    for i in 0..7 {
        let id = format!("j{i}");
        add_agent(
            &mut graph,
            &id,
            MockSignatureScheme::ml_dsa_pubkey(&id),
            &["independent_jury"],
        );
    }

    let schema = sanction_schema();
    let overrides = ActionOverrides {
        ttl: Some(300),
        ballot_visibility_after_close: Some(BallotVisibility::TallyOnly),
        early_finalize: Some(true),
        ..Default::default()
    };
    let guards = vec![
        DedupKeyConfig::spec(vec!["target_agent".into()]).unwrap(),
        CooldownAndRevisionsConfig::spec(0, DEFAULT_MAX_REVISIONS, DEFAULT_REVISION_WINDOW_SECS)
            .unwrap(),
    ];
    let actions = BTreeMap::from([
        (
            ActionType::new("peer_sanction"),
            ActionSpec {
                module: SanctionActionModule::action_spec(),
                scope: None,
                proposers: GroupId::new("workers"),
                policy: Policy::Leaf(LeafPolicy::group(
                    "workers",
                    RelativeMajorityConfig::spec(Ratio::new(3, 5).unwrap(), Some(Ratio::HALF))
                        .unwrap(),
                )),
                exclude_voters: vec![VoterExclusion::Proposer],
                guards: guards.clone(),
                params_schema: schema.clone(),
                overrides: overrides.clone(),
            },
        ),
        (
            ActionType::new("independent_sanction"),
            ActionSpec {
                module: SanctionActionModule::action_spec(),
                scope: None,
                proposers: GroupId::new("workers"),
                policy: Policy::Leaf(LeafPolicy::sortition(
                    "independent_jury",
                    5,
                    RelativeMajorityConfig::spec(
                        Ratio::new(3, 5).unwrap(),
                        Some(Ratio::new(3, 5).unwrap()),
                    )
                    .unwrap(),
                )),
                exclude_voters: vec![VoterExclusion::Proposer],
                guards,
                params_schema: schema,
                overrides,
            },
        ),
    ]);

    let mut h = TestHarness::new_mock(graph, actions, ConstitutionDefaults::default(), 100);

    // 1. Flat peer jury: coalition blocks 3/5 sanction.
    let expel_m0 = TypedParams::from([
        (
            "target_agent".into(),
            TypedValue::AgentId(AgentId::new("m0")),
        ),
        ("mode".into(), TypedValue::Enum("expel".into())),
    ]);
    h.now += 1;
    let (peer_ev, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("h0")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("peer_sanction"),
                params: expel_m0.clone(),
                supersedes: None,
            },
        )
        .unwrap();
    let peer_pid = ProposalId::new(format!("prop-{}", peer_ev.seq));
    for m in ["m1", "m2", "m3", "m4"] {
        h.now += 1;
        h.submit(
            EventAuthor::Agent(AgentId::new(m)),
            EventKind::Vote,
            &VotePayload {
                proposal_id: peer_pid.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("reject"),
                reason: None,
                params_hash: None,
            },
        )
        .unwrap();
    }
    assert!(matches!(
        &h.state.proposal(&peer_pid).unwrap().status,
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Failed(FailureOutcome { code, .. }),
            ..
        } if code == FAILURE_THRESHOLD_NOT_MET
    ));
    assert_eq!(
        h.state.org_graph.agents[&AgentId::new("m0")].status,
        AgentStatus::Active
    );

    // 2. Independent sequestered sortition jury expels m0 reliably.
    h.now += 1;
    let (ind_ev, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("h0")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("independent_sanction"),
                params: expel_m0,
                supersedes: None,
            },
        )
        .unwrap();
    let ind_pid = ProposalId::new(format!("prop-{}", ind_ev.seq));
    let seated: Vec<AgentId> = h.state.proposal(&ind_pid).unwrap().leaves
        [&SubPolicyId::new("leaf")]
        .weights
        .keys()
        .cloned()
        .collect();
    assert_eq!(seated.len(), 5);
    assert!(seated.iter().all(|j| j.as_str().starts_with('j')));

    let mut revoked = false;
    for juror in seated.iter().take(3) {
        h.now += 1;
        let (_, effs) = h
            .submit(
                EventAuthor::Agent(juror.clone()),
                EventKind::Vote,
                &VotePayload {
                    proposal_id: ind_pid.clone(),
                    sub_policy_id: None,
                    value: BallotValue::choice("approve"),
                    reason: None,
                    params_hash: None,
                },
            )
            .unwrap();
        if effs.iter().any(|e| {
            matches!(e, Effect::RevokeAgent { agent_id, .. } if agent_id == &AgentId::new("m0"))
        }) {
            revoked = true;
        }
    }
    assert!(revoked);
    assert_eq!(
        h.state.org_graph.agents[&AgentId::new("m0")].status,
        AgentStatus::Expelled
    );

    h.verify_full_replay();
}

/// Paper Scenario B:
/// Federated sociocratic pods (`WeightedCombine` of 3 pods + lazy-consensus zero-ballot TTL passage
/// + single-pod objection clamped so it cannot veto the federation).
#[test]
fn paper_scenario_sociocratic_pod_federation_and_lazy_consent() {
    let mut graph = OrgGraph::new();
    for pod in ["pod1", "pod2", "pod3"] {
        add_group(&mut graph, pod, GroupKind::Pod);
        for m in 0..2 {
            let id = format!("{pod}_a{m}");
            add_agent(
                &mut graph,
                &id,
                MockSignatureScheme::ml_dsa_pubkey(&id),
                &[pod],
            );
        }
    }

    let schema = BTreeMap::from([(
        "policy_doc".into(),
        ParamFieldSpec {
            ty: ParamType::String {
                max_bytes: Some(256),
            },
            required: true,
        },
    )]);
    let actions = BTreeMap::from([(
        ActionType::new("federated_consent"),
        ActionSpec {
            module: ExternalHandlerConfig::spec("federation.adopt").unwrap(),
            scope: None,
            proposers: GroupId::new(ALL_ACTIVE_GROUP),
            policy: Policy::WeightedCombine(
                ["pod1", "pod2", "pod3"]
                    .into_iter()
                    .map(|pod| {
                        (
                            Policy::Leaf(LeafPolicy::group(
                                pod,
                                SociocracyConfig::spec(None).unwrap(),
                            )),
                            Weight::ONE,
                        )
                    })
                    .collect(),
            ),
            exclude_voters: vec![],
            guards: vec![],
            params_schema: schema,
            overrides: ActionOverrides {
                ttl: Some(300),
                ballot_visibility_after_close: Some(BallotVisibility::Public),
                early_finalize: Some(true),
                ..Default::default()
            },
        },
    )]);

    let mut h = TestHarness::new_mock(graph, actions, ConstitutionDefaults::default(), 1_000);

    h.submit(
        EventAuthor::Agent(AgentId::new("pod1_a0")),
        EventKind::Proposal,
        &ProposalPayload {
            action_type: ActionType::new("federated_consent"),
            params: TypedParams::from([(
                "policy_doc".into(),
                TypedValue::String("rfc-fed-1".into()),
            )]),
            supersedes: None,
        },
    )
    .unwrap();
    let pid = ProposalId::new("prop-1");

    h.now = 1_010;
    h.submit(
        EventAuthor::Agent(AgentId::new("pod3_a0")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: pid.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("paramount_objection"),
            reason: Some("Pod 3 prefers different cadence".into()),
            params_hash: None,
        },
    )
    .unwrap();

    assert!(h.state.proposal(&pid).unwrap().status.is_pending());

    h.now = 1_300;
    let (_, effs) = h
        .submit(
            EventAuthor::Server,
            EventKind::ProposalExpired,
            &ProposalExpiredPayload {
                proposal_id: pid.clone(),
            },
        )
        .unwrap();

    assert!(matches!(
        h.state.proposal(&pid).unwrap().status,
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Passed,
            ..
        }
    ));
    assert_eq!(effs.len(), 1);
    h.verify_full_replay();
}
