//! Comprehensive integration tests for `OrgGraph` invariants, `AuthorityOverWeightResolver`,
//! standard action modules, proposal guards, and the two-stage `ingest` / `apply_event` lifecycle FSM.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{TestHarness, add_agent, add_group, sanction_schema, standard_default_guards};
use swarm_governor_core::crypto::MockSignatureScheme;
use swarm_governor_core::payloads::*;
use swarm_governor_core::*;
use swarm_governor_std::*;

fn base_graph_and_constitution() -> (Constitution, KeyId, PublicKey, PublicKey, PublicKey) {
    let root_id = KeyId::new("root-1");
    let root_pk = MockSignatureScheme::slh_dsa_pubkey("root-1");
    let server_pk = MockSignatureScheme::ml_dsa_pubkey("server");
    let server_cp_pk = MockSignatureScheme::slh_dsa_pubkey("server-cp");

    let mut graph = OrgGraph::new();
    for (gid, kind) in [
        ("workers", GroupKind::Pod),
        ("pod_a", GroupKind::Pod),
        ("pod_b", GroupKind::Pod),
        ("council", GroupKind::Council),
        ("jury_pool", GroupKind::JuryPool),
    ] {
        add_group(&mut graph, gid, kind);
    }
    // pod_a and pod_b are SubGroupOf workers.
    graph.sub_group_of.insert(
        GroupId::new("pod_a"),
        BTreeSet::from([GroupId::new("workers")]),
    );
    graph.sub_group_of.insert(
        GroupId::new("pod_b"),
        BTreeSet::from([GroupId::new("workers")]),
    );
    // Sequester jury_pool from workers!
    graph.isolated_from.insert(
        OrgGraph::canonical_pair(GroupId::new("jury_pool"), GroupId::new("workers")).unwrap(),
    );

    // Add 4 workers (w1, w2 in pod_a; w3, w4 in pod_b; w2 double-linked into pod_b too)
    for (id, groups) in [
        ("w1", &["pod_a"][..]),
        ("w2", &["pod_a", "pod_b", "council"][..]),
        ("w3", &["pod_b"][..]),
        ("w4", &["pod_b"][..]),
        ("j1", &["jury_pool"][..]),
        ("j2", &["jury_pool"][..]),
        ("j3", &["jury_pool"][..]),
        ("j4", &["jury_pool"][..]),
        ("j5", &["jury_pool"][..]),
    ] {
        add_agent(
            &mut graph,
            id,
            MockSignatureScheme::ml_dsa_pubkey(id),
            groups,
        );
    }

    // AuthorityOver: council has weight 3.0 over workers scoped to "ops"
    graph.authority_over.insert(AuthorityEdge {
        source: AuthoritySource::Group(GroupId::new("council")),
        target: GroupId::new("workers"),
        weight: Weight::from_int(3).unwrap(),
        scope: Some("ops".into()),
    });

    let mut actions = BTreeMap::new();

    // 1. Graduated sanction via sortition jury (k=3, 2/3)
    actions.insert(
        ActionType::new("sanction_agent"),
        ActionSpec {
            module: SanctionActionModule::action_spec(),
            scope: None,
            proposers: GroupId::new(ALL_ACTIVE_GROUP),
            policy: Policy::Leaf(LeafPolicy::sortition(
                "jury_pool",
                3,
                RelativeMajorityConfig::spec(
                    Ratio::new(2, 3).unwrap(),
                    Some(Ratio::new(2, 3).unwrap()),
                )
                .unwrap(),
            )),
            exclude_voters: vec![VoterExclusion::Proposer],
            guards: vec![
                DedupKeyConfig::spec(vec!["target_agent".into()]).unwrap(),
                CooldownAndRevisionsConfig::spec(
                    120,
                    DEFAULT_MAX_REVISIONS,
                    DEFAULT_REVISION_WINDOW_SECS,
                )
                .unwrap(),
            ],
            params_schema: sanction_schema(),
            overrides: ActionOverrides {
                ttl: Some(300),
                ballot_visibility_after_close: Some(BallotVisibility::TallyOnly),
                early_finalize: Some(true),
                t_replace: Some(60),
            },
        },
    );

    // 2. Consensus action on pod_a for testing `supersedes` & `Block`
    let change_schema = BTreeMap::from([
        (
            "artifact_id".into(),
            ParamFieldSpec {
                ty: ParamType::String {
                    max_bytes: Some(128),
                },
                required: true,
            },
        ),
        (
            "patch".into(),
            ParamFieldSpec {
                ty: ParamType::String {
                    max_bytes: Some(512),
                },
                required: true,
            },
        ),
    ]);
    actions.insert(
        ActionType::new("pod_consensus"),
        ActionSpec {
            module: ExternalHandlerConfig::spec("domain.apply_patch").unwrap(),
            scope: Some("ops".into()),
            proposers: GroupId::new("pod_a"),
            policy: Policy::Leaf(LeafPolicy::group(
                "pod_a",
                ConsensusConfig::spec(Some(Ratio::ONE), Ratio::HALF).unwrap(),
            )),
            exclude_voters: vec![], // proposer can vote!
            guards: vec![
                DedupKeyConfig::spec(vec!["artifact_id".into()]).unwrap(),
                CooldownAndRevisionsConfig::spec(300, 2, 600).unwrap(),
            ],
            params_schema: change_schema.clone(),
            overrides: ActionOverrides {
                ttl: Some(300),
                ballot_visibility_after_close: Some(BallotVisibility::Public),
                early_finalize: Some(true),
                ..Default::default()
            },
        },
    );

    // 3. Multi-seat concurrent All([pod_a, pod_b]) where w2 is eligible in BOTH leaves
    actions.insert(
        ActionType::new("bicameral_change"),
        ActionSpec {
            module: ExternalHandlerConfig::spec("domain.bicameral").unwrap(),
            scope: Some("ops".into()),
            proposers: GroupId::new("workers"),
            policy: Policy::All(vec![
                Policy::Leaf(LeafPolicy::group(
                    "pod_a",
                    RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
                )),
                Policy::Leaf(LeafPolicy::group(
                    "pod_b",
                    RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
                )),
            ]),
            exclude_voters: vec![],
            guards: vec![],
            params_schema: change_schema.clone(),
            overrides: ActionOverrides {
                ttl: Some(300),
                early_finalize: Some(true),
                ..Default::default()
            },
        },
    );

    // 4. Sequential 2-stage action: Stage 1 (pod_a majority) -> Stage 2 (jury_pool sortition k=3)
    actions.insert(
        ActionType::new("staged_ratify"),
        ActionSpec {
            module: ExternalHandlerConfig::spec("domain.staged").unwrap(),
            scope: None,
            proposers: GroupId::new("pod_a"),
            policy: Policy::Sequential(vec![
                Policy::Leaf(LeafPolicy::group(
                    "pod_a",
                    RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
                )),
                Policy::Leaf(LeafPolicy::sortition(
                    "jury_pool",
                    3,
                    RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::new(2, 3).unwrap()))
                        .unwrap(),
                )),
            ]),
            exclude_voters: vec![],
            guards: vec![],
            params_schema: change_schema,
            overrides: ActionOverrides {
                ttl: Some(100),
                early_finalize: Some(true),
                ..Default::default()
            },
        },
    );

    // 5. Collective-choice operational KV update (`std.typed_kv`)
    let param_schema = BTreeMap::from([
        (
            "param".into(),
            ParamFieldSpec {
                ty: ParamType::Enum {
                    variants: vec![
                        "default_proposal_ttl_secs".into(),
                        "banned_keywords".into(),
                        "operational_rules".into(),
                    ],
                },
                required: true,
            },
        ),
        (
            "u64_value".into(),
            ParamFieldSpec {
                ty: ParamType::U64 {
                    min: Some(60),
                    max: Some(3600),
                },
                required: false,
            },
        ),
        (
            "op".into(),
            ParamFieldSpec {
                ty: ParamType::Enum {
                    variants: vec!["add".into(), "remove".into(), "clear".into()],
                },
                required: false,
            },
        ),
        (
            "item".into(),
            ParamFieldSpec {
                ty: ParamType::String {
                    max_bytes: Some(256),
                },
                required: false,
            },
        ),
    ]);
    actions.insert(
        ActionType::new("update_param"),
        ActionSpec {
            module: TypedKvActionConfig::spec(BTreeSet::from([
                "default_proposal_ttl_secs".into(),
                "banned_keywords".into(),
            ]))
            .unwrap(),
            scope: None,
            proposers: GroupId::new(ALL_ACTIVE_GROUP),
            policy: Policy::Leaf(LeafPolicy::group(
                "pod_a",
                RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
            )),
            exclude_voters: vec![],
            guards: vec![],
            params_schema: param_schema,
            overrides: ActionOverrides {
                ballot_visibility_after_close: Some(BallotVisibility::Public),
                early_finalize: Some(true),
                ..Default::default()
            },
        },
    );

    let sanction_genesis = SanctionGenesisConfig {
        max_strikes: Some(2), // 2 strikes => auto-expulsion for testing
        ..Default::default()
    };
    let kv_genesis = TypedKvGenesisConfig {
        keys: BTreeMap::from([
            (
                "default_proposal_ttl_secs".into(),
                TypedKvKeySpec {
                    ty: TypedKvKeyType::U64 {
                        min: Some(60),
                        max: Some(1800),
                    },
                    initial: TypedKvValue::U64(300),
                },
            ),
            (
                "banned_keywords".into(),
                TypedKvKeySpec {
                    ty: TypedKvKeyType::StringList {
                        max_items: Some(64),
                        max_item_bytes: Some(256),
                    },
                    initial: TypedKvValue::StringList(vec![]),
                },
            ),
            (
                "operational_rules".into(),
                TypedKvKeySpec {
                    ty: TypedKvKeyType::StringList {
                        max_items: Some(64),
                        max_item_bytes: Some(256),
                    },
                    initial: TypedKvValue::StringList(vec![]),
                },
            ),
        ]),
    };

    let constitution = Constitution {
        constitution_version: CONSTITUTION_VERSION,
        plugin_manifest: PluginManifest::new(),
        human_root_pubkeys: BTreeMap::from([(root_id.clone(), root_pk.clone())]),
        server_pubkey: server_pk.clone(),
        server_checkpoint_pubkey: server_cp_pk.clone(),
        swarm_graph_genesis: graph,
        defaults: ConstitutionDefaults::default(),
        invariants: ConstitutionInvariants {
            mutable_constitution: false,
            always_allow_human_escalation: true,
            protected_rules: vec!["never_disable_audit".into()],
        },
        module_genesis: BTreeMap::from([
            (ACTION_SANCTION.into(), sanction_genesis.to_bytes().unwrap()),
            (ACTION_TYPED_KV.into(), kv_genesis.to_bytes().unwrap()),
        ]),
        default_guards: standard_default_guards(),
        actions,
    };

    (constitution, root_id, root_pk, server_pk, server_cp_pk)
}

#[test]
fn org_graph_hard_invariants_and_weight_resolution() {
    let (constitution, _, _, _, _) = base_graph_and_constitution();
    let graph = &constitution.swarm_graph_genesis;

    // 1. Transitive AuthorityOver + scope matching:
    //    w2 is in council -> AuthorityOver(council -> workers, weight 3.0, scope="ops").
    //    pod_a is SubGroupOf workers, so for action_scope=Some("ops") on pod_a, w2 gets 3.0, w1 gets 1.0.
    let eligible = graph.active_members_of_group(&GroupId::new("pod_a"));
    let weights_ops = AuthorityOverWeightResolver.resolve_weights(
        graph,
        &WeightContext {
            target_group: &GroupId::new("pod_a"),
            action_scope: Some("ops"),
        },
        &eligible,
    );
    assert_eq!(weights_ops[&AgentId::new("w1")], Weight::ONE);
    assert_eq!(
        weights_ops[&AgentId::new("w2")],
        Weight::from_int(3).unwrap()
    );

    // Wrong scope falls back to default 1.0.
    let weights_other = AuthorityOverWeightResolver.resolve_weights(
        graph,
        &WeightContext {
            target_group: &GroupId::new("pod_a"),
            action_scope: Some("other"),
        },
        &eligible,
    );
    assert_eq!(weights_other[&AgentId::new("w2")], Weight::ONE);

    // 2. Transitive IsolatedFrom violation rejected.
    let mut bad_iso = graph.clone();
    assert!(matches!(
        bad_iso.apply_human_mutation(
            &HumanGraphMutation::AddMemberOf {
                agent_id: AgentId::new("j1"),
                group_id: GroupId::new("pod_a"),
            },
            Weight::DEFAULT_MAX
        ),
        Err(GovernorError::IsolationViolation(_))
    ));

    // 3. SubGroupOf cycle rejected.
    let mut bad_cycle = graph.clone();
    assert!(matches!(
        bad_cycle.apply_human_mutation(
            &HumanGraphMutation::AddSubGroupOf {
                child: GroupId::new("workers"),
                parent: GroupId::new("pod_a"),
            },
            Weight::DEFAULT_MAX
        ),
        Err(GovernorError::SubGroupCycle(_))
    ));

    // 4. Weight out of bounds rejected.
    let mut bad_wt = graph.clone();
    assert!(matches!(
        bad_wt.apply_human_mutation(
            &HumanGraphMutation::AddAuthorityOver(AuthorityEdge {
                source: AuthoritySource::Agent(AgentId::new("w1")),
                target: GroupId::new("pod_a"),
                weight: Weight::from_int(11).unwrap(),
                scope: None,
            }),
            Weight::DEFAULT_MAX
        ),
        Err(GovernorError::WeightOutOfBounds(_))
    ));
}

#[test]
fn graduated_sanctions_auto_expel_and_suspension_lifted() {
    let (c, rid, rpk, spk, scpk) = base_graph_and_constitution();
    let mut h = TestHarness::new(c, rid, rpk, spk, scpk, 1_000);

    // Strike 1: Suspend w4 for 120s.
    let mut params = TypedParams::new();
    params.insert(
        "target_agent".into(),
        TypedValue::AgentId(AgentId::new("w4")),
    );
    params.insert("mode".into(), TypedValue::Enum("suspend".into()));
    params.insert("duration_secs".into(), TypedValue::U64(120));
    let (prop_ev, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("sanction_agent"),
                params: params.clone(),
                supersedes: None,
            },
        )
        .unwrap();
    let prop_id = ProposalId::new(format!("prop-{}", prop_ev.seq));

    // Duplicate PENDING dedup_key for same target_agent must be rejected by std.dedup_key!
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w3")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("sanction_agent"),
                params,
                supersedes: None,
            },
        ),
        Err(GovernorError::GuardRejected { ref guard, .. }) if guard == GUARD_DEDUP_KEY
    ));

    // Seated jurors (k=3 from jury_pool) vote Approve (2/3 suffices to early-pass!).
    let jurors: Vec<AgentId> = h
        .state
        .proposal(&prop_id)
        .unwrap()
        .leaves
        .values()
        .next()
        .unwrap()
        .weights
        .keys()
        .cloned()
        .collect();
    assert_eq!(jurors.len(), 3);

    // Accused (w4) and proposer (w1) cannot vote.
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w4")),
            EventKind::Vote,
            &VotePayload {
                proposal_id: prop_id.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("reject"),
                reason: None,
                params_hash: None,
            },
        ),
        Err(GovernorError::NotEligibleVoter { .. })
    ));

    let (_, eff1) = h
        .submit(
            EventAuthor::Agent(jurors[0].clone()),
            EventKind::Vote,
            &VotePayload {
                proposal_id: prop_id.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            },
        )
        .unwrap();
    assert!(eff1.is_empty());

    let (_, eff2) = h
        .submit(
            EventAuthor::Agent(jurors[1].clone()),
            EventKind::Vote,
            &VotePayload {
                proposal_id: prop_id.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            },
        )
        .unwrap();
    assert_eq!(eff2.len(), 1);
    let cmd_id = match &eff2[0] {
        Effect::DispatchAction(cmd) => cmd.command_id,
        other => panic!("expected DispatchAction, got {other:?}"),
    };
    assert!(h.state.pending_effects.contains_key(&cmd_id));

    // Verify w4 is now Suspended until 1000 + 120 = 1120 with 1 strike.
    let w4 = &h.state.org_graph.agents[&AgentId::new("w4")];
    assert_eq!(w4.strikes, 1);
    assert_eq!(w4.status, AgentStatus::Suspended { until: 1_120 });

    // Clear pending effect via Server ActionOutcome.
    h.submit(
        EventAuthor::Server,
        EventKind::ActionOutcome,
        &ActionOutcomePayload {
            command_id: cmd_id,
            status: ActionOutcomeStatus::Succeeded,
            detail: None,
        },
    )
    .unwrap();
    assert!(!h.state.pending_effects.contains_key(&cmd_id));

    // Early SuspensionLifted before t=1120 fails.
    h.now = 1_119;
    assert!(matches!(
        h.submit(
            EventAuthor::Server,
            EventKind::SuspensionLifted,
            &SuspensionLiftedPayload {
                agent_id: AgentId::new("w4"),
            },
        ),
        Err(GovernorError::SuspensionNotExpired { .. })
    ));

    // At t=1120 SuspensionLifted succeeds, preserving strikes == 1.
    h.now = 1_120;
    h.submit(
        EventAuthor::Server,
        EventKind::SuspensionLifted,
        &SuspensionLiftedPayload {
            agent_id: AgentId::new("w4"),
        },
    )
    .unwrap();
    assert_eq!(
        h.state.org_graph.agents[&AgentId::new("w4")].status,
        AgentStatus::Active
    );
    assert_eq!(h.state.org_graph.agents[&AgentId::new("w4")].strikes, 1);

    // Strike 2 (admonish): reaches max_strikes=2 => automatic escalation to Expelled + RevokeAgent!
    let mut admonish_params = TypedParams::new();
    admonish_params.insert(
        "target_agent".into(),
        TypedValue::AgentId(AgentId::new("w4")),
    );
    admonish_params.insert("mode".into(), TypedValue::Enum("admonish".into()));
    let (prop2_ev, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("sanction_agent"),
                params: admonish_params,
                supersedes: None,
            },
        )
        .unwrap();
    let prop2_id = ProposalId::new(format!("prop-{}", prop2_ev.seq));
    let jurors2: Vec<AgentId> = h
        .state
        .proposal(&prop2_id)
        .unwrap()
        .leaves
        .values()
        .next()
        .unwrap()
        .weights
        .keys()
        .cloned()
        .collect();
    h.submit(
        EventAuthor::Agent(jurors2[0].clone()),
        EventKind::Vote,
        &VotePayload {
            proposal_id: prop2_id.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    let (_, effs) = h
        .submit(
            EventAuthor::Agent(jurors2[1].clone()),
            EventKind::Vote,
            &VotePayload {
                proposal_id: prop2_id,
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            },
        )
        .unwrap();
    assert!(effs.iter().any(
        |e| matches!(e, Effect::RevokeAgent { agent_id, .. } if agent_id == &AgentId::new("w4"))
    ));
    assert_eq!(
        h.state.org_graph.agents[&AgentId::new("w4")].status,
        AgentStatus::Expelled
    );
    assert!(
        h.state
            .revoked_pubkeys
            .contains(&h.agent_pks[&AgentId::new("w4")])
    );

    // Verify std.sanction module_state recorded both sanctions and projects cleanly.
    let sanction_state = SanctionActionModule::read_state(&h.state).unwrap();
    assert_eq!(sanction_state.records.len(), 2);
    assert!(sanction_state.records[1].auto_expelled);
    let projected = SanctionActionModule.project_state(&h.state).unwrap();
    assert!(projected.is_some());

    // Human LiftSanction cannot un-expel an Expelled agent.
    assert!(matches!(
        h.submit(
            EventAuthor::HumanRoot(h.root_key_id.clone()),
            EventKind::LiftSanction,
            &LiftSanctionPayload {
                agent_id: AgentId::new("w4"),
                reason: None,
            },
        ),
        Err(GovernorError::AgentExpelled(_))
    ));

    h.emit_checkpoint();
    h.verify_full_replay();
}

#[test]
fn juror_replacement_silent_and_sanctioned_plus_cast_ballot_immutability() {
    let (c, rid, rpk, spk, scpk) = base_graph_and_constitution();
    let mut h = TestHarness::new(c, rid, rpk, spk, scpk, 1_000);

    let mut params = TypedParams::new();
    params.insert(
        "target_agent".into(),
        TypedValue::AgentId(AgentId::new("w4")),
    );
    params.insert("mode".into(), TypedValue::Enum("admonish".into()));
    let (prop_ev, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("sanction_agent"),
                params,
                supersedes: None,
            },
        )
        .unwrap();
    let prop_id = ProposalId::new(format!("prop-{}", prop_ev.seq));
    let sub_id = SubPolicyId::new("leaf");

    let prop = h.state.proposal(&prop_id).unwrap();
    let seed = prop.sortition_seed.unwrap().0;
    let initial_jurors: Vec<AgentId> = prop.leaves[&sub_id].weights.keys().cloned().collect();
    let eligible_all = h
        .state
        .org_graph
        .active_members_of_group(&GroupId::new("jury_pool"));
    let ranked_all = rank_sortition_candidates(&seed, &prop_id, &sub_id, &eligible_all);
    let reserve_1 = ranked_all[3].clone();
    let reserve_2 = ranked_all[4].clone();

    let j0 = initial_jurors[0].clone();
    let j1 = initial_jurors[1].clone();
    let j2 = initial_jurors[2].clone();

    h.submit(
        EventAuthor::Agent(j0.clone()),
        EventKind::Vote,
        &VotePayload {
            proposal_id: prop_id.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();

    // Expel j0 (already voted) and j1 (unvoted).
    h.submit(
        EventAuthor::HumanRoot(h.root_key_id.clone()),
        EventKind::Expel,
        &ExpelPayload {
            agent_id: j0.clone(),
            reason: Some("test".into()),
        },
    )
    .unwrap();
    // j0's cast Approve still stands in tally!
    let tally =
        WeightedTally::from_bytes(&h.state.proposal(&prop_id).unwrap().leaves[&sub_id].tally)
            .unwrap();
    assert_eq!(tally.approve_weight, Weight::ONE.as_u128());

    h.submit(
        EventAuthor::HumanRoot(h.root_key_id.clone()),
        EventKind::Expel,
        &ExpelPayload {
            agent_id: j1.clone(),
            reason: Some("test".into()),
        },
    )
    .unwrap();

    // Cherry-picking reserve_2 instead of reserve_1 MUST be rejected!
    assert!(matches!(
        h.submit(
            EventAuthor::Server,
            EventKind::JurorReplaced,
            &JurorReplacedPayload {
                proposal_id: prop_id.clone(),
                sub_policy_id: sub_id.clone(),
                old_juror: j1.clone(),
                new_juror: reserve_2.clone(),
                reason: JurorReplacementReason::VoterSanctioned,
            },
        ),
        Err(GovernorError::InvalidJurorReplacement(_))
    ));

    // Immediate VoterSanctioned replacement with exact #1 reserve_1 succeeds without waiting for T_replace!
    h.submit(
        EventAuthor::Server,
        EventKind::JurorReplaced,
        &JurorReplacedPayload {
            proposal_id: prop_id.clone(),
            sub_policy_id: sub_id.clone(),
            old_juror: j1.clone(),
            new_juror: reserve_1.clone(),
            reason: JurorReplacementReason::VoterSanctioned,
        },
    )
    .unwrap();

    // SilentTimeout replacement for j2 fails before T_replace=60s, succeeds at +60s with reserve_2!
    h.now += 59;
    assert!(matches!(
        h.submit(
            EventAuthor::Server,
            EventKind::JurorReplaced,
            &JurorReplacedPayload {
                proposal_id: prop_id.clone(),
                sub_policy_id: sub_id.clone(),
                old_juror: j2.clone(),
                new_juror: reserve_2.clone(),
                reason: JurorReplacementReason::SilentTimeout,
            },
        ),
        Err(GovernorError::InvalidJurorReplacement(_))
    ));
    h.now += 1;
    h.submit(
        EventAuthor::Server,
        EventKind::JurorReplaced,
        &JurorReplacedPayload {
            proposal_id: prop_id.clone(),
            sub_policy_id: sub_id.clone(),
            old_juror: j2.clone(),
            new_juror: reserve_2.clone(),
            reason: JurorReplacementReason::SilentTimeout,
        },
    )
    .unwrap();

    // Replaced j2 can no longer vote!
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(j2),
            EventKind::Vote,
            &VotePayload {
                proposal_id: prop_id.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("reject"),
                reason: None,
                params_hash: None,
            },
        ),
        Err(GovernorError::NotEligibleVoter { .. })
    ));

    // New reserve_1 casts Approve -> combined with j0's standing Approve, 2/3 passes!
    h.submit(
        EventAuthor::Agent(reserve_1),
        EventKind::Vote,
        &VotePayload {
            proposal_id: prop_id.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    assert!(matches!(
        h.state.proposal(&prop_id).unwrap().status,
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Passed,
            ..
        }
    ));

    h.verify_full_replay();
}

#[test]
fn supersedes_block_revision_and_cooldown_waiver() {
    let (c, rid, rpk, spk, scpk) = base_graph_and_constitution();
    let mut h = TestHarness::new(c, rid, rpk, spk, scpk, 1_000);

    let mut params_v1 = TypedParams::new();
    params_v1.insert("artifact_id".into(), TypedValue::String("doc-1".into()));
    params_v1.insert("patch".into(), TypedValue::String("v1".into()));

    let (ev1, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: params_v1.clone(),
                supersedes: None,
            },
        )
        .unwrap();
    let p1 = ProposalId::new(format!("prop-{}", ev1.seq));

    // Block without reason MUST fail!
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w2")),
            EventKind::Vote,
            &VotePayload {
                proposal_id: p1.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("block"),
                reason: Some("   ".into()),
                params_hash: None,
            },
        ),
        Err(GovernorError::MissingReason(ref tag)) if tag == "block"
    ));

    // Valid Block fails p1 immediately (early_finalize=true).
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: p1.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("block"),
            reason: Some("Missing safety check".into()),
            params_hash: None,
        },
    )
    .unwrap();
    assert!(matches!(
        &h.state.proposal(&p1).unwrap().status,
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Failed(FailureOutcome {
                code,
                block_driven: true,
            }),
            ..
        } if code == FAILURE_BLOCK
    ));

    // Re-proposing WITHOUT supersedes is blocked by cooldown!
    let mut params_v2 = params_v1.clone();
    params_v2.insert("patch".into(), TypedValue::String("v2-safe".into()));
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: params_v2.clone(),
                supersedes: None,
            },
        ),
        Err(GovernorError::GuardRejected {
            ref guard,
            retry_after: Some(_),
            ..
        }) if guard == GUARD_COOLDOWN_AND_REVISIONS
    ));

    // Re-proposing WITH supersedes but IDENTICAL params_hash is rejected!
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: params_v1,
                supersedes: Some(p1.clone()),
            },
        ),
        Err(GovernorError::GuardRejected { ref guard, .. }) if guard == GUARD_COOLDOWN_AND_REVISIONS
    ));

    // Re-proposing WITH supersedes and material change waives cooldown!
    let (ev2, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: params_v2,
                supersedes: Some(p1.clone()),
            },
        )
        .unwrap();
    let p2 = ProposalId::new(format!("prop-{}", ev2.seq));
    let guard_state = CooldownAndRevisionsGuard::read_state(&h.state).unwrap();
    assert_eq!(guard_state.revision_depths.get(&p2), Some(&1));
    assert_eq!(guard_state.superseded_by.get(&p1), Some(&p2));

    // Both w1 (proposer allowed!) and w2 cast Support -> uncast == 0 -> Passes!
    h.submit(
        EventAuthor::Agent(AgentId::new("w1")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: p2.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("support"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: p2.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("support"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    assert!(matches!(
        h.state.proposal(&p2).unwrap().status,
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Passed,
            ..
        }
    ));

    h.verify_full_replay();
}

#[test]
fn multi_seat_sub_policy_targeting_and_sequential_stages() {
    let (c, rid, rpk, spk, scpk) = base_graph_and_constitution();
    let mut h = TestHarness::new(c, rid, rpk, spk, scpk, 1_000);

    let mut params = TypedParams::new();
    params.insert("artifact_id".into(), TypedValue::String("cfg-1".into()));
    params.insert("patch".into(), TypedValue::String("enable".into()));

    // 1. Concurrent All([pod_a, pod_b]): w2 is in BOTH pods.
    let (ev, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("bicameral_change"),
                params: params.clone(),
                supersedes: None,
            },
        )
        .unwrap();
    let pid = ProposalId::new(format!("prop-{}", ev.seq));

    // w2 omitting sub_policy_id MUST fail with AmbiguousSubPolicy.
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w2")),
            EventKind::Vote,
            &VotePayload {
                proposal_id: pid.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            },
        ),
        Err(GovernorError::AmbiguousSubPolicy { .. })
    ));

    // w2 has weight 3.0 in both pod_a (eligible=4.0) and pod_b (eligible=5.0) due to council AuthorityOver!
    // Voting explicitly on all.0 (3/4 > 1/2) and all.1 (3/5 > 1/2) passes BOTH leaves immediately!
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: pid.clone(),
            sub_policy_id: Some(SubPolicyId::new("all.0")),
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    assert!(h.state.proposal(&pid).unwrap().status.is_pending());

    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: pid.clone(),
            sub_policy_id: Some(SubPolicyId::new("all.1")),
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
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

    // 2. Sequential 2-stage proposal: Stage 0 (pod_a) -> Stage 1 (jury_pool sortition k=3)
    h.now = 2_000;
    let (sev, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("staged_ratify"),
                params,
                supersedes: None,
            },
        )
        .unwrap();
    let spid = ProposalId::new(format!("prop-{}", sev.seq));
    assert_eq!(h.state.proposal(&spid).unwrap().active_stage, 0);
    assert_eq!(h.state.proposal(&spid).unwrap().stage_expires_at, 2_100);

    // Stage 0 passes at t=2050 -> Stage 1 opens with fresh TTL 2050 + 100 = 2150!
    h.now = 2_050;
    h.submit(
        EventAuthor::Agent(AgentId::new("w1")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: spid.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: spid.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    assert_eq!(h.state.proposal(&spid).unwrap().active_stage, 1);
    assert_eq!(h.state.proposal(&spid).unwrap().stage_expires_at, 2_150);

    let stage1_jurors: Vec<AgentId> = h.state.proposal(&spid).unwrap().leaves
        [&SubPolicyId::new("seq.1")]
        .weights
        .keys()
        .cloned()
        .collect();
    assert_eq!(stage1_jurors.len(), 3);

    // 2/3 jurors approve -> Sequential proposal resolves Passed!
    h.submit(
        EventAuthor::Agent(stage1_jurors[0].clone()),
        EventKind::Vote,
        &VotePayload {
            proposal_id: spid.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    h.submit(
        EventAuthor::Agent(stage1_jurors[1].clone()),
        EventKind::Vote,
        &VotePayload {
            proposal_id: spid.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    assert!(matches!(
        h.state.proposal(&spid).unwrap().status,
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Passed,
            ..
        }
    ));

    h.verify_full_replay();
}

#[test]
fn escalation_rate_limit_pause_rotate_key_checkpoint_and_typed_kv() {
    let (c, rid, rpk, spk, scpk) = base_graph_and_constitution();
    let mut h = TestHarness::new(c, rid, rpk, spk, scpk, 1_000);

    // Default escalation_rate_limit = 3 per 600s.
    for i in 0..3 {
        h.now += 10;
        let (_, effs) = h
            .submit(
                EventAuthor::Agent(AgentId::new("w1")),
                EventKind::Escalate,
                &EscalatePayload {
                    severity: "high".into(),
                    summary: format!("alert #{i}"),
                    evidence_refs: vec![EvidenceRef {
                        uri: "artifact://log-1".into(),
                        digest_alg: DigestAlg::Blake3,
                        digest: blake3_hash(b"evidence"),
                        media_type: Some("text/plain".into()),
                        label: Some("trace".into()),
                    }],
                },
            )
            .unwrap();
        assert_eq!(effs.len(), 1);
    }

    // 4th escalation within window rejected WITHOUT advancing nonce!
    let nonce_before = h.state.last_nonce(&EventAuthor::Agent(AgentId::new("w1")));
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Escalate,
            &EscalatePayload {
                severity: "high".into(),
                summary: "burst".into(),
                evidence_refs: vec![],
            },
        ),
        Err(GovernorError::EscalationRateLimited { .. })
    ));
    assert_eq!(
        h.state.last_nonce(&EventAuthor::Agent(AgentId::new("w1"))),
        nonce_before
    );

    // EmergencyPause halts Agent commands while allowing HumanRoot Resume.
    h.submit(
        EventAuthor::HumanRoot(h.root_key_id.clone()),
        EventKind::EmergencyPause,
        &EmergencyPausePayload {
            reason: Some("incident".into()),
        },
    )
    .unwrap();
    assert_eq!(h.state.mode, GovernanceMode::Paused);
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w2")),
            EventKind::Escalate,
            &EscalatePayload {
                severity: "low".into(),
                summary: "during pause".into(),
                evidence_refs: vec![],
            },
        ),
        Err(GovernorError::SystemPaused)
    ));
    h.submit(
        EventAuthor::HumanRoot(h.root_key_id.clone()),
        EventKind::EmergencyResume,
        &EmergencyResumePayload { reason: None },
    )
    .unwrap();
    assert_eq!(h.state.mode, GovernanceMode::Active);

    // RotateAgentKey swaps w1's pubkey while preserving nonce & memberships, emits ForceRehandshake.
    let new_w1_pk = MockSignatureScheme::ml_dsa_pubkey("w1-rotated");
    let (_, rot_effs) = h
        .submit(
            EventAuthor::HumanRoot(h.root_key_id.clone()),
            EventKind::RotateAgentKey,
            &RotateAgentKeyPayload {
                agent_id: AgentId::new("w1"),
                new_pubkey: new_w1_pk.clone(),
            },
        )
        .unwrap();
    assert!(matches!(
        rot_effs.as_slice(),
        [Effect::ForceRehandshake { agent_id, .. }] if agent_id == &AgentId::new("w1")
    ));
    h.agent_pks.insert(AgentId::new("w1"), new_w1_pk);

    // Push 65 checkpoints so Genesis #0 hash is evicted from the 64-entry ring buffer.
    let genesis_hash = h.state.recent_checkpoints[0].0;
    for _ in 0..64 {
        h.now += 1;
        h.emit_checkpoint();
    }
    assert_eq!(
        h.state.recent_checkpoints.len(),
        RECENT_CHECKPOINTS_CAPACITY
    );
    assert!(!h.state.is_recent_checkpoint(genesis_hash));

    // Command referencing the evicted genesis_hash MUST be rejected as StaleCheckpoint!
    let mut stale_cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("w2")),
        author_nonce: h
            .state
            .expected_next_nonce(&EventAuthor::Agent(AgentId::new("w2"))),
        recent_checkpoint: genesis_hash,
        kind: EventKind::Escalate,
        payload: CanonicalBytes(
            to_canonical_cbor(&EscalatePayload {
                severity: "low".into(),
                summary: "stale".into(),
                evidence_refs: vec![],
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut stale_cmd, &h.agent_pks[&AgentId::new("w2")]).unwrap();
    assert!(matches!(
        h.engine.ingest(&h.state, stale_cmd, h.now, [0u8; 32]),
        Err(GovernorError::StaleCheckpoint)
    ));

    // Collective-choice update_param updates std.typed_kv state while leaving invariants.protected_rules untouched!
    let mut up_params = TypedParams::new();
    up_params.insert("param".into(), TypedValue::Enum("banned_keywords".into()));
    up_params.insert("op".into(), TypedValue::Enum("add".into()));
    up_params.insert("item".into(), TypedValue::String("exfiltrate".into()));
    let (up_ev, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("update_param"),
                params: up_params,
                supersedes: None,
            },
        )
        .unwrap();
    let up_id = ProposalId::new(format!("prop-{}", up_ev.seq));
    h.submit(
        EventAuthor::Agent(AgentId::new("w1")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: up_id.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: up_id,
            sub_policy_id: None,
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    let kv_state = TypedKvActionModule::read_state(&h.state).unwrap();
    assert_eq!(
        kv_state.values["banned_keywords"].as_string_list(),
        Some(&["exfiltrate".to_string()][..])
    );
    assert_eq!(
        h.state.constitution().unwrap().invariants.protected_rules,
        vec!["never_disable_audit".to_string()]
    );

    // Verify std.typed_kv projects cleanly and records last_updated_by.
    assert_eq!(
        kv_state.last_updated_by.get("banned_keywords"),
        Some(&ProposalId::new(format!("prop-{}", up_ev.seq)))
    );
    let kv_proj = TypedKvActionModule
        .project_state(&h.state)
        .unwrap()
        .unwrap();
    assert_eq!(
        kv_proj.as_map().unwrap().get("banned_keywords"),
        Some(&CanonicalValue::Array(vec![CanonicalValue::String(
            "exfiltrate".into()
        )]))
    );

    h.verify_full_replay();
}

#[test]
fn sec_review_cooldown_stale_supersedes_bypass_and_oscillation_rejected() {
    let (c, rid, rpk, spk, scpk) = base_graph_and_constitution();
    let mut h = TestHarness::new(c, rid, rpk, spk, scpk, 1_000);

    let mut p_a = TypedParams::new();
    p_a.insert("artifact_id".into(), TypedValue::String("doc-sec".into()));
    p_a.insert("patch".into(), TypedValue::String("v1".into()));

    // 1. P1 fails with a block-driven failure (sets cooldown for 300s, revision_window 900s).
    let (ev1, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: p_a.clone(),
                supersedes: None,
            },
        )
        .unwrap();
    let p1 = ProposalId::from_seq(ev1.seq);
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: p1.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("block"),
            reason: Some("needs fix".into()),
            params_hash: None,
        },
    )
    .unwrap();

    // 2. Test A -> B -> A oscillation rejection within the supersedes chain.
    let mut p_b = p_a.clone();
    p_b.insert("patch".into(), TypedValue::String("v2".into()));
    let (ev2, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: p_b.clone(),
                supersedes: Some(p1.clone()),
            },
        )
        .unwrap();
    let p2 = ProposalId::from_seq(ev2.seq);
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: p2.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("block"),
            reason: Some("still needs fix".into()),
            params_hash: None,
        },
    )
    .unwrap();

    // Trying to supersede p2 with p_a (matching ancestor p1's params_hash) MUST be rejected!
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: p_a.clone(),
                supersedes: Some(p2.clone()),
            },
        ),
        Err(GovernorError::GuardRejected { .. })
    ));

    // 3. Test stale block-driven supersedes bypass after a later non-blocking failure:
    //    Wait past p2's 300s cooldown (still well within p2's 900s revision_window).
    h.now += 350;
    let mut p_c = p_a.clone();
    p_c.insert("patch".into(), TypedValue::String("v3".into()));
    let (ev3, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: p_c,
                supersedes: None,
            },
        )
        .unwrap();
    let p3 = ProposalId::from_seq(ev3.seq);
    // Let p3 expire without quorum (non-blocking failure -> non-waivable cooldown!).
    h.now += 400;
    h.submit(
        EventAuthor::Server,
        EventKind::ProposalExpired,
        &ProposalExpiredPayload {
            proposal_id: p3.clone(),
        },
    )
    .unwrap();
    // Now p3 has an active non-blocking cooldown, while p2 is still an un-superseded block-driven failure
    // within revision_window (350 + 400 = 750 <= 900)!
    // Attempting to bypass p3's cooldown by citing stale block-driven p2 MUST fail!
    let mut p_d = p_a.clone();
    p_d.insert("patch".into(), TypedValue::String("v4".into()));
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: p_d,
                supersedes: Some(p2),
            },
        ),
        Err(GovernorError::GuardRejected {
            retry_after: Some(_),
            ..
        })
    ));

    h.verify_full_replay();
}

#[test]
fn sec_review_std_batch3_regressions() {
    use swarm_governor_core::plugin::{ActionModule, EvalContext, VotingRulePlugin};
    use swarm_governor_core::voting::Policy;
    use swarm_governor_std::actions::escalate::EscalateActionModule;
    use swarm_governor_std::actions::register_agent::{
        RegisterAgentActionConfig, RegisterAgentActionModule,
    };
    use swarm_governor_std::actions::sanction::SanctionActionModule;
    use swarm_governor_std::actions::typed_kv::{
        TypedKvActionModule, TypedKvGenesisConfig, TypedKvKeySpec, TypedKvKeyType, TypedKvValue,
    };
    use swarm_governor_std::guards::cooldown::CooldownAndRevisionsGuard;
    use swarm_governor_std::voting::{
        AbsoluteThresholdConfig, AbsoluteThresholdRule, ConsensusConfig, ConsensusRule,
        RelativeMajorityConfig, RelativeMajorityRule, SociocracyConfig, SociocracyRule,
    };

    let (mut c, rid, rpk, spk, scpk) = base_graph_and_constitution();

    // 1. TypedKvGenesisConfig rejects whitespace-only initial StringList items and unknown fields.
    let ws_cfg = TypedKvGenesisConfig {
        keys: BTreeMap::from([(
            "rules".into(),
            TypedKvKeySpec {
                ty: TypedKvKeyType::StringList {
                    max_items: Some(10),
                    max_item_bytes: Some(64),
                },
                initial: TypedKvValue::StringList(vec!["   ".into()]),
            },
        )]),
    };
    assert!(ws_cfg.validate_structure().is_err());

    let mut unknown_map = BTreeMap::new();
    unknown_map.insert("keys".into(), CanonicalValue::Map(BTreeMap::new()));
    unknown_map.insert("extra_bogus".into(), CanonicalValue::Bool(true));
    let bad_cbor = CanonicalBytes(to_canonical_cbor(&CanonicalValue::Map(unknown_map)).unwrap());
    assert!(
        TypedKvActionModule
            .validate_genesis_config(&bad_cbor, &c)
            .is_err()
    );

    // 2. SanctionActionModule & EscalateActionModule reject non-null spec.module.config,
    //    and SanctionActionModule rejects inconsistent mode/duration_secs schemas.
    let mut bad_sanc = c
        .actions
        .get(&ActionType::new("sanction_agent"))
        .unwrap()
        .clone();
    bad_sanc.module.config = CanonicalBytes(to_canonical_cbor(&123u64).unwrap());
    assert!(
        SanctionActionModule
            .validate_action_spec(&c, &ActionType::new("sanction_agent"), &bad_sanc)
            .is_err()
    );

    let mut bad_sanc_dur = c
        .actions
        .get(&ActionType::new("sanction_agent"))
        .unwrap()
        .clone();
    bad_sanc_dur.params_schema.remove("duration_secs");
    assert!(
        SanctionActionModule
            .validate_action_spec(&c, &ActionType::new("sanction_agent"), &bad_sanc_dur)
            .is_err()
    );
    let mut bad_sanc_req = c
        .actions
        .get(&ActionType::new("sanction_agent"))
        .unwrap()
        .clone();
    bad_sanc_req
        .params_schema
        .get_mut("duration_secs")
        .unwrap()
        .required = true;
    assert!(
        SanctionActionModule
            .validate_action_spec(&c, &ActionType::new("sanction_agent"), &bad_sanc_req)
            .is_err()
    );

    let bad_esc = ActionSpec {
        module: PluginSpec::new(
            "std.escalate",
            CanonicalBytes(to_canonical_cbor(&"bogus").unwrap()),
        ),
        scope: None,
        proposers: GroupId::new("all_active"),
        policy: Policy::Immediate,
        params_schema: BTreeMap::new(),
        exclude_voters: vec![],
        guards: vec![],
        overrides: Default::default(),
    };
    assert!(
        EscalateActionModule
            .validate_action_spec(&c, &ActionType::new("esc"), &bad_esc)
            .is_err()
    );

    // 3. RegisterAgentActionModule validate_action_spec enforces params_schema,
    //    and validate_proposal checks live isolated_from + untrimmed pubkey_alg + duplicate groups.
    let reg_spec_bad_schema = ActionSpec {
        module: RegisterAgentActionConfig::spec([GroupId::new("pod_a")].into_iter().collect())
            .unwrap(),
        scope: None,
        proposers: GroupId::new("all_active"),
        policy: Policy::Immediate,
        params_schema: BTreeMap::new(), // missing agent_id & pubkey!
        exclude_voters: vec![],
        guards: vec![],
        overrides: Default::default(),
    };
    assert!(
        RegisterAgentActionModule
            .validate_action_spec(&c, &ActionType::new("reg"), &reg_spec_bad_schema)
            .is_err()
    );

    // Add two isolated groups `iso_x` and `iso_y` and a valid register_agent action allowing both.
    c.swarm_graph_genesis.groups.insert(
        GroupId::new("iso_x"),
        swarm_governor_core::GroupNode {
            kind: swarm_governor_core::GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );
    c.swarm_graph_genesis.groups.insert(
        GroupId::new("iso_y"),
        swarm_governor_core::GroupNode {
            kind: swarm_governor_core::GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );
    c.swarm_graph_genesis
        .isolated_from
        .insert((GroupId::new("iso_x"), GroupId::new("iso_y")));
    let reg_spec_ok = ActionSpec {
        module: RegisterAgentActionConfig::spec(
            [GroupId::new("iso_x"), GroupId::new("iso_y")]
                .into_iter()
                .collect(),
        )
        .unwrap(),
        scope: None,
        proposers: GroupId::new("all_active"),
        policy: Policy::Immediate,
        params_schema: BTreeMap::from([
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
                    ty: ParamType::Bytes { max_bytes: None },
                    required: true,
                },
            ),
            (
                "pubkey_alg".into(),
                ParamFieldSpec {
                    ty: ParamType::String { max_bytes: None },
                    required: false,
                },
            ),
            (
                "groups".into(),
                ParamFieldSpec {
                    ty: ParamType::StringList {
                        max_items: None,
                        max_item_bytes: None,
                    },
                    required: false,
                },
            ),
        ]),
        exclude_voters: vec![],
        guards: vec![],
        overrides: Default::default(),
    };
    c.actions
        .insert(ActionType::new("register_worker"), reg_spec_ok);

    let mut h = TestHarness::new(c, rid, rpk, spk, scpk, 1_000);

    // 4. std.typed_kv rejects unused optional fields (e.g. `item` on U64 or `item` on op="clear").
    let mut bad_kv_u64 = TypedParams::new();
    bad_kv_u64.insert(
        "param".into(),
        TypedValue::Enum("default_proposal_ttl_secs".into()),
    );
    bad_kv_u64.insert("u64_value".into(), TypedValue::U64(180));
    bad_kv_u64.insert("item".into(), TypedValue::String("sneaky_noise".into()));
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("update_param"),
                params: bad_kv_u64,
                supersedes: None,
            },
        ),
        Err(GovernorError::InvalidParams(_))
    ));

    let mut bad_kv_clear = TypedParams::new();
    bad_kv_clear.insert("param".into(), TypedValue::Enum("banned_keywords".into()));
    bad_kv_clear.insert("op".into(), TypedValue::Enum("clear".into()));
    bad_kv_clear.insert("item".into(), TypedValue::String("sneaky_noise".into()));
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("update_param"),
                params: bad_kv_clear,
                supersedes: None,
            },
        ),
        Err(GovernorError::InvalidParams(_))
    ));

    // 5. std.register_agent rejects isolated groups, duplicate groups, and untrimmed pubkey_alg at Proposal time.
    let new_pk = MockSignatureScheme::ml_dsa_pubkey("new_agent_1");
    let mut bad_reg_iso = TypedParams::new();
    bad_reg_iso.insert(
        "agent_id".into(),
        TypedValue::AgentId(AgentId::new("new_agent_1")),
    );
    bad_reg_iso.insert("pubkey".into(), TypedValue::Bytes(new_pk.bytes.clone()));
    bad_reg_iso.insert(
        "groups".into(),
        TypedValue::StringList(vec!["iso_x".into(), "iso_y".into()]),
    );
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("register_worker"),
                params: bad_reg_iso,
                supersedes: None,
            },
        ),
        Err(GovernorError::IsolationViolation(_))
    ));

    let mut bad_reg_dup = TypedParams::new();
    bad_reg_dup.insert(
        "agent_id".into(),
        TypedValue::AgentId(AgentId::new("new_agent_1")),
    );
    bad_reg_dup.insert("pubkey".into(), TypedValue::Bytes(new_pk.bytes.clone()));
    bad_reg_dup.insert(
        "groups".into(),
        TypedValue::StringList(vec!["iso_x".into(), "iso_x".into()]),
    );
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("register_worker"),
                params: bad_reg_dup,
                supersedes: None,
            },
        ),
        Err(GovernorError::InvalidParams(_))
    ));

    let mut bad_reg_alg = TypedParams::new();
    bad_reg_alg.insert(
        "agent_id".into(),
        TypedValue::AgentId(AgentId::new("new_agent_1")),
    );
    bad_reg_alg.insert("pubkey".into(), TypedValue::Bytes(new_pk.bytes));
    bad_reg_alg.insert(
        "pubkey_alg".into(),
        TypedValue::String(" ml-dsa-65 ".into()),
    );
    bad_reg_alg.insert(
        "groups".into(),
        TypedValue::StringList(vec!["iso_x".into()]),
    );
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("register_worker"),
                params: bad_reg_alg,
                supersedes: None,
            },
        ),
        Err(GovernorError::InvalidParams(_))
    ));

    // 6. CooldownGuardState prunes expired cooldowns & aged superseded_by/revision_depths.
    let mut p_a = TypedParams::new();
    p_a.insert("artifact_id".into(), TypedValue::String("art-prune".into()));
    p_a.insert("patch".into(), TypedValue::String("prune_v1".into()));
    let (ev1, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: p_a.clone(),
                supersedes: None,
            },
        )
        .unwrap();
    let p1 = ProposalId::from_seq(ev1.seq);
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: p1.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("block"),
            reason: Some("blocking to trigger cooldown".into()),
            params_hash: None,
        },
    )
    .unwrap();
    let mut p_b = p_a.clone();
    p_b.insert("patch".into(), TypedValue::String("prune_v2".into()));
    let (ev2, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: p_b,
                supersedes: Some(p1.clone()),
            },
        )
        .unwrap();
    let p2 = ProposalId::from_seq(ev2.seq);
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: p2,
            sub_policy_id: None,
            value: BallotValue::choice("block"),
            reason: Some("second block".into()),
            params_hash: None,
        },
    )
    .unwrap();
    let gs_before = CooldownAndRevisionsGuard::read_state(&h.state).unwrap();
    assert!(!gs_before.failure_cooldowns.is_empty());
    assert!(!gs_before.superseded_by.is_empty());
    assert!(!gs_before.revision_depths.is_empty());

    // Advance past both cooldown (300s) and revision_window (900s), then submit a new proposal.
    h.now += 1_000;
    let mut p_c = p_a.clone();
    p_c.insert("patch".into(), TypedValue::String("prune_v3".into()));
    h.submit(
        EventAuthor::Agent(AgentId::new("w1")),
        EventKind::Proposal,
        &ProposalPayload {
            action_type: ActionType::new("pod_consensus"),
            params: p_c,
            supersedes: None,
        },
    )
    .unwrap();
    let gs_after = CooldownAndRevisionsGuard::read_state(&h.state).unwrap();
    assert!(gs_after.failure_cooldowns.is_empty());
    assert!(gs_after.superseded_by.is_empty());
    assert!(gs_after.revision_depths.is_empty());

    // 7. VotingRulePlugin::can_still_pass clamps oversized `remaining_active_weight` to `tally.uncast_weight()`.
    let weights = BTreeMap::from([
        (AgentId::new("v1"), Weight::ONE),
        (AgentId::new("v2"), Weight::ONE),
    ]);
    let eval_ctx = EvalContext {
        default_quorum: Ratio::new(1, 2).unwrap(),
        early_finalize: true,
        is_expired: false,
    };
    let abs_cfg = CanonicalBytes(
        to_canonical_cbor(&AbsoluteThresholdConfig::new(Ratio::new(1, 1).unwrap())).unwrap(),
    );
    let mut abs_tally = AbsoluteThresholdRule
        .init_tally(&abs_cfg, &weights)
        .unwrap();
    abs_tally = AbsoluteThresholdRule
        .record_ballot(
            &abs_cfg,
            &abs_tally,
            &swarm_governor_core::BallotInput {
                voter: &AgentId::new("v1"),
                weight: Weight::ONE,
                value: &BallotValue::choice("reject"),
                reason: None,
            },
        )
        .unwrap();
    assert!(
        !AbsoluteThresholdRule
            .can_still_pass(
                &abs_cfg,
                &abs_tally,
                1_000 * Weight::ONE.as_u128(),
                &eval_ctx
            )
            .unwrap()
    );

    let rel_cfg = CanonicalBytes(
        to_canonical_cbor(&RelativeMajorityConfig::new(
            Ratio::new(2, 3).unwrap(),
            Some(Ratio::new(1, 1).unwrap()),
        ))
        .unwrap(),
    );
    let mut rel_tally = RelativeMajorityRule.init_tally(&rel_cfg, &weights).unwrap();
    rel_tally = RelativeMajorityRule
        .record_ballot(
            &rel_cfg,
            &rel_tally,
            &swarm_governor_core::BallotInput {
                voter: &AgentId::new("v1"),
                weight: Weight::ONE,
                value: &BallotValue::choice("reject"),
                reason: None,
            },
        )
        .unwrap();
    assert!(
        !RelativeMajorityRule
            .can_still_pass(
                &rel_cfg,
                &rel_tally,
                1_000 * Weight::ONE.as_u128(),
                &eval_ctx
            )
            .unwrap()
    );

    let con_cfg = CanonicalBytes(
        to_canonical_cbor(&ConsensusConfig::new(
            Some(Ratio::new(1, 2).unwrap()),
            Ratio::new(1, 1).unwrap(),
        ))
        .unwrap(),
    );
    let mut con_tally = ConsensusRule.init_tally(&con_cfg, &weights).unwrap();
    con_tally = ConsensusRule
        .record_ballot(
            &con_cfg,
            &con_tally,
            &swarm_governor_core::BallotInput {
                voter: &AgentId::new("v1"),
                weight: Weight::ONE,
                value: &BallotValue::choice("stand_aside"),
                reason: None,
            },
        )
        .unwrap();
    assert!(
        !ConsensusRule
            .can_still_pass(
                &con_cfg,
                &con_tally,
                1_000 * Weight::ONE.as_u128(),
                &eval_ctx
            )
            .unwrap()
    );

    let soc_cfg = CanonicalBytes(
        to_canonical_cbor(&SociocracyConfig::new(Some(Ratio::new(1, 1).unwrap()))).unwrap(),
    );
    let mut soc_tally = SociocracyRule.init_tally(&soc_cfg, &weights).unwrap();
    soc_tally = SociocracyRule
        .record_ballot(
            &soc_cfg,
            &soc_tally,
            &swarm_governor_core::BallotInput {
                voter: &AgentId::new("v1"),
                weight: Weight::ONE,
                value: &BallotValue::choice("consent"),
                reason: None,
            },
        )
        .unwrap();
    assert!(
        SociocracyRule
            .can_still_pass(&soc_cfg, &soc_tally, u128::MAX, &eval_ctx)
            .unwrap()
    );

    h.verify_full_replay();
}

#[test]
fn sec_diff_audit_cooldown_concurrent_block_and_non_canonical_genesis_and_untrimmed_agent_id() {
    use swarm_governor_std::actions::register_agent::RegisterAgentActionModule;
    use swarm_governor_std::actions::sanction::SanctionActionModule;
    use swarm_governor_std::actions::typed_kv::TypedKvActionModule;
    use swarm_governor_std::guards::cooldown::CooldownAndRevisionsGuard;

    // 1. Concurrent `block_driven: true` failure MUST NOT overwrite/waive an active non-blocking
    //    failure cooldown on the same `(proposer, action_type, dedup_key: None)`.
    let (mut c, rid, rpk, spk, scpk) = base_graph_and_constitution();
    // Remove `std.dedup_key` from `pod_consensus` so concurrent proposals share `dedup_key: None`.
    c.actions
        .get_mut(&ActionType::new("pod_consensus"))
        .unwrap()
        .guards
        .retain(|g| g.kind != "std.dedup_key");
    let mut h2 = TestHarness::new(c, rid, rpk, spk, scpk, 1_000);
    let mut a1 = TypedParams::new();
    a1.insert("artifact_id".into(), TypedValue::String("nb_art_1".into()));
    a1.insert("patch".into(), TypedValue::String("nb_first".into()));
    let (e1, _) = h2
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: a1,
                supersedes: None,
            },
        )
        .unwrap();
    let prop1 = ProposalId::from_seq(e1.seq);

    h2.now += 10;
    let mut a2 = TypedParams::new();
    a2.insert("artifact_id".into(), TypedValue::String("blk_art_2".into()));
    a2.insert("patch".into(), TypedValue::String("blk_second".into()));
    let (e2, _) = h2
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: a2,
                supersedes: None,
            },
        )
        .unwrap();
    let prop2 = ProposalId::from_seq(e2.seq);

    // Expire prop1 (prop2 still has 10s left).
    h2.now = h2.state.pending_proposal(&prop1).unwrap().stage_expires_at;
    h2.submit(
        EventAuthor::Server,
        EventKind::ProposalExpired,
        &swarm_governor_core::payloads::ProposalExpiredPayload {
            proposal_id: prop1.clone(),
        },
    )
    .unwrap();

    // Block prop2 while prop1's non-blocking cooldown is active.
    h2.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: prop2.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("block"),
            reason: Some("block decoy".into()),
            params_hash: None,
        },
    )
    .unwrap();

    let gs = CooldownAndRevisionsGuard::read_state(&h2.state).unwrap();
    assert!(!gs.non_blocking_cooldowns.is_empty());
    assert!(!gs.failure_cooldowns.is_empty());

    // Attempting to bypass prop1's non-blocking cooldown by superseding prop2 MUST fail!
    let mut a3 = TypedParams::new();
    a3.insert(
        "artifact_id".into(),
        TypedValue::String("bypass_art".into()),
    );
    a3.insert("patch".into(), TypedValue::String("bypass_attempt".into()));
    let err = h2
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("pod_consensus"),
                params: a3,
                supersedes: Some(prop2),
            },
        )
        .unwrap_err();
    assert!(
        matches!(err, GovernorError::GuardRejected { .. }),
        "superseding concurrent block_driven failure must NOT waive active non-blocking cooldown: {err:?}"
    );

    // 2. Non-canonical CBOR `undefined` (0xf7) rejected by `std.sanction` and `std.typed_kv` genesis validation.
    let constitution = h2.state.constitution().unwrap();
    let undef = CanonicalBytes(vec![0xf7]);
    assert!(
        SanctionActionModule
            .validate_genesis_config(&undef, constitution)
            .is_err()
    );
    assert!(
        TypedKvActionModule
            .validate_genesis_config(&undef, constitution)
            .is_err()
    );

    // 3. `std.register_agent` rejects untrimmed or control-character `agent_id`.
    let spec = constitution
        .actions
        .get(&ActionType::new("pod_consensus"))
        .unwrap();
    let mut bad_reg = TypedParams::new();
    bad_reg.insert("agent_id".into(), TypedValue::AgentId(AgentId::new("bob ")));
    bad_reg.insert("pubkey".into(), TypedValue::Bytes(vec![1u8; 32]));
    assert!(
        RegisterAgentActionModule
            .validate_proposal(&h2.state, spec, &AgentId::new("w1"), &bad_reg)
            .is_err()
    );

    h2.verify_full_replay();
}
