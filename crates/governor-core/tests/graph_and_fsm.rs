//! Comprehensive integration tests for `OrgGraph` invariants, `WeightResolver`,
//! and the two-stage `ingest` / `apply_event` lifecycle FSM.

use std::collections::{BTreeMap, BTreeSet};

use governor_core::crypto::MockPqcVerifier;
use governor_core::payloads::*;
use governor_core::*;

struct TestHarness {
    state: State,
    events: Vec<Event>,
    root_key_id: KeyId,
    root_pk: PqcPublicKey,
    server_pk: PqcPublicKey,
    server_cp_pk: PqcPublicKey,
    agent_pks: BTreeMap<AgentId, PqcPublicKey>,
    now: i64,
    entropy_counter: u64,
}

impl TestHarness {
    fn new_with_constitution(
        mut constitution: Constitution,
        root_key_id: KeyId,
        root_pk: PqcPublicKey,
        server_pk: PqcPublicKey,
        server_cp_pk: PqcPublicKey,
    ) -> Self {
        let agent_pks: BTreeMap<AgentId, PqcPublicKey> = constitution
            .swarm_graph_genesis
            .agents
            .iter()
            .map(|(id, node)| (id.clone(), node.pubkey.clone()))
            .collect();
        constitution
            .human_root_pubkeys
            .insert(root_key_id.clone(), root_pk.clone());
        constitution.server_pubkey = server_pk.clone();
        constitution.server_checkpoint_pubkey = server_cp_pk.clone();

        let payload = CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap());
        let mut cmd = SignedCommand {
            author: EventAuthor::HumanRoot(root_key_id.clone()),
            author_nonce: 0,
            recent_checkpoint: ZERO_HASH,
            kind: EventKind::Genesis,
            payload,
            author_sig: PqcSignature::SlhDsa(vec![]),
        };
        MockPqcVerifier::sign_command(&mut cmd, &root_pk).unwrap();

        let verifier = MockPqcVerifier;
        let state = State::uninitialized();
        let ev = ingest(&state, cmd, 1_000, [0u8; 32], &verifier).unwrap();
        let (next, effects) = apply_event(&state, &ev, &verifier).unwrap();
        assert!(effects.is_empty());

        Self {
            state: next,
            events: vec![ev],
            root_key_id,
            root_pk,
            server_pk,
            server_cp_pk,
            agent_pks,
            now: 1_000,
            entropy_counter: 1,
        }
    }

    fn next_entropy(&mut self) -> [u8; 32] {
        self.entropy_counter += 1;
        blake3_hash(&self.entropy_counter.to_le_bytes())
    }

    fn submit<T: serde::Serialize>(
        &mut self,
        author: EventAuthor,
        kind: EventKind,
        body: &T,
    ) -> Result<(Event, Vec<Effect>), GovernorError> {
        let pk = match &author {
            EventAuthor::HumanRoot(_) => self.root_pk.clone(),
            EventAuthor::Server => {
                if kind == EventKind::Checkpoint {
                    self.server_cp_pk.clone()
                } else {
                    self.server_pk.clone()
                }
            }
            EventAuthor::Agent(id) => self
                .agent_pks
                .get(id)
                .cloned()
                .unwrap_or_else(|| MockPqcVerifier::ml_dsa_pubkey("unknown")),
        };
        let mut cmd = SignedCommand {
            author: author.clone(),
            author_nonce: self.state.expected_next_nonce(&author),
            recent_checkpoint: self.state.latest_checkpoint_hash().unwrap_or(ZERO_HASH),
            kind,
            payload: CanonicalBytes(to_canonical_cbor(body)?),
            author_sig: PqcSignature::MlDsa65(vec![]),
        };
        MockPqcVerifier::sign_command(&mut cmd, &pk)?;
        let entropy = self.next_entropy();
        let ev = ingest(&self.state, cmd, self.now, entropy, &MockPqcVerifier)?;
        let (next, effects) = apply_event(&self.state, &ev, &MockPqcVerifier)?;
        self.state = next;
        self.events.push(ev.clone());
        Ok((ev, effects))
    }

    fn emit_checkpoint(&mut self) -> Event {
        let body = CheckpointBody {
            checkpoint_id: self.state.last_checkpoint_id + 1,
            covers_seq: self.state.last_seq,
            covers_head_hash: self.state.head_hash.0,
            state_root_hash: self.state.state_root_hash().unwrap(),
        };
        self.submit(EventAuthor::Server, EventKind::Checkpoint, &body)
            .unwrap()
            .0
    }

    fn verify_full_replay(&self) {
        let replayed = verify_event_chain(&self.events, &MockPqcVerifier).unwrap();
        assert_eq!(
            replayed.state_root_hash().unwrap(),
            self.state.state_root_hash().unwrap()
        );
        assert_eq!(replayed, self.state);
    }
}

fn base_graph_and_constitution() -> (
    Constitution,
    KeyId,
    PqcPublicKey,
    PqcPublicKey,
    PqcPublicKey,
) {
    let root_id = KeyId::new("root-1");
    let root_pk = MockPqcVerifier::slh_dsa_pubkey("root-1");
    let server_pk = MockPqcVerifier::ml_dsa_pubkey("server");
    let server_cp_pk = MockPqcVerifier::slh_dsa_pubkey("server-cp");

    let mut graph = OrgGraph::new();
    for (gid, kind) in [
        ("workers", GroupKind::Pod),
        ("pod_a", GroupKind::Pod),
        ("pod_b", GroupKind::Pod),
        ("council", GroupKind::Council),
        ("jury_pool", GroupKind::JuryPool),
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
        ("w1", vec!["pod_a"]),
        ("w2", vec!["pod_a", "pod_b", "council"]),
        ("w3", vec!["pod_b"]),
        ("w4", vec!["pod_b"]),
        ("j1", vec!["jury_pool"]),
        ("j2", vec!["jury_pool"]),
        ("j3", vec!["jury_pool"]),
        ("j4", vec!["jury_pool"]),
        ("j5", vec!["jury_pool"]),
    ] {
        let aid = AgentId::new(id);
        graph.agents.insert(
            aid.clone(),
            AgentNode {
                id: aid.clone(),
                pubkey: MockPqcVerifier::ml_dsa_pubkey(id),
                status: AgentStatus::Active,
                strikes: 0,
                metadata: BTreeMap::new(),
            },
        );
        graph
            .member_of
            .insert(aid, groups.into_iter().map(GroupId::new).collect());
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
    sanction_schema.insert(
        "duration_secs".into(),
        ParamFieldSpec {
            ty: ParamType::U64 {
                min: Some(60),
                max: Some(86400),
            },
            required: false,
        },
    );
    actions.insert(
        ActionType::new("sanction_agent"),
        ActionSpec {
            kind: ActionKind::BuiltinSanction,
            scope: None,
            proposers: ProposerPolicy::Group(GroupId::new(ALL_ACTIVE_GROUP)),
            policy: Policy::Leaf(LeafPolicy::Sortition {
                pool: GroupId::new("jury_pool"),
                k: 3,
                rule: SortitionRule::RelativeMajority {
                    threshold: Ratio::new(2, 3).unwrap(),
                    quorum: Some(Ratio::new(2, 3).unwrap()),
                },
            }),
            exclude_voters: vec![VoterExclusion::Proposer],
            dedup_fields: vec!["target_agent".into()],
            params_schema: sanction_schema,
            ttl: Some(300),
            ballot_visibility_after_close: Some(BallotVisibility::TallyOnly),
            early_finalize: Some(true),
            cooldown: Some(120),
            max_revisions: None,
            revision_window: None,
            t_replace: Some(60),
            max_active_proposals_per_agent: None,
        },
    );

    // 2. Consensus action on pod_a for testing `supersedes` & `Block`
    let mut change_schema = ParamsSchema::new();
    change_schema.insert(
        "artifact_id".into(),
        ParamFieldSpec {
            ty: ParamType::String {
                max_bytes: Some(128),
            },
            required: true,
        },
    );
    change_schema.insert(
        "patch".into(),
        ParamFieldSpec {
            ty: ParamType::String {
                max_bytes: Some(512),
            },
            required: true,
        },
    );
    actions.insert(
        ActionType::new("pod_consensus"),
        ActionSpec {
            kind: ActionKind::ExternalHandler {
                handler_id: "domain.apply_patch".into(),
            },
            scope: Some("ops".into()),
            proposers: ProposerPolicy::Group(GroupId::new("pod_a")),
            policy: Policy::Leaf(LeafPolicy::Consensus {
                group: GroupId::new("pod_a"),
                quorum: Some(Ratio::ONE),
                min_support: Ratio::HALF,
            }),
            exclude_voters: vec![], // proposer can vote!
            dedup_fields: vec!["artifact_id".into()],
            params_schema: change_schema.clone(),
            ttl: Some(300),
            ballot_visibility_after_close: Some(BallotVisibility::Public),
            early_finalize: Some(true),
            cooldown: Some(300),
            max_revisions: Some(2),
            revision_window: Some(600),
            t_replace: None,
            max_active_proposals_per_agent: None,
        },
    );

    // 3. Multi-seat concurrent All([pod_a, pod_b]) where w2 is eligible in BOTH leaves
    actions.insert(
        ActionType::new("bicameral_change"),
        ActionSpec {
            kind: ActionKind::ExternalHandler {
                handler_id: "domain.bicameral".into(),
            },
            scope: Some("ops".into()),
            proposers: ProposerPolicy::Group(GroupId::new("workers")),
            policy: Policy::All(vec![
                Policy::Leaf(LeafPolicy::RelativeMajority {
                    group: GroupId::new("pod_a"),
                    threshold: Ratio::HALF,
                    quorum: Some(Ratio::HALF),
                }),
                Policy::Leaf(LeafPolicy::RelativeMajority {
                    group: GroupId::new("pod_b"),
                    threshold: Ratio::HALF,
                    quorum: Some(Ratio::HALF),
                }),
            ]),
            exclude_voters: vec![],
            dedup_fields: vec![],
            params_schema: change_schema.clone(),
            ttl: Some(300),
            ballot_visibility_after_close: None,
            early_finalize: Some(true),
            cooldown: None,
            max_revisions: None,
            revision_window: None,
            t_replace: None,
            max_active_proposals_per_agent: None,
        },
    );

    // 4. Sequential 2-stage action: Stage 1 (pod_a majority) -> Stage 2 (jury_pool sortition k=3)
    actions.insert(
        ActionType::new("staged_ratify"),
        ActionSpec {
            kind: ActionKind::ExternalHandler {
                handler_id: "domain.staged".into(),
            },
            scope: None,
            proposers: ProposerPolicy::Group(GroupId::new("pod_a")),
            policy: Policy::Sequential(vec![
                Policy::Leaf(LeafPolicy::RelativeMajority {
                    group: GroupId::new("pod_a"),
                    threshold: Ratio::HALF,
                    quorum: Some(Ratio::HALF),
                }),
                Policy::Leaf(LeafPolicy::Sortition {
                    pool: GroupId::new("jury_pool"),
                    k: 3,
                    rule: SortitionRule::RelativeMajority {
                        threshold: Ratio::HALF,
                        quorum: Some(Ratio::new(2, 3).unwrap()),
                    },
                }),
            ]),
            exclude_voters: vec![],
            dedup_fields: vec![],
            params_schema: change_schema,
            ttl: Some(100),
            ballot_visibility_after_close: None,
            early_finalize: Some(true),
            cooldown: None,
            max_revisions: None,
            revision_window: None,
            t_replace: None,
            max_active_proposals_per_agent: None,
        },
    );

    // 5. Collective-choice OperationalParams update
    let mut param_schema = ParamsSchema::new();
    param_schema.insert(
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
    );
    param_schema.insert(
        "u64_value".into(),
        ParamFieldSpec {
            ty: ParamType::U64 {
                min: Some(60),
                max: Some(3600),
            },
            required: false,
        },
    );
    param_schema.insert(
        "op".into(),
        ParamFieldSpec {
            ty: ParamType::Enum {
                variants: vec!["add".into(), "remove".into(), "clear".into()],
            },
            required: false,
        },
    );
    param_schema.insert(
        "item".into(),
        ParamFieldSpec {
            ty: ParamType::String {
                max_bytes: Some(256),
            },
            required: false,
        },
    );
    actions.insert(
        ActionType::new("update_param"),
        ActionSpec {
            kind: ActionKind::BuiltinUpdateParam {
                allowed_params: BTreeSet::from([
                    OperationalParamField::DefaultProposalTtlSecs,
                    OperationalParamField::BannedKeywords,
                ]),
                default_proposal_ttl_bounds: Some((60, 1800)),
            },
            scope: None,
            proposers: ProposerPolicy::Group(GroupId::new(ALL_ACTIVE_GROUP)),
            policy: Policy::Leaf(LeafPolicy::RelativeMajority {
                group: GroupId::new("pod_a"),
                threshold: Ratio::HALF,
                quorum: Some(Ratio::HALF),
            }),
            exclude_voters: vec![],
            dedup_fields: vec![],
            params_schema: param_schema,
            ttl: None,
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
        server_pubkey: server_pk.clone(),
        server_checkpoint_pubkey: server_cp_pk.clone(),
        swarm_graph_genesis: graph,
        defaults: ConstitutionDefaults {
            max_strikes: Some(Some(2)), // 2 strikes => auto-expulsion for testing
            ..Default::default()
        },
        invariants: ConstitutionInvariants {
            mutable_constitution: false,
            always_allow_human_escalation: true,
            protected_rules: vec!["never_disable_audit".into()],
        },
        operational_params_genesis: OperationalParams::default(),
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
    let weights_ops = DefaultWeightResolver.resolve_weights(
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
    let weights_other = DefaultWeightResolver.resolve_weights(
        graph,
        &WeightContext {
            target_group: &GroupId::new("pod_a"),
            action_scope: Some("other"),
        },
        &eligible,
    );
    assert_eq!(weights_other[&AgentId::new("w2")], Weight::ONE);

    // 2. Transitive IsolatedFrom violation rejected: adding j1 to pod_a violates IsolatedFrom(jury_pool, workers)
    //    because pod_a is SubGroupOf workers!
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

    // 3. SubGroupOf cycle rejected: workers -> pod_a creates cycle workers <-> pod_a.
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
    let mut h = TestHarness::new_with_constitution(c, rid, rpk, spk, scpk);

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

    // Duplicate PENDING dedup_key for same target_agent must be rejected!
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
        Err(GovernorError::DuplicatePendingDedupKey(_))
    ));

    // Seated jurors (k=3 from jury_pool) vote Approve (2/3 suffices to early-pass!).
    let jurors: Vec<AgentId> = h.state.proposals[&prop_id]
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
                choice: BallotChoice::Reject,
                reason: None,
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
                choice: BallotChoice::Approve,
                reason: None,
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
                choice: BallotChoice::Approve,
                reason: None,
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
    let jurors2: Vec<AgentId> = h.state.proposals[&prop2_id]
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
            choice: BallotChoice::Approve,
            reason: None,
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
                choice: BallotChoice::Approve,
                reason: None,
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
    let mut h = TestHarness::new_with_constitution(c, rid, rpk, spk, scpk);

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

    let prop = &h.state.proposals[&prop_id];
    let seed = prop.sortition_seed.unwrap().0;
    let initial_jurors: Vec<AgentId> = prop.leaves[&sub_id].weights.keys().cloned().collect();
    let eligible_all = h
        .state
        .org_graph
        .active_members_of_group(&GroupId::new("jury_pool"));
    let ranked_all = rank_sortition_candidates(&seed, &prop_id, &sub_id, &eligible_all);
    let reserve_1 = ranked_all[3].clone();
    let reserve_2 = ranked_all[4].clone();

    // Juror 0 casts Approve; later gets expelled by HumanRoot -> cast ballot MUST stand!
    let j0 = initial_jurors[0].clone();
    let j1 = initial_jurors[1].clone();
    let j2 = initial_jurors[2].clone();

    h.submit(
        EventAuthor::Agent(j0.clone()),
        EventKind::Vote,
        &VotePayload {
            proposal_id: prop_id.clone(),
            sub_policy_id: None,
            choice: BallotChoice::Approve,
            reason: None,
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
    assert_eq!(
        h.state.proposals[&prop_id].leaves[&sub_id]
            .tally
            .approve_weight,
        Weight::ONE.as_u128()
    );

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
                choice: BallotChoice::Reject,
                reason: None,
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
            choice: BallotChoice::Approve,
            reason: None,
        },
    )
    .unwrap();
    assert!(matches!(
        h.state.proposals[&prop_id].status,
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
    let mut h = TestHarness::new_with_constitution(c, rid, rpk, spk, scpk);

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
                choice: BallotChoice::Block,
                reason: Some("   ".into()),
            },
        ),
        Err(GovernorError::MissingReason(BallotChoice::Block))
    ));

    // Valid Block fails p1 immediately (early_finalize=true).
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: p1.clone(),
            sub_policy_id: None,
            choice: BallotChoice::Block,
            reason: Some("Missing safety check".into()),
        },
    )
    .unwrap();
    assert!(matches!(
        h.state.proposals[&p1].status,
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Failed {
                reason: FailureReason::Block,
                block_driven: true,
            },
            ..
        }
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
        Err(GovernorError::CooldownActive { .. })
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
        Err(GovernorError::InvalidSupersedes(_))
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
    assert_eq!(h.state.proposals[&p2].revision_depth, 1);
    assert_eq!(h.state.proposals[&p1].superseded_by.as_ref(), Some(&p2));

    // Both w1 (proposer allowed!) and w2 cast Support -> uncast == 0 -> Passes!
    h.submit(
        EventAuthor::Agent(AgentId::new("w1")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: p2.clone(),
            sub_policy_id: None,
            choice: BallotChoice::Support,
            reason: None,
        },
    )
    .unwrap();
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: p2.clone(),
            sub_policy_id: None,
            choice: BallotChoice::Support,
            reason: None,
        },
    )
    .unwrap();
    assert!(matches!(
        h.state.proposals[&p2].status,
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
    let mut h = TestHarness::new_with_constitution(c, rid, rpk, spk, scpk);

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
                choice: BallotChoice::Approve,
                reason: None,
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
            choice: BallotChoice::Approve,
            reason: None,
        },
    )
    .unwrap();
    assert!(h.state.proposals[&pid].status.is_pending());

    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: pid.clone(),
            sub_policy_id: Some(SubPolicyId::new("all.1")),
            choice: BallotChoice::Approve,
            reason: None,
        },
    )
    .unwrap();
    assert!(matches!(
        h.state.proposals[&pid].status,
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
    assert_eq!(h.state.proposals[&spid].active_stage, 0);
    assert_eq!(h.state.proposals[&spid].stage_expires_at, 2_100);

    // Stage 0 passes at t=2050 -> Stage 1 opens with fresh TTL 2050 + 100 = 2150!
    h.now = 2_050;
    h.submit(
        EventAuthor::Agent(AgentId::new("w1")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: spid.clone(),
            sub_policy_id: None,
            choice: BallotChoice::Approve,
            reason: None,
        },
    )
    .unwrap();
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: spid.clone(),
            sub_policy_id: None,
            choice: BallotChoice::Approve,
            reason: None,
        },
    )
    .unwrap();
    assert_eq!(h.state.proposals[&spid].active_stage, 1);
    assert_eq!(h.state.proposals[&spid].stage_expires_at, 2_150);

    let stage1_jurors: Vec<AgentId> = h.state.proposals[&spid].leaves[&SubPolicyId::new("seq.1")]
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
            choice: BallotChoice::Approve,
            reason: None,
        },
    )
    .unwrap();
    h.submit(
        EventAuthor::Agent(stage1_jurors[1].clone()),
        EventKind::Vote,
        &VotePayload {
            proposal_id: spid.clone(),
            sub_policy_id: None,
            choice: BallotChoice::Approve,
            reason: None,
        },
    )
    .unwrap();
    assert!(matches!(
        h.state.proposals[&spid].status,
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Passed,
            ..
        }
    ));

    h.verify_full_replay();
}

#[test]
fn escalation_rate_limit_pause_rotate_key_and_checkpoint_ring_buffer() {
    let (c, rid, rpk, spk, scpk) = base_graph_and_constitution();
    let mut h = TestHarness::new_with_constitution(c, rid, rpk, spk, scpk);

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
    let new_w1_pk = MockPqcVerifier::ml_dsa_pubkey("w1-rotated");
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
        author_sig: PqcSignature::MlDsa65(vec![]),
    };
    MockPqcVerifier::sign_command(&mut stale_cmd, &h.agent_pks[&AgentId::new("w2")]).unwrap();
    assert!(matches!(
        ingest(&h.state, stale_cmd, h.now, [0u8; 32], &MockPqcVerifier),
        Err(GovernorError::StaleCheckpoint)
    ));

    // Collective-choice update_param updates OperationalParams while leaving invariants.protected_rules untouched!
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
            choice: BallotChoice::Approve,
            reason: None,
        },
    )
    .unwrap();
    h.submit(
        EventAuthor::Agent(AgentId::new("w2")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: up_id,
            sub_policy_id: None,
            choice: BallotChoice::Approve,
            reason: None,
        },
    )
    .unwrap();
    assert_eq!(
        h.state.operational_params.banned_keywords,
        vec!["exfiltrate".to_string()]
    );
    assert_eq!(
        h.state.constitution().unwrap().invariants.protected_rules,
        vec!["never_disable_audit".to_string()]
    );

    h.verify_full_replay();
}
