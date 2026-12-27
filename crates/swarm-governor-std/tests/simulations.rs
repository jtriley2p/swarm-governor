//! In-memory paper scenario simulations running through `swarm_governor_std` with mock signatures.

mod common;

use std::collections::BTreeMap;

use common::{TestHarness, add_agent, add_group, sanction_schema};
use swarm_governor_core::crypto::MockSignatureScheme;
use swarm_governor_core::payloads::*;
use swarm_governor_core::*;
use swarm_governor_std::*;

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
