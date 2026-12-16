//! Pure kernel unit tests for `governor-core` (zero dependency on `governor-std`).

use std::collections::BTreeMap;

use governor_core::*;

#[test]
fn weight_decimal_parsing_formatting_and_serde() {
    assert_eq!(Weight::parse_decimal("0").unwrap(), Weight::ZERO);
    assert_eq!(Weight::parse_decimal("1").unwrap(), Weight::ONE);
    assert_eq!(Weight::parse_decimal("1.0").unwrap(), Weight::ONE);
    assert_eq!(Weight::parse_decimal("1.5").unwrap(), Weight(1_500_000));
    assert_eq!(
        Weight::parse_decimal("10.000001").unwrap(),
        Weight(10_000_001)
    );
    assert_eq!(Weight(1_500_000).to_string(), "1.5");
    assert_eq!(Weight(10_000_000).to_string(), "10");

    assert!(Weight::parse_decimal("-1").is_err());
    assert!(Weight::parse_decimal("+1").is_err());
    assert!(Weight::parse_decimal("1.0000001").is_err()); // > 6 decimals
    assert!(Weight::parse_decimal("1.").is_err());
    assert!(Weight::parse_decimal(".5").is_err());
    assert!(Weight::parse_decimal("NaN").is_err());

    // Serde from CanonicalValue string and round-trip through Canonical CBOR.
    let w_from_str: Weight = CanonicalValue::String("2.5".into())
        .deserialize_into()
        .unwrap();
    assert_eq!(w_from_str, Weight(2_500_000));

    let cbor = to_canonical_cbor(&w_from_str).unwrap();
    let w_roundtrip: Weight = from_canonical_cbor(&cbor).unwrap();
    assert_eq!(w_roundtrip, w_from_str);

    // JSON float is strictly rejected.
    assert!(serde_json::from_str::<Weight>("1.5").is_err());
}

#[test]
fn ratio_parsing_gcd_exact_boundaries_and_serde() {
    assert_eq!(Ratio::parse("0.6").unwrap(), Ratio::new(3, 5).unwrap());
    assert_eq!(Ratio::parse("0.8").unwrap(), Ratio::new(4, 5).unwrap());
    assert_eq!(Ratio::parse("4/6").unwrap(), Ratio::new(2, 3).unwrap());
    assert_eq!(Ratio::parse("0/5").unwrap(), Ratio::ZERO);
    assert_eq!(Ratio::parse("1").unwrap(), Ratio::ONE);
    assert_eq!(Ratio::parse("5/7").unwrap(), Ratio::new(5, 7).unwrap());
    assert!(Ratio::parse("6/5").is_err());
    assert!(Ratio::parse("1/0").is_err());
    assert!(Ratio::parse("-1/2").is_err());

    // Serde from CanonicalValue strings, integers 0/1, and CBOR { num, den } roundtrip.
    let r_str: Ratio = CanonicalValue::String("2/3".into())
        .deserialize_into()
        .unwrap();
    assert_eq!(r_str, Ratio::new(2, 3).unwrap());
    let r_one: Ratio = CanonicalValue::Int(1).deserialize_into().unwrap();
    assert_eq!(r_one, Ratio::ONE);
    let r_zero: Ratio = CanonicalValue::Int(0).deserialize_into().unwrap();
    assert_eq!(r_zero, Ratio::ZERO);
    assert!(CanonicalValue::Int(2).deserialize_into::<Ratio>().is_err());
    assert!(serde_json::from_str::<Ratio>("0.5").is_err());

    let cbor = to_canonical_cbor(&r_str).unwrap();
    let r_rt: Ratio = from_canonical_cbor(&cbor).unwrap();
    assert_eq!(r_rt, r_str);

    // Enshrined tie-breaking: 1/2 is STRICT (ties fail), supermajority (> 1/2) is INCLUSIVE.
    assert!(!Ratio::HALF.relative_threshold_met(5, 5).unwrap());
    assert!(Ratio::HALF.relative_threshold_met(6, 5).unwrap());
    assert!(!Ratio::HALF.absolute_threshold_met(5, 10).unwrap());
    assert!(Ratio::HALF.absolute_threshold_met(6, 10).unwrap());

    // Exact repeating / binary-non-terminating fractions (IEEE-754 traps):
    let three_fifths = Ratio::new(3, 5).unwrap();
    assert!(three_fifths.relative_threshold_met(3, 2).unwrap());
    assert!(
        !three_fifths
            .relative_threshold_met(2_999_999, 2_000_001)
            .unwrap()
    );

    let four_fifths = Ratio::new(4, 5).unwrap();
    assert!(
        four_fifths
            .absolute_threshold_met(4_000_000, 5_000_000)
            .unwrap()
    );
    assert!(
        !four_fifths
            .absolute_threshold_met(3_999_999, 5_000_000)
            .unwrap()
    );

    let two_thirds = Ratio::new(2, 3).unwrap();
    assert!(two_thirds.relative_threshold_met(2, 1).unwrap());
    assert!(
        !two_thirds
            .relative_threshold_met(1_999_999, 1_000_001)
            .unwrap()
    );

    let five_sevenths = Ratio::new(5, 7).unwrap();
    assert!(five_sevenths.relative_threshold_met(5, 2).unwrap());
    assert!(!five_sevenths.relative_threshold_met(4, 3).unwrap());
}

#[test]
fn canonical_cbor_and_canonical_value_roundtrip_and_forbid_floats() {
    // RFC 8949 §4.2.1: shorter encoded text key sorts BEFORE longer encoded text key,
    // even when lexicographically larger ("z" < "aa" because 0x61 'z' < 0x62 'a' 'a').
    let mut map1 = BTreeMap::new();
    map1.insert("aa".to_string(), 1u64);
    map1.insert("z".to_string(), 2u64);

    let bytes = to_canonical_cbor(&map1).unwrap();
    let z_pos = bytes.windows(1).position(|w| w == b"z").unwrap();
    let aa_pos = bytes.windows(2).position(|w| w == b"aa").unwrap();
    assert!(
        z_pos < aa_pos,
        "RFC 8949 length-first CBOR map key order violated"
    );

    let decoded: BTreeMap<String, u64> = from_canonical_cbor(&bytes).unwrap();
    assert_eq!(decoded, map1);

    // Floats are strictly rejected.
    assert_eq!(
        to_canonical_cbor(&1.5f64),
        Err(GovernorError::FloatForbidden)
    );
    assert_eq!(
        to_canonical_cbor(&f64::NAN),
        Err(GovernorError::FloatForbidden)
    );
    assert!(serde_json::from_str::<CanonicalValue>("1.25").is_err());

    // CanonicalValue rich AST roundtrips losslessly through Canonical CBOR.
    let mut nested = BTreeMap::new();
    nested.insert("null".into(), CanonicalValue::Null);
    nested.insert("flag".into(), CanonicalValue::Bool(true));
    nested.insert("neg".into(), CanonicalValue::Int(-42));
    nested.insert("big".into(), CanonicalValue::Int(i128::from(u64::MAX)));
    nested.insert("text".into(), CanonicalValue::String("hello".into()));
    nested.insert("raw".into(), CanonicalValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]));
    nested.insert(
        "arr".into(),
        CanonicalValue::Array(vec![
            CanonicalValue::Int(1),
            CanonicalValue::String("two".into()),
        ]),
    );
    let val = CanonicalValue::Map(nested);
    let cbor = val.to_cbor_bytes().unwrap();
    let decoded_val = CanonicalValue::from_cbor_bytes(cbor.as_slice()).unwrap();
    assert_eq!(decoded_val, val);
}

#[test]
fn weighted_combine_boundary_clamping_and_strict_majority_tie_fail() {
    let leaf = || Policy::Leaf(LeafPolicy::group("g", PluginSpec::empty("test.rule")));
    let wc = Policy::WeightedCombine(vec![
        (leaf(), Weight::from_int(2).unwrap()),
        (leaf(), Weight::from_int(2).unwrap()),
        (leaf(), Weight::from_int(1).unwrap()),
    ]);

    // Tie: wc.0 Passed (2), wc.1 Failed(paramount_objection) (2), wc.2 Pending (1).
    let mut outcomes = BTreeMap::new();
    outcomes.insert(SubPolicyId::new("wc.0"), PolicyOutcome::Passed);
    outcomes.insert(
        SubPolicyId::new("wc.1"),
        PolicyOutcome::Failed(FailureOutcome::blocking("paramount_objection")),
    );
    outcomes.insert(SubPolicyId::new("wc.2"), PolicyOutcome::Pending);
    assert_eq!(
        evaluate_policy_tree(&wc, "", &outcomes, true, false).unwrap(),
        PolicyOutcome::Pending
    );

    // Boundary clamping: wc.2 passes => 3/5 > 1/2 => Passed despite wc.1 block!
    outcomes.insert(SubPolicyId::new("wc.2"), PolicyOutcome::Passed);
    assert_eq!(
        evaluate_policy_tree(&wc, "", &outcomes, true, false).unwrap(),
        PolicyOutcome::Passed
    );

    // Exact 50/50 tie MUST fail (strict `pass_weight * 2 > total_weight`).
    let tie_wc = Policy::WeightedCombine(vec![(leaf(), Weight::ONE), (leaf(), Weight::ONE)]);
    let mut tie_outcomes = BTreeMap::new();
    tie_outcomes.insert(SubPolicyId::new("wc.0"), PolicyOutcome::Passed);
    tie_outcomes.insert(
        SubPolicyId::new("wc.1"),
        PolicyOutcome::Failed(FailureOutcome::blocking("paramount_objection")),
    );
    assert_eq!(
        evaluate_policy_tree(&tie_wc, "", &tie_outcomes, true, false).unwrap(),
        PolicyOutcome::Failed(FailureOutcome::blocking("paramount_objection"))
    );
}

#[test]
fn policy_depth_limit_enforced() {
    let mut graph = OrgGraph::new();
    graph.groups.insert(
        GroupId::new("g"),
        GroupNode {
            kind: GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );

    let leaf = Policy::Leaf(LeafPolicy::group("g", PluginSpec::empty("test.rule")));
    // Depth 2: Sequential -> All -> Leaf (VALID)
    let depth2 = Policy::Sequential(vec![Policy::All(vec![leaf.clone()]), leaf.clone()]);
    assert!(depth2.validate(&graph).is_ok());

    // Depth 3: Sequential -> All -> Any -> Leaf (INVALID)
    let depth3 = Policy::Sequential(vec![Policy::All(vec![Policy::Any(vec![leaf])])]);
    assert!(matches!(
        depth3.validate(&graph),
        Err(GovernorError::InvalidPolicy(_))
    ));
}

#[test]
fn mock_signature_scheme_role_and_algorithm_binding() {
    use governor_core::crypto::MockSignatureScheme;

    let scheme = MockSignatureScheme::ecdsa_p384();
    assert!(scheme.supports_role(KeyRole::Agent));
    assert!(scheme.supports_role(KeyRole::HumanRoot));
    assert!(!MockSignatureScheme::ml_dsa_65().supports_role(KeyRole::HumanRoot));
    assert!(!MockSignatureScheme::slh_dsa().supports_role(KeyRole::Agent));

    let pk = MockSignatureScheme::ecdsa_p384_pubkey("agent-1");
    let mut cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("agent-1")),
        author_nonce: 1,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Escalate,
        payload: CanonicalBytes(to_canonical_cbor(&"payload").unwrap()),
        author_sig: Signature::empty("ecdsa-p384"),
    };
    MockSignatureScheme::sign_command(&mut cmd, &pk).unwrap();
    verify_signed_command(&cmd, &pk, &scheme).unwrap();

    // Algorithm mismatch is strictly rejected.
    let wrong_alg_pk = PublicKey::new("ml-dsa-65", pk.bytes.clone());
    assert_eq!(
        verify_signed_command(&cmd, &wrong_alg_pk, &scheme),
        Err(GovernorError::SignatureAlgorithmMismatch)
    );
    assert_eq!(
        verify_signed_command(&cmd, &pk, &MockSignatureScheme::ml_dsa_65()),
        Err(GovernorError::SignatureAlgorithmMismatch)
    );
}

#[test]
fn resolved_proposals_running_digest_ordering_and_serde_roundtrip() {
    use std::sync::Arc;

    use governor_core::crypto::MockSignatureScheme;
    use governor_core::payloads::{GenesisPayload, ProposalPayload, VotePayload};

    struct SimpleRule;
    impl VotingRulePlugin for SimpleRule {
        fn id(&self) -> &'static str {
            "test.simple_rule"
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
            _weights: &BTreeMap<AgentId, Weight>,
        ) -> Result<CanonicalBytes, GovernorError> {
            Ok(CanonicalBytes(to_canonical_cbor(&0u64)?))
        }
        fn record_ballot(
            &self,
            _cfg: &CanonicalBytes,
            tally: &CanonicalBytes,
            ballot: &BallotInput<'_>,
        ) -> Result<CanonicalBytes, GovernorError> {
            let mut votes: u64 = from_cbor(tally.as_slice())?;
            if ballot.value.as_choice() == Some("approve") {
                votes += 1;
            }
            Ok(CanonicalBytes(to_canonical_cbor(&votes)?))
        }
        fn evaluate(
            &self,
            _cfg: &CanonicalBytes,
            tally: &CanonicalBytes,
            _ctx: &EvalContext,
        ) -> Result<PolicyOutcome, GovernorError> {
            let votes: u64 = from_cbor(tally.as_slice())?;
            if votes >= 1 {
                Ok(PolicyOutcome::Passed)
            } else {
                Ok(PolicyOutcome::Pending)
            }
        }
        fn can_still_pass(
            &self,
            _cfg: &CanonicalBytes,
            _tally: &CanonicalBytes,
            _remaining: u128,
            _ctx: &EvalContext,
        ) -> Result<bool, GovernorError> {
            Ok(true)
        }
        fn summarize_tally(
            &self,
            _cfg: &CanonicalBytes,
            tally: &CanonicalBytes,
        ) -> Result<CanonicalValue, GovernorError> {
            let votes: u64 = from_cbor(tally.as_slice())?;
            Ok(CanonicalValue::Int(i128::from(votes)))
        }
    }

    struct SimpleAction;
    impl ActionModule for SimpleAction {
        fn id(&self) -> &'static str {
            "test.simple_action"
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
            _state: &mut State,
            _ctx: &ExecutionContext<'_>,
            _spec: &ActionSpec,
            _proposal: &ProposalState,
            _effects: &mut Vec<Effect>,
        ) -> Result<(), GovernorError> {
            Ok(())
        }
    }

    let engine = MockSignatureScheme::register_all(GovernorEngine::builder())
        .with_voting_rule(Arc::new(SimpleRule))
        .with_action_module(Arc::new(SimpleAction))
        .build();

    let root_pk = MockSignatureScheme::slh_dsa_pubkey("root");
    let srv_pk = MockSignatureScheme::ml_dsa_pubkey("srv");
    let cp_pk = MockSignatureScheme::slh_dsa_pubkey("cp");
    let a1_pk = MockSignatureScheme::ml_dsa_pubkey("a1");

    let mut graph = OrgGraph::new();
    graph.groups.insert(
        GroupId::new("pod"),
        GroupNode {
            kind: GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );
    graph.agents.insert(
        AgentId::new("a1"),
        AgentNode {
            pubkey: a1_pk.clone(),
            status: AgentStatus::Active,
            strikes: 0,
            metadata: BTreeMap::new(),
        },
    );
    graph
        .member_of
        .insert(AgentId::new("a1"), [GroupId::new("pod")].into_iter().collect());

    let mut constitution = Constitution {
        constitution_version: CONSTITUTION_VERSION,
        plugin_manifest: PluginManifest::new(),
        human_root_pubkeys: BTreeMap::from([(KeyId::new("root"), root_pk.clone())]),
        server_pubkey: srv_pk,
        server_checkpoint_pubkey: cp_pk,
        swarm_graph_genesis: graph,
        defaults: ConstitutionDefaults::default(),
        invariants: ConstitutionInvariants {
            mutable_constitution: false,
            always_allow_human_escalation: true,
            protected_rules: vec![],
        },
        module_genesis: BTreeMap::new(),
        default_guards: vec![],
        actions: BTreeMap::from([(
            ActionType::new("op"),
            ActionSpec {
                module: PluginSpec::empty("test.simple_action"),
                scope: None,
                proposers: GroupId::new("pod"),
                policy: Policy::Leaf(LeafPolicy::group("pod", PluginSpec::empty("test.simple_rule"))),
                exclude_voters: vec![],
                guards: vec![],
                params_schema: BTreeMap::new(),
                overrides: ActionOverrides::default(),
            },
        )]),
    };
    engine.populate_manifest(&mut constitution).unwrap();

    let mut state = State::uninitialized();
    let mut events = Vec::new();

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
    let ev0 = engine.ingest(&state, gen_cmd, 100, [0u8; 32]).unwrap();
    let (next, _) = engine.apply_event(&state, &ev0).unwrap();
    state = next;
    events.push(ev0);
    assert_eq!(state.resolved_proposals_digest(), ZERO_HASH);
    assert!(state.constitution_hash().is_some());

    // Submit 2 proposals: prop-1 and prop-2
    for seq_i in 1..=2u64 {
        let mut prop = SignedCommand {
            author: EventAuthor::Agent(AgentId::new("a1")),
            author_nonce: seq_i,
            recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
            kind: EventKind::Proposal,
            payload: CanonicalBytes(
                to_canonical_cbor(&ProposalPayload {
                    action_type: ActionType::new("op"),
                    params: TypedParams::new(),
                    supersedes: None,
                })
                .unwrap(),
            ),
            author_sig: Signature::empty("ml-dsa-65"),
        };
        MockSignatureScheme::sign_command(&mut prop, &a1_pk).unwrap();
        let ev = engine.ingest(&state, prop, 100 + seq_i as i64, [0u8; 32]).unwrap();
        let (next, _) = engine.apply_event(&state, &ev).unwrap();
        state = next;
        events.push(ev);
    }
    assert_eq!(state.pending_proposals.len(), 2);
    assert_eq!(state.resolved_proposals_len(), 0);
    assert_eq!(state.active_proposal_count(&AgentId::new("a1")), 2);

    // Resolve prop-2 first (leaving prop-1 pending) to exercise interleaved AllProposalsIter order.
    let p1 = ProposalId::from_seq(1);
    let p2 = ProposalId::from_seq(2);
    let mut vote = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 3,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: p2.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut vote, &a1_pk).unwrap();
    let ev3 = engine.ingest(&state, vote, 103, [0u8; 32]).unwrap();
    let (next, _) = engine.apply_event(&state, &ev3).unwrap();
    state = next;
    events.push(ev3);

    assert_eq!(state.pending_proposals.len(), 1);
    assert_eq!(state.resolved_proposals_len(), 1);
    assert_eq!(state.proposal_count(), 2);
    assert_eq!(state.active_proposal_count(&AgentId::new("a1")), 1);
    assert!(state.pending_proposal(&p1).is_some());
    assert!(state.resolved_proposal(&p2).is_some());
    assert_ne!(state.resolved_proposals_digest(), ZERO_HASH);

    // AllProposalsIter must yield [prop-1, prop-2] in ascending ProposalId order.
    let ids: Vec<ProposalId> = state.all_proposals().map(|(id, _)| id.clone()).collect();
    assert_eq!(ids, vec![p1.clone(), p2.clone()]);

    // Voting on already-resolved prop-2 must return ProposalNotPending (not UnknownProposal).
    let mut dup_vote = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 4,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: p2.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut dup_vote, &a1_pk).unwrap();
    assert!(matches!(
        engine.ingest(&state, dup_vote, 104, [0u8; 32]),
        Err(GovernorError::ProposalNotPending(id)) if id == p2
    ));

    // Full replay and Canonical CBOR serde roundtrip preserve identical state_root_hash.
    let replayed = engine.verify_event_chain(&events).unwrap();
    assert_eq!(replayed.state_root_hash().unwrap(), state.state_root_hash().unwrap());
    let cbor = to_canonical_cbor(&state).unwrap();
    let deserialized: State = from_cbor(&cbor).unwrap();
    assert_eq!(deserialized, state);
    assert_eq!(
        deserialized.state_root_hash().unwrap(),
        state.state_root_hash().unwrap()
    );
}
