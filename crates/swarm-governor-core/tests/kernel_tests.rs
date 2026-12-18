//! Pure kernel unit tests for `swarm-governor-core` (zero dependency on `swarm-governor-std`).

use std::collections::BTreeMap;

use swarm_governor_core::*;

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
    nested.insert(
        "raw".into(),
        CanonicalValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
    );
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
    use swarm_governor_core::crypto::MockSignatureScheme;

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

    use swarm_governor_core::crypto::MockSignatureScheme;
    use swarm_governor_core::payloads::{GenesisPayload, ProposalPayload, VotePayload};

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
    graph.member_of.insert(
        AgentId::new("a1"),
        [GroupId::new("pod")].into_iter().collect(),
    );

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
                policy: Policy::Leaf(LeafPolicy::group(
                    "pod",
                    PluginSpec::empty("test.simple_rule"),
                )),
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
        let ev = engine
            .ingest(&state, prop, 100 + seq_i as i64, [0u8; 32])
            .unwrap();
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
                params_hash: None,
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
    let mut expanded = state.clone();
    expanded.seed_archive(256);
    let encoded = to_canonical_cbor(&expanded).unwrap();
    let decoded: State = swarm_governor_core::from_canonical_cbor(&encoded).unwrap();
    assert_eq!(decoded, expanded);
    assert_eq!(state.resolved_proposals_len(), 1);
    assert!(decoded.all_proposals().map(|(id, _)| id).is_sorted());
    assert_eq!(
        blake3::hash(&encoded).to_hex().as_str(),
        "c0b5fb150147e0aa005e08faa323d5b7dca8ba4ce75542268ed8935bf60f2b16"
    );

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
                params_hash: None,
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
    assert_eq!(
        replayed.state_root_hash().unwrap(),
        state.state_root_hash().unwrap()
    );
    let cbor = to_canonical_cbor(&state).unwrap();
    let deserialized: State = from_cbor(&cbor).unwrap();
    assert_eq!(deserialized, state);
    assert_eq!(
        deserialized.state_root_hash().unwrap(),
        state.state_root_hash().unwrap()
    );
}

#[test]
fn manifest_weight_resolver_pinning_cross_role_keys_trailing_cbor_durations_and_vote_guards() {
    use std::sync::Arc;
    use swarm_governor_core::crypto::MockSignatureScheme;
    use swarm_governor_core::payloads::{
        EmergencyPausePayload, EmergencyResumePayload, GenesisPayload, ProposalExpiredPayload,
        ProposalPayload, RotateAgentKeyPayload, VotePayload,
    };

    #[derive(Debug, Default)]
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
            _ballot: &BallotInput<'_>,
        ) -> Result<CanonicalBytes, GovernorError> {
            let mut votes: u64 = from_cbor(tally.as_slice())?;
            votes += 1;
            Ok(CanonicalBytes(to_canonical_cbor(&votes)?))
        }
        fn evaluate(
            &self,
            _cfg: &CanonicalBytes,
            tally: &CanonicalBytes,
            ctx: &EvalContext,
        ) -> Result<PolicyOutcome, GovernorError> {
            let votes: u64 = from_cbor(tally.as_slice())?;
            if votes >= 2 {
                Ok(PolicyOutcome::Passed)
            } else if ctx.is_expired {
                Ok(PolicyOutcome::Failed(FailureOutcome::non_blocking(
                    "expired",
                )))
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
            Ok(CanonicalValue::Int(votes as i128))
        }
    }

    #[derive(Debug, Default)]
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

    // M2: Trailing bytes rejected by from_cbor, from_canonical_cbor, and CanonicalValue::from_cbor_bytes.
    let mut with_trailing = to_canonical_cbor(&42u64).unwrap();
    with_trailing.push(0x00);
    assert!(matches!(
        from_cbor::<u64>(&with_trailing),
        Err(GovernorError::CanonicalDecoding(_))
    ));
    assert!(matches!(
        from_canonical_cbor::<u64>(&with_trailing),
        Err(GovernorError::CanonicalDecoding(_))
    ));
    assert!(matches!(
        CanonicalValue::from_cbor_bytes(&with_trailing),
        Err(GovernorError::CanonicalDecoding(_))
    ));
    // CBOR Tag(0, "2026-01-01") must be rejected by CanonicalValue::from_cbor_bytes.
    let tagged_cbor = vec![0xc0, 0x61, b'a'];
    assert!(matches!(
        CanonicalValue::from_cbor_bytes(&tagged_cbor),
        Err(GovernorError::CanonicalDecoding(_))
    ));

    let engine = MockSignatureScheme::register_all(GovernorEngine::builder())
        .with_voting_rule(Arc::new(SimpleRule))
        .with_action_module(Arc::new(SimpleAction))
        .build();

    let root_pk = MockSignatureScheme::ecdsa_p384_pubkey("root");
    let srv_pk = MockSignatureScheme::ecdsa_p384_pubkey("srv");
    let cp_pk = MockSignatureScheme::ecdsa_p384_pubkey("cp");
    let a1_pk = MockSignatureScheme::ecdsa_p384_pubkey("a1");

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
    graph.member_of.insert(
        AgentId::new("a1"),
        [GroupId::new("pod")].into_iter().collect(),
    );

    let make_constitution = || {
        let mut c = Constitution {
            constitution_version: CONSTITUTION_VERSION,
            plugin_manifest: PluginManifest::new(),
            human_root_pubkeys: BTreeMap::from([(KeyId::new("root"), root_pk.clone())]),
            server_pubkey: srv_pk.clone(),
            server_checkpoint_pubkey: cp_pk.clone(),
            swarm_graph_genesis: graph.clone(),
            defaults: ConstitutionDefaults {
                overrides: ActionOverrides {
                    ttl: Some(60),
                    ..Default::default()
                },
                payload_caps: Some(PayloadCaps {
                    max_reason_bytes: 16,
                    ..Default::default()
                }),
                ..Default::default()
            },
            invariants: ConstitutionInvariants::default(),
            module_genesis: BTreeMap::new(),
            default_guards: vec![],
            actions: BTreeMap::from([(
                ActionType::new("op"),
                ActionSpec {
                    module: PluginSpec::empty("test.simple_action"),
                    scope: None,
                    proposers: GroupId::new("pod"),
                    policy: Policy::Leaf(LeafPolicy::group(
                        "pod",
                        PluginSpec::empty("test.simple_rule"),
                    )),
                    exclude_voters: vec![],
                    guards: vec![],
                    params_schema: BTreeMap::new(),
                    overrides: ActionOverrides::default(),
                },
            )]),
        };
        engine.populate_manifest(&mut c).unwrap();
        c
    };

    // C6: Removing weight_resolver from plugin_manifest MUST fail validate_manifest!
    let mut missing_wr = make_constitution();
    missing_wr.plugin_manifest.remove("core.uniform");
    assert!(matches!(
        engine.validate_manifest(&missing_wr),
        Err(GovernorError::InvalidConstitution(_))
    ));

    // M1: Cross-role pubkey collision (agent key == human_root key under ecdsa-p384) MUST fail!
    let mut colliding = make_constitution();
    colliding.server_checkpoint_pubkey = root_pk.clone();
    assert!(matches!(
        colliding.validate_structure(),
        Err(GovernorError::DuplicateOrRevokedPublicKey)
    ));

    // M3: Durations > i64::MAX must fail validate_structure!
    let mut bad_dur = make_constitution();
    bad_dur.defaults.overrides.ttl = Some(u64::MAX);
    assert!(matches!(
        bad_dur.validate_structure(),
        Err(GovernorError::InvalidConstitution(_))
    ));
    let mut bad_window = make_constitution();
    bad_window.defaults.escalation_rate_limit = Some(EscalationRateLimit {
        max_count: 3,
        window_secs: u64::MAX,
    });
    assert!(matches!(
        bad_window.validate_structure(),
        Err(GovernorError::InvalidConstitution(_))
    ));

    // Initialize valid Genesis #0.
    let constitution = make_constitution();
    let mut state = State::uninitialized();
    let mut gen_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap()),
        author_sig: Signature::empty("ecdsa-p384"),
    };
    MockSignatureScheme::sign_command(&mut gen_cmd, &root_pk).unwrap();
    let ev0 = engine.ingest(&state, gen_cmd, 100, [0u8; 32]).unwrap();
    state = engine.apply_event(&state, &ev0).unwrap().0;

    // M1: RotateAgentKey must revoke the replaced key so it cannot be reused.
    let a1_new_pk = MockSignatureScheme::ecdsa_p384_pubkey("a1-v2");
    let mut rot = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::RotateAgentKey,
        payload: CanonicalBytes(
            to_canonical_cbor(&RotateAgentKeyPayload {
                agent_id: AgentId::new("a1"),
                new_pubkey: a1_new_pk.clone(),
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ecdsa-p384"),
    };
    MockSignatureScheme::sign_command(&mut rot, &root_pk).unwrap();
    let ev_rot = engine.ingest(&state, rot, 101, [0u8; 32]).unwrap();
    state = engine.apply_event(&state, &ev_rot).unwrap().0;
    assert!(state.revoked_pubkeys.contains(&a1_pk));
    assert!(matches!(
        state.validate_new_agent_pubkey(&a1_pk),
        Err(GovernorError::DuplicateOrRevokedPublicKey)
    ));
    // Also reject reusing human_root or server_checkpoint pubkey for an agent.
    assert!(matches!(
        state.validate_new_agent_pubkey(&root_pk),
        Err(GovernorError::DuplicateOrRevokedPublicKey)
    ));
    assert!(matches!(
        state.validate_new_agent_pubkey(&cp_pk),
        Err(GovernorError::DuplicateOrRevokedPublicKey)
    ));

    // Create proposal at t=102 (ttl=60 -> stage_expires_at = 162).
    let mut prop = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 1,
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
        author_sig: Signature::empty("ecdsa-p384"),
    };
    MockSignatureScheme::sign_command(&mut prop, &a1_new_pk).unwrap();
    let ev_p = engine.ingest(&state, prop, 102, [0u8; 32]).unwrap();
    let pid = ProposalId::from_seq(ev_p.seq);
    state = engine.apply_event(&state, &ev_p).unwrap().0;
    assert_eq!(state.proposal(&pid).unwrap().stage_expires_at, 162);

    // M9b: Oversized whitespace-padded reason must be rejected BEFORE trimming!
    let mut ws_vote = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 2,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: pid.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: Some(" ".repeat(100)),
                params_hash: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ecdsa-p384"),
    };
    MockSignatureScheme::sign_command(&mut ws_vote, &a1_new_pk).unwrap();
    assert!(matches!(
        engine.ingest(&state, ws_vote, 110, [0u8; 32]),
        Err(GovernorError::ReasonTooLong { len: 100, max: 16 })
    ));

    // C2: Pause at t=120 -> ProposalExpired rejected while paused; Resume at t=220 shifts deadline by +100s -> 262!
    let mut pause = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 2,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::EmergencyPause,
        payload: CanonicalBytes(
            to_canonical_cbor(&EmergencyPausePayload { reason: None }).unwrap(),
        ),
        author_sig: Signature::empty("ecdsa-p384"),
    };
    MockSignatureScheme::sign_command(&mut pause, &root_pk).unwrap();
    let ev_pause = engine.ingest(&state, pause, 120, [0u8; 32]).unwrap();
    state = engine.apply_event(&state, &ev_pause).unwrap().0;

    let mut exp_while_paused = SignedCommand {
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
        author_sig: Signature::empty("ecdsa-p384"),
    };
    MockSignatureScheme::sign_command(&mut exp_while_paused, &srv_pk).unwrap();
    assert!(matches!(
        engine.ingest(&state, exp_while_paused, 200, [0u8; 32]),
        Err(GovernorError::SystemPaused)
    ));

    let mut resume = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 3,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::EmergencyResume,
        payload: CanonicalBytes(
            to_canonical_cbor(&EmergencyResumePayload { reason: None }).unwrap(),
        ),
        author_sig: Signature::empty("ecdsa-p384"),
    };
    MockSignatureScheme::sign_command(&mut resume, &root_pk).unwrap();
    let ev_res = engine.ingest(&state, resume, 220, [0u8; 32]).unwrap();
    state = engine.apply_event(&state, &ev_res).unwrap().0;
    assert_eq!(state.proposal(&pid).unwrap().stage_expires_at, 262);

    // M9a: Late vote at timestamp >= stage_expires_at (262) must be rejected!
    let mut late_vote = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 2,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: pid.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ecdsa-p384"),
    };
    MockSignatureScheme::sign_command(&mut late_vote, &a1_new_pk).unwrap();
    assert!(matches!(
        engine.ingest(&state, late_vote, 262, [0u8; 32]),
        Err(GovernorError::InvalidBallot(_))
    ));
}

#[test]
fn sec_review_core_high_severity_regressions() {
    use std::sync::Arc;
    use swarm_governor_core::crypto::MockSignatureScheme;
    use swarm_governor_core::payloads::{
        GenesisPayload, ProposalPayload, RegisterAgentPayload, VotePayload,
    };
    use swarm_governor_core::plugin::{
        ActionModule, BallotChoiceSpec, BallotInput, BallotPayloadKind, BallotSchema, BallotValue,
        EvalContext, ExecutionContext, PluginManifest, VotingRulePlugin,
    };
    use swarm_governor_core::{
        ActionSpec, ActionType, AgentId, AgentNode, AgentStatus, CONSTITUTION_VERSION,
        CanonicalBytes, Constitution, ConstitutionDefaults, ConstitutionInvariants, Effect,
        EngineBuilder, EventAuthor, EventKind, FAILURE_EXECUTION_FAILED, GovernorEngine, GroupId,
        GroupKind, GroupNode, KeyId, LeafPolicy, MAX_CBOR_DEPTH, OrgGraph, ParamsSchema,
        PluginSpec, Policy, PolicyOutcome, ProposalId, ProposalState, ProposalStatus,
        ResolvedOutcome, Signature, SignedCommand, State, TypedParams, Weight, ZERO_HASH,
    };

    // --- Finding #5a: Deeply nested CBOR and huge array prefix fail cleanly without stack overflow or OOM ---
    let mut deeply_nested = vec![0x81u8; MAX_CBOR_DEPTH + 500];
    deeply_nested.push(0x00);
    assert!(matches!(
        from_cbor::<CanonicalValue>(&deeply_nested),
        Err(GovernorError::CanonicalDecoding(_))
    ));
    assert!(matches!(
        from_canonical_cbor::<CanonicalValue>(&deeply_nested),
        Err(GovernorError::CanonicalDecoding(_))
    ));
    assert!(matches!(
        CanonicalValue::from_cbor_bytes(&deeply_nested),
        Err(GovernorError::CanonicalDecoding(_))
    ));

    let mut deeply_tagged = vec![0xc0u8; MAX_CBOR_DEPTH + 500];
    deeply_tagged.push(0x00);
    assert!(matches!(
        from_cbor::<CanonicalValue>(&deeply_tagged),
        Err(GovernorError::CanonicalDecoding(_))
    ));

    // Malicious huge array length prefix (u32::MAX elements, truncated immediately).
    let huge_len_prefix = vec![0x9a, 0xff, 0xff, 0xff, 0xff];
    assert!(matches!(
        from_cbor::<CanonicalValue>(&huge_len_prefix),
        Err(GovernorError::CanonicalDecoding(_))
    ));

    // --- Setup engine with a FailingAction module for Finding #13 and pure-PQC genesis for Finding #4 ---
    struct InstantPassRule;
    impl VotingRulePlugin for InstantPassRule {
        fn id(&self) -> &'static str {
            "test.instant_pass"
        }
        fn version(&self) -> &'static str {
            "1.0.0"
        }
        fn compile_config(&self, _raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
            Ok(CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?))
        }
        fn validate_config(&self, _cfg: &CanonicalBytes) -> Result<(), GovernorError> {
            Ok(())
        }
        fn ballot_schema(&self, _cfg: &CanonicalBytes) -> Result<BallotSchema, GovernorError> {
            Ok(BallotSchema {
                payload_kind: BallotPayloadKind::DiscreteChoice,
                choices: vec![BallotChoiceSpec {
                    tag: "approve".into(),
                    requires_reason: false,
                    is_blocking: false,
                }],
            })
        }
        fn can_still_pass(
            &self,
            _cfg: &CanonicalBytes,
            _tally: &CanonicalBytes,
            _remaining_active_weight: u128,
            _ctx: &EvalContext,
        ) -> Result<bool, GovernorError> {
            Ok(true)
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
            _ballot: &BallotInput<'_>,
        ) -> Result<CanonicalBytes, GovernorError> {
            let n: u64 = from_cbor(tally.as_slice())?;
            Ok(CanonicalBytes(to_canonical_cbor(&(n + 1))?))
        }
        fn evaluate(
            &self,
            _cfg: &CanonicalBytes,
            tally: &CanonicalBytes,
            ctx: &EvalContext,
        ) -> Result<PolicyOutcome, GovernorError> {
            let n: u64 = from_cbor(tally.as_slice())?;
            if n >= 1 {
                Ok(PolicyOutcome::Passed)
            } else if ctx.is_expired {
                Ok(PolicyOutcome::Failed(FailureOutcome::non_blocking(
                    "expired",
                )))
            } else {
                Ok(PolicyOutcome::Pending)
            }
        }
        fn summarize_tally(
            &self,
            _cfg: &CanonicalBytes,
            _tally: &CanonicalBytes,
        ) -> Result<CanonicalValue, GovernorError> {
            Ok(CanonicalValue::Null)
        }
    }

    struct FailingAction;
    impl ActionModule for FailingAction {
        fn id(&self) -> &'static str {
            "test.failing_action"
        }
        fn version(&self) -> &'static str {
            "1.0.0"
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
            _ctx: &ExecutionContext<'_>,
            _spec: &ActionSpec,
            _proposal: &ProposalState,
            _effects: &mut Vec<Effect>,
        ) -> Result<(), GovernorError> {
            // Mutate state before failing to verify staged rollback!
            state.module_state.insert(
                "dirty.marker".into(),
                CanonicalBytes(to_canonical_cbor(&true)?),
            );
            Err(GovernorError::ActionRejected {
                module: "test.failing_action".into(),
                message: "simulated runtime failure".into(),
            })
        }
    }

    let engine: GovernorEngine = MockSignatureScheme::register_all(EngineBuilder::new())
        .with_voting_rule(Arc::new(InstantPassRule))
        .with_action_module(Arc::new(FailingAction))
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
    graph.member_of.insert(
        AgentId::new("a1"),
        [GroupId::new("pod")].into_iter().collect(),
    );

    let mut constitution = Constitution {
        constitution_version: CONSTITUTION_VERSION,
        plugin_manifest: PluginManifest::new(),
        human_root_pubkeys: BTreeMap::from([(KeyId::new("root"), root_pk.clone())]),
        server_pubkey: srv_pk.clone(),
        server_checkpoint_pubkey: cp_pk,
        swarm_graph_genesis: graph,
        defaults: ConstitutionDefaults::default(),
        invariants: ConstitutionInvariants::default(),
        module_genesis: BTreeMap::new(),
        default_guards: vec![],
        actions: BTreeMap::from([(
            ActionType::new("fail_op"),
            ActionSpec {
                module: PluginSpec::empty("test.failing_action"),
                scope: None,
                proposers: GroupId::new("pod"),
                policy: Policy::Leaf(LeafPolicy::group(
                    "pod",
                    PluginSpec::empty("test.instant_pass"),
                )),
                params_schema: ParamsSchema::new(),
                exclude_voters: vec![],
                guards: vec![],
                overrides: Default::default(),
            },
        )]),
    };
    engine.populate_manifest(&mut constitution).unwrap();
    assert!(!constitution.plugin_manifest.contains_key("ecdsa-p384"));

    // Finding #5c: apply_genesis must reject bad root signature BEFORE full constitution validation.
    let mut bad_const = constitution.clone();
    bad_const.plugin_manifest.clear(); // would fail validate_constitution
    let bad_gen_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(
            to_canonical_cbor(&GenesisPayload {
                constitution: bad_const,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("slh-dsa-sha2-128s"),
    };
    assert!(matches!(
        engine.ingest(&State::uninitialized(), bad_gen_cmd, 100, [0u8; 32]),
        Err(GovernorError::InvalidSignature(_))
    ));

    // Apply valid Genesis #0.
    let mut gen_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap()),
        author_sig: Signature::empty("slh-dsa-sha2-128s"),
    };
    MockSignatureScheme::sign_command(&mut gen_cmd, &root_pk).unwrap();
    let gen_ev = engine
        .ingest(&State::uninitialized(), gen_cmd, 100, [0u8; 32])
        .unwrap();
    let (mut state, _) = engine
        .apply_event(&State::uninitialized(), &gen_ev)
        .unwrap();

    // --- Finding #4: Unpinned SignatureScheme (`ecdsa-p384`) rejected post-Genesis ---
    let mut reg_ecdsa = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::RegisterAgent,
        payload: CanonicalBytes(
            to_canonical_cbor(&RegisterAgentPayload {
                agent_id: AgentId::new("a2"),
                pubkey: MockSignatureScheme::ecdsa_p384_pubkey("a2"),
                groups: [GroupId::new("pod")].into_iter().collect(),
                metadata: BTreeMap::new(),
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("slh-dsa-sha2-128s"),
    };
    MockSignatureScheme::sign_command(&mut reg_ecdsa, &root_pk).unwrap();
    assert!(matches!(
        engine.ingest(&state, reg_ecdsa, 101, [0u8; 32]),
        Err(GovernorError::SignatureAlgorithmMismatch)
    ));

    // --- Finding #5b: ingest() verifies auth/nonce/checkpoint BEFORE parsing ProposalPayload ---
    let bad_nonce_cbor = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 0, // expected 1
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(vec![0xff, 0xff, 0xff]), // invalid CBOR!
        author_sig: Signature::empty("ml-dsa-65"),
    };
    assert!(matches!(
        engine.ingest(&state, bad_nonce_cbor, 101, [0u8; 32]),
        Err(GovernorError::NonceMismatch {
            expected: 1,
            got: 0
        })
    ));

    let unauthed_bad_cbor = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(vec![0xff, 0xff, 0xff]), // invalid CBOR!
        author_sig: Signature::empty("ml-dsa-65"),       // invalid signature!
    };
    assert!(matches!(
        engine.ingest(&state, unauthed_bad_cbor, 101, [0u8; 32]),
        Err(GovernorError::InvalidSignature(_))
    ));

    // --- Finding #13: Passing proposal execution failure archives as `execution_failed`, rolls back mutations, and alerts ---
    let mut prop = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(
            to_canonical_cbor(&ProposalPayload {
                action_type: ActionType::new("fail_op"),
                params: TypedParams::new(),
                supersedes: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut prop, &a1_pk).unwrap();
    let prop_ev = engine.ingest(&state, prop, 102, [0u8; 32]).unwrap();
    let pid = ProposalId::from_seq(prop_ev.seq);
    state = engine.apply_event(&state, &prop_ev).unwrap().0;
    assert!(state.pending_proposals.contains_key(&pid));

    let mut vote = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 2,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: pid.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut vote, &a1_pk).unwrap();
    let vote_ev = engine.ingest(&state, vote, 103, [0u8; 32]).unwrap();
    let (next_state, effects) = engine.apply_event(&state, &vote_ev).unwrap();

    // Must not wedge in pending_proposals!
    assert!(!next_state.pending_proposals.contains_key(&pid));
    // Partial mutation must be rolled back!
    assert!(!next_state.module_state.contains_key("dirty.marker"));
    // Archived as Failed(execution_failed)
    let resolved = next_state.proposal(&pid).expect("archived proposal");
    match &resolved.status {
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Failed(f),
            ..
        } => {
            assert_eq!(f.code, FAILURE_EXECUTION_FAILED);
            assert!(!f.block_driven);
        }
        other => panic!("expected Failed(execution_failed), got {other:?}"),
    }
    // Emitted HumanAlert with code `execution_failed`
    assert!(effects.iter().any(|e| matches!(
        e,
        Effect::HumanAlert { code, proposal_id, .. }
            if code == FAILURE_EXECUTION_FAILED && proposal_id.as_ref() == Some(&pid)
    )));

    // Pin both branches against the pre-extraction canonical transcript.
    let mut expiry = SignedCommand {
        author: EventAuthor::Server,
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::ProposalExpired,
        payload: CanonicalBytes(
            to_canonical_cbor(&payloads::ProposalExpiredPayload {
                proposal_id: pid.clone(),
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut expiry, &srv_pk).unwrap();
    let expiry_ev = engine
        .ingest(
            &state,
            expiry,
            state.pending_proposals[&pid].stage_expires_at,
            [0; 32],
        )
        .unwrap();
    let mut transcript = Vec::new();
    for last in [vote_ev, expiry_ev] {
        let ledger = [gen_ev.clone(), prop_ev.clone(), last];
        let mut replay = State::uninitialized();
        for event in &ledger {
            let (next, ordered) = engine.apply_event(&replay, event).unwrap();
            transcript.push(
                to_canonical_cbor(&(
                    event,
                    next.state_root_hash().unwrap(),
                    ordered,
                    next.proposal(&pid).map(|p| &p.status),
                ))
                .unwrap(),
            );
            replay = next;
        }
        assert!(!replay.pending_proposals.contains_key(&pid));
        assert_eq!(
            engine
                .verify_event_chain(&ledger)
                .unwrap()
                .state_root_hash()
                .unwrap(),
            replay.state_root_hash().unwrap()
        );
    }
    assert_eq!(
        swarm_governor_core::canonical::canonical_hash(&transcript).unwrap(),
        [
            0xa9, 0x52, 0x3c, 0x63, 0x4d, 0x04, 0xf8, 0x2b, 0x55, 0x9b, 0x5d, 0x1c, 0xe7, 0x2b,
            0xfe, 0xb8, 0x35, 0x78, 0xdd, 0xb8, 0x01, 0x53, 0x27, 0x92, 0xda, 0x12, 0x63, 0xf6,
            0xee, 0xa5, 0xce, 0x4a
        ]
    );
}

#[test]
fn sec_review_core_batch3_regressions() {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use swarm_governor_core::constitution::{ActionOverrides, ActionSpec, Constitution};
    use swarm_governor_core::crypto::MockSignatureScheme;
    use swarm_governor_core::graph::{
        AgentNode, AgentStatus, GroupKind, GroupNode, OrgGraph, WeightContext, WeightResolver,
    };
    use swarm_governor_core::payloads::{
        GenesisPayload, JurorReplacedPayload, ProposalPayload, VotePayload,
    };
    use swarm_governor_core::plugin::{
        ActionModule, BallotChoiceSpec, BallotInput, BallotPayloadKind, BallotSchema, BallotValue,
        EvalContext, ExecutionContext, ProposalGuard, ProposalGuardCtx, ProposalResolvedCtx,
        VotingRulePlugin,
    };
    use swarm_governor_core::voting::{LeafPolicy, Policy, PolicyOutcome, VoterTarget};

    // 1. CanonicalValue out-of-range i128 rejected consistently by Serialize, Deserialize, and to_canonical_cbor.
    let too_high = CanonicalValue::Int(i128::from(u64::MAX) + 1);
    let too_low = CanonicalValue::Int(-(1i128 << 64) - 1);
    assert!(to_canonical_cbor(&too_high).is_err());
    assert!(to_canonical_cbor(&too_low).is_err());
    assert!(too_high.to_cbor_bytes().is_err());
    assert!(too_low.to_cbor_bytes().is_err());
    let min_cbor_neg = CanonicalValue::Int(-(1i128 << 64));
    let min_bytes = min_cbor_neg.to_cbor_bytes().unwrap();
    assert_eq!(
        CanonicalValue::from_cbor_bytes(min_bytes.as_slice()).unwrap(),
        min_cbor_neg
    );
    let max_cbor_pos = CanonicalValue::Int(i128::from(u64::MAX));
    let max_bytes = max_cbor_pos.to_cbor_bytes().unwrap();
    assert_eq!(
        CanonicalValue::from_cbor_bytes(max_bytes.as_slice()).unwrap(),
        max_cbor_pos
    );

    // 2. Deep OrgGraph sub_group_of chain validates iteratively without stack overflow,
    //    and cycle detection still catches cycles.
    let mut deep_graph = OrgGraph::new();
    for i in 0..4000usize {
        let gid = GroupId::new(format!("g{i}"));
        deep_graph.groups.insert(
            gid.clone(),
            GroupNode {
                kind: GroupKind::Pod,
                metadata: BTreeMap::new(),
            },
        );
        if i > 0 {
            deep_graph
                .sub_group_of
                .entry(gid)
                .or_default()
                .insert(GroupId::new(format!("g{}", i - 1)));
        }
    }
    deep_graph.validate(Weight::from_int(10).unwrap()).unwrap();
    deep_graph
        .sub_group_of
        .entry(GroupId::new("g0"))
        .or_default()
        .insert(GroupId::new("g3999"));
    assert!(matches!(
        deep_graph.validate(Weight::from_int(10).unwrap()),
        Err(GovernorError::SubGroupCycle(_))
    ));

    // Helper rule that approves on a single "approve" ballot.
    struct SingleApproveRule;
    impl VotingRulePlugin for SingleApproveRule {
        fn id(&self) -> &'static str {
            "test.single_approve"
        }
        fn compile_config(&self, _raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
            Ok(CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?))
        }
        fn validate_config(&self, _cfg: &CanonicalBytes) -> Result<(), GovernorError> {
            Ok(())
        }
        fn ballot_schema(&self, _cfg: &CanonicalBytes) -> Result<BallotSchema, GovernorError> {
            Ok(BallotSchema {
                payload_kind: BallotPayloadKind::DiscreteChoice,
                choices: vec![BallotChoiceSpec {
                    tag: "approve".into(),
                    requires_reason: false,
                    is_blocking: false,
                }],
            })
        }
        fn can_still_pass(
            &self,
            _cfg: &CanonicalBytes,
            _tally: &CanonicalBytes,
            _remaining_active_weight: u128,
            _ctx: &EvalContext,
        ) -> Result<bool, GovernorError> {
            Ok(true)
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
            _ballot: &BallotInput<'_>,
        ) -> Result<CanonicalBytes, GovernorError> {
            let n: u64 = from_canonical_cbor(tally.as_slice())?;
            Ok(CanonicalBytes(to_canonical_cbor(&(n + 1))?))
        }
        fn evaluate(
            &self,
            _cfg: &CanonicalBytes,
            tally: &CanonicalBytes,
            ctx: &EvalContext,
        ) -> Result<PolicyOutcome, GovernorError> {
            let n: u64 = from_canonical_cbor(tally.as_slice())?;
            if n >= 1 {
                Ok(PolicyOutcome::Passed)
            } else if ctx.is_expired {
                Ok(PolicyOutcome::Failed(
                    swarm_governor_core::voting::FailureOutcome::non_blocking("expired"),
                ))
            } else {
                Ok(PolicyOutcome::Pending)
            }
        }
        fn summarize_tally(
            &self,
            _cfg: &CanonicalBytes,
            _tally: &CanonicalBytes,
        ) -> Result<CanonicalValue, GovernorError> {
            Ok(CanonicalValue::Null)
        }
    }

    // Helper module that asserts `state.proposal(&proposal.id).is_some()` during execute,
    // and verifies `validate_genesis_config` is invoked even when omitted from `module_genesis`.
    struct ImmediateCheckModule {
        saw_archived_in_exec: Arc<AtomicBool>,
        saw_genesis_validate: Arc<AtomicBool>,
    }
    impl ActionModule for ImmediateCheckModule {
        fn id(&self) -> &'static str {
            "test.immediate_check"
        }
        fn validate_genesis_config(
            &self,
            genesis_cfg: &CanonicalBytes,
            constitution: &Constitution,
        ) -> Result<(), GovernorError> {
            self.saw_genesis_validate.store(true, Ordering::SeqCst);
            let _ = constitution;
            let val: CanonicalValue = from_canonical_cbor(genesis_cfg.as_slice())?;
            if !val.is_null() {
                return Err(GovernorError::InvalidPluginConfig {
                    plugin: self.id().into(),
                    message: "expected null".into(),
                });
            }
            Ok(())
        }
        fn compile_action_config(
            &self,
            _raw: &CanonicalValue,
        ) -> Result<CanonicalBytes, GovernorError> {
            Ok(CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?))
        }
        fn validate_action_spec(
            &self,
            _c: &Constitution,
            _a: &ActionType,
            _s: &ActionSpec,
        ) -> Result<(), GovernorError> {
            Ok(())
        }
        fn validate_proposal(
            &self,
            _s: &State,
            _spec: &ActionSpec,
            _p: &AgentId,
            _params: &TypedParams,
        ) -> Result<(), GovernorError> {
            Ok(())
        }
        fn execute(
            &self,
            state: &mut State,
            _ctx: &ExecutionContext<'_>,
            _spec: &ActionSpec,
            proposal: &swarm_governor_core::state::ProposalState,
            _effects: &mut Vec<Effect>,
        ) -> Result<(), GovernorError> {
            if state.proposal(&proposal.id).is_some() {
                self.saw_archived_in_exec.store(true, Ordering::SeqCst);
            }
            Ok(())
        }
    }

    struct ArchiveCheckGuard {
        saw_archived_in_guard: Arc<AtomicBool>,
    }
    impl ProposalGuard for ArchiveCheckGuard {
        fn id(&self) -> &'static str {
            "test.archive_check_guard"
        }
        fn compile_config(&self, _raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
            Ok(CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?))
        }
        fn validate_config(
            &self,
            _c: &Constitution,
            _a: Option<(&ActionType, &ActionSpec)>,
            _cfg: &CanonicalBytes,
        ) -> Result<(), GovernorError> {
            Ok(())
        }
        fn on_propose(
            &self,
            _s: &mut State,
            _ctx: &ProposalGuardCtx<'_>,
            _cfg: &CanonicalBytes,
        ) -> Result<(), GovernorError> {
            Ok(())
        }
        fn on_resolved(
            &self,
            state: &mut State,
            ctx: &ProposalResolvedCtx<'_>,
            _cfg: &CanonicalBytes,
        ) -> Result<(), GovernorError> {
            if state.proposal(&ctx.proposal.id).is_some() {
                self.saw_archived_in_guard.store(true, Ordering::SeqCst);
            }
            Ok(())
        }
    }

    let saw_exec = Arc::new(AtomicBool::new(false));
    let saw_gen_val = Arc::new(AtomicBool::new(false));
    let saw_guard = Arc::new(AtomicBool::new(false));

    let engine = GovernorEngine::builder()
        .with_signature_scheme(Arc::new(MockSignatureScheme::ml_dsa_65()))
        .with_signature_scheme(Arc::new(MockSignatureScheme::slh_dsa()))
        .with_voting_rule(Arc::new(SingleApproveRule))
        .with_action_module(Arc::new(ImmediateCheckModule {
            saw_archived_in_exec: Arc::clone(&saw_exec),
            saw_genesis_validate: Arc::clone(&saw_gen_val),
        }))
        .with_proposal_guard(Arc::new(ArchiveCheckGuard {
            saw_archived_in_guard: Arc::clone(&saw_guard),
        }))
        .build();

    let root_pk = MockSignatureScheme::slh_dsa_pubkey("root");
    let srv_pk = MockSignatureScheme::ml_dsa_pubkey("server");
    let cp_pk = MockSignatureScheme::slh_dsa_pubkey("cp");
    let a1_pk = MockSignatureScheme::ml_dsa_pubkey("a1");
    let j1_pk = MockSignatureScheme::ml_dsa_pubkey("j1");
    let j2_pk = MockSignatureScheme::ml_dsa_pubkey("j2");

    let mut graph = OrgGraph::new();
    graph.groups.insert(
        GroupId::new("pod"),
        GroupNode {
            kind: GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );
    graph.groups.insert(
        GroupId::new("empty_grp"),
        GroupNode {
            kind: GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );
    graph.groups.insert(
        GroupId::new("jury"),
        GroupNode {
            kind: GroupKind::JuryPool,
            metadata: BTreeMap::new(),
        },
    );
    for (id, pk, grp) in [
        ("a1", a1_pk.clone(), "pod"),
        ("j1", j1_pk.clone(), "jury"),
        ("j2", j2_pk.clone(), "jury"),
    ] {
        graph.agents.insert(
            AgentId::new(id),
            AgentNode {
                pubkey: pk,
                status: AgentStatus::Active,
                strikes: 0,
                metadata: BTreeMap::new(),
            },
        );
        graph
            .member_of
            .insert(AgentId::new(id), [GroupId::new(grp)].into_iter().collect());
    }

    let null_spec = PluginSpec::new(
        "test.immediate_check",
        CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null).unwrap()),
    );
    let rule_spec = PluginSpec::new(
        "test.single_approve",
        CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null).unwrap()),
    );

    let mut constitution = Constitution {
        constitution_version: CONSTITUTION_VERSION,
        plugin_manifest: BTreeMap::new(),
        human_root_pubkeys: BTreeMap::from([(KeyId::new("root"), root_pk.clone())]),
        server_pubkey: srv_pk.clone(),
        server_checkpoint_pubkey: cp_pk,
        defaults: Default::default(),
        invariants: Default::default(),
        default_guards: vec![],
        swarm_graph_genesis: graph,
        module_genesis: BTreeMap::new(), // Intentionally omit `test.immediate_check`!
        actions: BTreeMap::from([
            (
                ActionType::new("imm_op"),
                ActionSpec {
                    module: null_spec.clone(),
                    scope: None,
                    proposers: GroupId::new("pod"),
                    policy: Policy::Immediate,
                    exclude_voters: vec![],
                    params_schema: BTreeMap::new(),
                    guards: vec![PluginSpec::new(
                        "test.archive_check_guard",
                        CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null).unwrap()),
                    )],
                    overrides: ActionOverrides {
                        ttl: Some(60),
                        t_replace: Some(10),
                        ..Default::default()
                    },
                },
            ),
            (
                ActionType::new("seq_fail_stage2"),
                ActionSpec {
                    module: null_spec.clone(),
                    scope: None,
                    proposers: GroupId::new("pod"),
                    policy: Policy::Sequential(vec![
                        Policy::Leaf(LeafPolicy {
                            target: VoterTarget::Group(GroupId::new("pod")),
                            rule: rule_spec.clone(),
                        }),
                        Policy::All(vec![
                            Policy::Leaf(LeafPolicy {
                                target: VoterTarget::Group(GroupId::new("pod")),
                                rule: rule_spec.clone(),
                            }),
                            Policy::Leaf(LeafPolicy {
                                target: VoterTarget::Group(GroupId::new("empty_grp")),
                                rule: rule_spec.clone(),
                            }),
                        ]),
                    ]),
                    exclude_voters: vec![],
                    params_schema: BTreeMap::new(),
                    guards: vec![],
                    overrides: ActionOverrides {
                        ttl: Some(60),
                        t_replace: Some(10),
                        ..Default::default()
                    },
                },
            ),
            (
                ActionType::new("jury_op"),
                ActionSpec {
                    module: null_spec,
                    scope: None,
                    proposers: GroupId::new("pod"),
                    policy: Policy::Leaf(LeafPolicy {
                        target: VoterTarget::Sortition {
                            pool: GroupId::new("jury"),
                            k: 1,
                        },
                        rule: rule_spec,
                    }),
                    exclude_voters: vec![],
                    params_schema: BTreeMap::new(),
                    guards: vec![],
                    overrides: ActionOverrides {
                        ttl: Some(60),
                        t_replace: Some(10),
                        ..Default::default()
                    },
                },
            ),
        ]),
    };
    engine.populate_manifest(&mut constitution).unwrap();

    // 3. `t_replace == 0` rejected (both defaults and per-action).
    let mut bad_tr_def = constitution.clone();
    bad_tr_def.defaults.overrides.t_replace = Some(0);
    assert!(matches!(
        bad_tr_def.validate_structure(),
        Err(GovernorError::InvalidConstitution(_))
    ));
    let mut bad_tr_act = constitution.clone();
    bad_tr_act
        .actions
        .get_mut(&ActionType::new("imm_op"))
        .unwrap()
        .overrides
        .t_replace = Some(0);
    assert!(matches!(
        bad_tr_act.validate_structure(),
        Err(GovernorError::InvalidConstitution(_))
    ));

    // 4. `validate_constitution` calls `validate_genesis_config` even when module is omitted from `module_genesis`.
    engine.validate_constitution(&constitution).unwrap();
    assert!(saw_gen_val.load(Ordering::SeqCst));

    // Non-null genesis config rejected for module using default/null check.
    let mut bad_mod_gen = constitution.clone();
    bad_mod_gen.module_genesis.insert(
        "test.immediate_check".into(),
        CanonicalBytes(to_canonical_cbor(&42u64).unwrap()),
    );
    assert!(matches!(
        engine.validate_constitution(&bad_mod_gen),
        Err(GovernorError::InvalidPluginConfig { .. })
    ));

    // 5. Cross-registry plugin ID collision rejected in `required_manifest` & `validate_manifest`.
    struct CollidingGuard;
    impl ProposalGuard for CollidingGuard {
        fn id(&self) -> &'static str {
            "test.immediate_check" // collides with ActionModule id!
        }
        fn compile_config(&self, _r: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
            Ok(CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?))
        }
        fn validate_config(
            &self,
            _c: &Constitution,
            _a: Option<(&ActionType, &ActionSpec)>,
            _cfg: &CanonicalBytes,
        ) -> Result<(), GovernorError> {
            Ok(())
        }
        fn on_propose(
            &self,
            _s: &mut State,
            _ctx: &ProposalGuardCtx<'_>,
            _cfg: &CanonicalBytes,
        ) -> Result<(), GovernorError> {
            Ok(())
        }
        fn on_resolved(
            &self,
            _s: &mut State,
            _ctx: &ProposalResolvedCtx<'_>,
            _cfg: &CanonicalBytes,
        ) -> Result<(), GovernorError> {
            Ok(())
        }
    }
    let colliding_engine = GovernorEngine::builder()
        .with_signature_scheme(Arc::new(MockSignatureScheme::ml_dsa_65()))
        .with_signature_scheme(Arc::new(MockSignatureScheme::slh_dsa()))
        .with_voting_rule(Arc::new(SingleApproveRule))
        .with_action_module(Arc::new(ImmediateCheckModule {
            saw_archived_in_exec: Arc::new(AtomicBool::new(false)),
            saw_genesis_validate: Arc::new(AtomicBool::new(false)),
        }))
        .with_proposal_guard(Arc::new(ArchiveCheckGuard {
            saw_archived_in_guard: Arc::new(AtomicBool::new(false)),
        }))
        .with_proposal_guard(Arc::new(CollidingGuard))
        .build();
    assert!(matches!(
        colliding_engine.validate_manifest(&constitution),
        Err(GovernorError::InvalidConstitution(_))
    ));

    // Apply Genesis #0.
    let mut gen_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(
            to_canonical_cbor(&GenesisPayload {
                constitution: constitution.clone(),
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("slh-dsa-sha2-128s"),
    };
    MockSignatureScheme::sign_command(&mut gen_cmd, &root_pk).unwrap();
    let gen_ev = engine
        .ingest(&State::uninitialized(), gen_cmd, 1000, [0u8; 32])
        .unwrap();
    let (mut state, _) = engine
        .apply_event(&State::uninitialized(), &gen_ev)
        .unwrap();

    // 6. Unknown `supersedes` rejected by kernel `apply_proposal`.
    let mut bad_sup = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(
            to_canonical_cbor(&ProposalPayload {
                action_type: ActionType::new("imm_op"),
                params: TypedParams::new(),
                supersedes: Some(ProposalId::new("prop-does-not-exist")),
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut bad_sup, &a1_pk).unwrap();
    assert!(matches!(
        engine.ingest(&state, bad_sup, 1001, [0u8; 32]),
        Err(GovernorError::UnknownProposal(_))
    ));

    // 7. `Policy::Immediate` archives proposal BEFORE `module.execute` and `notify_guards_resolved`,
    //    AND `Some(ServerEventMeta { sortition_seed: None })` is rejected on non-sortition proposals.
    let mut imm_cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(
            to_canonical_cbor(&ProposalPayload {
                action_type: ActionType::new("imm_op"),
                params: TypedParams::new(),
                supersedes: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut imm_cmd, &a1_pk).unwrap();
    let mut forged_meta_ev = engine
        .ingest(&state, imm_cmd.clone(), 1001, [0u8; 32])
        .unwrap();
    forged_meta_ev.server_meta = Some(swarm_governor_core::types::ServerEventMeta {
        sortition_seed: None,
    });
    assert!(matches!(
        engine.apply_event(&state, &forged_meta_ev),
        Err(GovernorError::InvalidServerMeta(_))
    ));

    let imm_ev = engine.ingest(&state, imm_cmd, 1001, [0u8; 32]).unwrap();
    state = engine.apply_event(&state, &imm_ev).unwrap().0;
    assert!(saw_exec.load(Ordering::SeqCst));
    assert!(saw_guard.load(Ordering::SeqCst));

    // 8. Stage 2+ mid-stage `InsufficientEligibleVoters` archives proposal WITHOUT partial Stage 1 leaves.
    let mut seq_cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 2,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(
            to_canonical_cbor(&ProposalPayload {
                action_type: ActionType::new("seq_fail_stage2"),
                params: TypedParams::new(),
                supersedes: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut seq_cmd, &a1_pk).unwrap();
    let seq_ev = engine.ingest(&state, seq_cmd, 1002, [0u8; 32]).unwrap();
    let seq_pid = ProposalId::from_seq(seq_ev.seq);
    state = engine.apply_event(&state, &seq_ev).unwrap().0;

    let mut vote_cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 3,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Vote,
        payload: CanonicalBytes(
            to_canonical_cbor(&VotePayload {
                proposal_id: seq_pid.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut vote_cmd, &a1_pk).unwrap();
    let vote_ev = engine.ingest(&state, vote_cmd, 1003, [0u8; 32]).unwrap();
    state = engine.apply_event(&state, &vote_ev).unwrap().0;
    let archived_seq = state.proposal(&seq_pid).unwrap();
    assert_eq!(archived_seq.active_stage, 0);
    assert!(
        archived_seq.leaves.values().all(|l| l.stage_idx == 0),
        "no partial stage 1 leaves should be persisted on stage 2 failure"
    );

    // 9. `apply_juror_replaced` rejects replacement at or after `stage_expires_at`.
    let mut jury_cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 4,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(
            to_canonical_cbor(&ProposalPayload {
                action_type: ActionType::new("jury_op"),
                params: TypedParams::new(),
                supersedes: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut jury_cmd, &a1_pk).unwrap();
    let jury_ev = engine.ingest(&state, jury_cmd, 1004, [7u8; 32]).unwrap();
    let jury_pid = ProposalId::from_seq(jury_ev.seq);
    state = engine.apply_event(&state, &jury_ev).unwrap().0;
    let leaf = state
        .pending_proposal(&jury_pid)
        .unwrap()
        .leaves
        .values()
        .next()
        .unwrap();
    let sub_id = state
        .pending_proposal(&jury_pid)
        .unwrap()
        .leaves
        .keys()
        .next()
        .unwrap()
        .clone();
    let seated = leaf.weights.keys().next().unwrap().clone();
    let reserve = if seated == AgentId::new("j1") {
        AgentId::new("j2")
    } else {
        AgentId::new("j1")
    };
    let mut rep_cmd = SignedCommand {
        author: EventAuthor::Server,
        author_nonce: 1,
        recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::JurorReplaced,
        payload: CanonicalBytes(
            to_canonical_cbor(&JurorReplacedPayload {
                proposal_id: jury_pid.clone(),
                sub_policy_id: sub_id,
                old_juror: seated,
                new_juror: reserve,
                reason: swarm_governor_core::types::JurorReplacementReason::SilentTimeout,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut rep_cmd, &srv_pk).unwrap();
    // stage_expires_at = 1004 + 60 = 1064; attempt replacement at 1064 must fail!
    assert!(matches!(
        engine.ingest(&state, rep_cmd, 1064, [0u8; 32]),
        Err(GovernorError::InvalidJurorReplacement(_))
    ));

    // 10. WeightResolver returning an ineligible voter is rejected fail-closed.
    struct RogueWeightResolver;
    impl WeightResolver for RogueWeightResolver {
        fn id(&self) -> &'static str {
            "test.rogue_weights"
        }
        fn resolve_weights(
            &self,
            _graph: &OrgGraph,
            _ctx: &WeightContext<'_>,
            _eligible: &BTreeSet<AgentId>,
        ) -> BTreeMap<AgentId, Weight> {
            BTreeMap::from([(AgentId::new("j1"), Weight::ONE)]) // not in `pod`!
        }
    }
    let rogue_engine = GovernorEngine::builder()
        .with_signature_scheme(Arc::new(MockSignatureScheme::ml_dsa_65()))
        .with_signature_scheme(Arc::new(MockSignatureScheme::slh_dsa()))
        .with_weight_resolver(Arc::new(RogueWeightResolver))
        .with_voting_rule(Arc::new(SingleApproveRule))
        .with_action_module(Arc::new(ImmediateCheckModule {
            saw_archived_in_exec: Arc::new(AtomicBool::new(false)),
            saw_genesis_validate: Arc::new(AtomicBool::new(false)),
        }))
        .with_proposal_guard(Arc::new(ArchiveCheckGuard {
            saw_archived_in_guard: Arc::new(AtomicBool::new(false)),
        }))
        .build();
    let mut rogue_const = constitution;
    rogue_engine.populate_manifest(&mut rogue_const).unwrap();
    let mut rg_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(KeyId::new("root")),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(
            to_canonical_cbor(&GenesisPayload {
                constitution: rogue_const,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("slh-dsa-sha2-128s"),
    };
    MockSignatureScheme::sign_command(&mut rg_cmd, &root_pk).unwrap();
    let rg_ev = rogue_engine
        .ingest(&State::uninitialized(), rg_cmd, 1000, [0u8; 32])
        .unwrap();
    let (rg_state, _) = rogue_engine
        .apply_event(&State::uninitialized(), &rg_ev)
        .unwrap();
    let mut rp_cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("a1")),
        author_nonce: 1,
        recent_checkpoint: rg_state.latest_checkpoint_hash().unwrap(),
        kind: EventKind::Proposal,
        payload: CanonicalBytes(
            to_canonical_cbor(&ProposalPayload {
                action_type: ActionType::new("seq_fail_stage2"),
                params: TypedParams::new(),
                supersedes: None,
            })
            .unwrap(),
        ),
        author_sig: Signature::empty("ml-dsa-65"),
    };
    MockSignatureScheme::sign_command(&mut rp_cmd, &a1_pk).unwrap();
    assert!(matches!(
        rogue_engine.ingest(&rg_state, rp_cmd, 1001, [0u8; 32]),
        Err(GovernorError::InvalidPolicy(_))
    ));

    // 11. Escalation rate-limit at `i64::MIN` cannot bypass via saturating_sub.
    let mut esc_state = state.clone();
    let max_esc = esc_state
        .constitution()
        .unwrap()
        .escalation_rate_limit()
        .max_count;
    for _ in 0..max_esc {
        esc_state
            .record_escalation(&AgentId::new("a1"), i64::MIN)
            .unwrap();
    }
    assert!(matches!(
        esc_state.record_escalation(&AgentId::new("a1"), i64::MIN),
        Err(GovernorError::EscalationRateLimited { .. })
    ));

    // 12. Checked seq/nonce overflow returns ArithmeticOverflow instead of panicking/wrapping.
    let mut overflow_state = state;
    overflow_state.last_seq = u64::MAX;
    assert!(matches!(
        overflow_state.checked_next_seq(),
        Err(GovernorError::ArithmeticOverflow)
    ));
    overflow_state
        .author_nonces
        .insert(EventAuthor::Agent(AgentId::new("a1")), u64::MAX);
    assert!(matches!(
        overflow_state.checked_expected_next_nonce(&EventAuthor::Agent(AgentId::new("a1"))),
        Err(GovernorError::ArithmeticOverflow)
    ));
}

#[test]
fn sec_diff_audit_post_exec_revoked_and_cross_role_pubkey_rejected() {
    use std::sync::Arc;
    use swarm_governor_core::crypto::MockSignatureScheme;
    use swarm_governor_core::payloads::{GenesisPayload, ProposalPayload};

    struct InjectPubkeyModule(PublicKey);
    impl ActionModule for InjectPubkeyModule {
        fn id(&self) -> &'static str {
            "test.inject_pubkey"
        }
        fn compile_action_config(
            &self,
            _raw: &CanonicalValue,
        ) -> Result<CanonicalBytes, GovernorError> {
            Ok(CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?))
        }
        fn validate_action_spec(
            &self,
            _c: &Constitution,
            _a: &ActionType,
            _s: &ActionSpec,
        ) -> Result<(), GovernorError> {
            Ok(())
        }
        fn validate_proposal(
            &self,
            _s: &State,
            _spec: &ActionSpec,
            _p: &AgentId,
            _params: &TypedParams,
        ) -> Result<(), GovernorError> {
            Ok(())
        }
        fn execute(
            &self,
            state: &mut State,
            _ctx: &ExecutionContext<'_>,
            _spec: &ActionSpec,
            _proposal: &swarm_governor_core::state::ProposalState,
            _effects: &mut Vec<Effect>,
        ) -> Result<(), GovernorError> {
            state.org_graph.agents.insert(
                AgentId::new("injected"),
                AgentNode {
                    pubkey: self.0.clone(),
                    status: AgentStatus::Active,
                    strikes: 0,
                    metadata: BTreeMap::new(),
                },
            );
            state.org_graph.member_of.insert(
                AgentId::new("injected"),
                [GroupId::new("pod")].into_iter().collect(),
            );
            Ok(())
        }
    }

    let server_pk = MockSignatureScheme::ml_dsa_pubkey("server");
    let cp_pk = MockSignatureScheme::slh_dsa_pubkey("cp");
    let hr_pk = MockSignatureScheme::slh_dsa_pubkey("root");
    let a1_pk = MockSignatureScheme::ml_dsa_pubkey("a1");
    let revoked_pk = MockSignatureScheme::ml_dsa_pubkey("revoked");

    for (label, bad_pk) in [
        ("server_cross_role", server_pk.clone()),
        ("revoked", revoked_pk.clone()),
    ] {
        let engine = GovernorEngine::builder()
            .with_signature_scheme(Arc::new(MockSignatureScheme::ml_dsa_65()))
            .with_signature_scheme(Arc::new(MockSignatureScheme::slh_dsa()))
            .with_action_module(Arc::new(InjectPubkeyModule(bad_pk)))
            .build();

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
        graph.member_of.insert(
            AgentId::new("a1"),
            [GroupId::new("pod")].into_iter().collect(),
        );

        let mut constitution = Constitution {
            constitution_version: CONSTITUTION_VERSION,
            plugin_manifest: BTreeMap::new(),
            human_root_pubkeys: BTreeMap::from([(KeyId::new("root"), hr_pk.clone())]),
            server_pubkey: server_pk.clone(),
            server_checkpoint_pubkey: cp_pk.clone(),
            defaults: Default::default(),
            invariants: Default::default(),
            default_guards: vec![],
            swarm_graph_genesis: graph,
            module_genesis: BTreeMap::new(),
            actions: BTreeMap::from([(
                ActionType::new("inject"),
                ActionSpec {
                    module: PluginSpec::new(
                        "test.inject_pubkey",
                        CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null).unwrap()),
                    ),
                    scope: None,
                    proposers: GroupId::new("pod"),
                    policy: Policy::Immediate,
                    exclude_voters: vec![],
                    params_schema: BTreeMap::new(),
                    guards: vec![],
                    overrides: ActionOverrides::default(),
                },
            )]),
        };
        engine.populate_manifest(&mut constitution).unwrap();

        let mut g_cmd = SignedCommand {
            kind: EventKind::Genesis,
            author: EventAuthor::HumanRoot(KeyId::new("root")),
            author_nonce: 0,
            recent_checkpoint: ZERO_HASH,
            payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap()),
            author_sig: Signature::empty("slh-dsa-sha2-128s"),
        };
        MockSignatureScheme::sign_command(&mut g_cmd, &hr_pk).unwrap();
        let g_ev = engine
            .ingest(&State::uninitialized(), g_cmd, 1000, [0u8; 32])
            .unwrap();
        let (mut state, _) = engine.apply_event(&State::uninitialized(), &g_ev).unwrap();
        state.revoked_pubkeys.insert(revoked_pk.clone());

        let mut p_cmd = SignedCommand {
            kind: EventKind::Proposal,
            author: EventAuthor::Agent(AgentId::new("a1")),
            author_nonce: 1,
            recent_checkpoint: state.latest_checkpoint_hash().unwrap(),
            payload: CanonicalBytes(
                to_canonical_cbor(&ProposalPayload {
                    action_type: ActionType::new("inject"),
                    params: TypedParams::new(),
                    supersedes: None,
                })
                .unwrap(),
            ),
            author_sig: Signature::empty("ml-dsa-65"),
        };
        MockSignatureScheme::sign_command(&mut p_cmd, &a1_pk).unwrap();
        let res = engine.ingest(&state, p_cmd, 1001, [0u8; 32]);
        assert!(
            matches!(res, Err(GovernorError::DuplicateOrRevokedPublicKey)),
            "{label}: expected DuplicateOrRevokedPublicKey, got {res:?}"
        );
    }
}
