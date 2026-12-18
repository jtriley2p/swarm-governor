//! Dedicated extensibility tests verifying third-party plugin composition on `swarm-governor-core` + `swarm-governor-std`:
//! 1. Custom third-party `VotingRulePlugin` (structured score voting) composed alongside `std.relative_majority`
//!    inside the same `Policy::All` tree.
//! 2. Custom `ActionModule` mutating its own `State.module_state` entry with deterministic `state_root_hash` replay.
//! 3. Fail-closed `verify_event_chain` when a plugin is missing or has a mismatched version in `plugin_manifest`.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::{TestHarness, add_agent, add_group};
use serde::{Deserialize, Serialize};
use swarm_governor_core::crypto::MockSignatureScheme;
use swarm_governor_core::payloads::*;
use swarm_governor_core::*;
use swarm_governor_std::*;

// ---------------------------------------------------------------------------
// Custom third-party VotingRulePlugin: `custom.score_threshold` (structured ballots)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct ScoreRuleConfig {
    min_total_score: u64,
    max_score_per_voter: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct ScoreTally {
    total_score: u64,
    voters_cast: u64,
    eligible_voters: u64,
}

struct CustomScoreRule {
    version: &'static str,
}

impl VotingRulePlugin for CustomScoreRule {
    fn id(&self) -> &'static str {
        "custom.score_threshold"
    }

    fn version(&self) -> &'static str {
        self.version
    }

    fn compile_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        let cfg: ScoreRuleConfig =
            raw.deserialize_into()
                .map_err(|e| GovernorError::InvalidPluginConfig {
                    plugin: self.id().into(),
                    message: e.to_string(),
                })?;
        Ok(CanonicalBytes(to_canonical_cbor(&cfg)?))
    }

    fn validate_config(&self, cfg: &CanonicalBytes) -> Result<(), GovernorError> {
        let parsed: ScoreRuleConfig = from_cbor(cfg.as_slice())?;
        if parsed.max_score_per_voter == 0 || parsed.min_total_score == 0 {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: self.id().into(),
                message: "min_total_score and max_score_per_voter must be > 0".into(),
            });
        }
        Ok(())
    }

    fn ballot_schema(&self, cfg: &CanonicalBytes) -> Result<BallotSchema, GovernorError> {
        let parsed: ScoreRuleConfig = from_cbor(cfg.as_slice())?;
        Ok(BallotSchema::structured(format!(
            "object {{ score: 0..={} }}",
            parsed.max_score_per_voter
        )))
    }

    fn init_tally(
        &self,
        _cfg: &CanonicalBytes,
        weights: &BTreeMap<AgentId, Weight>,
    ) -> Result<CanonicalBytes, GovernorError> {
        let t = ScoreTally {
            total_score: 0,
            voters_cast: 0,
            eligible_voters: weights.len() as u64,
        };
        Ok(CanonicalBytes(to_canonical_cbor(&t)?))
    }

    fn record_ballot(
        &self,
        cfg: &CanonicalBytes,
        tally: &CanonicalBytes,
        ballot: &BallotInput<'_>,
    ) -> Result<CanonicalBytes, GovernorError> {
        let parsed: ScoreRuleConfig = from_cbor(cfg.as_slice())?;
        let mut t: ScoreTally = from_cbor(tally.as_slice())?;
        let score = ballot
            .value
            .as_structured()
            .and_then(|v| v.as_map())
            .and_then(|m| m.get("score"))
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                GovernorError::InvalidBallot("expected structured map { score: u64 }".into())
            })?;
        if score > parsed.max_score_per_voter {
            return Err(GovernorError::InvalidBallot(format!(
                "score {score} exceeds max {}",
                parsed.max_score_per_voter
            )));
        }
        t.total_score = t
            .total_score
            .checked_add(score)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        t.voters_cast += 1;
        Ok(CanonicalBytes(to_canonical_cbor(&t)?))
    }

    fn evaluate(
        &self,
        cfg: &CanonicalBytes,
        tally: &CanonicalBytes,
        ctx: &EvalContext,
    ) -> Result<PolicyOutcome, GovernorError> {
        let parsed: ScoreRuleConfig = from_cbor(cfg.as_slice())?;
        let t: ScoreTally = from_cbor(tally.as_slice())?;
        let remaining = t.eligible_voters.saturating_sub(t.voters_cast);
        let max_possible = t
            .total_score
            .saturating_add(remaining.saturating_mul(parsed.max_score_per_voter));

        if ctx.is_expired || (ctx.early_finalize && remaining == 0) {
            return Ok(if t.total_score >= parsed.min_total_score {
                PolicyOutcome::Passed
            } else {
                PolicyOutcome::Failed(FailureOutcome::non_blocking("score_not_met"))
            });
        }
        if ctx.early_finalize {
            if t.total_score >= parsed.min_total_score {
                return Ok(PolicyOutcome::Passed);
            }
            if max_possible < parsed.min_total_score {
                return Ok(PolicyOutcome::Failed(FailureOutcome::non_blocking(
                    "score_not_met",
                )));
            }
        }
        Ok(PolicyOutcome::Pending)
    }

    fn can_still_pass(
        &self,
        cfg: &CanonicalBytes,
        tally: &CanonicalBytes,
        remaining_active_weight: u128,
        _ctx: &EvalContext,
    ) -> Result<bool, GovernorError> {
        let parsed: ScoreRuleConfig = from_cbor(cfg.as_slice())?;
        let t: ScoreTally = from_cbor(tally.as_slice())?;
        let remaining_voters = (remaining_active_weight / Weight::ONE.as_u128()) as u64;
        Ok(t.total_score
            .saturating_add(remaining_voters.saturating_mul(parsed.max_score_per_voter))
            >= parsed.min_total_score)
    }

    fn summarize_tally(
        &self,
        _cfg: &CanonicalBytes,
        tally: &CanonicalBytes,
    ) -> Result<CanonicalValue, GovernorError> {
        let t: ScoreTally = from_cbor(tally.as_slice())?;
        Ok(CanonicalValue::Map(BTreeMap::from([
            (
                "total_score".into(),
                CanonicalValue::Int(t.total_score as i128),
            ),
            (
                "voters_cast".into(),
                CanonicalValue::Int(t.voters_cast as i128),
            ),
        ])))
    }
}

// ---------------------------------------------------------------------------
// Custom third-party ActionModule: `custom.budget_ledger`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BudgetGenesis {
    initial_credits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BudgetState {
    remaining_credits: u64,
    allocations: BTreeMap<String, u64>,
}

struct CustomBudgetModule;

impl ActionModule for CustomBudgetModule {
    fn id(&self) -> &'static str {
        "custom.budget_ledger"
    }

    fn compile_genesis_config(
        &self,
        raw: &CanonicalValue,
    ) -> Result<CanonicalBytes, GovernorError> {
        let cfg: BudgetGenesis =
            raw.deserialize_into()
                .map_err(|e| GovernorError::InvalidPluginConfig {
                    plugin: self.id().into(),
                    message: e.to_string(),
                })?;
        Ok(CanonicalBytes(to_canonical_cbor(&cfg)?))
    }

    fn validate_genesis_config(
        &self,
        genesis_cfg: &CanonicalBytes,
        _constitution: &Constitution,
    ) -> Result<(), GovernorError> {
        let _: BudgetGenesis = from_cbor(genesis_cfg.as_slice())?;
        Ok(())
    }

    fn init_state(
        &self,
        genesis_cfg: &CanonicalBytes,
        _constitution: &Constitution,
    ) -> Result<Option<CanonicalBytes>, GovernorError> {
        let cfg: BudgetGenesis = from_cbor(genesis_cfg.as_slice())?;
        let st = BudgetState {
            remaining_credits: cfg.initial_credits,
            allocations: BTreeMap::new(),
        };
        Ok(Some(CanonicalBytes(to_canonical_cbor(&st)?)))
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
        state: &State,
        _spec: &ActionSpec,
        _proposer: &AgentId,
        params: &TypedParams,
    ) -> Result<(), GovernorError> {
        let amount = match params.get("credits") {
            Some(TypedValue::U64(n)) if *n > 0 => *n,
            _ => {
                return Err(GovernorError::ActionRejected {
                    module: self.id().into(),
                    message: "credits must be a positive u64".into(),
                });
            }
        };
        let st: BudgetState = from_cbor(
            state
                .module_state_entry(self.id())
                .expect("initialized at genesis")
                .as_slice(),
        )?;
        if amount > st.remaining_credits {
            return Err(GovernorError::ActionRejected {
                module: self.id().into(),
                message: format!(
                    "requested {amount} credits exceeds remaining {}",
                    st.remaining_credits
                ),
            });
        }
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
        let project = match proposal.params.get("project") {
            Some(TypedValue::String(s)) => s.clone(),
            _ => unreachable!("validated by params_schema"),
        };
        let credits = match proposal.params.get("credits") {
            Some(TypedValue::U64(n)) => *n,
            _ => unreachable!("validated by params_schema"),
        };
        let mut st: BudgetState =
            from_cbor(state.module_state_entry(self.id()).unwrap().as_slice())?;
        st.remaining_credits = st.remaining_credits.saturating_sub(credits);
        *st.allocations.entry(project).or_insert(0) += credits;
        state.set_module_state(self.id(), CanonicalBytes(to_canonical_cbor(&st)?));
        ctx.emit_proposal_action(state, proposal, "custom.budget.disburse", 0, effects)?;
        Ok(())
    }

    fn project_state(&self, state: &State) -> Result<Option<CanonicalValue>, GovernorError> {
        let Some(bytes) = state.module_state_entry(self.id()) else {
            return Ok(None);
        };
        let st: BudgetState = from_cbor(bytes.as_slice())?;
        Ok(Some(CanonicalValue::from_serialize(&st)?))
    }
}

#[test]
fn custom_voting_rule_and_action_module_compose_and_fail_closed_on_manifest_mismatch() {
    let mut graph = OrgGraph::new();
    add_group(&mut graph, "reviewers", GroupKind::Pod);
    add_group(&mut graph, "stewards", GroupKind::Council);
    for (id, g) in [
        ("r1", "reviewers"),
        ("r2", "reviewers"),
        ("s1", "stewards"),
        ("s2", "stewards"),
    ] {
        add_agent(&mut graph, id, MockSignatureScheme::ml_dsa_pubkey(id), &[g]);
    }

    // Policy::All mixing `custom.score_threshold` on reviewers + `std.relative_majority` on stewards!
    let score_rule_spec = PluginSpec::from_config(
        "custom.score_threshold",
        &ScoreRuleConfig {
            min_total_score: 12,
            max_score_per_voter: 10,
        },
    )
    .unwrap();
    let std_rule_spec = RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap();

    let params_schema = BTreeMap::from([
        (
            "project".into(),
            ParamFieldSpec {
                ty: ParamType::String {
                    max_bytes: Some(64),
                },
                required: true,
            },
        ),
        (
            "credits".into(),
            ParamFieldSpec {
                ty: ParamType::U64 {
                    min: Some(1),
                    max: Some(1_000),
                },
                required: true,
            },
        ),
    ]);

    let actions = BTreeMap::from([(
        ActionType::new("allocate_credits"),
        ActionSpec {
            module: PluginSpec::empty("custom.budget_ledger"),
            scope: None,
            proposers: GroupId::new(ALL_ACTIVE_GROUP),
            policy: Policy::All(vec![
                Policy::Leaf(LeafPolicy::group("reviewers", score_rule_spec)),
                Policy::Leaf(LeafPolicy::group("stewards", std_rule_spec)),
            ]),
            exclude_voters: vec![],
            guards: vec![],
            params_schema,
            overrides: ActionOverrides {
                ttl: Some(300),
                early_finalize: Some(true),
                ..Default::default()
            },
        },
    )]);

    let root_id = KeyId::new("root-1");
    let root_pk = MockSignatureScheme::slh_dsa_pubkey("root-1");
    let server_pk = MockSignatureScheme::ml_dsa_pubkey("server");
    let server_cp_pk = MockSignatureScheme::slh_dsa_pubkey("server-cp");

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
            protected_rules: vec![],
        },
        module_genesis: BTreeMap::from([(
            "custom.budget_ledger".into(),
            CanonicalBytes(
                to_canonical_cbor(&BudgetGenesis {
                    initial_credits: 500,
                })
                .unwrap(),
            ),
        )]),
        default_guards: vec![],
        actions,
    };

    let custom_engine =
        MockSignatureScheme::register_all(register_std_plugins(GovernorEngine::builder()))
            .with_voting_rule(Arc::new(CustomScoreRule { version: "1" }))
            .with_action_module(Arc::new(CustomBudgetModule))
            .build();

    let mut h = TestHarness::with_engine(
        custom_engine,
        constitution,
        root_id,
        root_pk,
        server_pk,
        server_cp_pk,
        1_000,
    );

    // Propose allocating 600 credits (> 500 remaining) -> custom ActionModule rejects!
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("r1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("allocate_credits"),
                params: TypedParams::from([
                    ("project".into(), TypedValue::String("alpha".into())),
                    ("credits".into(), TypedValue::U64(600)),
                ]),
                supersedes: None,
            },
        ),
        Err(GovernorError::ActionRejected { ref module, .. }) if module == "custom.budget_ledger"
    ));

    // Propose allocating 200 credits -> admitted!
    let (ev, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("r1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("allocate_credits"),
                params: TypedParams::from([
                    ("project".into(), TypedValue::String("alpha".into())),
                    ("credits".into(), TypedValue::U64(200)),
                ]),
                supersedes: None,
            },
        )
        .unwrap();
    let pid = ProposalId::new(format!("prop-{}", ev.seq));

    // Reviewers submit structured score ballots: discrete choice is rejected, out-of-range score rejected.
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("r1")),
            EventKind::Vote,
            &VotePayload {
                proposal_id: pid.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            },
        ),
        Err(GovernorError::InvalidBallot(_))
    ));
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("r1")),
            EventKind::Vote,
            &VotePayload {
                proposal_id: pid.clone(),
                sub_policy_id: None,
                value: BallotValue::structured(CanonicalValue::Map(BTreeMap::from([(
                    "score".into(),
                    CanonicalValue::Int(11),
                )]))),
                reason: None,
                params_hash: None,
            },
        ),
        Err(GovernorError::InvalidBallot(_))
    ));

    // r1 scores 7, r2 scores 6 => total 13 >= 12 (all.0 passes!).
    for (voter, score) in [("r1", 7i128), ("r2", 6i128)] {
        h.submit(
            EventAuthor::Agent(AgentId::new(voter)),
            EventKind::Vote,
            &VotePayload {
                proposal_id: pid.clone(),
                sub_policy_id: None,
                value: BallotValue::structured(CanonicalValue::Map(BTreeMap::from([(
                    "score".into(),
                    CanonicalValue::Int(score),
                )]))),
                reason: None,
                params_hash: None,
            },
        )
        .unwrap();
    }
    assert!(h.state.proposal(&pid).unwrap().status.is_pending());

    // Stewards approve using `std.relative_majority` => Policy::All passes & mutates custom module_state!
    h.submit(
        EventAuthor::Agent(AgentId::new("s1")),
        EventKind::Vote,
        &VotePayload {
            proposal_id: pid.clone(),
            sub_policy_id: None,
            value: BallotValue::choice("approve"),
            reason: None,
            params_hash: None,
        },
    )
    .unwrap();
    let (_, effs) = h
        .submit(
            EventAuthor::Agent(AgentId::new("s2")),
            EventKind::Vote,
            &VotePayload {
                proposal_id: pid.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            },
        )
        .unwrap();
    assert_eq!(effs.len(), 1);
    assert!(matches!(
        h.state.proposal(&pid).unwrap().status,
        ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Passed,
            ..
        }
    ));

    // Verify custom module_state mutated deterministically and replays identically!
    let budget: BudgetState = from_cbor(
        h.state
            .module_state_entry("custom.budget_ledger")
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert_eq!(budget.remaining_credits, 300);
    assert_eq!(budget.allocations.get("alpha"), Some(&200));
    h.verify_full_replay();

    // Fail-closed test 1: stock engine missing custom plugins MUST fail with MissingPlugin.
    let stock_engine =
        MockSignatureScheme::register_all(register_std_plugins(GovernorEngine::builder())).build();
    assert!(matches!(
        stock_engine.verify_event_chain(&h.events),
        Err(GovernorError::MissingPlugin(_))
    ));

    // Fail-closed test 2: engine with mismatched plugin version ("2" vs "1") MUST fail with PluginVersionMismatch!
    let wrong_ver_engine =
        MockSignatureScheme::register_all(register_std_plugins(GovernorEngine::builder()))
            .with_voting_rule(Arc::new(CustomScoreRule { version: "2" }))
            .with_action_module(Arc::new(CustomBudgetModule))
            .build();
    assert!(matches!(
        wrong_ver_engine.verify_event_chain(&h.events),
        Err(GovernorError::PluginVersionMismatch { ref id, ref expected, ref got })
            if id == "custom.score_threshold" && expected == "1" && got == "2"
    ));

    // Fail-closed test 3: engine with different WeightResolver (`core.uniform` vs `std.authority_over`) MUST fail!
    let wrong_weights_engine =
        MockSignatureScheme::register_all(register_std_plugins(GovernorEngine::builder()))
            .with_weight_resolver(Arc::new(UniformWeightResolver))
            .with_voting_rule(Arc::new(CustomScoreRule { version: "1" }))
            .with_action_module(Arc::new(CustomBudgetModule))
            .build();
    assert!(matches!(
        wrong_weights_engine.verify_event_chain(&h.events),
        Err(GovernorError::MissingPlugin(ref id)) if id == WEIGHT_RESOLVER_AUTHORITY_OVER
    ));

    // Fail-closed test 4: engine with mismatched SignatureScheme version MUST fail with PluginVersionMismatch!
    let wrong_sig_ver_engine =
        MockSignatureScheme::register_all(register_std_plugins(GovernorEngine::builder()))
            .with_signature_scheme(Arc::new(MockSignatureScheme::ml_dsa_65().with_version("2")))
            .with_voting_rule(Arc::new(CustomScoreRule { version: "1" }))
            .with_action_module(Arc::new(CustomBudgetModule))
            .build();
    assert!(matches!(
        wrong_sig_ver_engine.verify_event_chain(&h.events),
        Err(GovernorError::PluginVersionMismatch { ref id, ref expected, ref got })
            if id == ALG_ML_DSA_65 && expected == "1" && got == "2"
    ));

    // Fail-closed test 5: engine missing a SignatureScheme referenced in Genesis MUST fail with MissingPlugin!
    let missing_sig_engine = register_std_plugins(GovernorEngine::builder())
        .with_signature_scheme(Arc::new(MockSignatureScheme::slh_dsa()))
        .with_voting_rule(Arc::new(CustomScoreRule { version: "1" }))
        .with_action_module(Arc::new(CustomBudgetModule))
        .build();
    assert!(matches!(
        missing_sig_engine.verify_event_chain(&h.events),
        Err(GovernorError::MissingPlugin(ref id)) if id == ALG_ML_DSA_65
    ));
}

#[test]
fn std_plugins_compile_config_register_agent_escalate_and_active_cap() {
    // 1. Verify CanonicalValue -> compile_config / compile_genesis_config roundtrip (YAML pipeline path).
    let raw_rel = CanonicalValue::Map(BTreeMap::from([
        ("threshold".into(), CanonicalValue::String("2/3".into())),
        ("quorum".into(), CanonicalValue::String("1/2".into())),
    ]));
    let compiled_rel = RelativeMajorityRule.compile_config(&raw_rel).unwrap();
    RelativeMajorityRule.validate_config(&compiled_rel).unwrap();

    let raw_kv = CanonicalValue::Map(BTreeMap::from([(
        "keys".into(),
        CanonicalValue::Map(BTreeMap::from([
            (
                "default_proposal_ttl_secs".into(),
                CanonicalValue::Map(BTreeMap::from([
                    (
                        "type".into(),
                        CanonicalValue::Map(BTreeMap::from([(
                            "u64".into(),
                            CanonicalValue::Map(BTreeMap::from([
                                ("min".into(), CanonicalValue::Int(60)),
                                ("max".into(), CanonicalValue::Int(3600)),
                            ])),
                        )])),
                    ),
                    ("initial".into(), CanonicalValue::Int(300)),
                ])),
            ),
            (
                "banned_keywords".into(),
                CanonicalValue::Map(BTreeMap::from([
                    (
                        "type".into(),
                        CanonicalValue::Map(BTreeMap::from([(
                            "string_list".into(),
                            CanonicalValue::Map(BTreeMap::from([
                                ("max_items".into(), CanonicalValue::Int(64)),
                                ("max_item_bytes".into(), CanonicalValue::Int(256)),
                            ])),
                        )])),
                    ),
                    ("initial".into(), CanonicalValue::Array(vec![])),
                ])),
            ),
        ])),
    )]));
    let compiled_kv = TypedKvActionModule.compile_genesis_config(&raw_kv).unwrap();
    let decoded_kv: TypedKvGenesisConfig = from_cbor(compiled_kv.as_slice()).unwrap();
    assert_eq!(
        decoded_kv.keys["default_proposal_ttl_secs"].initial,
        TypedKvValue::U64(300)
    );

    // 2. Test std.register_agent, std.escalate (Policy::Immediate), and std.active_proposal_cap.
    let mut graph = OrgGraph::new();
    add_group(&mut graph, "workers", GroupKind::Pod);
    add_group(&mut graph, "jury", GroupKind::JuryPool);
    add_agent(
        &mut graph,
        "w1",
        MockSignatureScheme::ml_dsa_pubkey("w1"),
        &["workers"],
    );
    add_agent(
        &mut graph,
        "w2",
        MockSignatureScheme::ml_dsa_pubkey("w2"),
        &["workers"],
    );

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
                    max_bytes: Some(4096),
                },
                required: true,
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
    let esc_schema = BTreeMap::from([(
        "summary".into(),
        ParamFieldSpec {
            ty: ParamType::String {
                max_bytes: Some(256),
            },
            required: true,
        },
    )]);

    let actions = BTreeMap::from([
        (
            ActionType::new("register_worker"),
            ActionSpec {
                module: RegisterAgentActionConfig::spec(std::collections::BTreeSet::from([
                    GroupId::new("workers"),
                ]))
                .unwrap(),
                scope: None,
                proposers: GroupId::new("workers"),
                policy: Policy::Leaf(LeafPolicy::group(
                    "workers",
                    RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::HALF)).unwrap(),
                )),
                exclude_voters: vec![],
                guards: vec![ActiveProposalCapConfig::spec(1).unwrap()],
                params_schema: reg_schema,
                overrides: ActionOverrides::default(),
            },
        ),
        (
            ActionType::new("escalate_proposal"),
            ActionSpec {
                module: EscalateActionModule::action_spec(),
                scope: None,
                proposers: GroupId::new(ALL_ACTIVE_GROUP),
                policy: Policy::Immediate,
                exclude_voters: vec![],
                guards: vec![],
                params_schema: esc_schema,
                overrides: ActionOverrides::default(),
            },
        ),
    ]);

    let mut h = TestHarness::new_mock(
        graph,
        actions,
        ConstitutionDefaults {
            escalation_rate_limit: Some(EscalationRateLimit {
                max_count: 1,
                window_secs: 600,
            }),
            ..Default::default()
        },
        1_000,
    );

    // Propose registering w3 into `jury` (not in allowed_groups) -> rejected!
    let w3_pk = MockSignatureScheme::ml_dsa_pubkey("w3");
    let w3_pk_bytes = w3_pk.as_bytes().to_vec();
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("register_worker"),
                params: TypedParams::from([
                    ("agent_id".into(), TypedValue::AgentId(AgentId::new("w3"))),
                    ("pubkey".into(), TypedValue::Bytes(w3_pk_bytes.clone())),
                    ("groups".into(), TypedValue::StringList(vec!["jury".into()])),
                ]),
                supersedes: None,
            },
        ),
        Err(GovernorError::ImmutableGraphGuardrail(_))
    ));

    // Propose registering w3 into `workers` -> admitted!
    let (ev, _) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("register_worker"),
                params: TypedParams::from([
                    ("agent_id".into(), TypedValue::AgentId(AgentId::new("w3"))),
                    ("pubkey".into(), TypedValue::Bytes(w3_pk_bytes)),
                    (
                        "groups".into(),
                        TypedValue::StringList(vec!["workers".into()]),
                    ),
                ]),
                supersedes: None,
            },
        )
        .unwrap();
    let reg_pid = ProposalId::new(format!("prop-{}", ev.seq));

    // Second concurrent proposal by w1 hits std.active_proposal_cap (max_active = 1)!
    let w4_pk_bytes = MockSignatureScheme::ml_dsa_pubkey("w4").bytes;
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("register_worker"),
                params: TypedParams::from([
                    ("agent_id".into(), TypedValue::AgentId(AgentId::new("w4"))),
                    ("pubkey".into(), TypedValue::Bytes(w4_pk_bytes)),
                    (
                        "groups".into(),
                        TypedValue::StringList(vec!["workers".into()]),
                    ),
                ]),
                supersedes: None,
            },
        ),
        Err(GovernorError::GuardRejected { ref guard, .. }) if guard == GUARD_ACTIVE_PROPOSAL_CAP
    ));

    // Approve w3 registration -> w3 is added as Active member of `workers`.
    for voter in ["w1", "w2"] {
        h.submit(
            EventAuthor::Agent(AgentId::new(voter)),
            EventKind::Vote,
            &VotePayload {
                proposal_id: reg_pid.clone(),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            },
        )
        .unwrap();
    }
    assert!(
        h.state
            .org_graph
            .is_active_member_of(&AgentId::new("w3"), &GroupId::new("workers"))
    );

    // Proposal-routed std.escalate passes immediately and consumes the kernel escalation rate limit!
    let (_, esc_effs) = h
        .submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Proposal,
            &ProposalPayload {
                action_type: ActionType::new("escalate_proposal"),
                params: TypedParams::from([(
                    "summary".into(),
                    TypedValue::String("urgent alert".into()),
                )]),
                supersedes: None,
            },
        )
        .unwrap();
    assert!(matches!(
        esc_effs.as_slice(),
        [Effect::DispatchAction(cmd)] if cmd.handler_id == "builtin.escalate"
    ));

    // Direct EventKind::Escalate by w1 immediately after is rate-limited (shared history)!
    assert!(matches!(
        h.submit(
            EventAuthor::Agent(AgentId::new("w1")),
            EventKind::Escalate,
            &EscalatePayload {
                severity: "high".into(),
                summary: "second alert".into(),
                evidence_refs: vec![],
            },
        ),
        Err(GovernorError::EscalationRateLimited { .. })
    ));

    h.verify_full_replay();
}
