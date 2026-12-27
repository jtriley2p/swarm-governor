//! Exercise the authoring boundary through real signed commands and replay.
use std::fs;
use swarm_governor_core::{
    BallotValue, CanonicalBytes, Constitution, Event, EventAuthor, EventKind, GovernorEngine,
    ProposalId, SignedCommand, State, TypedValue, ZERO_HASH,
    payloads::{GenesisPayload, ProposalPayload, VotePayload},
    to_canonical_cbor,
};
use swarm_governor_mcp::{
    EcdsaP384Seed, InMemoryKeyBackend, SigningKeySeed,
    config::{check_constitution, check_with_explanation, expand_constitution},
    parse_constitution_yaml, standard_engine,
};

const SOURCE: &str = include_str!("../../../examples/engineering-teams.yaml");
const CONCRETE: &str = include_str!("fixtures/engineering-teams-concrete.yaml");

fn test_key(index: u8) -> SigningKeySeed {
    EcdsaP384Seed::from_bytes(&[index; 48]).unwrap().into()
}

fn with_explicit_keys(source: &str) -> String {
    let public = |i| hex::encode(test_key(i).public_key().as_bytes());
    let mut yaml = format!(
        "signature_suite: ecdsa-p384\nhuman_root_pubkeys: {{ root: \"{}\" }}\nserver_pubkey: \"{}\"\nserver_checkpoint_pubkey: \"{}\"\n{source}",
        public(1),
        public(2),
        public(3)
    );
    for (i, id) in [
        "director",
        "api_manager",
        "api_coder",
        "api_critic",
        "web_manager",
        "web_coder",
        "web_critic",
    ]
    .iter()
    .enumerate()
    {
        yaml = yaml.replace(
            &format!("id: {id}"),
            &format!("id: {id}, pubkey: \"{}\"", public(i as u8 + 4)),
        );
    }
    yaml
}

fn signed_history(engine: &GovernorEngine, constitution: Constitution) -> Vec<Event> {
    let commands = [
        (
            1,
            EventAuthor::HumanRoot("root".into()),
            EventKind::Genesis,
            to_canonical_cbor(&GenesisPayload { constitution }).unwrap(),
        ),
        (
            6,
            EventAuthor::Agent("api_coder".into()),
            EventKind::Proposal,
            to_canonical_cbor(&ProposalPayload {
                action_type: "api.submit_patch".into(),
                params: [
                    ("key".into(), TypedValue::Enum("api.patch".into())),
                    ("value".into(), TypedValue::String("commit-42".into())),
                ]
                .into(),
                supersedes: None,
            })
            .unwrap(),
        ),
        (
            5,
            EventAuthor::Agent("api_manager".into()),
            EventKind::Vote,
            to_canonical_cbor(&VotePayload {
                proposal_id: ProposalId::from_seq(1),
                sub_policy_id: None,
                value: BallotValue::choice("approve"),
                reason: None,
                params_hash: None,
            })
            .unwrap(),
        ),
    ];
    let mut state = State::uninitialized();
    let mut history = Vec::new();
    for (key, author, kind, payload) in commands {
        let signer = test_key(key);
        let mut cmd = SignedCommand {
            author_nonce: state.expected_next_nonce(&author),
            recent_checkpoint: state.latest_checkpoint_hash().unwrap_or(ZERO_HASH),
            kind,
            author,
            payload: CanonicalBytes(payload),
            author_sig: signer.empty_signature(),
        };
        signer.sign_command(&mut cmd).unwrap();
        let event = engine
            .ingest(&state, cmd, 100 + history.len() as i64, ZERO_HASH)
            .unwrap();
        state = engine.apply_event(&state, &event).unwrap().0;
        history.push(event);
    }
    let replayed = engine.verify_event_chain(&history).unwrap();
    assert_eq!(
        state.state_root_hash().unwrap(),
        replayed.state_root_hash().unwrap()
    );
    let kv = swarm_governor_std::TypedKvActionModule::read_state(&replayed).unwrap();
    assert_eq!(kv.values["api.patch"].as_str(), Some("commit-42"));
    assert_eq!(kv.values["web.patch"].as_str(), Some("none"));
    history
}

#[test]
fn unit_source_expansion_and_explicit_constitution_replay_identically() {
    let engine = standard_engine();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("constitution.yaml");
    fs::write(&path, SOURCE).unwrap();
    let report = check_with_explanation(&path, &engine, Some("api.submit_patch")).unwrap();
    for expected in [
        "7 agents, 7 groups, 5 actions",
        "api.writer  api_coder",
        "api.manager  api_manager (1)",
        "api.patch  string up to 512 bytes",
    ] {
        assert!(report.contains(expected), "{report}");
    }
    let cross = check_with_explanation(&path, &engine, Some("request_cross_review")).unwrap();
    assert!(cross.contains("web.manager  web_manager (1)"));
    assert!(cross.contains("reviews.request"));
    let source = with_explicit_keys(SOURCE);
    fs::write(&path, &source).unwrap();
    let expanded = expand_constitution(&path, &engine).unwrap();
    fs::write(&path, &expanded).unwrap();
    assert_eq!(expanded, expand_constitution(&path, &engine).unwrap());
    assert!(
        check_constitution(&path, &engine)
            .unwrap()
            .contains("0 deferred key checks")
    );
    let compile = |yaml: &str| {
        parse_constitution_yaml(yaml, &InMemoryKeyBackend::new(), &engine)
            .unwrap()
            .0
    };
    let plain = compile(&with_explicit_keys(CONCRETE));
    let expected = to_canonical_cbor(&plain).unwrap();
    let history = signed_history(&engine, plain.clone());
    for yaml in [source, expanded] {
        let result = compile(&yaml);
        assert_eq!(result.plugin_manifest, plain.plugin_manifest);
        assert_eq!(to_canonical_cbor(&result).unwrap(), expected);
        assert_eq!(signed_history(&engine, result), history);
    }
}

#[test]
fn explanation_and_replay_resolve_weights_after_proposer_exclusion() {
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::Arc,
    };
    use swarm_governor_core::{AgentId, OrgGraph, Weight, WeightContext, WeightResolver};

    struct FirstEligible;
    impl WeightResolver for FirstEligible {
        fn id(&self) -> &'static str {
            "test.first_eligible"
        }

        fn resolve_weights(
            &self,
            _: &OrgGraph,
            _: &WeightContext<'_>,
            eligible: &BTreeSet<AgentId>,
        ) -> BTreeMap<AgentId, Weight> {
            eligible
                .iter()
                .take(1)
                .map(|id| (id.clone(), Weight::ONE))
                .collect()
        }
    }

    let engine = swarm_governor_mcp::standard_builder()
        .with_weight_resolver(Arc::new(FirstEligible))
        .build();
    // The coder sorts first in the manager group but cannot vote on their own patch.
    // Both actions share a group and scope, with different eligible sets.
    let source = with_explicit_keys(SOURCE)
        .replace("manager: api_manager", "manager: [api_coder, api_manager]")
        .replace(
            "proposers: { arg: author }",
            "proposers: { arg: author }\n      exclude_voters: [proposer]",
        );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("constitution.yaml");
    fs::write(&path, &source).unwrap();
    let report = check_with_explanation(&path, &engine, Some("api.submit_patch")).unwrap();
    assert!(report.contains("0 warnings"), "{report}");
    assert!(
        report.contains("Voters in api.manager  api_manager (1)"),
        "{report}"
    );
    assert!(report.contains("1 approve (api_manager)"), "{report}");
    let constitution = parse_constitution_yaml(&source, &InMemoryKeyBackend::new(), &engine)
        .unwrap()
        .0;
    signed_history(&engine, constitution);
}
