//! Public check reports reflect genesis membership, plugin defaults and scoped weights.
use std::fs;
use swarm_governor_mcp::{
    config::{check_constitution, check_with_explanation},
    standard_engine,
};

fn report(source: &str, name: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.yaml");
    fs::write(&path, source).unwrap();
    check_with_explanation(&path, &standard_engine(), Some(name)).unwrap()
}

#[test]
fn sequential_examples_use_scoped_weights_and_the_correct_denominator() {
    let source = r#"
swarm_graph_genesis:
  groups: [{id: voters, kind: role}, {id: leads, kind: role}]
  sub_group_of: [{child: leads, parent: voters}]
  agents: [{id: bob, groups: [voters]}, {id: ann, groups: [leads]}]
  authority_over:
    - {source: {agent: ann}, target: voters, weight: "1.5", scope: build}
    - {source: {agent: ann}, target: voters, weight: 4, scope: release}
defaults: {ttl: 200, quorum: "3/4", early_finalize: false}
default_guards: [{kind: std.active_proposal_cap, max_active: 4}]
actions:
  publish:
    module: std.external_handler
    module_config: {handler_id: deployment}
    scope: build
    guards: [{kind: std.active_proposal_cap, max_active: 2}]
    proposers: leads
    policy:
      type: sequential
      stages:
        - type: all
          policies:
            - {type: leaf, group: voters, rule: {kind: std.absolute_threshold, threshold: "2/3"}}
            - {type: leaf, group: voters, rule: {kind: std.relative_majority, threshold: "2/3"}}
        - type: weighted_combine
          children:
            - weight: 2
              policy: {type: leaf, group: voters, rule: {kind: std.consensus}}
            - weight: 1
              policy: {type: leaf, group: voters, rule: {kind: std.sociocracy}}
  notify:
    module: std.external_handler
    module_config: {handler_id: notify}
    proposers: all_active
    policy: {type: immediate}
"#;
    let text = report(source, "publish");
    let mut remaining = text.as_str();
    for expected in [
        "dispatch bindings unchecked",
        "Proposers in leads  ann",
        "\"max_active\":2",
        "Every leaf needs enough voters",
        "Stage 1  200s  early finalization disabled",
        "All children must pass",
        "ann (1.5), bob (1)",
        "1.5/2.5 eligible weight approved",
        "fails (threshold_not_met) at close",
        "quorum 3/4",
        "1.5/1.5 decisive weight approved",
        "2.5/2.5 participated  passes at close",
        "Stage 2  200s",
        "earlier stages passed",
        "Child weight 2",
        "2 support",
        "passes at close",
        "Child weight 1",
        "quorum 0/1",
        "2 consent",
        "passes at close",
    ] {
        remaining = remaining
            .split_once(expected)
            .unwrap_or_else(|| panic!("missing {expected} in {text}"))
            .1;
    }
    assert_eq!(text.matches("std.active_proposal_cap").count(), 1);
    let immediate = report(source, "notify");
    assert!(immediate.contains("Immediate  no ballot"));
    assert!(!immediate.contains("Stage"));
    assert!(!immediate.contains("Example"));
}

#[test]
fn sortition_shortages_account_for_overlapping_and_conditional_exclusions() {
    let source = r#"
swarm_graph_genesis:
  groups: [{id: panel, kind: jury_pool}]
  agents:
    - {id: author}
    - {id: a, groups: [panel]}
    - {id: b, groups: [panel]}
    - {id: c, groups: [panel]}
actions:
  suspend:
    module: std.sanction
    proposers: all_active
    exclude_voters: [proposer, params.target_agent]
    params_schema: {target_agent: AgentId, mode: "enum(suspend)", duration_secs: u64, reason: string}
    policy: {type: sortition, pool: panel, k: 2, rule: {kind: std.absolute_threshold, threshold: "1/2"}}
    t_replace: 45
"#;
    let text = report(source, "suspend");
    for expected in [
        "1 warning",
        "2 seats",
        "replacement timeout 45s",
        "required by std.sanction",
        "Hypothetical equal-weight seats",
        "1/2 eligible weight approved",
        "fails (threshold_not_met)",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    let enough = report(&source.replace("k: 2", "k: 1"), "suspend");
    assert!(enough.contains("0 warnings"), "{enough}");
    let impossible = report(&source.replace("k: 2", "k: 4"), "suspend");
    assert!(impossible.contains("No electorate possible"));
    assert!(!impossible.contains("Example"));
}

#[test]
fn registration_excludes_a_new_id_without_removing_a_genesis_voter() {
    let source = r#"
swarm_graph_genesis:
  groups: [{id: panel, kind: jury_pool}]
  agents: [{id: solo, groups: [panel]}]
actions:
  register:
    module: std.register_agent
    proposers: all_active
    exclude_voters: [params.agent_id]
    params_schema: {agent_id: AgentId, pubkey: bytes, sponsor: AgentId}
    policy: {type: leaf, group: all_active, rule: {kind: std.consensus}}
"#;
    let text = report(source, "register");
    assert!(text.contains("0 warnings"), "{text}");
    assert!(
        text.contains("Exclusions  params.agent_id (new agent)"),
        "{text}"
    );
    assert!(!text.contains("Assuming exclusions"), "{text}");
    assert!(text.contains("1 support"), "{text}");

    let jury = source.replace(
        "type: leaf, group: all_active",
        "type: sortition, pool: panel, k: 1",
    );
    assert!(report(&jury, "register").contains("0 warnings"));
    let impossible = report(&jury.replace("k: 1", "k: 2"), "register");
    assert!(impossible.contains("1 warning") && impossible.contains("No electorate possible"));

    for input in [
        source.replace("params.agent_id]", "params.agent_id, params.sponsor]"),
        source.replace("params.agent_id]", "params.agent_id, proposer]"),
        source.replace(
            "std.register_agent",
            "std.external_handler\n    module_config: {handler_id: h}",
        ),
    ] {
        let text = report(&input, "register");
        assert!(text.contains("1 warning"), "{text}");
    }
}

#[test]
fn genesis_shortages_do_not_invent_a_proposal_or_voters() {
    let source = r#"
swarm_graph_genesis:
  groups: [{id: empty, kind: role}]
  agents: [{id: solo}]
actions:
  stop:
    module: std.external_handler
    module_config: {handler_id: stop}
    proposers: empty
    policy: {type: leaf, group: empty, rule: {kind: std.consensus}}
  start:
    module: std.external_handler
    module_config: {handler_id: start}
    proposers: all_active
    exclude_voters: [proposer]
    policy: {type: leaf, group: all_active, rule: {kind: std.sociocracy}}
"#;
    for action in ["start", "stop"] {
        let text = report(source, action);
        assert!(text.contains("3 warnings"), "{text}");
        assert!(text.contains("No electorate possible at genesis"), "{text}");
        assert!(!text.contains("Example"), "{text}");
    }
}

#[test]
fn shared_electorates_resolve_once_per_group_scope_and_exclusion() {
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::{Arc, Mutex},
    };
    use swarm_governor_core::{
        AgentId, OrgGraph, UniformWeightResolver, Weight, WeightContext, WeightResolver,
    };

    #[derive(Default)]
    struct Counter(Mutex<Vec<(String, String, usize)>>);
    impl WeightResolver for Counter {
        fn id(&self) -> &'static str {
            "test.counter"
        }

        fn resolve_weights(
            &self,
            graph: &OrgGraph,
            ctx: &WeightContext<'_>,
            eligible: &BTreeSet<AgentId>,
        ) -> BTreeMap<AgentId, Weight> {
            self.0.lock().unwrap().push((
                ctx.target_group.to_string(),
                ctx.action_scope.unwrap().into(),
                eligible.len(),
            ));
            UniformWeightResolver.resolve_weights(graph, ctx, eligible)
        }
    }
    let counter = Arc::new(Counter::default());
    let engine = swarm_governor_mcp::standard_builder()
        .with_weight_resolver(counter.clone())
        .build();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.yaml");
    fs::write(&path, r#"
swarm_graph_genesis:
  groups: [{id: leads, kind: role}]
  agents: [{id: a, groups: [leads]}, {id: b}]
policies:
  everyone: {type: leaf, group: all_active, rule: {kind: std.consensus}}
  leaders: {type: leaf, group: leads, rule: {kind: std.consensus}}
actions:
  one: {module: std.escalate, scope: build, proposers: all_active, policy: everyone}
  two: {module: std.escalate, scope: build, proposers: leads, policy: everyone, exclude_voters: [proposer]}
  repeat: {module: std.escalate, scope: build, proposers: leads, policy: everyone, exclude_voters: [proposer]}
  three: {module: std.escalate, scope: build, proposers: all_active, policy: leaders}
  four: {module: std.escalate, scope: release, proposers: all_active, policy: everyone}
"#).unwrap();
    let summary = check_constitution(&path, &engine).unwrap();
    assert!(summary.contains("0 warnings"), "{summary}");
    let calls = counter.0.lock().unwrap();
    assert_eq!(calls.len(), 4, "{calls:?}");
    assert_eq!(calls.iter().collect::<BTreeSet<_>>().len(), 4);
}
