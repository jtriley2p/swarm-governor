//! Expansion and round-trip behavior for generated and quoted YAML keys.
use std::fs;
use swarm_governor_mcp::{config::expand_constitution, standard_engine};

fn round_trip(source: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.yaml");
    let engine = standard_engine();
    fs::write(&path, source).unwrap();
    let expanded = expand_constitution(&path, &engine).unwrap();
    fs::write(&path, &expanded).unwrap();
    assert_eq!(expand_constitution(&path, &engine).unwrap(), expanded);
    expanded
}

#[test]
fn generated_dotted_action_names_can_exceed_the_simple_key_limit() {
    let unit = "u".repeat(550);
    let action = "a".repeat(550);
    let expanded = round_trip(&format!(
        r#"swarm_graph_genesis: {{agents: [{{id: author}}]}}
templates:
  team:
    roles: [lead]
    actions:
      {action}:
        module: std.escalate
        proposers: lead
        policy: {{type: immediate}}
units:
  {unit}: {{template: team, members: {{lead: author}}}}
"#
    ));
    assert!(expanded.contains(&format!("{unit}.{action}")));
}

#[test]
fn quoting_and_escapes_count_towards_the_simple_key_limit() {
    // Single-quoted YAML needs no backslash escaping, but JSON quoting doubles each one.
    let key = "\\".repeat(512);
    let expanded = round_trip(&format!(
        r#"swarm_graph_genesis:
  agents:
    - id: author
      metadata:
        '{key}': present
        other: retained
actions: {{}}
"#
    ));
    assert!(expanded.contains(&serde_json::to_string(&key).unwrap()));
}

#[test]
fn equivalent_authority_edges_expand_independently_of_order() {
    let expand = |first, second| {
        round_trip(&format!(
            r#"swarm_graph_genesis:
  agents: [{{id: a, groups: [team]}}]
  groups: [{{id: team, kind: role}}]
  authority_over:
    - {{source: {{agent: a}}, target: team, weight: {first}}}
    - {{source: {{agent: a}}, target: team, weight: {second}}}
actions: {{}}
"#
        ))
    };
    assert_eq!(expand("1", "'1.0'"), expand("'1.0'", "1"));
}

#[test]
fn local_keys_and_global_groups_are_resolved_without_string_substitution() {
    let yaml = r#"
swarm_graph_genesis:
  agents: [{id: one, groups: [office]}]
  groups: [{id: office, kind: role}]
templates:
  team:
    roles: [lead]
    keys: {doc: {type: {string: {}}, initial: "null"}}
    actions:
      save:
        module: std.typed_kv
        module_config: {allowed_keys: [{local_key: doc}]}
        proposers: {global: office}
        policy: {type: leaf, group: lead, rule: {kind: std.consensus}}
        params_schema: {param: {type: enum, variants: [{local_key: doc}]}, value: string}
units:
  api: {template: team, members: {lead: one}}
"#;
    let expanded = round_trip(yaml);
    assert!(
        expanded.contains("api.doc")
            && expanded.contains("api.lead")
            && expanded.contains("initial: \"null\""),
        "{expanded}"
    );
}
