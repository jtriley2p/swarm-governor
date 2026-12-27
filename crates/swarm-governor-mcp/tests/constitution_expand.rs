//! Round-trip YAML keys whose serialized form exceeds the implicit key limit.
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
