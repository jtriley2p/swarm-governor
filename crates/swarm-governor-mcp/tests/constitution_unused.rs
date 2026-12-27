//! Validation of declarations that have no concrete action at genesis.
use std::fs;
use swarm_governor_mcp::{config::check_constitution, standard_engine};

fn check(declarations: &str) -> Result<String, String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.yaml");
    let source =
        format!("swarm_graph_genesis: {{agents: [{{id: bob}}]}}\nactions: {{}}\n{declarations}");
    fs::write(&path, source).unwrap();
    check_constitution(&path, &standard_engine()).map_err(|e| e.to_string())
}

#[track_caller]
fn rejects(source: &str, code: &str) {
    let err = check(source).unwrap_err();
    assert!(err.contains(code), "missing {code} in {err}");
}

#[test]
fn unused_templates_validate_the_effective_guard_set() {
    let source = r#"
default_guards: [{kind: std.dedup_key, fields: [ticket]}]
action_templates:
  alert:
    parameters: {}
    body:
      module: std.escalate
      proposers: all_active
      policy: {type: immediate}
      params_schema: {subject: string}
"#;
    let err = check(source).unwrap_err();
    assert!(
        err.contains("action_templates.alert.body") && err.contains("ticket"),
        "{err}"
    );
    check(&format!(
        "{source}      guards: [{{kind: std.dedup_key, fields: [subject]}}]\n"
    ))
    .unwrap();
}

const EDIT: &str = r#"
action_templates:
  edit:
    parameters: {target: kv_key}
    body:
      module: std.typed_kv
      module_config: {allowed_keys: [{arg: target}]}
      proposers: all_active
      policy: {type: immediate}
      params_schema: {key: string}
"#;

#[test]
fn unbound_key_still_needs_a_possible_mutation() {
    let source = EDIT;
    rejects(source, "E_KV_VALUE");
    let clear = source.replace("key: string", "key: string, op: enum(clear)");
    check(&clear).unwrap();
    let no_key = clear.replace("key: string", "key: {type: string, max_bytes: 0}");
    rejects(&no_key, "E_KV_KEY_SET");
}

#[test]
fn unused_unit_checks_known_local_keys_and_bound_action_arguments() {
    let source = r#"
action_templates:
  set:
    parameters: {output: kv_key}
    body:
      module: std.typed_kv
      module_config: {allowed_keys: [{arg: output}]}
      proposers: all_active
      policy: {type: immediate}
      params_schema: {param: {type: string, max_bytes: 6}, value: u64}
templates:
  team:
    roles: [lead]
    keys: {flag: {type: bool, initial: true}}
    actions:
      update: {use: set, with: {output: flag}}
"#;
    let err = check(source).unwrap_err();
    assert!(
        err.contains("templates.team.actions.update") && err.contains("E_KV_VALUE"),
        "{err}"
    );
    // The shortest possible binding is 'a.flag'. Neither placeholder's
    // spelling should disqualify a valid short name.
    let valid = source.replace("value: u64", "value: bool");
    check(&valid).unwrap();
    check(&format!(
        "{valid}units: {{a: {{template: team, members: {{lead: bob}}}}}}\n"
    ))
    .unwrap();
}

#[test]
fn unused_local_key_can_match_a_future_qualified_literal() {
    let source = r#"
templates:
  team:
    roles: [lead]
    keys: {flag: {type: bool, initial: true}}
    actions:
      update:
        module: std.typed_kv
        module_config: {allowed_keys: [{local_key: flag}]}
        proposers: lead
        policy: {type: immediate}
        params_schema: {key: enum(api.flag), value: bool}
"#;
    check(source).unwrap();
    rejects(&source.replace("api.flag", "api.typo"), "E_KV_KEY_SET");
    rejects(&source.replace("value: bool", "value: u64"), "E_KV_VALUE");
}

#[test]
fn unused_actions_check_global_keys_and_disjoint_enums() {
    let source = r#"
modules:
  std.typed_kv:
    keys: {count: {type: {u64: {min: 5}}, initial: 5}}
action_templates:
  change:
    parameters: {}
    body:
      module: std.typed_kv
      module_config: {allowed_keys: [count]}
      proposers: all_active
      policy: {type: immediate}
      params_schema: {key: enum(count), value: {type: u64, max: 4}}
"#;
    rejects(source, "E_KV_VALUE");
    rejects(&source.replace("enum(count)", "enum(typo)"), "E_KV_KEY_SET");
    check(&source.replace("max: 4", "max: 5")).unwrap();
}

#[test]
fn template_placeholders_do_not_shadow_literal_key_names() {
    let source = r#"
modules:
  std.typed_kv:
    keys:
      "$.flag": {type: {u64: {}}, initial: 1}
      "$0.flag": {type: {u64: {}}, initial: 1}
      "\u00240.unit0.flag": {type: {u64: {}}, initial: 1}
templates:
  team:
    roles: [lead]
    keys: {flag: {type: bool, initial: true}}
    actions:
      update:
        module: std.typed_kv
        module_config: {allowed_keys: ["$.flag"]}
        proposers: lead
        policy: {type: immediate}
        params_schema: {key: string, value: u64}
"#;
    check(source).unwrap();
    for key in ["$0.flag", "$0.unit0.flag"] {
        check(&source.replace("[\"$.flag\"]", &format!("[\"{key}\"]"))).unwrap();
    }
    check(&format!(
        "{source}units: {{api: {{template: team, members: {{lead: bob}}}}}}"
    ))
    .unwrap();
}

#[test]
fn closed_enum_constrains_an_unbound_key_argument() {
    let source = r#"
modules:
  std.typed_kv:
    keys:
      flag: {type: bool, initial: true}
      count: {type: {u64: {}}, initial: 1}
"#;
    let edit = EDIT.replace("key: string", "key: \"enum(flag)\", value: u64");
    let source = format!("{source}{edit}");
    rejects(&source, "E_KV_VALUE");
    check(&source.replace("enum(flag)", "enum(flag,count)")).unwrap();
}

#[test]
fn unused_local_initial_values_obey_default_payload_caps() {
    let source = r#"
defaults: {payload_caps: {max_summary_bytes: 2}}
templates:
  team:
    roles: [lead]
    keys: {label: {type: {string: {}}, initial: "long"}}
    actions: {}
"#;
    let err = check(source).unwrap_err();
    assert!(
        err.contains("templates.team.keys") && err.contains("max_bytes"),
        "{err}"
    );
}
