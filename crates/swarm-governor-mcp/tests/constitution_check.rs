//! End-to-end diagnostics, exit status and read-only authoring behavior.
use std::{fs, process::Command};
use swarm_governor_mcp::{
    EcdsaP384Seed, InMemoryKeyBackend, SigningKeySeed, config::check_constitution,
    parse_constitution_yaml, standard_engine,
};

const TEAMS: &str = include_str!("../../../examples/engineering-teams.yaml");
const QUEUE: &str = r#"swarm_graph_genesis:
  agents: [{id: a}, {id: b}, {id: c}]
modules:
  std.typed_kv:
    keys:
      job_limit: {type: {u64: {min: 1, max: 16}}, initial: 4}
actions:
  set_job_limit:
    module: std.typed_kv
    module_config: {allowed_keys: [job_limit]}
    proposers: all_active
    policy: {type: leaf, group: all_active, rule: {kind: std.relative_majority, threshold: "2/3"}}
    params_schema:
      key: "enum(job_limit)"
      value: u64
"#;

const CHECK: &[&str] = &["check", "source.yaml"];

fn run(input: &str, args: &[&str], code: i32) -> (String, String) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("source.yaml"), input).unwrap();
    fs::write(dir.path().join(".governor"), "not a workspace").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_governor"))
        .current_dir(dir.path())
        .args(args)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(code), "{result:?}");
    if code != 0 {
        assert!(result.stdout.is_empty(), "{result:?}");
        assert!(!result.stderr.is_empty());
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    (
        String::from_utf8(result.stdout).unwrap(),
        String::from_utf8(result.stderr).unwrap(),
    )
}

#[test]
fn cli_contract_and_shared_errors() {
    let (stdout, stderr) = run(QUEUE, CHECK, 0);
    assert_eq!(
        stdout,
        "3 agents, 0 groups, 1 action, 6 deferred key checks, 0 warnings\n"
    );
    assert!(stderr.is_empty());
    run(QUEUE, &["check"], 2);
    run(QUEUE, &["expand", "source.yaml", "--explain", "x"], 2);
    run(QUEUE, &["check", "missing.yaml"], 1);
    run(QUEUE, &["check", "source.yaml", "--explain", "unknown"], 1);
    let typo = QUEUE.replace("enum(job_limit)", "enum(job_limits)");
    for args in [
        &["check", "source.yaml", "--explain", "unknown"][..],
        &["expand", "source.yaml"],
        &["init", "--constitution", "source.yaml", "--data-dir", "new"],
        &["up", "--constitution", "source.yaml", "--data-dir", "new"],
    ] {
        let (_, err) = run(&typo, args, 1);
        for part in [
            "source.yaml:14:12 E_KV_KEY_SET actions.set_job_limit.params_schema.key",
            "job_limits",
            "module_config.allowed_keys",
        ] {
            contains(&err, part);
        }
    }
}

#[test]
fn disabled_escalation_warns_and_cannot_open_a_ballot() {
    let source = r#"
invariants: {always_allow_human_escalation: false}
swarm_graph_genesis: {agents: [{id: bob}]}
actions:
  alert:
    module: std.escalate
    proposers: all_active
    policy: {type: immediate}
  appeal:
    module: std.escalate
    proposers: all_active
    policy: {type: leaf, group: all_active, rule: {kind: std.consensus}}
"#;
    for name in ["alert", "appeal"] {
        let args = ["check", "source.yaml", "--explain", name];
        let (text, diagnostics) = run(source, &args, 0);
        assert!(diagnostics.contains(&format!("W_ESCALATION_DISABLED actions.{name}.module")));
        assert!(text.contains("2 warnings"));
        assert!(text.contains("invariants.always_allow_human_escalation is false"));
        assert!(text.contains("No agent can propose this action"));
        assert!(!text.contains("bob") && !text.contains("Example"));

        let (text, diagnostics) = run(&source.replace("false", "true"), &args, 0);
        assert!(diagnostics.is_empty());
        assert!(text.contains("Proposers in all_active  bob"));
        assert_eq!(text.contains("Example"), name == "appeal");
    }
}

fn public_key(index: u8) -> String {
    let key: SigningKeySeed = EcdsaP384Seed::from_bytes(&[index; 48]).unwrap().into();
    hex::encode(key.public_key().as_bytes())
}

#[test]
fn key_requests_are_checked_and_redacted() {
    let hex = public_key(1);
    for value in [
        "bogus:auto",
        "slh-dsa:auto",
        "'ecdsa-p384:'",
        "00ff",
        "1234567890",
        "321.012345",
    ] {
        let (_, err) = run(&format!("server_pubkey: {value}\n{QUEUE}"), CHECK, 1);
        contains(&err, "server_pubkey");
        assert!(!err.contains(value), "{err}");
    }
    let explicit = format!("server_pubkey: ecdsa-p384:{hex}\n{QUEUE}");
    let (stdout, _) = run(&explicit, CHECK, 0);
    assert!(stdout.contains("5 deferred key checks"));
    let duplicate = format!("server_checkpoint_pubkey: ecdsa-p384:{hex}\n{explicit}");
    let (_, err) = run(&duplicate, &["expand", "source.yaml"], 1);
    assert!(
        err.contains("duplicate public key")
            && err.contains("server_checkpoint_pubkey")
            && err.contains("server_pubkey")
            && !err.contains(&hex),
        "{err}"
    );
}

#[test]
fn only_drafts_allow_deferred_keys() {
    let mut source = format!(
        "signature_suite: ecdsa-p384\nhuman_root_pubkeys: {{root: \"{}\"}}\nserver_pubkey: \"{}\"\nserver_checkpoint_pubkey: \"{}\"\n{QUEUE}",
        public_key(1),
        public_key(2),
        public_key(3)
    );
    for (index, id) in [(4, "a"), (5, "b"), (6, "c")] {
        source = source.replace(
            &format!("id: {id}"),
            &format!("id: {id}, pubkey: \"{}\"", public_key(index)),
        );
    }
    let (stdout, _) = run(&source, CHECK, 0);
    assert!(stdout.contains("0 deferred key checks"));
    let engine = standard_engine();
    let (mut draft, _) =
        parse_constitution_yaml(&source, &InMemoryKeyBackend::new(), &engine).unwrap();
    engine.validate_constitution(&draft).unwrap();

    draft.server_pubkey.bytes.clear();
    engine.validate_constitution_draft(&draft).unwrap();
    assert!(engine.validate_constitution(&draft).is_err());
    draft.server_pubkey.bytes.push(0);
    assert!(engine.validate_constitution_draft(&draft).is_err());
}

#[test]
fn typed_kv_overlap_aliases_bounds_and_list_operations() {
    let partial = QUEUE
        .replace(
            "job_limit: {type:",
            "second: {type: bool, initial: true}\n      job_limit: {type:",
        )
        .replace("[job_limit]", "[job_limit, second]")
        .replace(
            "key: \"enum(job_limit)\"",
            "param: \"enum(job_limit, wrong)\"",
        )
        .replace("value: u64", "u64_value: optional<u64>");
    let (stdout, err) = run(&partial, CHECK, 0);
    assert!(stdout.contains("2 warnings"));
    assert!(
        err.contains("W_KV_VARIANT") && err.contains("W_KV_UNREACHABLE"),
        "{err}"
    );
    let list = QUEUE.replace(
        "type: {u64: {min: 1, max: 16}}, initial: 4",
        "type: {string_list: {}}, initial: []",
    );
    for (fields, valid) in [
        ("op: enum(clear)", true),
        ("op: enum(clear)\n      item: string", false),
        ("op: enum(remove)\n      item: optional<string>", true),
        ("op: enum(add)", false),
        ("op: enum(set)\n      item: string", false),
    ] {
        run(
            &list.replace("value: u64", fields),
            CHECK,
            if valid { 0 } else { 1 },
        );
    }
    for fields in [
        "value: bool",
        "value: {type: u64, min: 17}",
        "value: u64\n      u64_value: u64",
    ] {
        let (_, err) = run(&QUEUE.replace("value: u64", fields), CHECK, 1);
        assert!(err.contains("E_KV_VALUE"));
    }
}

#[track_caller]
fn contains(text: &str, expected: &str) {
    assert!(text.contains(expected), "missing {expected} in {text}");
}

fn invalid(input: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.yaml");
    fs::write(&path, input).unwrap();
    check_constitution(&path, &standard_engine())
        .unwrap_err()
        .to_string()
}

#[test]
fn strict_source_and_parameter_bounds() {
    let deep = format!("{}0{}", "[".repeat(65), "]".repeat(65));
    assert!(invalid(&deep).contains("nesting depth"));
    assert!(invalid(&format!("{QUEUE}---\n{QUEUE}")).contains("multi-document"));
    let max = format!("value: {{type: u64, max: {}}}", u64::MAX);
    let (stdout, _) = run(
        &QUEUE.replace("value: u64", &max),
        &["expand", "source.yaml"],
        0,
    );
    assert!(stdout.contains(&u64::MAX.to_string()));
    for (ty, bound) in [
        ("string", "max_items: 3"),
        ("list<string>", "max_bytes: 5"),
        ("list<AgentId>", "max_item_bytes: 10"),
        ("u64", "variants: [x]"),
        ("bool", "min: 0"),
        ("enum(x)", "max: 2"),
    ] {
        let field = format!("value: {{type: {ty}, {bound}}}");
        let err = invalid(&QUEUE.replace("value: u64", &field));
        assert!(err.contains("not applicable"), "{field}: {err}");
    }
}

#[test]
fn source_records_require_mappings() {
    for field in ["defaults", "invariants"] {
        assert!(invalid(&format!("{field}: []\n{QUEUE}")).contains("expected a mapping"));
    }
    let action = "swarm_graph_genesis: {}\nactions: {save: []}";
    assert!(invalid(action).contains("expected an inline action mapping"));
    let weighted = QUEUE.replace(
        "type: leaf, group: all_active, rule: {kind: std.relative_majority, threshold: \"2/3\"}",
        "type: weighted_combine, children: [[{type: immediate}, 1]]",
    );
    assert!(invalid(&weighted).contains("expected a weighted child mapping"));
    for (field, record) in [
        ("agents", "[alice, null, [], {}]"),
        ("sub_group_of", "[child, parent]"),
        ("groups", "[office, role, {}]"),
        ("authority_over", "[{agent: a}, team, 1, null]"),
    ] {
        let input = format!("swarm_graph_genesis:\n  {field}: [{record}]\nactions: {{}}");
        assert!(invalid(&input).contains(&format!("{field}[0]")));
    }
}

#[test]
fn errors_trace_generated_roles_and_actions() {
    let err = invalid(&TEAMS.replace("author: writer", "author: writre"));
    for part in [
        "units.api",
        "templates.engineering_team.actions.submit_patch",
        "action_templates.accept_artifact.body",
        "unknown local role",
    ] {
        contains(&err, part);
    }
    for source in [
        TEAMS.replace("output: kv_key", "output: group"),
        TEAMS.replace(
            "id: director, groups: [office]",
            "id: director, groups: [office, api.manager]",
        ),
        TEAMS.replace("id: office, kind: role", "id: api.manager, kind: role"),
        TEAMS.replace(
            "  request_cross_review:",
            "  api.submit_patch: {}\n  request_cross_review:",
        ),
        TEAMS.replace(
            "manager: api_manager",
            "manager: [api_manager, api_manager]",
        ),
        TEAMS.replace("manager: api_manager", "manager: []"),
        TEAMS.replace("manager: api_manager", "manager: typo"),
        TEAMS.replace(
            "  groups:",
            "  sub_group_of: [{child: office, parent: api.writer}]\n  groups:",
        ),
        TEAMS.replace(
            "module: std.typed_kv",
            "module: std.typed_kv\n      scope: {arg: output}",
        ),
        TEAMS.replace("output: patch", "output: patch, extra: writer"),
        TEAMS.replace(
            "reviewer: web_critic",
            "reviewer: web_critic, extra: director",
        ),
        TEAMS.replace("manager, writer, reviewer", "manager, manager, reviewer"),
        TEAMS.replace("  engineering_team:", "  engineering_team:\n    units: {}"),
        TEAMS.replace("  signoff:", "  signoff: {}\n  signoff:"),
        format!("imports: [other.yaml]\n{TEAMS}"),
    ] {
        let err = invalid(&source);
        contains(&err, "bad.yaml:");
    }
}

#[test]
fn invalid_named_rule_is_reported_once_at_its_declaration() {
    // Both the web_signoff policy and all four generated actions use signoff.
    let source = TEAMS.replace(
        r#"threshold: "1/1" }"#,
        "threshold: \"1/3\" }\n  another: { kind: std.missing }",
    );
    let err = invalid(&source);
    let lines: Vec<_> = err.lines().collect();
    assert_eq!(lines.len(), 2, "{err}");
    contains(lines[0], "bad.yaml:14:12 E_CONFIG rules.signoff");
    contains(lines[0], "threshold");
    contains(lines[1], "rules.another");
}

#[test]
fn forward_references_unused_definitions_and_expansion_limits() {
    let alias=QUEUE.replace("policy: {type: leaf, group: all_active, rule: {kind: std.relative_majority, threshold: \"2/3\"}}","policy: decision");
    let source = format!(
        "{alias}policies:\n  decision: {{type: leaf, group: all_active, rule: vote}}\nrules:\n  vote: {{kind: std.relative_majority, threshold: \"2/3\"}}\n"
    );
    run(&source, CHECK, 0);
    for suffix in [
        "policies: {a: b, b: a}",
        "policies: {unused: {type: all, policies: [{type: immediate}]}}",
        "policies: {unused: {type: leaf, group: all_active, rule: missing}}",
        "rules: {unused: {kind: std.missing}}",
        "action_templates: {unused: {parameters: {}, body: {use: unused, with: {}}}}",
    ] {
        invalid(&format!("{QUEUE}{suffix}"));
    }
    let mut source = format!("{QUEUE}policies:\n");
    for i in 0..67 {
        source.push_str(&format!("  p{i}: p{}\n", i + 1));
    }
    source.push_str("  p67: {type: immediate}\n");
    assert!(invalid(&source).contains("depth"));
    let mut large = format!("{QUEUE}policies:\n");
    for i in 0..19 {
        large.push_str(&format!(
            "  p{i}: {{type: all, policies: [p{0}, p{0}]}}\n",
            i + 1
        ));
    }
    large.push_str("  p19: {type: immediate}\n");
    assert!(invalid(&large).contains("1,000,000"));
}

#[test]
fn generated_roles_cannot_acquire_members_through_positional_edges() {
    for edges in [
        "[[office, api.writer]]",
        "[{child: office, parent: api.writer}]",
    ] {
        let yaml = TEAMS.replace("  groups:", &format!("  sub_group_of: {edges}\n  groups:"));
        assert!(invalid(&yaml).contains("sub_group_of[0]"));
    }
    let valid = TEAMS.replace(
        "  groups:",
        "  sub_group_of: [{child: api.writer, parent: office}]\n  groups:",
    );
    run(&valid, CHECK, 0);
}

#[test]
fn immediate_never_silently_discards_a_ballot_or_unknown_fields() {
    for extra in ["group: all_active, rule: signoff", "extra: ignored"] {
        let malformed = format!("{{type: immediate, {extra}}}");
        for yaml in [
            TEAMS.replace("policy: web_signoff", &format!("policy: {malformed}")),
            TEAMS.replace(
                "{ type: leaf, group: web.manager, rule: signoff }",
                &malformed,
            ),
            format!(
                "{QUEUE}rules:\n  signoff: {{kind: std.sociocracy}}\npolicies: {{unused: {malformed}}}"
            ),
        ] {
            let err = invalid(&yaml);
            contains(&err, "unknown field");
        }
    }
}

#[test]
fn ordinary_parameter_names_do_not_enable_authoring_syntax_or_key_redaction() {
    for schema in [
        "arg: string",
        "local_key: string",
        "pubkey: {type: bytes, max_bytes: 42}",
    ] {
        let yaml = TEAMS.replace("patch_id: string", schema);
        run(&yaml, CHECK, 0);
    }
}

#[test]
fn validate_unbound_references_and_action_fields_even_when_unused() {
    for extra in [
        "ttl: 0",
        "t_replace: 0",
        "exclude_voters: [params.missing]",
        "guards: [{kind: std.dedup_key, fields: [missing]}]",
    ] {
        let yaml = format!(
            r#"{QUEUE}action_templates:
  unused:
    parameters: {{voters: group}}
    body:
      module: std.external_handler
      module_config: {{handler_id: x}}
      proposers: {{arg: voters}}
      policy: {{type: immediate}}
      {extra}
"#
        );
        let err = invalid(&yaml);
        contains(&err, "action_templates.unused.body");
    }
    let yaml = format!(
        r#"{QUEUE}templates:
  unused:
    roles: [person]
    actions:
      save:
        module: std.typed_kv
        module_config: {{allowed_keys: [missing]}}
        proposers: person
        policy: {{type: immediate}}
        params_schema: {{key: string, value: string}}
"#
    );
    assert!(invalid(&yaml).contains("undeclared key"));
    let qualified = TEAMS
        .replace(
            "parameters: { author: group",
            "parameters: { unused: group, author: group",
        )
        .replace("with: { author:", "with: { unused: api.unknown, author:");
    assert!(invalid(&qualified).contains("unknown group argument"));
}

#[test]
fn generated_errors_retain_binding_and_definition_and_redact_malformed_keys() {
    let key = invalid(&TEAMS.replace("max_bytes: 512", "max_bytes: \"typo\""));
    for part in [
        "units.api",
        "templates.engineering_team.keys.patch",
        "modules.std.typed_kv.keys.api.patch.type.string.max_bytes",
    ] {
        contains(&key, part);
    }
    assert!(!key.contains("bad.yaml:1:1 "), "{key}");
    let member = invalid(&TEAMS.replace("manager: api_manager", "manager: missing"));
    assert!(
        member.contains("units.api.members.manager")
            && member.contains("templates.engineering_team.roles[0]"),
        "{member}"
    );
    for (value, secret) in [
        ("[321.456]", "321.456"),
        ("deadbeef:auto", "deadbeef"),
        ("{hidden: [42.5]}", "hidden"),
    ] {
        for yaml in [
            format!("server_pubkey: {value}\n{QUEUE}"),
            format!("human_root_pubkeys: {{alice: {value}}}\n{QUEUE}"),
            QUEUE.replace("id: a", &format!("id: a, pubkey: {value}")),
        ] {
            let err = invalid(&yaml);
            assert!(err.contains("pubkey") && !err.contains(secret), "{err}");
        }
    }
}

#[test]
fn diagnostics_follow_source_order_and_locate_invalid_kv_bounds() {
    let source = r#"swarm_graph_genesis: {agents: [{id: a}]}
actions:
  z: {module: missing_z, proposers: all_active, policy: {type: immediate}}
  a: {module: missing_a, proposers: all_active, policy: {type: immediate}}
"#;
    let err = invalid(source);
    let lines: Vec<_> = err.lines().collect();
    assert_eq!(lines.len(), 2, "{err}");
    contains(lines[0], "bad.yaml:3:15 E_ACTION actions.z.module");
    contains(lines[1], "bad.yaml:4:15 E_ACTION actions.a.module");

    let err = invalid(&QUEUE.replace("max: 16", "max: typo"));
    contains(&err, "modules.std.typed_kv.keys.job_limit.type.u64.max");
}

#[test]
fn starter_constitution_passes_offline_checks() {
    run(
        swarm_governor_mcp::default_constitution_template(),
        CHECK,
        0,
    );
}

#[test]
fn nested_limits_require_records_before_init() {
    for (field, value) in [
        ("escalation_rate_limit", "[3, 60]"),
        ("payload_caps", "[0]"),
    ] {
        let yaml = format!("defaults: {{{field}: {value}}}\n{QUEUE}");
        for args in [
            CHECK,
            &["init", "--constitution", "source.yaml", "--data-dir", "new"],
        ] {
            let (_, err) = run(&yaml, args, 1);
            assert!(err.contains(&format!("defaults.{field}")));
        }
    }
    let err = invalid(&format!(
        "defaults: {{escalation_rate_limit: {{max_count: 0, window_secs: 60}}}}\n{QUEUE}"
    ));
    contains(&err, "E_CONFIG defaults.escalation_rate_limit");
}

#[test]
fn initial_value_diagnostics_identify_the_module() {
    let err = invalid(
        "swarm_graph_genesis: {agents: [{id: a}]}
defaults: {payload_caps: {max_summary_bytes: 2}}
modules: {std.typed_kv: {keys: {label: {type: {string: {}}, initial: 'long'}}}}
actions: {}",
    );
    assert!(
        err.contains("E_CONFIG modules.std.typed_kv") && err.contains("max_bytes"),
        "{err}"
    );
}

#[test]
fn concrete_errors_keep_the_field_location_during_expansion() {
    let err = invalid(&TEAMS.replace("kind: role", "kind: rol"));
    contains(&err, "groups[0].kind");
    let err = invalid(&QUEUE.replace("group: all_active", "group: 34"));
    contains(&err, "actions.set_job_limit.policy");
}
