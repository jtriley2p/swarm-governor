//! End-to-end diagnostics, exit status and read-only authoring behavior.
use std::{
    fs,
    process::{Command, Output},
};
use swarm_governor_mcp::{
    EcdsaP384Seed, InMemoryKeyBackend, SigningKeySeed, config::check_constitution,
    parse_constitution_yaml, standard_engine,
};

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

fn run(input: &str, args: &[&str], code: i32) -> Output {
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
    result
}

#[test]
fn cli_contract_and_shared_errors() {
    let output = run(QUEUE, &["check", "source.yaml"], 0);
    assert_eq!(
        output.stdout,
        b"3 agents, 0 groups, 1 action, 6 deferred key checks, 0 warnings\n"
    );
    assert!(output.stderr.is_empty());
    run(QUEUE, &["check"], 2);
    run(QUEUE, &["check", "missing.yaml"], 1);
    let typo = QUEUE.replace("enum(job_limit)", "enum(job_limits)");
    for args in [
        &["check", "source.yaml"][..],
        &["init", "--constitution", "source.yaml", "--data-dir", "new"],
        &["up", "--constitution", "source.yaml", "--data-dir", "new"],
    ] {
        let out = run(&typo, args, 1);
        let err = String::from_utf8(out.stderr).unwrap();
        for part in [
            "source.yaml:14:12 E_KV_KEY_SET actions.set_job_limit.params_schema.key",
            "job_limits",
            "module_config.allowed_keys",
        ] {
            assert!(err.contains(part), "{err}");
        }
    }
}

#[test]
fn key_requests_are_checked_and_redacted() {
    let key: SigningKeySeed = EcdsaP384Seed::from_bytes(&[1; 48]).unwrap().into();
    let hex = hex::encode(key.public_key().as_bytes());
    for value in [
        "bogus:auto",
        "slh-dsa:auto",
        "'ecdsa-p384:'",
        "00ff",
        "1234567890",
        "321.012345",
    ] {
        let out = run(
            &format!("server_pubkey: {value}\n{QUEUE}"),
            &["check", "source.yaml"],
            1,
        );
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("server_pubkey"), "{err}");
        assert!(!err.contains(value), "{err}");
    }
    let explicit = format!("server_pubkey: ecdsa-p384:{hex}\n{QUEUE}");
    let out = run(&explicit, &["check", "source.yaml"], 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("5 deferred key checks"));
    let duplicate = format!("server_checkpoint_pubkey: ecdsa-p384:{hex}\n{explicit}");
    let out = run(&duplicate, &["check", "source.yaml"], 1);
    let err = String::from_utf8(out.stderr).unwrap();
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
    let public = |index| {
        let key: SigningKeySeed = EcdsaP384Seed::from_bytes(&[index; 48]).unwrap().into();
        hex::encode(key.public_key().as_bytes())
    };
    let mut source = format!(
        "signature_suite: ecdsa-p384\nhuman_root_pubkeys: {{root: \"{}\"}}\nserver_pubkey: \"{}\"\nserver_checkpoint_pubkey: \"{}\"\n{QUEUE}",
        public(1),
        public(2),
        public(3)
    );
    for (index, id) in [(4, "a"), (5, "b"), (6, "c")] {
        source = source.replace(
            &format!("id: {id}"),
            &format!("id: {id}, pubkey: \"{}\"", public(index)),
        );
    }
    let out = run(&source, &["check", "source.yaml"], 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("0 deferred key checks"));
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
    let out = run(&partial, &["check", "source.yaml"], 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("2 warnings"));
    let err = String::from_utf8(out.stderr).unwrap();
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
            &["check", "source.yaml"],
            if valid { 0 } else { 1 },
        );
    }
    for fields in [
        "value: bool",
        "value: {type: u64, min: 17}",
        "value: u64\n      u64_value: u64",
    ] {
        let out = run(
            &QUEUE.replace("value: u64", fields),
            &["check", "source.yaml"],
            1,
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("E_KV_VALUE"));
    }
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
    run(
        &QUEUE.replace("value: u64", &max),
        &["check", "source.yaml"],
        0,
    );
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
    assert!(invalid(action).contains("expected an action mapping"));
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
fn immediate_never_silently_discards_a_ballot_or_unknown_fields() {
    for extra in [
        "group: all_active, rule: {kind: std.consensus}",
        "extra: ignored",
    ] {
        let malformed = format!("{{type: immediate, {extra}}}");
        let yaml = QUEUE.replace("{type: leaf, group: all_active, rule: {kind: std.relative_majority, threshold: \"2/3\"}}", &malformed);
        let err = invalid(&yaml);
        assert!(err.contains("unknown field"), "{err}");
    }
}

#[test]
fn ordinary_parameter_names_do_not_enable_key_redaction() {
    for schema in [
        "arg: string",
        "local_key: string",
        "pubkey: {type: bytes, max_bytes: 42}",
    ] {
        let yaml = QUEUE.replace("value: u64", &format!("value: u64\n      {schema}"));
        run(&yaml, &["check", "source.yaml"], 0);
    }
}

#[test]
fn malformed_key_values_are_redacted() {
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
    assert!(
        lines[0].contains("bad.yaml:3:15 E_ACTION actions.z.module"),
        "{err}"
    );
    assert!(
        lines[1].contains("bad.yaml:4:15 E_ACTION actions.a.module"),
        "{err}"
    );

    let err = invalid(&QUEUE.replace("max: 16", "max: typo"));
    assert!(
        err.contains("modules.std.typed_kv.keys.job_limit.type.u64.max"),
        "{err}"
    );
}

#[test]
fn starter_constitution_passes_offline_checks() {
    run(
        swarm_governor_mcp::default_constitution_template(),
        &["check", "source.yaml"],
        0,
    );
}
