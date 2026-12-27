//! Authoring-only reachability checks. Historical constitutions are unaffected.
use super::*;
use swarm_governor_core::from_canonical_cbor;
use swarm_governor_std::{
    ACTION_TYPED_KV, TypedKvActionConfig, TypedKvGenesisConfig, TypedKvKeyType,
};

pub(super) fn check(c: &Constitution, loc: &Locations) -> McpResult<Vec<(String, String)>> {
    let mut errors = vec![];
    let mut warnings = vec![];
    let Some(bytes) = c.module_genesis.get(ACTION_TYPED_KV) else {
        return Ok(warnings);
    };
    let genesis: TypedKvGenesisConfig = from_canonical_cbor(bytes.as_slice())?;
    let caps = c.payload_caps();
    for (name, action) in &c.actions {
        if action.module.kind != ACTION_TYPED_KV {
            continue;
        }
        let cfg: TypedKvActionConfig = from_canonical_cbor(action.module.config.as_slice())?;
        let schema = &action.params_schema;
        // The registered plugin has already validated key/param exclusivity and
        // all allowed key references.
        let field = if schema.contains_key("key") {
            "key"
        } else {
            "param"
        };
        let key = &schema[field].ty;
        let path = format!("actions.{name}.params_schema.{field}");
        let allowed = format!("actions.{name}.module_config.allowed_keys");
        let selected = cfg
            .allowed_keys
            .iter()
            .filter(|k| accepts(key, k, &caps))
            .map(|k| Some(&genesis.keys[k].ty));
        let result = reachability(selected, schema, &caps);
        if matches!(result, Reachability::NoKey) {
            let found = match key {
                ParamType::Enum { variants } => variants.join(", "),
                _ => "no key within the string byte limit".into(),
            };
            let expected = cfg
                .allowed_keys
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let related = loc.location(&allowed);
            errors.push((path,format!(
                "E_KV_KEY_SET No selectable key is allowed. Found {found}, expected {expected}.\n  Related: {related} {allowed}"
            )));
            continue;
        }
        if let ParamType::Enum { variants } = key {
            for variant in variants {
                if !cfg.allowed_keys.contains(variant) {
                    warnings.push((
                        path.clone(),
                        format!("W_KV_VARIANT enum variant `{variant}` is not allowed"),
                    ));
                }
            }
        }
        for k in &cfg.allowed_keys {
            if !accepts(key, k, &caps) {
                warnings.push((
                    allowed.clone(),
                    format!("W_KV_UNREACHABLE allowed key `{k}` is unreachable"),
                ));
            }
        }
        if matches!(result, Reachability::NoMutation) {
            errors.push((
                format!("actions.{name}.params_schema"),
                "E_KV_VALUE no selectable key has a compatible value or list operation".into(),
            ));
        }
    }
    if errors.is_empty() {
        Ok(warnings)
    } else {
        Err(McpError::Config(loc.report(&mut errors)))
    }
}

pub(super) enum Reachability {
    NoKey,
    NoMutation,
    Possible,
}

// A symbolic key can bind to any supported type, but the action still needs
// at least one valid mutation. Check key-specific bounds at the call site.
pub(super) fn reachability<'a>(
    selected: impl Iterator<Item = Option<&'a TypedKvKeyType>>,
    schema: &ParamsSchema,
    caps: &PayloadCaps,
) -> Reachability {
    let mut result = Reachability::NoKey;
    for ty in selected {
        let possible = match ty {
            Some(ty) => compatible(ty, schema, caps),
            None => [
                TypedKvKeyType::U64 {
                    min: None,
                    max: None,
                },
                TypedKvKeyType::Bool,
                TypedKvKeyType::String { max_bytes: None },
                TypedKvKeyType::StringList {
                    max_items: None,
                    max_item_bytes: Some(usize::MAX),
                },
            ]
            .iter()
            .any(|ty| compatible(ty, schema, caps)),
        };
        if possible {
            return Reachability::Possible;
        }
        result = Reachability::NoMutation;
    }
    result
}

pub(super) fn accepts(ty: &ParamType, text: &str, caps: &PayloadCaps) -> bool {
    match ty {
        ParamType::Enum { variants } => variants.iter().any(|v| v == text),
        ParamType::String { max_bytes } => {
            text.len() <= max_bytes.unwrap_or(caps.max_summary_bytes)
        }
        _ => false,
    }
}

fn compatible(ty: &TypedKvKeyType, schema: &ParamsSchema, caps: &PayloadCaps) -> bool {
    // Each mutation takes exactly one value alias or one list operation.
    // Non-reserved parameters (e.g. a reason for a guard) remain unrestricted.
    let possible = |fields: &[&str]| {
        [
            "value",
            "u64_value",
            "bool_value",
            "string_value",
            "op",
            "item",
        ]
        .iter()
        .all(|&f| fields.contains(&f) || !schema.get(f).is_some_and(|p| p.required))
    };
    let scalar = |alias: &str, matches: &dyn Fn(&ParamType) -> bool| {
        [alias, "value"]
            .iter()
            .any(|&field| possible(&[field]) && schema.get(field).is_some_and(|p| matches(&p.ty)))
    };
    match ty {
        TypedKvKeyType::U64 { min, max } => scalar("u64_value", &|p| {
            let ParamType::U64 { min: lo, max: hi } = p else {
                return false;
            };
            lo.unwrap_or(0) <= max.unwrap_or(u64::MAX) && min.unwrap_or(0) <= hi.unwrap_or(u64::MAX)
        }),
        TypedKvKeyType::Bool => scalar("bool_value", &|p| matches!(p, ParamType::Bool)),
        TypedKvKeyType::String { .. } => {
            scalar("string_value", &|p| matches!(p, ParamType::String { .. }))
        }
        TypedKvKeyType::StringList { max_item_bytes, .. } => {
            let Some(op) = schema.get("op") else {
                return false;
            };
            if possible(&["op"]) && accepts(&op.ty, "clear", caps) {
                return true;
            }
            let Some(ParamFieldSpec {
                ty: ParamType::String { max_bytes },
                ..
            }) = schema.get("item")
            else {
                return false;
            };
            possible(&["op", "item"])
                && ["add", "remove"].iter().any(|v| accepts(&op.ty, v, caps))
                && max_item_bytes.unwrap_or(caps.max_list_item_bytes) > 0
                && max_bytes.unwrap_or(caps.max_summary_bytes) > 0
        }
    }
}

// Plugins can report a decoding error without naming the failing declaration.
// Only on failure, isolate the offending key with the same registered compiler.
pub(super) fn invalid_key_path(
    module: &dyn swarm_governor_core::ActionModule,
    config: &CanonicalValue,
) -> Option<String> {
    use CanonicalValue::Map;
    let keys = config.as_map()?.get("keys")?.as_map()?;
    for (name, value) in keys {
        let key = Map(BTreeMap::from([(name.clone(), value.clone())]));
        let single = Map(BTreeMap::from([("keys".into(), key)]));
        if module.compile_genesis_config(&single).is_err() {
            let mut path = format!("keys.{name}");
            if let Some(ty) = value.as_map().and_then(|record| record.get("type"))
                && let Ok(raw) = serde_json::to_value(ty)
                && let Err(err) = serde_path_to_error::deserialize::<_, TypedKvKeyType>(raw)
            {
                path.push_str(".type");
                let field = err.path().to_string();
                if field != "." {
                    path.push('.');
                    path.push_str(&field);
                }
            }
            return Some(path);
        }
    }
    None
}
