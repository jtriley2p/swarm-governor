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
        let TypedKvActionConfig { allowed_keys } =
            from_canonical_cbor(action.module.config.as_slice())?;
        let schema = &action.params_schema;
        // The registered plugin has already validated key/param exclusivity and
        // all allowed key references.
        let (field, key) = schema
            .get("key")
            .map_or_else(|| ("param", &schema["param"].ty), |p| ("key", &p.ty));
        let path = format!("actions.{name}.params_schema.{field}");
        let allowed = format!("actions.{name}.module_config.allowed_keys");
        let selected = allowed_keys
            .iter()
            .filter(|k| accepts(key, k, &caps))
            .map(|k| Some(&genesis.keys[k].ty));
        let result = reachability(selected, schema, &caps);
        if matches!(result, Reachability::NoKey) {
            let found = match key {
                ParamType::Enum { variants } => variants.join(", "),
                _ => "no key within the string byte limit".into(),
            };
            let expected = allowed_keys.into_iter().collect::<Vec<_>>().join(", ");
            let related = loc.location(&allowed);
            errors.push((path,format!(
                "E_KV_KEY_SET No selectable key is allowed. Found {found}, expected {expected}.\n  Related: {related} {allowed}"
            )));
            continue;
        }
        if let ParamType::Enum { variants } = key {
            for v in variants.iter().filter(|v| !allowed_keys.contains(*v)) {
                warnings.push((
                    path.clone(),
                    format!("W_KV_VARIANT enum variant `{v}` is not allowed"),
                ));
            }
        }
        for k in allowed_keys.iter().filter(|k| !accepts(key, k, &caps)) {
            warnings.push((
                allowed.clone(),
                format!("W_KV_UNREACHABLE allowed key `{k}` is unreachable"),
            ));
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
        if compatible(ty, schema, caps) {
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

fn compatible(key: Option<&TypedKvKeyType>, schema: &ParamsSchema, caps: &PayloadCaps) -> bool {
    use TypedKvKeyType as Key;
    const SCALARS: [&str; 4] = ["value", "u64_value", "bool_value", "string_value"];
    // Other parameters, e.g. a guard's reason, are unrestricted.
    let possible = |fields: &[&str]| {
        SCALARS
            .into_iter()
            .chain(["op", "item"])
            .all(|f| fields.contains(&f) || !schema.get(f).is_some_and(|p| p.required))
    };
    let ty = |field: &str| schema.get(field).map(|p| &p.ty);
    for field in SCALARS {
        let Some(param) = ty(field) else { continue };
        if !possible(&[field]) {
            continue;
        }
        let alias = match (param, key) {
            (ParamType::Bool, Some(Key::Bool) | None) => "bool_value",
            (ParamType::String { .. }, Some(Key::String { .. }) | None) => "string_value",
            (ParamType::U64 { .. }, None) => "u64_value",
            (ParamType::U64 { min: lo, max: hi }, Some(Key::U64 { min, max }))
                if lo.unwrap_or(0) <= max.unwrap_or(u64::MAX)
                    && min.unwrap_or(0) <= hi.unwrap_or(u64::MAX) =>
            {
                "u64_value"
            }
            _ => continue,
        };
        if field == "value" || field == alias {
            return true;
        }
    }
    let item_limit = match key {
        Some(Key::StringList { max_item_bytes, .. }) => {
            max_item_bytes.unwrap_or(caps.max_list_item_bytes)
        }
        None => usize::MAX,
        _ => return false,
    };
    let Some(op) = ty("op") else { return false };
    if possible(&["op"]) && accepts(op, "clear", caps) {
        return true;
    }
    let Some(ParamType::String { max_bytes }) = ty("item") else {
        return false;
    };
    possible(&["op", "item"])
        && item_limit > 0
        && max_bytes.unwrap_or(caps.max_summary_bytes) > 0
        && (accepts(op, "add", caps) || accepts(op, "remove", caps))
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
