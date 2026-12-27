use super::*;
use std::borrow::Cow;

fn sort_set(values: &mut Vec<Value>) {
    values.sort();
    values.dedup();
}

fn normalize(root: &mut Map) -> McpResult<()> {
    if let Some(Value::Map(graph)) = root.get_mut("swarm_graph_genesis") {
        for name in ["agents", "groups"] {
            if let Some(Value::Array(records)) = graph.get_mut(name) {
                records.sort_by(|a, b| lookup(a, "id").cmp(&lookup(b, "id")));
                for record in records {
                    if let Value::Map(agent) = record
                        && let Some(Value::Array(groups)) = agent.get_mut("groups")
                    {
                        sort_set(groups)
                    }
                }
            }
        }
        if let Some(Value::Array(pairs)) = graph.get_mut("isolated_from") {
            for pair in &mut *pairs {
                if let Value::Array(values) = pair {
                    values.sort()
                }
            }
            sort_set(pairs);
        }
        if let Some(Value::Array(edges)) = graph.get_mut("sub_group_of") {
            sort_set(edges)
        }
        if let Some(Value::Array(edges)) = graph.get_mut("authority_over") {
            let mut ordered = BTreeMap::new();
            for value in std::mem::take(edges) {
                let edge: RawAuthorityEdge = value.deserialize_into()?;
                ordered.insert((edge.source, edge.target, edge.weight.0, edge.scope), value);
            }
            edges.extend(ordered.into_values());
        }
    }
    if let Some(Value::Map(actions)) = root.get_mut("actions") {
        for action in actions.values_mut() {
            if let Value::Map(action) = action
                && action.get("module").and_then(Value::as_str) == Some(ACTION_TYPED_KV)
                && let Some(Value::Array(keys)) =
                    field_mut(action, &["module_config", "allowed_keys"])
            {
                sort_set(keys);
            }
        }
    }
    Ok(())
}

// Use JSON quoting for scalars. This preserves ambiguous strings such as
// "null", "1.0", and "0x10" regardless of the consumer's YAML schema.
fn write_node(v: &Value, out: &mut String, indent: usize) -> McpResult<()> {
    let pad = " ".repeat(indent);
    match v {
        Value::Map(m) if !m.is_empty() => {
            for (key, value) in m {
                out.push_str(&pad);
                let rendered = if identifier(key)
                    && !matches!(
                        key.to_ascii_lowercase().as_str(),
                        "null" | "true" | "false" | "yes" | "no" | "on" | "off" | "y" | "n"
                    ) {
                    Cow::Borrowed(key.as_str())
                } else {
                    Cow::Owned(serde_json::to_string(key)?)
                };
                // YAML limits implicit keys to 1024 characters including quotes and escapes.
                if rendered.chars().count() > 1024 {
                    out.push_str("? ");
                    out.push_str(&rendered);
                    out.push('\n');
                    out.push_str(&pad);
                } else {
                    out.push_str(&rendered);
                }
                out.push(':');
                write_child(value, out, indent)?;
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for value in a {
                out.push_str(&pad);
                out.push('-');
                write_child(value, out, indent)?;
            }
        }
        _ => {
            out.push_str(&serde_json::to_string(v)?);
            out.push('\n');
        }
    }
    Ok(())
}

fn write_child(v: &Value, out: &mut String, indent: usize) -> McpResult<()> {
    let nested =
        matches!(v,Value::Map(m) if !m.is_empty()) || matches!(v,Value::Array(a) if !a.is_empty());
    out.push(if nested { '\n' } else { ' ' });
    write_node(v, out, indent + 2)
}

pub(in crate::config) fn emit(value: &mut Value) -> McpResult<String> {
    if let Value::Map(root) = value {
        normalize(root)?;
    }
    let mut out = String::new();
    write_node(value, &mut out, 0)?;
    Ok(out)
}
