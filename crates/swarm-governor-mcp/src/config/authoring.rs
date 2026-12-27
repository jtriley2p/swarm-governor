//! Source-only syntax. Collect declarations before resolving references and
//! discard all authoring data before compiling the concrete constitution.
use super::*;
use CanonicalValue as Value;
use serde::de::DeserializeOwned;
use swarm_governor_std::{ACTION_TYPED_KV, TypedKvKeyType};

mod emit;
mod resolve;
pub(super) use emit::emit;

pub(super) const MAX_NODES: usize = 1_000_000;
type Map = BTreeMap<String, Value>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    roles: Vec<String>,
    #[serde(default)]
    keys: Map,
    actions: Map,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unit {
    template: String,
    members: Map,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Group,
    KvKey,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionTemplate {
    parameters: BTreeMap<String, Kind>,
    body: Value,
}

fn identifier(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn collect<T: DeserializeOwned>(
    root: &mut Map,
    field: &str,
    loc: &Locations,
) -> McpResult<BTreeMap<String, T>> {
    let Value::Map(map) = root.remove(field).unwrap_or(Value::Map(Map::new())) else {
        return Err(loc.error(field, "expected a declaration map"));
    };
    map.into_iter()
        .map(|(name, value)| {
            let path = format!("{field}.{name}");
            if !identifier(&name) {
                return Err(loc.error(&path, "invalid declaration name"));
            }
            let policy_ref = field == "policies" && value.as_str().is_some();
            if !policy_ref && value.as_map().is_none() {
                return Err(loc.error(&path, "expected a declaration mapping"));
            }
            let def = value.deserialize_into().map_err(|e| loc.error(&path, e))?;
            Ok((name, def))
        })
        .collect()
}

fn object<'a>(map: &'a mut Map, key: &str) -> McpResult<&'a mut Map> {
    match map.entry(key.into()).or_insert(Value::Map(Map::new())) {
        Value::Map(v) => Ok(v),
        _ => Err(McpError::Config(format!("expected a map at `{key}`"))),
    }
}

fn sequence<'a>(map: &'a mut Map, key: &str) -> McpResult<&'a mut Vec<Value>> {
    match map.entry(key.into()).or_insert(Value::Array(vec![])) {
        Value::Array(v) => Ok(v),
        _ => Err(McpError::Config(format!("expected a sequence at `{key}`"))),
    }
}

fn lookup<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.as_map()?.get(key)
}

fn field_mut<'a>(map: &'a mut Map, path: &[&str]) -> Option<&'a mut Value> {
    let (first, rest) = path.split_first()?;
    rest.iter()
        .try_fold(map.get_mut(*first)?, |value, key| match value {
            Value::Map(fields) => fields.get_mut(*key),
            _ => None,
        })
}

fn string(value: &Value) -> McpResult<&str> {
    value
        .as_str()
        .ok_or_else(|| McpError::Config("expected a string".into()))
}

fn count(v: &Value) -> usize {
    match v {
        Value::Map(m) => 1 + m.len() + m.values().map(count).sum::<usize>(),
        Value::Array(a) => 1 + a.iter().map(count).sum::<usize>(),
        _ => 1,
    }
}

struct Budget(usize);
impl Budget {
    fn charge(&mut self, n: usize, chain: &str) -> McpResult<()> {
        self.0 = self.0.checked_sub(n).ok_or_else(|| {
            McpError::Config(format!("expansion exceeds 1,000,000 YAML nodes at {chain}"))
        })?;
        Ok(())
    }
    fn copy(&mut self, v: &Value, chain: &str) -> McpResult<Value> {
        self.charge(count(v), chain)?;
        Ok(v.clone())
    }
}

#[derive(Clone, Copy)]
enum Scope<'a> {
    Global,
    Unit(&'a str, &'a Template),
    Arguments(&'a BTreeMap<String, (Kind, String)>),
}

#[derive(Default)]
struct Names {
    graph: OrgGraph,
    // Unbound action arguments have no type until a caller supplies a key.
    local_keys: BTreeMap<String, Option<TypedKvKeyType>>,
}

impl Names {
    fn group(&mut self, id: impl Into<GroupId>, kind: GroupKind) {
        self.graph.groups.insert(
            id.into(),
            GroupNode {
                kind,
                metadata: BTreeMap::new(),
            },
        );
    }
}

struct Resolver<'a> {
    rules: Map,
    policies: &'a Map,
    actions: &'a BTreeMap<String, ActionTemplate>,
    templates: &'a BTreeMap<String, Template>,
    loc: &'a mut Locations,
    budget: Budget,
    global_keys: BTreeSet<String>,
    engine: &'a GovernorEngine,
}

pub(super) fn compile(
    source: &mut Value,
    loc: &mut Locations,
    nodes: usize,
    engine: &GovernorEngine,
) -> McpResult<Constitution> {
    let Value::Map(root) = source else {
        return Err(loc.error("$", "expected a constitution mapping"));
    };
    if root.contains_key("imports") {
        return Err(loc.error("imports", "imports are not supported"));
    }
    let templates = collect::<Template>(root, "templates", loc)?;
    for (name, t) in &templates {
        let path = format!("templates.{name}");
        if t.roles.is_empty()
            || t.roles.iter().any(|s| !identifier(s) || s == "all_active")
            || t.roles.iter().collect::<BTreeSet<_>>().len() != t.roles.len()
        {
            return Err(loc.error(
                &format!("{path}.roles"),
                "expected nonempty, distinct role names other than all_active",
            ));
        }
        let mut locals = t.keys.keys().chain(t.actions.keys());
        if locals.any(|k| !identifier(k)) {
            return Err(loc.error(&path, "invalid local key or action name"));
        }
    }
    let units = collect(root, "units", loc)?;
    let mut resolver = Resolver {
        rules: collect(root, "rules", loc)?,
        policies: &collect(root, "policies", loc)?,
        actions: &collect(root, "action_templates", loc)?,
        templates: &templates,
        loc,
        budget: Budget(MAX_NODES - nodes),
        global_keys: BTreeSet::new(),
        engine,
    };
    resolver.check_rules()?;
    if !units.is_empty() {
        resolver.instantiate(root, &units)?;
    }
    let mut names = Names::default();
    if let Some(Value::Array(groups)) = field_mut(root, &["swarm_graph_genesis", "groups"]) {
        for (i, group) in groups.iter().enumerate() {
            let g: RawGroup = serde_path_to_error::deserialize(serde_json::to_value(group)?)
                .map_err(|e| {
                    let path = format!("swarm_graph_genesis.groups[{i}].{}", e.path());
                    resolver.loc.error(path.trim_end_matches('.'), e.inner())
                })?;
            names.group(g.id, g.kind);
        }
    }
    if let Some(Value::Map(keys)) = field_mut(root, &["modules", ACTION_TYPED_KV, "keys"]) {
        resolver.global_keys.extend(keys.keys().cloned());
    }
    let mut problems = Vec::new();
    if let Some(Value::Map(actions)) = root.get_mut("actions") {
        for (name, action) in actions {
            let mut path = format!("actions.{name}");
            let scope = name
                .split_once('.')
                .and_then(|(unit, local)| {
                    let t = &templates[&units.get(unit)?.template];
                    t.actions
                        .contains_key(local)
                        .then_some(Scope::Unit(unit, t))
                })
                .unwrap_or(Scope::Global);
            if let Err(e) = resolver.action(action, scope, &mut path, &names) {
                problems.push((path, format!("E_ACTION {e}")));
            }
        }
    }
    if !problems.is_empty() {
        return Err(McpError::Config(resolver.loc.report(&mut problems)));
    }
    let constitution = compile_expanded(source, resolver.loc, engine)?;
    resolver.check_definitions(&units, &constitution, names)?;
    Ok(constitution)
}

impl Resolver<'_> {
    fn instantiate(&mut self, root: &mut Map, units: &BTreeMap<String, Unit>) -> McpResult<()> {
        let loc = &mut *self.loc;
        let mut generated = BTreeMap::new();
        for (name, unit) in units {
            let path = format!("units.{name}");
            let template = format!("templates.{}", unit.template);
            let Some(t) = self.templates.get(&unit.template) else {
                return Err(loc.error(&path, format!("unknown template `{}`", unit.template)));
            };
            if unit.members.len() != t.roles.len()
                || !t.roles.iter().all(|r| unit.members.contains_key(r))
            {
                loc.reference(&path, &template);
                return Err(loc.error(&path, format!("members must bind exactly {:?}", t.roles)));
            }
            self.budget.charge(t.roles.len() * 5, &path)?;
            for (index, role) in t.roles.iter().enumerate() {
                let binding = format!("{path}.members.{role}");
                loc.reference(&binding, &format!("{template}.roles[{index}]"));
                generated.insert(format!("{name}.{role}"), (binding, &unit.members[role]));
            }
            for (kind, decls) in [("keys", &t.keys), ("actions", &t.actions)] {
                if decls.is_empty() {
                    continue;
                }
                let (dest, prefix) = if kind == "keys" {
                    let module = object(object(root, "modules")?, ACTION_TYPED_KV)?;
                    (object(module, "keys")?, "modules.std.typed_kv.keys")
                } else {
                    (object(root, "actions")?, "actions")
                };
                for (local, decl) in decls {
                    let id = format!("{name}.{local}");
                    let concrete = format!("{prefix}.{id}");
                    let origin = format!("{template}.{kind}.{local}");
                    if dest.contains_key(&id) {
                        loc.reference(&concrete, &path);
                        loc.reference(&concrete, &origin);
                        return Err(loc.error(&concrete, "collision with generated declaration"));
                    }
                    self.budget.charge(1, &path)?;
                    dest.insert(id, self.budget.copy(decl, &format!("{path} -> {origin}"))?);
                    loc.origins.insert(concrete, vec![path.clone(), origin]);
                }
            }
        }

        let Some(Value::Map(graph)) = root.get_mut("swarm_graph_genesis") else {
            return Err(loc.error("swarm_graph_genesis", "units require an explicit roster"));
        };
        // Only unit bindings can create a role or grant membership, directly or by inheritance.
        let reject_generated = |id: &str, path: String| -> McpResult<()> {
            if let Some((origin, _)) = generated.get(id) {
                return Err(loc.error(
                    &path,
                    format!(
                        "generated role `{id}` is controlled only by {origin} at {}",
                        loc.location(origin)
                    ),
                ));
            }
            Ok(())
        };
        for (field, key) in [("groups", "id"), ("sub_group_of", "parent")] {
            if let Some(Value::Array(items)) = graph.get(field) {
                for (i, item) in items.iter().enumerate() {
                    if let Some(id) = lookup(item, key).and_then(Value::as_str) {
                        reject_generated(id, format!("swarm_graph_genesis.{field}[{i}].{key}"))?;
                    }
                }
            }
        }
        let mut roster = BTreeMap::new();
        for (i, agent) in sequence(graph, "agents")?.iter_mut().enumerate() {
            let path = format!("swarm_graph_genesis.agents[{i}]");
            let Value::Map(a) = agent else {
                return Err(loc.error(&path, "expected an agent mapping"));
            };
            let Some(Value::String(id)) = a.get("id") else {
                return Err(loc.error(&path, "agent needs an id"));
            };
            if let Some(Value::Array(groups)) = a.get("groups") {
                for (j, group) in groups.iter().enumerate() {
                    reject_generated(string(group)?, format!("{path}.groups[{j}]"))?;
                }
            }
            roster.insert(id.clone(), a);
        }
        for (id, (path, binding)) in &generated {
            let members = binding.as_array().unwrap_or(std::slice::from_ref(binding));
            if members.is_empty() {
                return Err(loc.error(path, "empty role binding"));
            }
            let mut seen = BTreeSet::new();
            for m in members {
                let agent = string(m).map_err(|e| loc.error(path, e))?;
                if !seen.insert(agent) {
                    return Err(loc.error(path, format!("duplicate member `{agent}`")));
                }
                let a = roster
                    .get_mut(agent)
                    .ok_or_else(|| loc.error(path, format!("unknown agent `{agent}`")))?;
                self.budget
                    .charge(if a.contains_key("groups") { 1 } else { 3 }, path)?;
                sequence(a, "groups")?.push(Value::String(id.clone()));
            }
        }
        let groups = sequence(graph, "groups")?;
        for (id, (path, _)) in generated {
            loc.origins.insert(
                format!("swarm_graph_genesis.groups[{}]", groups.len()),
                vec![path],
            );
            groups.push(Value::Map(Map::from([
                ("id".into(), Value::String(id)),
                ("kind".into(), Value::String("role".into())),
            ])));
        }
        Ok(())
    }
}
