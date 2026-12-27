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
    let Some(value) = root.remove(field) else {
        return Ok(BTreeMap::new());
    };
    let Value::Map(map) = value else {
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
    match map
        .entry(key.to_owned())
        .or_insert_with(|| Value::Map(Map::new()))
    {
        Value::Map(v) => Ok(v),
        _ => Err(McpError::Config(format!("expected a map at `{key}`"))),
    }
}

fn sequence<'a>(map: &'a mut Map, key: &str) -> McpResult<&'a mut Vec<Value>> {
    match map
        .entry(key.to_owned())
        .or_insert_with(|| Value::Array(vec![]))
    {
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

// Concrete group and KV names can contain arbitrary text. Reserve a prefix
// absent from the source, including literal names inside shorthand enums.
fn placeholder_prefix(root: &Map) -> String {
    fn record(text: &str, used: &mut BTreeSet<usize>) {
        for part in text.split('$').skip(1) {
            if let Some((prefix, _)) = part.split_once('.')
                && let Ok(n) = prefix.parse()
            {
                used.insert(n);
            }
        }
    }
    fn visit(value: &Value, used: &mut BTreeSet<usize>) {
        match value {
            Value::String(text) => record(text, used),
            Value::Map(map) => {
                for (key, child) in map {
                    record(key, used);
                    visit(child, used);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| visit(item, used)),
            _ => {}
        }
    }
    let mut used = BTreeSet::new();
    for value in root.values() {
        visit(value, &mut used);
    }
    let mut n = 0;
    while used.contains(&n) {
        n += 1;
    }
    format!("${n}")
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

struct Definitions {
    rules: Map,
    policies: Map,
    actions: BTreeMap<String, ActionTemplate>,
    templates: BTreeMap<String, Template>,
}

struct Scope<'a> {
    unit: &'a str,
    template: &'a Template,
}

// The same lookup rules apply to concrete units and unbound template bodies.
#[derive(Clone, Default)]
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
    defs: &'a Definitions,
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
    // Struct deserializers can accept positional sequences. Check source
    // shapes before reading any graph records or adding generated roles.
    for field in ["defaults", "invariants"] {
        if root
            .get(field)
            .is_some_and(|value| value.as_map().is_none())
        {
            return Err(loc.error(field, "expected a mapping"));
        }
    }
    if let Some(graph) = root.get("swarm_graph_genesis") {
        let graph = graph
            .as_map()
            .ok_or_else(|| loc.error("swarm_graph_genesis", "expected a graph mapping"))?;
        for field in ["agents", "groups", "sub_group_of", "authority_over"] {
            if let Some(records) = graph.get(field).and_then(Value::as_array)
                && let Some(i) = records.iter().position(|r| r.as_map().is_none())
            {
                return Err(loc.error(
                    &format!("swarm_graph_genesis.{field}[{i}]"),
                    "expected a graph record mapping",
                ));
            }
        }
    }
    let prefix = if root.contains_key("templates") || root.contains_key("action_templates") {
        placeholder_prefix(root)
    } else {
        String::new()
    };
    let defs = Definitions {
        rules: collect(root, "rules", loc)?,
        policies: collect(root, "policies", loc)?,
        actions: collect(root, "action_templates", loc)?,
        templates: collect(root, "templates", loc)?,
    };
    let units = collect::<Unit>(root, "units", loc)?;
    let mut resolver = Resolver {
        defs: &defs,
        loc,
        budget: Budget(MAX_NODES - nodes),
        global_keys: BTreeSet::new(),
        engine,
    };
    resolver.check_rules()?;
    for (name, t) in &defs.templates {
        let path = format!("templates.{name}");
        if t.roles.is_empty()
            || t.roles.iter().any(|s| !identifier(s) || s == "all_active")
            || t.roles.iter().collect::<BTreeSet<_>>().len() != t.roles.len()
        {
            return Err(resolver.loc.error(
                &format!("{path}.roles"),
                "expected nonempty, distinct role names other than all_active",
            ));
        }
        if t.keys
            .keys()
            .chain(t.actions.keys())
            .any(|k| !identifier(k))
        {
            return Err(resolver
                .loc
                .error(&path, "invalid local key or action name"));
        }
    }
    if !units.is_empty() {
        resolver.instantiate(root, &units)?;
    }
    let mut names = Names::default();
    if let Some(Value::Map(graph)) = root.get("swarm_graph_genesis")
        && let Some(Value::Array(groups)) = graph.get("groups")
    {
        for (i, group) in groups.iter().enumerate() {
            let path = format!("swarm_graph_genesis.groups[{i}]");
            let g: RawGroup = group
                .deserialize_into()
                .map_err(|e| resolver.loc.error(&path, e))?;
            names.group(g.id, g.kind);
        }
    }
    if let Some(keys) = root
        .get("modules")
        .and_then(|m| lookup(m, ACTION_TYPED_KV))
        .and_then(|m| lookup(m, "keys"))
        .and_then(Value::as_map)
    {
        resolver.global_keys.extend(keys.keys().cloned());
    }
    let mut problems = Vec::new();
    if let Some(Value::Map(actions)) = root.get_mut("actions") {
        for (name, action) in actions {
            let path = format!("actions.{name}");
            let scope = name.split_once('.').and_then(|(unit, local)| {
                let template = &defs.templates[&units.get(unit)?.template];
                template
                    .actions
                    .contains_key(local)
                    .then_some(Scope { unit, template })
            });
            if let Err(e) = resolver.action(action, scope.as_ref(), &path, &names) {
                problems.push((path, format!("E_ACTION {e}")));
            }
        }
    }
    if !problems.is_empty() {
        return Err(McpError::Config(resolver.loc.report(&mut problems)));
    }
    let constitution = compile_expanded(source, resolver.loc, engine)?;
    resolver.check_definitions(&units, &constitution, &names, &prefix)?;
    Ok(constitution)
}

impl Resolver<'_> {
    fn instantiate(&mut self, root: &mut Map, units: &BTreeMap<String, Unit>) -> McpResult<()> {
        let Some(Value::Map(graph)) = root.get_mut("swarm_graph_genesis") else {
            return Err(self
                .loc
                .error("swarm_graph_genesis", "units require an explicit roster"));
        };
        let mut generated = BTreeMap::new();
        for (name, unit) in units {
            let path = format!("units.{name}");
            let Some(t) = self.defs.templates.get(&unit.template) else {
                return Err(self
                    .loc
                    .error(&path, format!("unknown template `{}`", unit.template)));
            };
            if unit.members.len() != t.roles.len()
                || !t.roles.iter().all(|r| unit.members.contains_key(r))
            {
                return Err(self.loc.error(
                    &path,
                    format!(
                        "members must bind exactly {:?} from templates.{} at {}",
                        t.roles,
                        unit.template,
                        self.loc.location(&format!("templates.{}", unit.template))
                    ),
                ));
            }
            self.budget.charge(t.roles.len() * 5, &path)?;
            for (index, role) in t.roles.iter().enumerate() {
                let binding = format!("{path}.members.{role}");
                let definition = format!("templates.{}.roles[{index}]", unit.template);
                self.loc.reference(&binding, &definition);
                generated.insert(format!("{name}.{role}"), binding);
            }
        }
        for (i, group) in sequence(graph, "groups")?.iter().enumerate() {
            if let Some(id) = lookup(group, "id").and_then(Value::as_str)
                && let Some(origin) = generated.get(id)
            {
                return Err(self.loc.error(
                    &format!("swarm_graph_genesis.groups[{i}].id"),
                    format!(
                        "generated group `{id}` conflicts with {origin} at {}",
                        self.loc.location(origin)
                    ),
                ));
            }
        }
        for (i, edge) in graph
            .get("sub_group_of")
            .and_then(Value::as_array)
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let path = format!("swarm_graph_genesis.sub_group_of[{i}]");
            let edge: RawSubGroup = edge
                .deserialize_into()
                .map_err(|e| self.loc.error(&path, e))?;
            if let Some(origin) = generated.get(edge.parent.as_str()) {
                return Err(self.loc.error(
                    &format!("{path}.parent"),
                    format!(
                        "generated role `{}` from {origin} at {} cannot be a parent",
                        edge.parent,
                        self.loc.location(origin)
                    ),
                ));
            }
        }
        let mut roster = BTreeMap::new();
        for (i, agent) in sequence(graph, "agents")?.iter_mut().enumerate() {
            let path = format!("swarm_graph_genesis.agents[{i}]");
            let Value::Map(a) = agent else {
                return Err(self.loc.error(&path, "expected an agent mapping"));
            };
            let id = a
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| self.loc.error(&path, "agent needs an id"))?
                .to_owned();
            if let Some(Value::Array(groups)) = a.get("groups") {
                for g in groups {
                    if let Some(origin) = generated.get(string(g)?) {
                        return Err(self.loc.error(
                            &path,
                            format!(
                                "generated role membership is controlled only by {origin} at {}",
                                self.loc.location(origin)
                            ),
                        ));
                    }
                }
            }
            roster.insert(id, a);
        }
        for (name, unit) in units {
            for (role, binding) in &unit.members {
                let id = format!("{name}.{role}");
                let path = &generated[&id];
                let members = binding.as_array().unwrap_or(std::slice::from_ref(binding));
                let mut seen = BTreeSet::new();
                if members.is_empty() {
                    return Err(self.loc.error(path, "empty role binding"));
                }
                for m in members {
                    let agent = string(m).map_err(|e| self.loc.error(path, e))?;
                    if !seen.insert(agent) {
                        return Err(self.loc.error(path, format!("duplicate member `{agent}`")));
                    }
                    let a = roster
                        .get_mut(agent)
                        .ok_or_else(|| self.loc.error(path, format!("unknown agent `{agent}`")))?;
                    self.budget
                        .charge(if a.contains_key("groups") { 1 } else { 3 }, path)?;
                    sequence(a, "groups")?.push(Value::String(id.clone()));
                }
            }
        }
        let groups = sequence(graph, "groups")?;
        for (id, origin) in generated {
            self.loc.origins.insert(
                format!("swarm_graph_genesis.groups[{}]", groups.len()),
                vec![origin],
            );
            groups.push(Value::Map(Map::from([
                ("id".into(), Value::String(id)),
                ("kind".into(), Value::String("role".into())),
            ])));
        }
        for (name, unit) in units {
            let t = &self.defs.templates[&unit.template];
            let path = format!("units.{name}");
            for (kind, decls) in [("keys", &t.keys), ("actions", &t.actions)] {
                if decls.is_empty() {
                    continue;
                }
                let (dest, prefix) = if kind == "keys" {
                    (
                        object(object(object(root, "modules")?, ACTION_TYPED_KV)?, "keys")?,
                        "modules.std.typed_kv.keys",
                    )
                } else {
                    (object(root, "actions")?, "actions")
                };
                for (local, decl) in decls {
                    let id = format!("{name}.{local}");
                    let concrete = format!("{prefix}.{id}");
                    let origin = format!("templates.{}.{kind}.{local}", unit.template);
                    if dest.contains_key(&id) {
                        return Err(self.loc.error(
                            &concrete,
                            format!(
                                "collision with {path} at {} from {origin} at {}",
                                self.loc.location(&path),
                                self.loc.location(&origin)
                            ),
                        ));
                    }
                    self.loc
                        .origins
                        .insert(concrete, vec![path.clone(), origin.clone()]);
                    self.budget.charge(1, &path)?;
                    dest.insert(id, self.budget.copy(decl, &format!("{path} -> {origin}"))?);
                }
            }
        }
        Ok(())
    }
}
