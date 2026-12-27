use super::*;
use swarm_governor_core::from_canonical_cbor;
use swarm_governor_std::{TypedKvActionConfig, TypedKvActionModule, TypedKvGenesisConfig};

fn failure(msg: impl Into<String>) -> McpError {
    McpError::Config(msg.into())
}

fn named<'a, T>(defs: &'a BTreeMap<String, T>, kind: &str, name: &str) -> McpResult<&'a T> {
    defs.get(name)
        .ok_or_else(|| failure(format!("unknown {kind} `{name}`")))
}

fn reference<'a>(v: &'a Value, field: &str) -> Option<&'a str> {
    v.as_map().filter(|m| m.len() == 1)?.get(field)?.as_str()
}

fn misplaced(v: &Value) -> bool {
    match v {
        Value::Map(m) => {
            reference(v, "arg").is_some()
                || reference(v, "local_key").is_some()
                || m.values().any(misplaced)
        }
        Value::Array(a) => a.iter().any(misplaced),
        _ => false,
    }
}

impl Scope<'_> {
    fn name(self, v: &Value, kind: Kind) -> McpResult<String> {
        if let Some(global) = reference(v, "global") {
            return Ok(global.into());
        }
        let name = string(v)?;
        let Self::Unit(unit, t) = self else {
            return Ok(name.into());
        };
        match kind {
            Kind::Group if name == "all_active" || name.contains('.') => Ok(name.into()),
            Kind::Group if !t.roles.iter().any(|r| r == name) => {
                Err(failure(format!("unknown local role `{name}`")))
            }
            Kind::KvKey if !t.keys.contains_key(name) => {
                Err(failure(format!("unknown local key `{name}`")))
            }
            _ => Ok(format!("{unit}.{name}")),
        }
    }

    fn slot(self, v: &mut Value, kind: Kind) -> McpResult<()> {
        let result = match (self, reference(v, "arg")) {
            (Self::Arguments(args), Some(arg)) => {
                let (actual, name) = named(args, "argument", arg)?;
                if *actual != kind {
                    return Err(failure(format!("wrong argument kind for `{arg}`")));
                }
                name.clone()
            }
            (_, Some(arg)) => return Err(failure(format!("unbound argument `{arg}`"))),
            (_, None) if kind == Kind::Group => self.name(v, kind)?,
            _ => {
                let Some(key) = reference(v, "local_key") else {
                    return Ok(());
                };
                if !matches!(self, Self::Unit(..)) {
                    return Err(failure("local_key is only allowed inside units"));
                }
                self.name(&Value::String(key.into()), kind)?
            }
        };
        *v = Value::String(result);
        Ok(())
    }
}

impl Names {
    fn unbound(&self, key: &str) -> bool {
        self.local_keys.get(key).is_some_and(Option::is_none)
    }

    fn can_select(&self, selector: &ParamType, key: &str, caps: &PayloadCaps) -> bool {
        if let ParamType::String { max_bytes } = selector {
            // Model the shortest possible binding, independent of the
            // placeholder's spelling. A unit name requires at least one byte.
            let min_len = match self.local_keys.get(key) {
                Some(None) => 1,
                Some(Some(_)) => key.rsplit_once('.').expect("qualified local key").1.len() + 2,
                None => key.len(),
            };
            return min_len <= max_bytes.unwrap_or(caps.max_summary_bytes);
        }
        // A literal "api.flag" can match a local "flag" once the unit is named.
        let local_matches = |local: &str, literal: &str| {
            self.local_keys.contains_key(local)
                && literal.split_once('.').is_some_and(|(unit, suffix)| {
                    identifier(unit) && local.rsplit_once('.').is_some_and(|(_, key)| key == suffix)
                })
        };
        let ParamType::Enum { variants } = selector else {
            return false;
        };
        variants
            .iter()
            .any(|v| v == key || self.unbound(v) || local_matches(key, v) || local_matches(v, key))
    }
}

impl Resolver<'_> {
    fn has_key(&self, names: &Names, key: &str) -> bool {
        self.global_keys.contains(key) || names.local_keys.contains_key(key)
    }

    pub(super) fn action(
        &mut self,
        action: &mut Value,
        caller: Scope<'_>,
        path: &mut String,
        names: &Names,
    ) -> McpResult<()> {
        let Some(call) = lookup(action, "use") else {
            return self.body(action, caller, path);
        };
        let name = string(call)?;
        let def = named(self.actions, "action template", name)?;
        let origin = format!("action_templates.{name}.body");
        self.loc.reference(path, &origin);
        let inputs = lookup(action, "with")
            .and_then(Value::as_map)
            .ok_or_else(|| failure("expected with argument map"))?;
        if action.as_map().unwrap().len() != 2 || inputs.keys().ne(def.parameters.keys()) {
            return Err(failure(format!(
                "expected exactly use and with, with parameters {:?}",
                def.parameters.keys().collect::<Vec<_>>()
            )));
        }
        let mut args = BTreeMap::new();
        for (param, &kind) in &def.parameters {
            let value = caller.name(&inputs[param], kind)?;
            let known = match kind {
                Kind::Group => {
                    value == "all_active" || names.graph.groups.contains_key(&GroupId::new(&value))
                }
                Kind::KvKey => self.has_key(names, &value),
            };
            if !known {
                let what = if kind == Kind::Group { "group" } else { "key" };
                return Err(failure(format!("unknown {what} argument `{value}`")));
            }
            args.insert(param.clone(), (kind, value));
        }
        *action = self
            .budget
            .copy(&def.body, &format!("{path} -> {origin}"))?;
        self.body(action, Scope::Arguments(&args), path)
    }

    fn body(&mut self, action: &mut Value, scope: Scope<'_>, path: &mut String) -> McpResult<()> {
        let Value::Map(map) = action else {
            return Err(failure("expected an inline action mapping"));
        };
        if map.contains_key("use") {
            return Err(failure("action templates cannot call another template"));
        }
        if let Some(v) = map.get_mut("proposers") {
            scope.slot(v, Kind::Group)?
        }
        if let Some(p) = map.get_mut("policy") {
            let policy = format!("{path}.policy");
            self.policy(p, scope, &mut vec![], &policy, 3)
                .inspect_err(|_| *path = policy)?;
        }
        if map.get("module").and_then(Value::as_str) == Some(ACTION_TYPED_KV) {
            for path in [
                &["module_config", "allowed_keys"][..],
                &["params_schema", "key", "variants"],
                &["params_schema", "param", "variants"],
            ] {
                if let Some(Value::Array(keys)) = field_mut(map, path) {
                    for key in keys {
                        scope.slot(key, Kind::KvKey)?;
                    }
                }
            }
        }
        // The parameter map itself names fields, including legitimate names
        // such as "arg". Plain plugin config is opaque to the authoring layer.
        if matches!(scope, Scope::Arguments(_))
            && map
                .iter()
                .any(|(field, value)| match (field.as_str(), value) {
                    ("params_schema", Value::Map(fields)) => fields.values().any(misplaced),
                    _ => misplaced(value),
                })
        {
            return Err(failure("misplaced arg or local_key reference"));
        }
        Ok(())
    }

    fn policy(
        &mut self,
        v: &mut Value,
        scope: Scope<'_>,
        chain: &mut Vec<String>,
        path: &str,
        depth: usize,
    ) -> McpResult<()> {
        if depth >= MAX_YAML_DEPTH || chain.len() >= MAX_YAML_DEPTH {
            return Err(failure(format!(
                "policy expansion depth exceeds {MAX_YAML_DEPTH}: {}",
                chain.join(" -> ")
            )));
        }
        if let Value::String(name) = v {
            if chain.contains(name) {
                return Err(failure(format!(
                    "policy cycle: {} -> {name}",
                    chain.join(" -> ")
                )));
            }
            let def = named(self.policies, "policy", name)?;
            chain.push(name.clone());
            self.loc.reference(path, &format!("policies.{name}"));
            *v = self.budget.copy(def, &chain.join(" -> "))?;
            self.policy(v, Scope::Global, chain, path, depth)?;
            chain.pop();
            return Ok(());
        }
        let Value::Map(map) = v else {
            return Err(failure("expected a policy mapping or reference"));
        };
        for key in ["group", "pool"] {
            if let Some(group) = map.get_mut(key) {
                scope.slot(group, Kind::Group)?;
            }
        }
        if let Some(rule) = map.get_mut("rule")
            && let Some(name) = rule.as_str()
        {
            let def = named(&self.rules, "rule", name)?;
            self.loc
                .reference(&format!("{path}.rule"), &format!("rules.{name}"));
            *rule = self.budget.copy(def, &format!("{path} -> rules.{name}"))?;
        }
        for key in ["policies", "stages", "children"] {
            let Some(Value::Array(items)) = map.get_mut(key) else {
                continue;
            };
            for (i, item) in items.iter_mut().enumerate() {
                let mut child = format!("{path}.{key}[{i}]");
                let (policy, depth) = if key == "children" {
                    let Value::Map(m) = item else {
                        return Err(failure("expected a weighted child mapping"));
                    };
                    let Some(p) = m.get_mut("policy") else {
                        continue;
                    };
                    child.push_str(".policy");
                    (p, depth + 3)
                } else {
                    (item, depth + 2)
                };
                self.policy(policy, scope, chain, &child, depth)?;
            }
        }
        Ok(())
    }

    // Rules are self-contained. Report failures at their declarations before
    // expanding each reference into a separate policy or generated action.
    pub(super) fn check_rules(&self) -> McpResult<()> {
        let mut problems = Vec::new();
        for (name, rule) in &self.rules {
            let result = compile_rule(rule.clone(), self.engine).and_then(|spec| {
                self.engine
                    .voting_rule(&spec.kind)
                    .expect("compile_rule checked registration")
                    .validate_config(&spec.config)
                    .map_err(McpError::from)
            });
            if let Err(e) = result {
                problems.push((format!("rules.{name}"), format!("E_CONFIG {e}")));
            }
        }
        if !problems.is_empty() {
            return Err(McpError::Config(self.loc.report(&mut problems)));
        }
        Ok(())
    }

    // Unused definitions must still be well-formed. Validate them separately,
    // without registering their modules or rules in the concrete manifest.
    pub(super) fn check_definitions(
        &mut self,
        units: &BTreeMap<String, Unit>,
        constitution: &Constitution,
        mut names: Names,
    ) -> McpResult<()> {
        for (name, def) in self.policies {
            let path = format!("policies.{name}");
            let mut node = def.clone();
            self.policy(&mut node, Scope::Global, &mut vec![name.clone()], &path, 0)
                .map_err(|e| self.loc.error(&path, e))?;
            let at_policy = |e| self.loc.error(&path, e);
            let raw = node.deserialize_into().map_err(at_policy)?;
            let policy = compile_policy(raw, self.engine).map_err(|e| self.loc.error(&path, e))?;
            policy.validate(&names.graph).map_err(at_policy)?;
        }
        if self.actions.is_empty() && self.templates.is_empty() {
            return Ok(());
        }
        let prefix = self.loc.placeholder_prefix();
        let global: TypedKvGenesisConfig = constitution
            .module_genesis
            .get(ACTION_TYPED_KV)
            .map(|bytes| from_canonical_cbor(bytes.as_slice()))
            .transpose()?
            .unwrap_or_default();
        // Each declaration gets a private namespace in the validation graph.
        // No concrete string can refer to it, so the graph can be reused.
        for (i, (name, def)) in self.actions.iter().enumerate() {
            let mut path = format!("action_templates.{name}.body");
            if def.parameters.keys().any(|k| !identifier(k)) {
                return Err(self.loc.error(&path, "invalid parameter name"));
            }
            let mut body = def.body.clone();
            let mut args = BTreeMap::new();
            for (param, &kind) in &def.parameters {
                let id = format!("{prefix}.args{i}.{param}");
                // A group argument can bind to a jury pool. Validate its actual kind at the call site.
                match kind {
                    Kind::Group => names.group(id.clone(), GroupKind::JuryPool),
                    Kind::KvKey => {
                        names.local_keys.insert(id.clone(), None);
                    }
                }
                args.insert(param.clone(), (kind, id));
            }
            self.body(&mut body, Scope::Arguments(&args), &mut path)
                .and_then(|()| self.check_body(&body, &path, constitution, &names, &global))
                .map_err(|e| self.loc.error(&path, e))?;
        }
        let used: BTreeSet<_> = units.values().map(|u| &u.template).collect();
        for (i, (name, t)) in self.templates.iter().enumerate() {
            if used.contains(name) {
                continue;
            }
            let unit = format!("{prefix}.unit{i}");
            if !t.keys.is_empty() {
                let plugin = self
                    .engine
                    .action_module(ACTION_TYPED_KV)
                    .ok_or_else(|| GovernorError::MissingPlugin(ACTION_TYPED_KV.into()))?;
                let cfg = Value::Map(Map::from([("keys".into(), Value::Map(t.keys.clone()))]));
                let at_keys = |e| self.loc.error(&format!("templates.{name}.keys"), e);
                let bytes = plugin.compile_genesis_config(&cfg).map_err(at_keys)?;
                plugin
                    .validate_genesis_config(&bytes, constitution)
                    .map_err(at_keys)?;
                let keys: TypedKvGenesisConfig = from_canonical_cbor(bytes.as_slice())?;
                for (key, spec) in keys.keys {
                    names
                        .local_keys
                        .insert(format!("{unit}.{key}"), Some(spec.ty));
                }
            }
            for role in &t.roles {
                names.group(format!("{unit}.{role}"), GroupKind::Role);
            }
            for (action, def) in &t.actions {
                let mut path = format!("templates.{name}.actions.{action}");
                let mut body = def.clone();
                self.action(&mut body, Scope::Unit(&unit, t), &mut path, &names)
                    .and_then(|()| self.check_body(&body, &path, constitution, &names, &global))
                    .map_err(|e| self.loc.error(&path, e))?;
            }
        }
        Ok(())
    }

    fn check_body(
        &self,
        body: &Value,
        path: &str,
        constitution: &Constitution,
        names: &Names,
        global: &TypedKvGenesisConfig,
    ) -> McpResult<()> {
        let raw = body.deserialize_into()?;
        let action = ActionType::new(path);
        let spec = compile_action(raw, self.engine, &names.graph).map_err(|(_, e)| e)?;
        spec.validate_structure(&action, &names.graph)?;
        if spec.module.kind == ACTION_TYPED_KV {
            let cfg: TypedKvActionConfig = from_canonical_cbor(spec.module.config.as_slice())?;
            TypedKvActionModule::validate_key_references(&action, &spec, &cfg, |key| {
                self.has_key(names, key)
            })?;
            let schema = &spec.params_schema;
            let key = &schema.get("key").unwrap_or_else(|| &schema["param"]).ty;
            let caps = constitution.payload_caps();
            let allowed = &cfg.allowed_keys;
            // An unbound allowed key may select any variant, but literal
            // variants still constrain the type of the eventual binding.
            let result = if let ParamType::Enum { variants } = key
                && allowed.iter().any(|k| names.unbound(k))
            {
                let selected = variants.iter().map(|v| global.keys.get(v).map(|k| &k.ty));
                typed_kv::reachability(selected, schema, &caps)
            } else {
                let selected = allowed
                    .iter()
                    .filter(|k| names.can_select(key, k, &caps))
                    .map(|k| match names.local_keys.get(k) {
                        Some(ty) => ty.as_ref(),
                        None => Some(&global.keys[k].ty),
                    });
                typed_kv::reachability(selected, schema, &caps)
            };
            match result {
                typed_kv::Reachability::NoKey => {
                    return Err(failure("E_KV_KEY_SET No selectable key is allowed"));
                }
                typed_kv::Reachability::NoMutation => {
                    return Err(failure(
                        "E_KV_VALUE no selectable key has a compatible value or list operation",
                    ));
                }
                typed_kv::Reachability::Possible => {}
            }
        } else {
            let module = self
                .engine
                .action_module(&spec.module.kind)
                .ok_or_else(|| GovernorError::MissingPlugin(spec.module.kind.clone()))?;
            module.validate_action_spec(constitution, &action, &spec)?;
        }
        for guard in constitution.effective_guards(&spec) {
            let plugin = self
                .engine
                .proposal_guard(&guard.kind)
                .ok_or_else(|| GovernorError::MissingPlugin(guard.kind.clone()))?;
            plugin.validate_config(constitution, Some((&action, &spec)), &guard.config)?;
        }
        Ok(())
    }
}
