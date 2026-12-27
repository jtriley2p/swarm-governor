use super::*;
use swarm_governor_core::from_canonical_cbor;
use swarm_governor_std::{TypedKvActionConfig, TypedKvActionModule, TypedKvGenesisConfig};

type Args = BTreeMap<String, (Kind, String)>;

fn failure(msg: impl Into<String>) -> McpError {
    McpError::Config(msg.into())
}

fn reference<'a>(v: &'a Value, field: &str) -> Option<&'a str> {
    let m = v.as_map()?;
    if m.len() == 1 {
        m.get(field)?.as_str()
    } else {
        None
    }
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

fn resolve_name(v: &Value, kind: Kind, scope: Option<&Scope<'_>>) -> McpResult<String> {
    if let Some(global) = reference(v, "global") {
        return Ok(global.into());
    }
    let name = string(v)?;
    let Some(scope) = scope else {
        return Ok(name.into());
    };
    match kind {
        Kind::Group if name == "all_active" || name.contains('.') => return Ok(name.into()),
        Kind::Group if !scope.template.roles.iter().any(|r| r == name) => {
            return Err(failure(format!("unknown local role `{name}`")));
        }
        Kind::KvKey if !scope.template.keys.contains_key(name) => {
            return Err(failure(format!("unknown local key `{name}`")));
        }
        _ => {}
    }
    Ok(format!("{}.{name}", scope.unit))
}

fn slot(v: &mut Value, kind: Kind, scope: Option<&Scope<'_>>, args: &Args) -> McpResult<()> {
    let result = if let Some(arg) = reference(v, "arg") {
        let (actual, name) = args
            .get(arg)
            .ok_or_else(|| failure(format!("unbound argument `{arg}`")))?;
        if *actual != kind {
            return Err(failure(format!("wrong argument kind for `{arg}`")));
        }
        name.clone()
    } else if kind == Kind::KvKey {
        if let Some(local) = reference(v, "local_key") {
            if scope.is_none() {
                return Err(failure("local_key is only allowed inside units"));
            }
            resolve_name(&Value::String(local.into()), kind, scope)?
        } else {
            return Ok(());
        }
    } else {
        resolve_name(v, kind, scope)?
    };
    *v = Value::String(result);
    Ok(())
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
                Some(Some(_)) => key.split_once('.').expect("qualified local key").1.len() + 2,
                None => key.len(),
            };
            return min_len <= max_bytes.unwrap_or(caps.max_summary_bytes);
        }
        if typed_kv::accepts(selector, key, caps) {
            return true;
        }
        // A literal "api.flag" can match a local "flag" once the unit is named.
        let ParamType::Enum { variants } = selector else {
            return false;
        };
        let local_matches = |local: &str, literal: &str| {
            self.local_keys.contains_key(local)
                && literal.split_once('.').is_some_and(|(unit, suffix)| {
                    identifier(unit)
                        && local
                            .split_once('.')
                            .is_some_and(|(_, name)| name == suffix)
                })
        };
        variants
            .iter()
            .any(|v| self.unbound(v) || local_matches(key, v) || local_matches(v, key))
    }
}

impl Resolver<'_> {
    fn has_key(&self, names: &Names, key: &str) -> bool {
        self.global_keys.contains(key) || names.local_keys.contains_key(key)
    }

    pub(super) fn action(
        &mut self,
        action: &mut Value,
        caller: Option<&Scope<'_>>,
        path: &str,
        names: &Names,
    ) -> McpResult<()> {
        let Some(call) = lookup(action, "use") else {
            return self.body(action, caller, &Args::new(), path);
        };
        let name = string(call)?;
        let def = self
            .defs
            .actions
            .get(name)
            .ok_or_else(|| failure(format!("unknown action template `{name}`")))?;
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
        let mut args = Args::new();
        for (param, &kind) in &def.parameters {
            let value = resolve_name(&inputs[param], kind, caller)?;
            match kind {
                Kind::Group
                    if value != "all_active"
                        && !names.graph.groups.contains_key(&GroupId::new(&value)) =>
                {
                    return Err(failure(format!("unknown group argument `{value}`")));
                }
                Kind::KvKey if !self.has_key(names, &value) => {
                    return Err(failure(format!("unknown key argument `{value}`")));
                }
                _ => {}
            }
            args.insert(param.clone(), (kind, value));
        }
        *action = self
            .budget
            .copy(&def.body, &format!("{path} -> {origin}"))?;
        self.body(action, None, &args, path)
    }

    fn body(
        &mut self,
        action: &mut Value,
        scope: Option<&Scope<'_>>,
        args: &Args,
        path: &str,
    ) -> McpResult<()> {
        let Value::Map(map) = action else {
            return Err(failure("expected an inline action mapping"));
        };
        if map.contains_key("use") {
            return Err(failure("action templates cannot call another template"));
        }
        if let Some(v) = map.get_mut("proposers") {
            slot(v, Kind::Group, scope, args)?
        }
        if let Some(p) = map.get_mut("policy") {
            self.policy(p, scope, args, &mut vec![], &format!("{path}.policy"), 3)?;
        }
        if map.get("module").and_then(Value::as_str) == Some(ACTION_TYPED_KV) {
            for path in [
                &["module_config", "allowed_keys"][..],
                &["params_schema", "key", "variants"],
                &["params_schema", "param", "variants"],
            ] {
                if let Some(Value::Array(keys)) = field_mut(map, path) {
                    for key in keys {
                        slot(key, Kind::KvKey, scope, args)?;
                    }
                }
            }
        }
        // The parameter map itself names fields, including legitimate names
        // such as "arg". Plain plugin config is opaque to the authoring layer.
        if (!args.is_empty() || path.starts_with("action_templates."))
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
        scope: Option<&Scope<'_>>,
        args: &Args,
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
            let def = self
                .defs
                .policies
                .get(name)
                .ok_or_else(|| failure(format!("unknown policy `{name}`")))?;
            chain.push(name.clone());
            self.loc.reference(path, &format!("policies.{name}"));
            *v = self.budget.copy(def, &chain.join(" -> "))?;
            self.policy(v, None, &Args::new(), chain, path, depth)?;
            chain.pop();
            return Ok(());
        }
        let Value::Map(map) = v else {
            return Err(failure("expected a policy mapping or reference"));
        };
        for key in ["group", "pool"] {
            if let Some(group) = map.get_mut(key) {
                slot(group, Kind::Group, scope, args)?;
            }
        }
        if let Some(rule) = map.get_mut("rule")
            && let Value::String(name) = rule
        {
            let def = self
                .defs
                .rules
                .get(name)
                .ok_or_else(|| failure(format!("unknown rule `{name}`")))?;
            self.loc
                .origins
                .entry(format!("{path}.rule"))
                .or_default()
                .push(format!("rules.{name}"));
            *rule = self.budget.copy(def, &format!("{path} -> rules.{name}"))?;
        }
        for key in ["policies", "stages", "children"] {
            if let Some(Value::Array(items)) = map.get_mut(key) {
                for (i, item) in items.iter_mut().enumerate() {
                    let mut child = format!("{path}.{key}[{i}]");
                    if key == "children" {
                        let Value::Map(m) = item else {
                            return Err(failure("expected a weighted child mapping"));
                        };
                        if let Some(p) = m.get_mut("policy") {
                            child.push_str(".policy");
                            self.policy(p, scope, args, chain, &child, depth + 3)?;
                        }
                    } else {
                        self.policy(item, scope, args, chain, &child, depth + 2)?;
                    }
                }
            }
        }
        Ok(())
    }

    // Rules are self-contained. Report failures at their declarations before
    // expanding each reference into a separate policy or generated action.
    pub(super) fn check_rules(&self) -> McpResult<()> {
        let mut problems = Vec::new();
        for (name, rule) in &self.defs.rules {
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
        names: &Names,
        prefix: &str,
    ) -> McpResult<()> {
        for (name, def) in &self.defs.policies {
            let path = format!("policies.{name}");
            let mut node = def.clone();
            self.policy(
                &mut node,
                None,
                &Args::new(),
                &mut vec![name.clone()],
                &path,
                0,
            )
            .map_err(|e| self.loc.error(&path, e))?;
            let result = node
                .deserialize_into()
                .map_err(McpError::from)
                .and_then(|p| compile_policy(p, self.engine))
                .and_then(|p| Ok(p.validate(&names.graph)?));
            result.map_err(|e| self.loc.error(&path, e))?;
        }
        if self.defs.actions.is_empty() && self.defs.templates.is_empty() {
            return Ok(());
        }
        let global: TypedKvGenesisConfig = constitution
            .module_genesis
            .get(ACTION_TYPED_KV)
            .map(|bytes| from_canonical_cbor(bytes.as_slice()))
            .transpose()?
            .unwrap_or_default();
        for (name, def) in &self.defs.actions {
            let path = format!("action_templates.{name}.body");
            if def.parameters.keys().any(|k| !identifier(k)) {
                return Err(self.loc.error(&path, "invalid parameter name"));
            }
            let mut body = def.body.clone();
            let mut args = Args::new();
            let mut local = names.clone();
            for (param, &kind) in &def.parameters {
                let id = format!("{prefix}.{param}");
                // A group argument can bind to a jury pool. Validate its actual kind at the call site.
                match kind {
                    Kind::Group => local.group(id.clone(), GroupKind::JuryPool),
                    Kind::KvKey => {
                        local.local_keys.insert(id.clone(), None);
                    }
                }
                args.insert(param.clone(), (kind, id));
            }
            self.body(&mut body, None, &args, &path)
                .and_then(|()| self.check_body(&body, &path, constitution, &local, &global))
                .map_err(|e| self.loc.error(&path, e))?;
        }
        for (name, t) in &self.defs.templates {
            if units.values().any(|u| u.template == *name) {
                continue;
            }
            let scope = Scope {
                unit: prefix,
                template: t,
            };
            let keys = if t.keys.is_empty() {
                TypedKvGenesisConfig::default()
            } else {
                let plugin = self
                    .engine
                    .action_module(ACTION_TYPED_KV)
                    .ok_or_else(|| GovernorError::MissingPlugin(ACTION_TYPED_KV.into()))?;
                let bytes = plugin
                    .compile_genesis_config(&Value::Map(Map::from([(
                        "keys".into(),
                        Value::Map(t.keys.clone()),
                    )])))
                    .and_then(|bytes| {
                        plugin.validate_genesis_config(&bytes, constitution)?;
                        Ok(bytes)
                    })
                    .map_err(|e| self.loc.error(&format!("templates.{name}.keys"), e))?;
                from_canonical_cbor(bytes.as_slice())?
            };
            if t.actions.is_empty() {
                continue;
            }
            let mut local_names = names.clone();
            for role in &t.roles {
                local_names.group(format!("{}.{role}", scope.unit), GroupKind::Role);
            }
            local_names.local_keys.extend(
                keys.keys
                    .into_iter()
                    .map(|(name, key)| (format!("{}.{name}", scope.unit), Some(key.ty))),
            );
            for (local, def) in &t.actions {
                let path = format!("templates.{name}.actions.{local}");
                let mut body = def.clone();
                self.action(&mut body, Some(&scope), &path, &local_names)
                    .and_then(|()| {
                        self.check_body(&body, &path, constitution, &local_names, &global)
                    })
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
        let raw: RawAction = body.deserialize_into()?;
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
            let result = if let ParamType::Enum { variants } = key
                && cfg.allowed_keys.iter().any(|k| names.unbound(k))
            {
                // A key argument can select any enum variant. Known literal
                // keys still constrain the type even before a caller binds it.
                let selected = variants.iter().map(|v| global.keys.get(v).map(|k| &k.ty));
                typed_kv::reachability(selected, schema, &caps)
            } else {
                let selected = cfg
                    .allowed_keys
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
