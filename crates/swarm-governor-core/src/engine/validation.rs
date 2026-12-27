use super::*;

impl GovernorEngine {
    /// Compute the exact [`PluginManifest`] required for `constitution` given the plugins
    /// registered in this engine (including the configured `WeightResolver`).
    pub fn required_manifest(
        &self,
        constitution: &Constitution,
    ) -> Result<PluginManifest, GovernorError> {
        let mut manifest = PluginManifest::new();
        let mut categories: BTreeMap<String, &'static str> = BTreeMap::new();
        let mut insert_entry =
            |category: &'static str, id: String, ver: &'static str| -> Result<(), GovernorError> {
                if let Some(&prev_cat) = categories.get(&id)
                    && prev_cat != category
                {
                    return Err(GovernorError::InvalidConstitution(format!(
                        "plugin ID `{id}` collides across `{prev_cat}` and `{category}` registries"
                    )));
                }
                categories.insert(id.clone(), category);
                manifest.insert(id, ver.to_owned());
                Ok(())
            };

        // Always record the active WeightResolver so replay fails closed if switched.
        insert_entry(
            "weight_resolver",
            self.weight_resolver.id().to_owned(),
            self.weight_resolver.version(),
        )?;

        // Pin every SignatureScheme referenced by Genesis #0 keys.
        for pk in constitution
            .human_root_pubkeys
            .values()
            .chain(std::iter::once(&constitution.server_pubkey))
            .chain(std::iter::once(&constitution.server_checkpoint_pubkey))
            .chain(
                constitution
                    .swarm_graph_genesis
                    .agents
                    .values()
                    .map(|a| &a.pubkey),
            )
        {
            let scheme = self.require_signature_scheme(&pk.alg)?;
            insert_entry("signature_scheme", pk.alg.clone(), scheme.version())?;
        }

        for mod_id in constitution.module_genesis.keys() {
            let module = self.require_action_module(mod_id)?;
            insert_entry("action_module", mod_id.clone(), module.version())?;
        }

        for g in &constitution.default_guards {
            let guard = self.require_proposal_guard(&g.kind)?;
            insert_entry("proposal_guard", g.kind.clone(), guard.version())?;
        }

        for spec in constitution.actions.values() {
            let module = self.require_action_module(&spec.module.kind)?;
            insert_entry("action_module", spec.module.kind.clone(), module.version())?;

            for g in &spec.guards {
                let guard = self.require_proposal_guard(&g.kind)?;
                insert_entry("proposal_guard", g.kind.clone(), guard.version())?;
            }

            for leaf in spec.policy.collect_leaves("") {
                let rule = self.require_voting_rule(&leaf.leaf.rule.kind)?;
                insert_entry("voting_rule", leaf.leaf.rule.kind.clone(), rule.version())?;
            }
        }

        Ok(manifest)
    }

    /// Populate `constitution.plugin_manifest` with the exact `(id, version)` pairs required by `constitution`.
    pub fn populate_manifest(&self, constitution: &mut Constitution) -> Result<(), GovernorError> {
        constitution.plugin_manifest = self.required_manifest(constitution)?;
        Ok(())
    }

    /// Fail-closed check verifying that every entry in `constitution.plugin_manifest` matches a
    /// registered plugin at the exact version, and that every plugin referenced by `constitution`
    /// is declared in `constitution.plugin_manifest`.
    pub fn validate_manifest(&self, constitution: &Constitution) -> Result<(), GovernorError> {
        // 1. Every declared entry in plugin_manifest must be unambiguously registered at the exact
        //    expected version (rejecting cross-registry ID collisions).
        for (id, expected_ver) in &constitution.plugin_manifest {
            let actual_ver = self
                .registered_plugin_version(id)?
                .ok_or_else(|| GovernorError::MissingPlugin(id.clone()))?;
            if actual_ver != expected_ver.as_str() {
                return Err(GovernorError::PluginVersionMismatch {
                    id: id.clone(),
                    expected: expected_ver.clone(),
                    got: actual_ver.to_owned(),
                });
            }
        }

        // 2. Every plugin referenced in the constitution must be registered and pinned in plugin_manifest.
        let check_pinned = |id: &str, actual_ver: &str| -> Result<(), GovernorError> {
            match constitution.plugin_manifest.get(id) {
                Some(declared) if declared == actual_ver => Ok(()),
                Some(declared) => Err(GovernorError::PluginVersionMismatch {
                    id: id.to_owned(),
                    expected: declared.clone(),
                    got: actual_ver.to_owned(),
                }),
                None => Err(GovernorError::InvalidConstitution(format!(
                    "plugin `{id}` is referenced by constitution but missing from plugin_manifest"
                ))),
            }
        };

        // Verify the active WeightResolver is pinned at its exact version (fail-closed replay).
        check_pinned(self.weight_resolver.id(), self.weight_resolver.version())?;

        for pk in constitution
            .human_root_pubkeys
            .values()
            .chain(std::iter::once(&constitution.server_pubkey))
            .chain(std::iter::once(&constitution.server_checkpoint_pubkey))
            .chain(
                constitution
                    .swarm_graph_genesis
                    .agents
                    .values()
                    .map(|a| &a.pubkey),
            )
        {
            let scheme = self.require_signature_scheme(&pk.alg)?;
            check_pinned(&pk.alg, scheme.version())?;
        }

        for mod_id in constitution.module_genesis.keys() {
            let m = self.require_action_module(mod_id)?;
            check_pinned(mod_id, m.version())?;
        }

        for g in &constitution.default_guards {
            let guard = self.require_proposal_guard(&g.kind)?;
            check_pinned(&g.kind, guard.version())?;
        }

        for spec in constitution.actions.values() {
            let m = self.require_action_module(&spec.module.kind)?;
            check_pinned(&spec.module.kind, m.version())?;

            for g in &spec.guards {
                let guard = self.require_proposal_guard(&g.kind)?;
                check_pinned(&g.kind, guard.version())?;
            }

            for leaf in spec.policy.collect_leaves("") {
                let rule = self.require_voting_rule(&leaf.leaf.rule.kind)?;
                check_pinned(&leaf.leaf.rule.kind, rule.version())?;
            }
        }

        Ok(())
    }

    /// Full Genesis #0 validation: kernel structural checks + plugin manifest check +
    /// per-plugin validation of all module genesis configs, leaf voting rule configs,
    /// action specs, and proposal guards.
    pub fn validate_constitution(&self, constitution: &Constitution) -> Result<(), GovernorError> {
        self.validate_with_keys(constitution, false)
    }

    /// Validate an authoring draft, treating empty public key bytes as requests
    /// for key generation. Callers must reject explicitly supplied empty keys.
    /// Genesis and replay always require full `validate_constitution`.
    pub fn validate_constitution_draft(
        &self,
        constitution: &Constitution,
    ) -> Result<(), GovernorError> {
        self.validate_with_keys(constitution, true)
    }

    fn validate_with_keys(
        &self,
        constitution: &Constitution,
        allow_deferred: bool,
    ) -> Result<(), GovernorError> {
        constitution.validate_structure_with_keys(allow_deferred)?;
        self.validate_manifest(constitution)?;

        let validate_key = |pk: &PublicKey, role| {
            if allow_deferred && pk.as_bytes().is_empty() {
                if !self.require_signature_scheme(pk.alg())?.supports_role(role) {
                    return Err(GovernorError::SignatureAlgorithmMismatch);
                }
                return Ok(());
            }
            self.validate_pubkey_for_role(pk, role)
        };
        // Validate all Genesis #0 public keys against registered SignatureSchemes and key roles.
        for (kid, pk) in &constitution.human_root_pubkeys {
            validate_key(pk, KeyRole::HumanRoot).map_err(|e| match e {
                GovernorError::SignatureAlgorithmMismatch => {
                    GovernorError::InvalidConstitution(format!(
                        "human root key `{kid}` algorithm `{}` is not permitted for human roots",
                        pk.alg
                    ))
                }
                other => other,
            })?;
        }
        validate_key(&constitution.server_pubkey, KeyRole::ServerOperational).map_err(
            |e| match e {
                GovernorError::SignatureAlgorithmMismatch => {
                    GovernorError::InvalidConstitution(format!(
                        "server_pubkey algorithm `{}` is not permitted for server operational role",
                        constitution.server_pubkey.alg
                    ))
                }
                other => other,
            },
        )?;
        validate_key(
            &constitution.server_checkpoint_pubkey,
            KeyRole::ServerCheckpoint,
        )
        .map_err(|e| match e {
            GovernorError::SignatureAlgorithmMismatch => {
                GovernorError::InvalidConstitution(format!(
                    "server_checkpoint_pubkey algorithm `{}` is not permitted for checkpoint role",
                    constitution.server_checkpoint_pubkey.alg
                ))
            }
            other => other,
        })?;
        for node in constitution.swarm_graph_genesis.agents.values() {
            validate_key(&node.pubkey, KeyRole::Agent)?;
        }

        // Validate module genesis configs for all modules referenced by `module_genesis` or
        // `actions`, passing canonical `Null` when omitted from `module_genesis` (matching
        // `apply_genesis` initialization).
        let mut referenced_modules: BTreeSet<&str> = constitution
            .module_genesis
            .keys()
            .map(String::as_str)
            .collect();
        for spec in constitution.actions.values() {
            referenced_modules.insert(spec.module.kind.as_str());
        }
        let null_cbor = CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?);
        for mod_id in referenced_modules {
            let module = self.require_action_module(mod_id)?;
            let cfg = constitution
                .module_genesis
                .get(mod_id)
                .unwrap_or(&null_cbor);
            module.validate_genesis_config(cfg, constitution)?;
        }

        // Validate default guards globally.
        for g in &constitution.default_guards {
            let guard = self.require_proposal_guard(&g.kind)?;
            guard.validate_config(constitution, None, &g.config)?;
        }

        // Validate each action's module, leaf voting rules, and effective guards.
        for (action_type, spec) in &constitution.actions {
            let module = self.require_action_module(&spec.module.kind)?;
            module.validate_action_spec(constitution, action_type, spec)?;

            for item in spec.policy.collect_leaves("") {
                let rule = self.require_voting_rule(&item.leaf.rule.kind)?;
                rule.validate_config(&item.leaf.rule.config)?;
            }

            for g in constitution.effective_guards(spec) {
                let guard = self.require_proposal_guard(&g.kind)?;
                guard.validate_config(constitution, Some((action_type, spec)), &g.config)?;
            }
        }

        Ok(())
    }

    fn registered_plugin_version(&self, id: &str) -> Result<Option<&'static str>, GovernorError> {
        let mut found: Option<(&'static str, &'static str)> = None;
        let mut record = |cat: &'static str, ver: &'static str| -> Result<(), GovernorError> {
            if let Some((prev_cat, _)) = found {
                return Err(GovernorError::InvalidConstitution(format!(
                    "plugin ID `{id}` is registered in multiple registries (`{prev_cat}` and `{cat}`)"
                )));
            }
            found = Some((cat, ver));
            Ok(())
        };
        if self.weight_resolver.id() == id {
            record("weight_resolver", self.weight_resolver.version())?;
        }
        if let Some(s) = self.signature_schemes.get(id) {
            record("signature_scheme", s.version())?;
        }
        if let Some(r) = self.voting_rules.get(id) {
            record("voting_rule", r.version())?;
        }
        if let Some(m) = self.action_modules.get(id) {
            record("action_module", m.version())?;
        }
        if let Some(g) = self.proposal_guards.get(id) {
            record("proposal_guard", g.version())?;
        }
        Ok(found.map(|(_, v)| v))
    }

    pub(super) fn require_signature_scheme(
        &self,
        id: &str,
    ) -> Result<&Arc<dyn SignatureScheme>, GovernorError> {
        self.signature_schemes
            .get(id)
            .ok_or_else(|| GovernorError::MissingPlugin(id.to_owned()))
    }

    pub(super) fn require_voting_rule(
        &self,
        id: &str,
    ) -> Result<&Arc<dyn VotingRulePlugin>, GovernorError> {
        self.voting_rules
            .get(id)
            .ok_or_else(|| GovernorError::MissingPlugin(id.to_owned()))
    }

    pub(super) fn require_action_module(
        &self,
        id: &str,
    ) -> Result<&Arc<dyn ActionModule>, GovernorError> {
        self.action_modules
            .get(id)
            .ok_or_else(|| GovernorError::MissingPlugin(id.to_owned()))
    }

    pub(super) fn require_proposal_guard(
        &self,
        id: &str,
    ) -> Result<&Arc<dyn ProposalGuard>, GovernorError> {
        self.proposal_guards
            .get(id)
            .ok_or_else(|| GovernorError::MissingPlugin(id.to_owned()))
    }
}
pub(super) fn agent_author(event: &Event) -> AgentId {
    match &event.command.author {
        EventAuthor::Agent(id) => id.clone(),
        _ => unreachable!("agent author verified in verify_author_and_signature"),
    }
}

pub(super) fn require_active_agent(state: &State, agent_id: &AgentId) -> Result<(), GovernorError> {
    let agent = state
        .org_graph
        .agents
        .get(agent_id)
        .ok_or_else(|| GovernorError::UnknownAgent(agent_id.clone()))?;
    if !agent.status.is_active() {
        return Err(GovernorError::AgentNotActive(agent_id.clone()));
    }
    Ok(())
}

pub(super) fn verify_author_and_signature(
    state: &State,
    constitution: &Constitution,
    cmd: &SignedCommand,
    engine: &GovernorEngine,
) -> Result<(), GovernorError> {
    let (pk, role) = match (&cmd.author, cmd.kind) {
        (
            EventAuthor::HumanRoot(key_id),
            EventKind::EmergencyPause
            | EventKind::EmergencyResume
            | EventKind::RegisterAgent
            | EventKind::Expel
            | EventKind::RotateAgentKey
            | EventKind::LiftSanction
            | EventKind::ResetStrikes
            | EventKind::HumanGraphMutation,
        ) => {
            let pk = constitution
                .human_root_pubkeys
                .get(key_id)
                .ok_or_else(|| GovernorError::UnknownHumanRootKey(key_id.clone()))?;
            (pk, KeyRole::HumanRoot)
        }
        (EventAuthor::Server, EventKind::Checkpoint) => (
            &constitution.server_checkpoint_pubkey,
            KeyRole::ServerCheckpoint,
        ),
        (
            EventAuthor::Server,
            EventKind::ProposalExpired
            | EventKind::JurorReplaced
            | EventKind::SuspensionLifted
            | EventKind::ActionOutcome,
        ) => (&constitution.server_pubkey, KeyRole::ServerOperational),
        (
            EventAuthor::Agent(agent_id),
            EventKind::Proposal | EventKind::Vote | EventKind::Escalate,
        ) => {
            let agent = state
                .org_graph
                .agents
                .get(agent_id)
                .ok_or_else(|| GovernorError::UnknownAgent(agent_id.clone()))?;
            if !agent.status.is_active() {
                return Err(GovernorError::AgentNotActive(agent_id.clone()));
            }
            (&agent.pubkey, KeyRole::Agent)
        }
        (author, kind) => {
            return Err(GovernorError::UnauthorizedAuthor {
                author: author.to_string(),
                kind,
            });
        }
    };
    let scheme = engine.require_pinned_signature_scheme(constitution, &pk.alg)?;
    if !scheme.supports_role(role) {
        return Err(GovernorError::SignatureAlgorithmMismatch);
    }
    verify_signed_command(cmd, pk, scheme.as_ref())
}
