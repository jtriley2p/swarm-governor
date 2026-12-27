use super::*;

impl GovernorEngine {
    /// Compute the exact [`PluginManifest`] required for `constitution` given the plugins
    /// registered in this engine (including the configured `WeightResolver`).
    pub fn required_manifest(
        &self,
        constitution: &Constitution,
    ) -> Result<PluginManifest, GovernorError> {
        let mut manifest = PluginManifest::new();
        let mut categories = BTreeMap::new();
        self.visit_required_plugins(constitution, |category, id, version| {
            if let Some(previous) = categories.insert(id.to_owned(), category)
                && previous != category
            {
                return Err(GovernorError::InvalidConstitution(format!(
                    "plugin ID `{id}` collides across `{previous}` and `{category}` registries"
                )));
            }
            manifest.insert(id.to_owned(), version.to_owned());
            Ok(())
        })?;
        Ok(manifest)
    }

    // Construction and validation must cover the same references in the same order.
    fn visit_required_plugins(
        &self,
        constitution: &Constitution,
        mut visit: impl FnMut(&'static str, &str, &str) -> Result<(), GovernorError>,
    ) -> Result<(), GovernorError> {
        // Always record the active WeightResolver so replay fails closed if switched.
        visit(
            "weight_resolver",
            self.weight_resolver.id(),
            self.weight_resolver.version(),
        )?;

        // Pin every SignatureScheme referenced by Genesis #0 keys.
        for pk in constitution.genesis_public_keys() {
            let scheme = self.require_signature_scheme(&pk.alg)?;
            visit("signature_scheme", pk.alg(), scheme.version())?;
        }

        for mod_id in constitution.module_genesis.keys() {
            let module = self.require_action_module(mod_id)?;
            visit("action_module", mod_id, module.version())?;
        }

        for g in &constitution.default_guards {
            let guard = self.require_proposal_guard(&g.kind)?;
            visit("proposal_guard", &g.kind, guard.version())?;
        }

        for spec in constitution.actions.values() {
            let module = self.require_action_module(&spec.module.kind)?;
            visit("action_module", &spec.module.kind, module.version())?;

            for g in &spec.guards {
                let guard = self.require_proposal_guard(&g.kind)?;
                visit("proposal_guard", &g.kind, guard.version())?;
            }

            for leaf in spec.policy.collect_leaves("") {
                let rule = self.require_voting_rule(&leaf.leaf.rule.kind)?;
                visit("voting_rule", &leaf.leaf.rule.kind, rule.version())?;
            }
        }

        Ok(())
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
        let manifest = &constitution.plugin_manifest;
        let check_version = |id: &str, actual_ver: &str| match manifest.get(id) {
            Some(declared) if declared == actual_ver => Ok(()),
            Some(declared) => Err(GovernorError::PluginVersionMismatch {
                id: id.to_owned(),
                expected: declared.clone(),
                got: actual_ver.to_owned(),
            }),
            None => Err(GovernorError::InvalidConstitution(format!(
                "plugin `{id}` is referenced by constitution but missing from plugin_manifest"
            ))),
        };

        // Also verify pins unused by the constitution and reject ambiguous registrations.
        for id in manifest.keys() {
            let version = self
                .registered_plugin_version(id)?
                .ok_or_else(|| GovernorError::MissingPlugin(id.clone()))?;
            check_version(id, version)?;
        }
        self.visit_required_plugins(constitution, |_, id, version| check_version(id, version))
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
        let validate_authority =
            |pk: &PublicKey, role, name: std::fmt::Arguments<'_>, purpose: &str| {
                validate_key(pk, role).map_err(|e| match e {
                    GovernorError::SignatureAlgorithmMismatch => {
                        GovernorError::InvalidConstitution(format!(
                            "{name} algorithm `{}` is not permitted for {purpose}",
                            pk.alg
                        ))
                    }
                    other => other,
                })
            };
        for (kid, pk) in &constitution.human_root_pubkeys {
            validate_authority(
                pk,
                KeyRole::HumanRoot,
                format_args!("human root key `{kid}`"),
                "human roots",
            )?;
        }
        validate_authority(
            &constitution.server_pubkey,
            KeyRole::ServerOperational,
            format_args!("server_pubkey"),
            "server operational role",
        )?;
        validate_authority(
            &constitution.server_checkpoint_pubkey,
            KeyRole::ServerCheckpoint,
            format_args!("server_checkpoint_pubkey"),
            "checkpoint role",
        )?;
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
