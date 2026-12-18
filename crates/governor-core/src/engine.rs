//! Registry-driven, pure two-stage deterministic governance transition engine:
//! - [`GovernorEngine::ingest`]
//! - [`GovernorEngine::apply_event`]
//! - [`GovernorEngine::verify_event_chain`]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::canonical::{CanonicalValue, canonical_hash, from_canonical_cbor, to_canonical_cbor};
use crate::constitution::{
    ActionSpec, Constitution, resolve_excluded_voters, validate_action_params,
    validate_evidence_refs,
};
use crate::crypto::{KeyRole, SignatureScheme, verify_signed_command};
use crate::error::GovernorError;
use crate::graph::{
    AgentStatus, OrgGraph, UniformWeightResolver, WeightContext, WeightResolver,
    rank_sortition_candidates,
};
use crate::math::Weight;
use crate::payloads::{
    ActionOutcomePayload, EmergencyPausePayload, EmergencyResumePayload, EscalatePayload,
    ExpelPayload, GenesisPayload, HumanGraphMutationPayload, JurorReplacedPayload,
    LiftSanctionPayload, ProposalExpiredPayload, ProposalPayload, RegisterAgentPayload,
    ResetStrikesPayload, RotateAgentKeyPayload, SuspensionLiftedPayload, VotePayload,
};
use crate::plugin::{
    ActionModule, BallotInput, BallotPayloadKind, BallotValue, EvalContext, ExecutionContext,
    PluginManifest, ProposalGuard, ProposalGuardCtx, ProposalResolvedCtx, VotingRulePlugin,
};
use crate::state::{
    BallotRecord, GovernanceMode, LeafState, ProposalState, ProposalStatus, ResolvedOutcome,
    SortitionLeafState, State,
};
use crate::types::{
    ActionCommand, ActionOutcomeStatus, ActionType, AgentId, CanonicalBytes, CheckpointBody,
    CommandId, Effect, Event, EventAuthor, EventKind, Hash, HashBytes, JurorReplacementReason,
    PendingEffect, ProposalId, PublicKey, ServerEventMeta, SignedCommand, TypedParams, TypedValue,
    ZERO_HASH,
};
use crate::voting::{
    FAILURE_EXECUTION_FAILED, FAILURE_INSUFFICIENT_ELIGIBLE_VOTERS, FailureOutcome, Policy,
    PolicyOutcome, VoterTarget, evaluate_policy_tree,
};

/// Compute the deterministic linear-chain hash of a sequenced `Event`:
/// `event_hash = BLAKE3(CanonicalCBOR(Event))`.
pub fn event_hash(event: &Event) -> Result<Hash, GovernorError> {
    canonical_hash(event)
}

/// Compute the deterministic `params_hash = BLAKE3(CanonicalCBOR(params))`.
pub fn compute_params_hash(params: &TypedParams) -> Result<Hash, GovernorError> {
    canonical_hash(params)
}

/// Deterministically derive `CommandId` from `(resolving_seq, resolving_event_hash, effect_index)`.
pub fn derive_command_id(
    resolving_seq: u64,
    resolving_event_hash: Hash,
    effect_index: u32,
) -> Result<CommandId, GovernorError> {
    let hash = canonical_hash(&(
        "governor.command_id.v1",
        resolving_seq,
        HashBytes(resolving_event_hash),
        effect_index,
    ))?;
    Ok(CommandId(hash))
}

/// Builder for configuring a [`GovernorEngine`] with registered [`SignatureScheme`],
/// [`WeightResolver`], [`VotingRulePlugin`], [`ActionModule`], and [`ProposalGuard`] plugins.
#[derive(Default)]
pub struct EngineBuilder {
    signature_schemes: BTreeMap<String, Arc<dyn SignatureScheme>>,
    weight_resolver: Option<Arc<dyn WeightResolver>>,
    voting_rules: BTreeMap<String, Arc<dyn VotingRulePlugin>>,
    action_modules: BTreeMap<String, Arc<dyn ActionModule>>,
    proposal_guards: BTreeMap<String, Arc<dyn ProposalGuard>>,
}

impl EngineBuilder {
    /// Start building a [`GovernorEngine`] with default [`UniformWeightResolver`] and no plugins.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a [`SignatureScheme`] under its `scheme.id()`.
    pub fn with_signature_scheme(mut self, scheme: Arc<dyn SignatureScheme>) -> Self {
        self.signature_schemes
            .insert(scheme.id().to_owned(), scheme);
        self
    }

    /// Set the [`WeightResolver`] used for snapshotting voter weights across all `ingest`,
    /// `apply_event`, and `verify_event_chain` calls.
    pub fn with_weight_resolver(mut self, resolver: Arc<dyn WeightResolver>) -> Self {
        self.weight_resolver = Some(resolver);
        self
    }

    /// Register a [`VotingRulePlugin`] under its `rule.id()`.
    pub fn with_voting_rule(mut self, rule: Arc<dyn VotingRulePlugin>) -> Self {
        self.voting_rules.insert(rule.id().to_owned(), rule);
        self
    }

    /// Register an [`ActionModule`] under its `module.id()`.
    pub fn with_action_module(mut self, module: Arc<dyn ActionModule>) -> Self {
        self.action_modules.insert(module.id().to_owned(), module);
        self
    }

    /// Register a [`ProposalGuard`] under its `guard.id()`.
    pub fn with_proposal_guard(mut self, guard: Arc<dyn ProposalGuard>) -> Self {
        self.proposal_guards.insert(guard.id().to_owned(), guard);
        self
    }

    /// Finalize into an immutable, thread-safe [`GovernorEngine`].
    pub fn build(self) -> GovernorEngine {
        GovernorEngine {
            signature_schemes: self.signature_schemes,
            weight_resolver: self
                .weight_resolver
                .unwrap_or_else(|| Arc::new(UniformWeightResolver)),
            voting_rules: self.voting_rules,
            action_modules: self.action_modules,
            proposal_guards: self.proposal_guards,
        }
    }
}

/// Plugin-registry-driven deterministic governance transition engine.
#[derive(Clone)]
pub struct GovernorEngine {
    signature_schemes: BTreeMap<String, Arc<dyn SignatureScheme>>,
    weight_resolver: Arc<dyn WeightResolver>,
    voting_rules: BTreeMap<String, Arc<dyn VotingRulePlugin>>,
    action_modules: BTreeMap<String, Arc<dyn ActionModule>>,
    proposal_guards: BTreeMap<String, Arc<dyn ProposalGuard>>,
}

struct ApplyCtx<'a> {
    engine: &'a GovernorEngine,
    constitution: &'a Constitution,
    event: &'a Event,
    ev_hash: Hash,
}

impl GovernorEngine {
    /// Create a new [`EngineBuilder`].
    pub fn builder() -> EngineBuilder {
        EngineBuilder::new()
    }

    pub fn signature_scheme(&self, id: &str) -> Option<&Arc<dyn SignatureScheme>> {
        self.signature_schemes.get(id)
    }

    pub fn signature_schemes(&self) -> &BTreeMap<String, Arc<dyn SignatureScheme>> {
        &self.signature_schemes
    }

    /// Validate that `pubkey`'s algorithm is registered, permitted for `role`, and well-formed.
    pub fn validate_pubkey_for_role(
        &self,
        pubkey: &PublicKey,
        role: KeyRole,
    ) -> Result<(), GovernorError> {
        let scheme = self.require_signature_scheme(&pubkey.alg)?;
        if !scheme.supports_role(role) {
            return Err(GovernorError::SignatureAlgorithmMismatch);
        }
        scheme.validate_pubkey(&pubkey.bytes)
    }

    /// Validate that `pubkey`'s algorithm is registered, pinned in `constitution.plugin_manifest`
    /// at its exact registered version, permitted for `role`, and well-formed.
    pub fn validate_pinned_pubkey_for_role(
        &self,
        constitution: &Constitution,
        pubkey: &PublicKey,
        role: KeyRole,
    ) -> Result<(), GovernorError> {
        let scheme = self.require_pinned_signature_scheme(constitution, &pubkey.alg)?;
        if !scheme.supports_role(role) {
            return Err(GovernorError::SignatureAlgorithmMismatch);
        }
        scheme.validate_pubkey(&pubkey.bytes)
    }

    fn require_pinned_signature_scheme(
        &self,
        constitution: &Constitution,
        alg: &str,
    ) -> Result<&Arc<dyn SignatureScheme>, GovernorError> {
        let scheme = self.require_signature_scheme(alg)?;
        match constitution.plugin_manifest.get(alg) {
            Some(declared) if declared == scheme.version() => Ok(scheme),
            Some(declared) => Err(GovernorError::PluginVersionMismatch {
                id: alg.to_owned(),
                expected: declared.clone(),
                got: scheme.version().to_owned(),
            }),
            None => Err(GovernorError::SignatureAlgorithmMismatch),
        }
    }

    /// Verify raw signature bytes against `expected_pubkey` for `role` using the registered
    /// [`SignatureScheme`] (useful for out-of-band session auth, checkpoint headers, and proofs).
    pub fn verify_raw(
        &self,
        expected_pubkey: &PublicKey,
        role: KeyRole,
        msg: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), GovernorError> {
        let scheme = self.require_signature_scheme(&expected_pubkey.alg)?;
        if !scheme.supports_role(role) {
            return Err(GovernorError::SignatureAlgorithmMismatch);
        }
        scheme.verify(&expected_pubkey.bytes, msg, sig_bytes)
    }

    pub fn weight_resolver(&self) -> &Arc<dyn WeightResolver> {
        &self.weight_resolver
    }

    pub fn voting_rule(&self, id: &str) -> Option<&Arc<dyn VotingRulePlugin>> {
        self.voting_rules.get(id)
    }

    pub fn action_module(&self, id: &str) -> Option<&Arc<dyn ActionModule>> {
        self.action_modules.get(id)
    }

    pub fn proposal_guard(&self, id: &str) -> Option<&Arc<dyn ProposalGuard>> {
        self.proposal_guards.get(id)
    }

    pub fn voting_rules(&self) -> &BTreeMap<String, Arc<dyn VotingRulePlugin>> {
        &self.voting_rules
    }

    pub fn action_modules(&self) -> &BTreeMap<String, Arc<dyn ActionModule>> {
        &self.action_modules
    }

    pub fn proposal_guards(&self) -> &BTreeMap<String, Arc<dyn ProposalGuard>> {
        &self.proposal_guards
    }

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
        constitution.validate_structure()?;
        self.validate_manifest(constitution)?;

        // Validate all Genesis #0 public keys against registered SignatureSchemes and key roles.
        for (kid, pk) in &constitution.human_root_pubkeys {
            self.validate_pubkey_for_role(pk, KeyRole::HumanRoot)
                .map_err(|e| match e {
                    GovernorError::SignatureAlgorithmMismatch => GovernorError::InvalidConstitution(
                        format!("human root key `{kid}` algorithm `{}` is not permitted for human roots", pk.alg),
                    ),
                    other => other,
                })?;
        }
        self.validate_pubkey_for_role(&constitution.server_pubkey, KeyRole::ServerOperational)
            .map_err(|e| match e {
                GovernorError::SignatureAlgorithmMismatch => {
                    GovernorError::InvalidConstitution(format!(
                        "server_pubkey algorithm `{}` is not permitted for server operational role",
                        constitution.server_pubkey.alg
                    ))
                }
                other => other,
            })?;
        self.validate_pubkey_for_role(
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
            self.validate_pubkey_for_role(&node.pubkey, KeyRole::Agent)?;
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

    /// Stage 1: Pure command ingestion.
    ///
    /// Verifies the command's PQC signature, nonce, `recent_checkpoint`, monotonic `now`,
    /// and all domain/plugin preconditions; assigns `seq`, `prev_hash`, `timestamp`, and any
    /// `server_meta` (such as `sortition_seed`) **outside** the verbatim `SignedCommand`.
    ///
    /// Validation-rejected commands return `Err(...)` and are never logged.
    pub fn ingest(
        &self,
        state: &State,
        command: SignedCommand,
        now: i64,
        entropy: [u8; 32],
    ) -> Result<Event, GovernorError> {
        let sig_preverified = if state.is_initialized() {
            if command.kind == EventKind::Genesis {
                return Err(GovernorError::AlreadyInitialized);
            }
            if now < state.last_timestamp {
                return Err(GovernorError::NonMonotonicTimestamp {
                    prev: state.last_timestamp,
                    got: now,
                });
            }

            let constitution = state.constitution()?;
            self.validate_manifest(constitution)?;

            // Authenticate and check nonce, checkpoint, and pause state BEFORE decoding
            // untrusted payload CBOR bytes.
            let expected_nonce = state.checked_expected_next_nonce(&command.author)?;
            if command.author_nonce != expected_nonce {
                return Err(GovernorError::NonceMismatch {
                    expected: expected_nonce,
                    got: command.author_nonce,
                });
            }
            if !state.is_recent_checkpoint(command.recent_checkpoint) {
                return Err(GovernorError::StaleCheckpoint);
            }
            verify_author_and_signature(state, constitution, &command, self)?;
            if state.mode == GovernanceMode::Paused
                && (matches!(command.author, EventAuthor::Agent(_))
                    || matches!(
                        command.kind,
                        EventKind::ProposalExpired | EventKind::JurorReplaced
                    ))
            {
                return Err(GovernorError::SystemPaused);
            }
            true
        } else {
            false
        };

        // Determine whether this authenticated proposal needs a host-supplied `sortition_seed`.
        let server_meta = if state.is_initialized() && command.kind == EventKind::Proposal {
            let constitution = state.constitution()?;
            let payload: ProposalPayload = from_canonical_cbor(command.payload.as_slice())?;
            constitution
                .actions
                .get(&payload.action_type)
                .filter(|spec| spec.policy.contains_sortition())
                .map(|_| ServerEventMeta {
                    sortition_seed: Some(HashBytes(entropy)),
                })
        } else {
            None
        };

        let event = Event {
            seq: state.checked_next_seq()?,
            prev_hash: if state.is_initialized() {
                state.head_hash.0
            } else {
                ZERO_HASH
            },
            timestamp: now,
            server_meta,
            command,
        };

        // Dry-run through `self.apply_event_inner` to guarantee 100% parity between `ingest`
        // validation and deterministic replay (including custom WeightResolver & plugins).
        let _ = self.apply_event_inner(state, &event, sig_preverified)?;

        Ok(event)
    }

    /// Stage 2: Pure, deterministic event replay.
    ///
    /// Takes NO wall-clock `Now` and NO `Entropy`. Verifies plugin manifest compatibility,
    /// chain linkage (`seq`, `prev_hash`), monotonic `timestamp`, verbatim embedded
    /// `SignedCommand` PQC signature, strict sequential nonce, rolling checkpoint membership,
    /// and all kernel + plugin invariants, returning `(State, Vec<Effect>)`.
    pub fn apply_event(
        &self,
        state: &State,
        event: &Event,
    ) -> Result<(State, Vec<Effect>), GovernorError> {
        self.apply_event_inner(state, event, false)
    }

    fn apply_event_inner(
        &self,
        state: &State,
        event: &Event,
        sig_preverified: bool,
    ) -> Result<(State, Vec<Effect>), GovernorError> {
        if !state.is_initialized() {
            return self.apply_genesis(event);
        }

        if event.command.kind == EventKind::Genesis {
            return Err(GovernorError::AlreadyInitialized);
        }

        let constitution = state.constitution()?;

        // Fail-closed plugin manifest verification before folding any event.
        self.validate_manifest(constitution)?;

        // 1. Chain linkage & monotonic timestamp checks.
        let expected_seq = state.checked_next_seq()?;
        if event.seq != expected_seq {
            return Err(GovernorError::SequenceMismatch {
                expected: expected_seq,
                got: event.seq,
            });
        }
        if event.prev_hash != state.head_hash.0 {
            return Err(GovernorError::PrevHashMismatch);
        }
        if event.timestamp < state.last_timestamp {
            return Err(GovernorError::NonMonotonicTimestamp {
                prev: state.last_timestamp,
                got: event.timestamp,
            });
        }

        // 2. Strict sequential per-author nonce & rolling recent_checkpoint binding.
        let expected_nonce = state.checked_expected_next_nonce(&event.command.author)?;
        if event.command.author_nonce != expected_nonce {
            return Err(GovernorError::NonceMismatch {
                expected: expected_nonce,
                got: event.command.author_nonce,
            });
        }
        if !state.is_recent_checkpoint(event.command.recent_checkpoint) {
            return Err(GovernorError::StaleCheckpoint);
        }

        // 3. Author-to-kind authorization and algorithm-to-principal signature verification.
        if !sig_preverified {
            verify_author_and_signature(state, constitution, &event.command, self)?;
        }

        // 4. Reject unexpected `server_meta` on non-Proposal events.
        if event.command.kind != EventKind::Proposal && event.server_meta.is_some() {
            return Err(GovernorError::InvalidServerMeta(
                "server_meta is only permitted on Proposal events".into(),
            ));
        }

        // 5. Enforce EmergencyPause gate on operational Agent commands and server proposal/juror timers.
        if state.mode == GovernanceMode::Paused
            && (matches!(event.command.author, EventAuthor::Agent(_))
                || matches!(
                    event.command.kind,
                    EventKind::ProposalExpired | EventKind::JurorReplaced
                ))
        {
            return Err(GovernorError::SystemPaused);
        }

        let ctx = ApplyCtx {
            engine: self,
            constitution,
            event,
            ev_hash: event_hash(event)?,
        };
        let mut next = state.clone();
        let mut effects = Vec::new();
        let raw_payload = event.command.payload.as_slice();

        // 6. Dispatch domain transition by `EventKind`.
        match event.command.kind {
            EventKind::Genesis => unreachable!("handled above"),
            EventKind::EmergencyPause => {
                let _: EmergencyPausePayload = from_canonical_cbor(raw_payload)?;
                if next.mode == GovernanceMode::Paused {
                    return Err(GovernorError::SystemPaused);
                }
                next.mode = GovernanceMode::Paused;
                next.paused_at = Some(event.timestamp);
            }
            EventKind::EmergencyResume => {
                let _: EmergencyResumePayload = from_canonical_cbor(raw_payload)?;
                if next.mode != GovernanceMode::Paused {
                    return Err(GovernorError::SystemNotPaused);
                }
                let pause_duration = next
                    .paused_at
                    .map(|t| event.timestamp.saturating_sub(t).max(0))
                    .unwrap_or(0);
                if pause_duration > 0 {
                    for proposal in next.pending_proposals.values_mut() {
                        proposal.stage_expires_at =
                            proposal.stage_expires_at.saturating_add(pause_duration);
                        let active_stage = proposal.active_stage;
                        for leaf in proposal.leaves.values_mut() {
                            if leaf.stage_idx == active_stage
                                && let Some(ref mut sort) = leaf.sortition
                            {
                                for assigned_at in sort.seat_assigned_at.values_mut() {
                                    *assigned_at = assigned_at.saturating_add(pause_duration);
                                }
                            }
                        }
                    }
                }
                next.mode = GovernanceMode::Active;
                next.paused_at = None;
            }
            EventKind::RegisterAgent => {
                let payload: RegisterAgentPayload = from_canonical_cbor(raw_payload)?;
                self.validate_pinned_pubkey_for_role(
                    constitution,
                    &payload.pubkey,
                    KeyRole::Agent,
                )?;
                next.register_agent(payload, None)?;
            }
            EventKind::Expel => {
                let payload: ExpelPayload = from_canonical_cbor(raw_payload)?;
                effects.push(apply_expel_agent(&mut next, &payload.agent_id, event.seq)?);
            }
            EventKind::RotateAgentKey => {
                let payload: RotateAgentKeyPayload = from_canonical_cbor(raw_payload)?;
                self.validate_pinned_pubkey_for_role(
                    constitution,
                    &payload.new_pubkey,
                    KeyRole::Agent,
                )?;
                apply_rotate_agent_key(&mut next, payload, event.seq, &mut effects)?;
            }
            EventKind::LiftSanction => {
                let payload: LiftSanctionPayload = from_canonical_cbor(raw_payload)?;
                lift_suspension(&mut next, payload.agent_id, None)?;
            }
            EventKind::ResetStrikes => {
                let payload: ResetStrikesPayload = from_canonical_cbor(raw_payload)?;
                let agent = next
                    .org_graph
                    .agents
                    .get_mut(&payload.agent_id)
                    .ok_or_else(|| GovernorError::UnknownAgent(payload.agent_id.clone()))?;
                if agent.status.is_expelled() {
                    return Err(GovernorError::AgentExpelled(payload.agent_id));
                }
                agent.strikes = 0;
            }
            EventKind::HumanGraphMutation => {
                let payload: HumanGraphMutationPayload = from_canonical_cbor(raw_payload)?;
                next.org_graph
                    .apply_human_mutation(&payload.mutation, constitution.max_weight())?;
            }
            EventKind::Proposal => {
                let payload: ProposalPayload = from_canonical_cbor(raw_payload)?;
                apply_proposal(&mut next, &ctx, agent_author(event), payload, &mut effects)?;
            }
            EventKind::Vote => {
                let payload: VotePayload = from_canonical_cbor(raw_payload)?;
                apply_vote(&mut next, &ctx, agent_author(event), payload, &mut effects)?;
            }
            EventKind::Escalate => {
                let payload: EscalatePayload = from_canonical_cbor(raw_payload)?;
                apply_escalate(&mut next, &ctx, agent_author(event), payload, &mut effects)?;
            }
            EventKind::ProposalExpired => {
                let payload: ProposalExpiredPayload = from_canonical_cbor(raw_payload)?;
                apply_proposal_expired(&mut next, &ctx, payload, &mut effects)?;
            }
            EventKind::JurorReplaced => {
                let payload: JurorReplacedPayload = from_canonical_cbor(raw_payload)?;
                apply_juror_replaced(&mut next, &ctx, payload)?;
            }
            EventKind::SuspensionLifted => {
                let payload: SuspensionLiftedPayload = from_canonical_cbor(raw_payload)?;
                lift_suspension(&mut next, payload.agent_id, Some(event.timestamp))?;
            }
            EventKind::ActionOutcome => {
                let payload: ActionOutcomePayload = from_canonical_cbor(raw_payload)?;
                let pending = next
                    .pending_effects
                    .remove(&payload.command_id)
                    .ok_or(GovernorError::UnknownPendingEffect(payload.command_id))?;
                if payload.status == ActionOutcomeStatus::PermanentFailure {
                    effects.push(Effect::HumanAlert {
                        code: "action_permanent_failure".into(),
                        message: format!(
                            "action `{}` (command {}) failed permanently: {}",
                            pending.command.action_type,
                            payload.command_id,
                            payload.detail.as_deref().unwrap_or("no detail")
                        ),
                        proposal_id: pending.command.proposal_id,
                        seq: event.seq,
                    });
                }
            }
            EventKind::Checkpoint => {
                let body: CheckpointBody = from_canonical_cbor(raw_payload)?;
                apply_checkpoint(state, &mut next, body)?;
            }
        }

        // 7. Commit chain metadata and author nonce.
        next.last_seq = event.seq;
        next.head_hash = HashBytes(ctx.ev_hash);
        next.last_timestamp = event.timestamp;
        next.author_nonces
            .insert(event.command.author.clone(), event.command.author_nonce);

        Ok((next, effects))
    }

    /// Replay and cryptographically verify an entire linear event chain from Genesis #0.
    pub fn verify_event_chain(&self, events: &[Event]) -> Result<State, GovernorError> {
        if events.is_empty() {
            return Err(GovernorError::Uninitialized);
        }
        let mut state = State::uninitialized();
        for event in events {
            let (next, _) = self.apply_event(&state, event)?;
            state = next;
        }
        Ok(state)
    }

    fn apply_genesis(&self, event: &Event) -> Result<(State, Vec<Effect>), GovernorError> {
        if event.command.kind != EventKind::Genesis {
            return Err(GovernorError::Uninitialized);
        }
        if event.seq != 0 {
            return Err(GovernorError::SequenceMismatch {
                expected: 0,
                got: event.seq,
            });
        }
        if event.prev_hash != ZERO_HASH {
            return Err(GovernorError::PrevHashMismatch);
        }
        if event.server_meta.is_some() {
            return Err(GovernorError::InvalidServerMeta(
                "Genesis #0 must not carry server_meta".into(),
            ));
        }
        if event.command.author_nonce != 0 {
            return Err(GovernorError::NonceMismatch {
                expected: 0,
                got: event.command.author_nonce,
            });
        }
        if event.command.recent_checkpoint != ZERO_HASH {
            return Err(GovernorError::StaleCheckpoint);
        }

        let key_id = match &event.command.author {
            EventAuthor::HumanRoot(kid) => kid.clone(),
            other => {
                return Err(GovernorError::UnauthorizedAuthor {
                    author: other.to_string(),
                    kind: EventKind::Genesis,
                });
            }
        };

        let payload: GenesisPayload = from_canonical_cbor(event.command.payload.as_slice())?;
        let constitution = payload.constitution;

        // Verify the signing HumanRoot key and signature BEFORE running full constitution
        // and plugin validation.
        let root_pk = constitution
            .human_root_pubkeys
            .get(&key_id)
            .ok_or_else(|| GovernorError::UnknownHumanRootKey(key_id.clone()))?;
        self.validate_pubkey_for_role(root_pk, KeyRole::HumanRoot)
            .map_err(|e| match e {
                GovernorError::SignatureAlgorithmMismatch => {
                    GovernorError::InvalidConstitution(format!(
                        "human root key `{key_id}` algorithm `{}` is not permitted for human roots",
                        root_pk.alg
                    ))
                }
                other => other,
            })?;
        let root_scheme = self.require_signature_scheme(&root_pk.alg)?;
        verify_signed_command(&event.command, root_pk, root_scheme.as_ref())?;

        self.validate_constitution(&constitution)?;

        let ev_hash = event_hash(event)?;
        let mut state = State::uninitialized();
        state.last_seq = 0;
        state.head_hash = HashBytes(ev_hash);
        state.last_timestamp = event.timestamp;
        state.mode = GovernanceMode::Active;
        state.org_graph = constitution.swarm_graph_genesis.clone();

        // Initialize plugin module state for all modules referenced by module_genesis or actions.
        let mut referenced_modules: BTreeSet<String> =
            constitution.module_genesis.keys().cloned().collect();
        for spec in constitution.actions.values() {
            referenced_modules.insert(spec.module.kind.clone());
        }
        let null_cbor = CanonicalBytes(to_canonical_cbor(&CanonicalValue::Null)?);
        for mod_id in referenced_modules {
            let module = self.require_action_module(&mod_id)?;
            let genesis_cfg = constitution
                .module_genesis
                .get(&mod_id)
                .unwrap_or(&null_cbor);
            if let Some(initial_state) = module.init_state(genesis_cfg, &constitution)? {
                state.module_state.insert(mod_id, initial_state);
            }
        }

        state.set_constitution(constitution)?;
        state
            .author_nonces
            .insert(EventAuthor::HumanRoot(key_id), 0);
        // Bootstrap 64-entry rolling checkpoint ring buffer with Genesis #0's event_hash.
        state.push_checkpoint_hash(ev_hash);

        Ok((state, Vec::new()))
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

    fn require_signature_scheme(
        &self,
        id: &str,
    ) -> Result<&Arc<dyn SignatureScheme>, GovernorError> {
        self.signature_schemes
            .get(id)
            .ok_or_else(|| GovernorError::MissingPlugin(id.to_owned()))
    }

    fn require_voting_rule(&self, id: &str) -> Result<&Arc<dyn VotingRulePlugin>, GovernorError> {
        self.voting_rules
            .get(id)
            .ok_or_else(|| GovernorError::MissingPlugin(id.to_owned()))
    }

    fn require_action_module(&self, id: &str) -> Result<&Arc<dyn ActionModule>, GovernorError> {
        self.action_modules
            .get(id)
            .ok_or_else(|| GovernorError::MissingPlugin(id.to_owned()))
    }

    fn require_proposal_guard(&self, id: &str) -> Result<&Arc<dyn ProposalGuard>, GovernorError> {
        self.proposal_guards
            .get(id)
            .ok_or_else(|| GovernorError::MissingPlugin(id.to_owned()))
    }
}

fn agent_author(event: &Event) -> AgentId {
    match &event.command.author {
        EventAuthor::Agent(id) => id.clone(),
        _ => unreachable!("agent author verified in verify_author_and_signature"),
    }
}

fn require_active_agent(state: &State, agent_id: &AgentId) -> Result<(), GovernorError> {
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

fn lift_suspension(
    state: &mut State,
    agent_id: AgentId,
    check_expiry_at: Option<i64>,
) -> Result<(), GovernorError> {
    let agent = state
        .org_graph
        .agents
        .get_mut(&agent_id)
        .ok_or_else(|| GovernorError::UnknownAgent(agent_id.clone()))?;
    match agent.status {
        AgentStatus::Suspended { until } => {
            if let Some(now) = check_expiry_at
                && now < until
            {
                return Err(GovernorError::SuspensionNotExpired {
                    agent: agent_id,
                    until,
                    now,
                });
            }
            agent.status = AgentStatus::Active;
            Ok(())
        }
        AgentStatus::Expelled => Err(GovernorError::AgentExpelled(agent_id)),
        AgentStatus::Active => Err(GovernorError::AgentNotSuspended(agent_id)),
    }
}

fn apply_checkpoint(
    prev: &State,
    next: &mut State,
    body: CheckpointBody,
) -> Result<(), GovernorError> {
    let expected_cp_id = prev
        .last_checkpoint_id
        .checked_add(1)
        .ok_or(GovernorError::ArithmeticOverflow)?;
    if body.checkpoint_id != expected_cp_id {
        return Err(GovernorError::InvalidCheckpoint(format!(
            "expected checkpoint_id {expected_cp_id}, got {}",
            body.checkpoint_id
        )));
    }
    if body.covers_seq != prev.last_seq {
        return Err(GovernorError::InvalidCheckpoint(format!(
            "expected covers_seq {}, got {}",
            prev.last_seq, body.covers_seq
        )));
    }
    if body.covers_head_hash != prev.head_hash.0 {
        return Err(GovernorError::InvalidCheckpoint(
            "covers_head_hash does not match current head_hash".into(),
        ));
    }
    if body.state_root_hash != prev.state_root_hash()? {
        return Err(GovernorError::InvalidCheckpoint(
            "state_root_hash mismatch".into(),
        ));
    }
    next.push_checkpoint_hash(canonical_hash(&body)?);
    next.last_checkpoint_id = body.checkpoint_id;
    Ok(())
}

fn verify_author_and_signature(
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

fn apply_expel_agent(
    state: &mut State,
    agent_id: &AgentId,
    seq: u64,
) -> Result<Effect, GovernorError> {
    let agent = state
        .org_graph
        .agents
        .get_mut(agent_id)
        .ok_or_else(|| GovernorError::UnknownAgent(agent_id.clone()))?;
    if agent.status.is_expelled() {
        return Err(GovernorError::AgentExpelled(agent_id.clone()));
    }
    agent.status = AgentStatus::Expelled;
    let pk = agent.pubkey.clone();
    state.revoked_pubkeys.insert(pk.clone());
    Ok(Effect::RevokeAgent {
        agent_id: agent_id.clone(),
        pubkey: pk,
        seq,
    })
}

fn apply_rotate_agent_key(
    state: &mut State,
    payload: RotateAgentKeyPayload,
    seq: u64,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    state.validate_new_agent_pubkey(&payload.new_pubkey)?;
    let agent = state
        .org_graph
        .agents
        .get_mut(&payload.agent_id)
        .ok_or_else(|| GovernorError::UnknownAgent(payload.agent_id.clone()))?;
    if agent.status.is_expelled() {
        return Err(GovernorError::AgentExpelled(payload.agent_id));
    }
    let old_pubkey = std::mem::replace(&mut agent.pubkey, payload.new_pubkey);
    state.revoked_pubkeys.insert(old_pubkey);
    effects.push(Effect::ForceRehandshake {
        agent_id: payload.agent_id,
        seq,
    });
    Ok(())
}

fn apply_escalate(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    agent_id: AgentId,
    payload: EscalatePayload,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    if !ctx.constitution.invariants.always_allow_human_escalation {
        return Err(GovernorError::EscalationDisabled);
    }
    require_active_agent(state, &agent_id)?;

    let caps = ctx.constitution.payload_caps();
    if payload.severity.trim().is_empty() || payload.severity.len() > 64 {
        return Err(GovernorError::InvalidParams(
            "escalation severity must be 1..=64 bytes".into(),
        ));
    }
    if payload.summary.trim().is_empty() || payload.summary.len() > caps.max_summary_bytes {
        return Err(GovernorError::InvalidParams(format!(
            "escalation summary must be non-empty and <= {} bytes",
            caps.max_summary_bytes
        )));
    }
    validate_evidence_refs(&payload.evidence_refs, &caps)?;
    state.record_escalation(&agent_id, ctx.event.timestamp)?;

    let params = TypedParams::from([
        ("proposer".into(), TypedValue::AgentId(agent_id)),
        ("severity".into(), TypedValue::String(payload.severity)),
        ("summary".into(), TypedValue::String(payload.summary)),
        (
            "evidence_refs".into(),
            TypedValue::EvidenceRefList(payload.evidence_refs),
        ),
    ]);
    let params_hash = compute_params_hash(&params)?;
    let cmd = ActionCommand {
        command_id: derive_command_id(ctx.event.seq, ctx.ev_hash, 0)?,
        proposal_id: None,
        action_type: ActionType::new("builtin.escalate"),
        handler_id: "builtin.escalate".into(),
        params,
        params_hash,
        resolving_seq: ctx.event.seq,
        resolving_event_hash: ctx.ev_hash,
    };
    state.pending_effects.insert(
        cmd.command_id,
        PendingEffect {
            command: cmd.clone(),
            emitted_at: ctx.event.timestamp,
        },
    );
    effects.push(Effect::DispatchAction(cmd));
    Ok(())
}

fn apply_proposal(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    proposer: AgentId,
    payload: ProposalPayload,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    // 1. Verify proposer is Active.
    require_active_agent(state, &proposer)?;

    // 2. Lookup action spec in closed Action Registry & verify proposer authorization.
    let spec = ctx
        .constitution
        .actions
        .get(&payload.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(payload.action_type.clone()))?;

    if !state
        .org_graph
        .is_active_member_of(&proposer, &spec.proposers)
    {
        return Err(GovernorError::NotAuthorizedProposer {
            agent: proposer,
            action: payload.action_type,
        });
    }

    // 3. Validate params against schema + payload caps, then action module live validation
    //    and engine-level signature scheme validation for any proposed agent pubkeys.
    validate_action_params(ctx.constitution, spec, &payload.params)?;
    let module = ctx.engine.require_action_module(&spec.module.kind)?;
    module.validate_proposal(state, spec, &proposer, &payload.params)?;
    for pk in module.proposed_agent_pubkeys(state, spec, &payload.params)? {
        ctx.engine
            .validate_pinned_pubkey_for_role(ctx.constitution, &pk, KeyRole::Agent)?;
        state.validate_new_agent_pubkey(&pk)?;
    }

    // 3b. Validate `supersedes` references an existing proposal (prevents unbounded unvalidated
    //     strings from being persisted when no guard inspects `supersedes`).
    if let Some(ref sup_id) = payload.supersedes
        && state.proposal(sup_id).is_none()
    {
        return Err(GovernorError::UnknownProposal(sup_id.clone()));
    }

    // 4. Verify `server_meta` and `sortition_seed` presence strictly matches
    //    `spec.policy.contains_sortition()` (rejects `Some(ServerEventMeta { sortition_seed: None })`
    //    so one `SignedCommand` cannot have two distinct valid `event_hash` encodings).
    let sortition_seed = match (&ctx.event.server_meta, spec.policy.contains_sortition()) {
        (
            Some(ServerEventMeta {
                sortition_seed: Some(seed),
            }),
            true,
        ) => Some(*seed),
        (None, false) => None,
        (None, true)
        | (
            Some(ServerEventMeta {
                sortition_seed: None,
            }),
            true,
        ) => {
            return Err(GovernorError::InvalidServerMeta(
                "sortition policy proposal requires server_meta.sortition_seed".into(),
            ));
        }
        (Some(_), false) => {
            return Err(GovernorError::InvalidServerMeta(
                "non-sortition proposal must not carry server_meta".into(),
            ));
        }
    };

    // 5. Compute deterministic params_hash and proposal_id, then run ProposalGuards.
    let params_hash = compute_params_hash(&payload.params)?;
    let proposal_id = ProposalId::from_seq(ctx.event.seq);
    let effective_guards = ctx.constitution.effective_guards(spec);
    let guard_ctx = ProposalGuardCtx {
        constitution: ctx.constitution,
        action_type: &payload.action_type,
        spec,
        effective_guards: &effective_guards,
        proposal_id: &proposal_id,
        proposer: &proposer,
        params: &payload.params,
        params_hash,
        supersedes: payload.supersedes.as_ref(),
        now: ctx.event.timestamp,
    };
    for g in &effective_guards {
        let guard = ctx.engine.require_proposal_guard(&g.kind)?;
        guard.on_propose(state, &guard_ctx, &g.config)?;
    }

    // 6. Compute excluded voters (constitution rules + module unconditional exclusions).
    let module_exclusions = module.extra_voter_exclusions(spec, &proposer, &payload.params);
    let excluded_voters =
        resolve_excluded_voters(spec, &proposer, &payload.params, module_exclusions);

    let ttl = ctx.constitution.resolved_ttl(spec) as i64;
    let stage_expires_at = ctx.event.timestamp.saturating_add(ttl);

    let mut proposal = ProposalState {
        id: proposal_id.clone(),
        proposer,
        action_type: payload.action_type,
        params: payload.params,
        params_hash: HashBytes(params_hash),
        created_seq: ctx.event.seq,
        created_at: ctx.event.timestamp,
        sortition_seed,
        excluded_voters,
        active_stage: 0,
        stage_opened_at: ctx.event.timestamp,
        stage_expires_at,
        leaves: BTreeMap::new(),
        status: ProposalStatus::Pending,
        supersedes: payload.supersedes,
    };

    // Handle `Policy::Immediate` (e.g. proposal-routed `std.escalate`).
    // Archive the resolved proposal BEFORE executing the module and notifying guards so
    // `state.proposal(&id)` matches the voted `Passed` lifecycle ordering.
    if matches!(spec.policy, Policy::Immediate) {
        let outcome = ResolvedOutcome::Passed;
        proposal.status = ProposalStatus::Resolved {
            outcome: outcome.clone(),
            resolved_at: ctx.event.timestamp,
            resolved_seq: ctx.event.seq,
        };
        let passed_proposal = state.archive_resolved_proposal(proposal)?;
        let exec_ctx = ExecutionContext {
            constitution: ctx.constitution,
            resolving_seq: ctx.event.seq,
            resolving_event_hash: ctx.ev_hash,
            timestamp: ctx.event.timestamp,
        };
        let before_pubkeys: BTreeMap<AgentId, PublicKey> = state
            .org_graph
            .agents
            .iter()
            .map(|(aid, node)| (aid.clone(), node.pubkey.clone()))
            .collect();
        module.execute(state, &exec_ctx, spec, &passed_proposal, effects)?;
        for (aid, node) in &state.org_graph.agents {
            let prev_pk = before_pubkeys.get(aid);
            let changed = prev_pk.map(|prev| prev != &node.pubkey).unwrap_or(true);
            if changed {
                ctx.engine.validate_pinned_pubkey_for_role(
                    ctx.constitution,
                    &node.pubkey,
                    KeyRole::Agent,
                )?;
                state.validate_agent_pubkey_not_revoked_or_cross_role(&node.pubkey)?;
                if let Some(prev) = prev_pk
                    && !state.revoked_pubkeys.contains(prev)
                {
                    return Err(GovernorError::DuplicateOrRevokedPublicKey);
                }
            }
        }
        state.org_graph.validate(ctx.constitution.max_weight())?;
        notify_guards_resolved(state, ctx, spec, &passed_proposal, &outcome)?;
        return Ok(());
    }

    // Open Stage 0 leaves atomically; fail-closed with `InsufficientEligibleVoters` at proposal creation.
    let stage0_leaves = build_stage_leaves(
        ctx.engine,
        &state.org_graph,
        spec,
        &proposal,
        0,
        ctx.event.timestamp,
    )?;
    for (id, leaf) in stage0_leaves {
        proposal.leaves.insert(id, leaf);
    }

    state.pending_proposals.insert(proposal_id, proposal);
    Ok(())
}

/// Purely build eligible voter/weight snapshots, seated sortition jurors, and initial plugin
/// tallies for `stage_idx` without mutating `proposal`. Committing all leaves together avoids
/// archiving half-initialized stage state if a later leaf fails.
fn build_stage_leaves(
    engine: &GovernorEngine,
    graph: &OrgGraph,
    spec: &ActionSpec,
    proposal: &ProposalState,
    stage_idx: usize,
    opened_at: i64,
) -> Result<Vec<(crate::types::SubPolicyId, LeafState)>, GovernorError> {
    let (stage_policy, prefix) = spec
        .policy
        .stage_policy(stage_idx)
        .ok_or_else(|| GovernorError::InvalidPolicy(format!("invalid stage {stage_idx}")))?;

    let mut built_leaves = Vec::new();
    for item in stage_policy.collect_leaves(&prefix) {
        let mut eligible = graph.active_members_of_group(item.leaf.target_group());
        for ex in &proposal.excluded_voters {
            eligible.remove(ex);
        }

        let (weights, sortition) = match &item.leaf.target {
            VoterTarget::Sortition { k, .. } => {
                let k_usize = *k as usize;
                if eligible.len() < k_usize {
                    return Err(GovernorError::InsufficientEligibleVoters(item.id));
                }
                let seed = proposal
                    .sortition_seed
                    .ok_or_else(|| {
                        GovernorError::InvalidServerMeta(
                            "missing sortition_seed for sortition leaf".into(),
                        )
                    })?
                    .0;
                let ranked = rank_sortition_candidates(&seed, &proposal.id, &item.id, &eligible);
                let mut w = BTreeMap::new();
                let mut seat_assigned_at = BTreeMap::new();
                let mut ever_seated = BTreeSet::new();
                for juror in ranked.into_iter().take(k_usize) {
                    w.insert(juror.clone(), Weight::ONE);
                    seat_assigned_at.insert(juror.clone(), opened_at);
                    ever_seated.insert(juror);
                }
                (
                    w,
                    Some(SortitionLeafState {
                        seat_assigned_at,
                        ever_seated,
                    }),
                )
            }
            VoterTarget::Group(group) => {
                let wctx = WeightContext {
                    target_group: group,
                    action_scope: spec.scope.as_deref(),
                };
                let resolved = engine
                    .weight_resolver
                    .resolve_weights(graph, &wctx, &eligible);
                let mut w = BTreeMap::new();
                for (aid, wt) in resolved {
                    if !eligible.contains(&aid) {
                        return Err(GovernorError::InvalidPolicy(format!(
                            "weight resolver returned ineligible voter `{aid}` for leaf `{}`",
                            item.id
                        )));
                    }
                    if wt > Weight::ZERO {
                        w.insert(aid, wt);
                    }
                }
                if w.is_empty() {
                    return Err(GovernorError::InsufficientEligibleVoters(item.id));
                }
                (w, None)
            }
        };

        let mut eligible_weight: u128 = 0;
        for wt in weights.values() {
            eligible_weight = eligible_weight
                .checked_add(wt.as_u128())
                .ok_or(GovernorError::ArithmeticOverflow)?;
        }
        if eligible_weight == 0 {
            return Err(GovernorError::InsufficientEligibleVoters(item.id));
        }

        let rule_plugin = engine.require_voting_rule(&item.leaf.rule.kind)?;
        let tally = rule_plugin.init_tally(&item.leaf.rule.config, &weights)?;

        built_leaves.push((
            item.id,
            LeafState {
                stage_idx,
                weights,
                sortition,
                ballots: BTreeMap::new(),
                tally,
                outcome: PolicyOutcome::Pending,
            },
        ));
    }

    Ok(built_leaves)
}

fn apply_vote(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    voter: AgentId,
    payload: VotePayload,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    // 1. Live Active gate on new votes.
    require_active_agent(state, &voter)?;

    // 2. Lookup proposal and ensure PENDING and not past stage expiry.
    let proposal = state.require_pending_proposal_mut(&payload.proposal_id)?;
    if ctx.event.timestamp >= proposal.stage_expires_at {
        return Err(GovernorError::InvalidBallot(format!(
            "proposal `{}` active stage has expired (expires_at {}, now {})",
            payload.proposal_id, proposal.stage_expires_at, ctx.event.timestamp
        )));
    }

    let spec = ctx
        .constitution
        .actions
        .get(&proposal.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(proposal.action_type.clone()))?;

    // 3. Resolve target `sub_policy_id`:
    //    Omission is allowed iff voter is eligible in EXACTLY 1 active leaf.
    let target_sub_policy_id = match payload.sub_policy_id {
        Some(id) => {
            let leaf_state = proposal
                .leaves
                .get(&id)
                .filter(|ls| ls.stage_idx == proposal.active_stage)
                .ok_or_else(|| GovernorError::InvalidSubPolicy {
                    proposal: payload.proposal_id.clone(),
                    sub_policy_id: id.clone(),
                })?;
            if !leaf_state.weights.contains_key(&voter) {
                return Err(GovernorError::NotEligibleVoter {
                    voter,
                    proposal: payload.proposal_id,
                });
            }
            id
        }
        None => {
            let eligible_leaves = proposal.eligible_active_leaves(&voter);
            match eligible_leaves.len() {
                0 => {
                    return Err(GovernorError::NotEligibleVoter {
                        voter,
                        proposal: payload.proposal_id,
                    });
                }
                1 => eligible_leaves.into_iter().next().unwrap(),
                _ => {
                    return Err(GovernorError::AmbiguousSubPolicy {
                        voter,
                        proposal: payload.proposal_id,
                    });
                }
            }
        }
    };

    // 4. Lookup leaf voting rule plugin, validate reason bounds + ballot schema.
    let leaf_spec = spec
        .policy
        .find_stage_leaf(proposal.active_stage, &target_sub_policy_id)
        .ok_or_else(|| GovernorError::InvalidSubPolicy {
            proposal: payload.proposal_id.clone(),
            sub_policy_id: target_sub_policy_id.clone(),
        })?;
    let rule_plugin = ctx.engine.require_voting_rule(&leaf_spec.rule.kind)?;
    let schema = rule_plugin.ballot_schema(&leaf_spec.rule.config)?;

    let max_reason = ctx.constitution.payload_caps().max_reason_bytes;
    if let Some(raw_reason) = payload.reason.as_deref()
        && raw_reason.len() > max_reason
    {
        return Err(GovernorError::ReasonTooLong {
            len: raw_reason.len(),
            max: max_reason,
        });
    }
    let trimmed = payload.reason.as_deref().map(str::trim).unwrap_or("");
    match (&schema.payload_kind, &payload.value) {
        (BallotPayloadKind::DiscreteChoice, BallotValue::Choice(tag)) => {
            let choice_spec = schema.find_choice(tag).ok_or_else(|| {
                let allowed: Vec<&str> = schema.choices.iter().map(|c| c.tag.as_str()).collect();
                GovernorError::InvalidBallot(format!(
                    "choice `{tag}` is not permitted for rule `{}` (allowed: {allowed:?})",
                    leaf_spec.rule.kind
                ))
            })?;
            if choice_spec.requires_reason && trimmed.is_empty() {
                return Err(GovernorError::MissingReason(tag.clone()));
            }
        }
        (BallotPayloadKind::DiscreteChoice, BallotValue::Structured(_)) => {
            return Err(GovernorError::InvalidBallot(format!(
                "rule `{}` expects a discrete choice tag, not a structured ballot",
                leaf_spec.rule.kind
            )));
        }
        (BallotPayloadKind::Structured { .. }, BallotValue::Choice(_)) => {
            return Err(GovernorError::InvalidBallot(format!(
                "rule `{}` expects a structured ballot payload, not a discrete choice tag",
                leaf_spec.rule.kind
            )));
        }
        (BallotPayloadKind::Structured { .. }, BallotValue::Structured(_)) => {}
    }
    let validated_reason = (!trimmed.is_empty()).then(|| trimmed.to_owned());

    // 5. Record ballot (checking leaf still pending & no duplicate) and update plugin-owned leaf tally.
    let leaf_state = proposal
        .leaves
        .get_mut(&target_sub_policy_id)
        .expect("checked above");
    if leaf_state.outcome != PolicyOutcome::Pending {
        return Err(GovernorError::InvalidBallot(format!(
            "leaf `{target_sub_policy_id}` on proposal `{}` has already finalized",
            payload.proposal_id
        )));
    }
    if leaf_state.ballots.contains_key(&voter) {
        return Err(GovernorError::DuplicateBallot {
            voter,
            proposal: payload.proposal_id,
            sub_policy_id: target_sub_policy_id,
        });
    }
    let weight = leaf_state.weights[&voter];
    let ballot_input = BallotInput {
        voter: &voter,
        weight,
        value: &payload.value,
        reason: validated_reason.as_deref(),
    };
    let next_tally =
        rule_plugin.record_ballot(&leaf_spec.rule.config, &leaf_state.tally, &ballot_input)?;
    leaf_state.tally = next_tally;
    leaf_state.ballots.insert(
        voter,
        BallotRecord {
            value: payload.value,
            reason: validated_reason,
            cast_at: ctx.event.timestamp,
            weight,
        },
    );

    // 6. Re-evaluate active stage (with is_expired = false) and advance/resolve if decided.
    evaluate_and_progress_proposal(state, ctx, spec, &payload.proposal_id, false, effects)
}

fn apply_proposal_expired(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    payload: ProposalExpiredPayload,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let proposal = state.require_pending_proposal(&payload.proposal_id)?;
    if ctx.event.timestamp < proposal.stage_expires_at {
        return Err(GovernorError::ProposalNotExpired {
            proposal: payload.proposal_id,
            expires_at: proposal.stage_expires_at,
            now: ctx.event.timestamp,
        });
    }
    let spec = ctx
        .constitution
        .actions
        .get(&proposal.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(proposal.action_type.clone()))?;

    evaluate_and_progress_proposal(state, ctx, spec, &payload.proposal_id, true, effects)
}

fn evaluate_and_progress_proposal(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    spec: &ActionSpec,
    proposal_id: &ProposalId,
    is_expired: bool,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let early_finalize = ctx.constitution.resolved_early_finalize(spec);
    let eval_ctx = EvalContext {
        default_quorum: ctx.constitution.default_quorum(),
        early_finalize,
        is_expired,
    };

    let (active_stage, stage_outcome) = {
        let proposal = state
            .pending_proposals
            .get_mut(proposal_id)
            .expect("pending proposal exists");
        let stage_idx = proposal.active_stage;
        let (stage_policy, prefix) = spec
            .policy
            .stage_policy(stage_idx)
            .ok_or_else(|| GovernorError::InvalidPolicy("invalid stage".into()))?;

        let mut leaf_outcomes = BTreeMap::new();
        for item in stage_policy.collect_leaves(&prefix) {
            let ls = proposal
                .leaves
                .get_mut(&item.id)
                .ok_or_else(|| GovernorError::InvalidPolicy("missing leaf state".into()))?;
            let rule_plugin = ctx.engine.require_voting_rule(&item.leaf.rule.kind)?;
            let out = rule_plugin.evaluate(&item.leaf.rule.config, &ls.tally, &eval_ctx)?;
            ls.outcome = out.clone();
            leaf_outcomes.insert(item.id, out);
        }

        let outcome = evaluate_policy_tree(
            stage_policy,
            &prefix,
            &leaf_outcomes,
            early_finalize,
            is_expired,
        )?;
        (stage_idx, outcome)
    };

    match stage_outcome {
        PolicyOutcome::Pending => {
            if is_expired {
                return Err(GovernorError::InvalidPolicy(format!(
                    "voting rule returned Pending on expired proposal `{proposal_id}`"
                )));
            }
            Ok(())
        }
        PolicyOutcome::Passed if active_stage + 1 < spec.policy.stage_count() => {
            // Advance to next Sequential stage purely inside `apply_event`.
            // Build all next-stage leaves before mutating `proposal` so a mid-stage
            // `InsufficientEligibleVoters` error never archives half-initialized stage state.
            let next_stage = active_stage + 1;
            let ttl = ctx.constitution.resolved_ttl(spec) as i64;
            let built_res = {
                let proposal = state
                    .pending_proposals
                    .get(proposal_id)
                    .expect("pending proposal exists");
                build_stage_leaves(
                    ctx.engine,
                    &state.org_graph,
                    spec,
                    proposal,
                    next_stage,
                    ctx.event.timestamp,
                )
            };
            match built_res {
                Ok(next_leaves) => {
                    let proposal = state
                        .pending_proposals
                        .get_mut(proposal_id)
                        .expect("pending proposal exists");
                    proposal.active_stage = next_stage;
                    proposal.stage_opened_at = ctx.event.timestamp;
                    proposal.stage_expires_at = ctx.event.timestamp.saturating_add(ttl);
                    for (id, leaf) in next_leaves {
                        proposal.leaves.insert(id, leaf);
                    }
                    Ok(())
                }
                Err(GovernorError::InsufficientEligibleVoters(sub_id)) => {
                    // Fail-closed: Stage 2+ pool exhaustion resolves Failed and alerts humans.
                    finalize_failed_proposal(
                        state,
                        ctx,
                        spec,
                        proposal_id,
                        FailureOutcome::non_blocking(FAILURE_INSUFFICIENT_ELIGIBLE_VOTERS),
                    )?;
                    effects.push(Effect::HumanAlert {
                        code: "stage_insufficient_eligible_voters".into(),
                        message: format!(
                            "Sequential proposal `{proposal_id}` stage {} leaf `{sub_id}` has insufficient eligible voters",
                            next_stage + 1
                        ),
                        proposal_id: Some(proposal_id.clone()),
                        seq: ctx.event.seq,
                    });
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        PolicyOutcome::Passed => {
            // Final stage passed: run ActionModule::execute and post-execution invariant checks
            // against a staged copy of `(state, effects)`. On domain execution error, discard
            // partial mutations, archive the proposal as `execution_failed`, notify guards, and
            // emit a HumanAlert so a failing execution can never wedge `pending_proposals`.
            let module = ctx.engine.require_action_module(&spec.module.kind)?;
            let mut staged_state = state.clone();
            let mut staged_effects = effects.clone();
            let outcome = ResolvedOutcome::Passed;
            let mut proposal = staged_state
                .pending_proposals
                .remove(proposal_id)
                .expect("pending proposal exists");
            proposal.status = ProposalStatus::Resolved {
                outcome: outcome.clone(),
                resolved_at: ctx.event.timestamp,
                resolved_seq: ctx.event.seq,
            };
            let passed_proposal = staged_state.archive_resolved_proposal(proposal)?;
            let exec_ctx = ExecutionContext {
                constitution: ctx.constitution,
                resolving_seq: ctx.event.seq,
                resolving_event_hash: ctx.ev_hash,
                timestamp: ctx.event.timestamp,
            };
            let before_pubkeys: BTreeMap<AgentId, PublicKey> = staged_state
                .org_graph
                .agents
                .iter()
                .map(|(aid, node)| (aid.clone(), node.pubkey.clone()))
                .collect();
            let exec_result = module
                .execute(
                    &mut staged_state,
                    &exec_ctx,
                    spec,
                    &passed_proposal,
                    &mut staged_effects,
                )
                .and_then(|()| {
                    for (aid, node) in &staged_state.org_graph.agents {
                        let prev_pk = before_pubkeys.get(aid);
                        let changed = prev_pk.map(|prev| prev != &node.pubkey).unwrap_or(true);
                        if changed {
                            ctx.engine.validate_pinned_pubkey_for_role(
                                ctx.constitution,
                                &node.pubkey,
                                KeyRole::Agent,
                            )?;
                            staged_state
                                .validate_agent_pubkey_not_revoked_or_cross_role(&node.pubkey)?;
                            if let Some(prev) = prev_pk
                                && !staged_state.revoked_pubkeys.contains(prev)
                            {
                                return Err(GovernorError::DuplicateOrRevokedPublicKey);
                            }
                        }
                    }
                    staged_state
                        .org_graph
                        .validate(ctx.constitution.max_weight())
                });
            match exec_result {
                Ok(()) => {
                    notify_guards_resolved(
                        &mut staged_state,
                        ctx,
                        spec,
                        &passed_proposal,
                        &outcome,
                    )?;
                    *state = staged_state;
                    *effects = staged_effects;
                    Ok(())
                }
                Err(exec_err) => {
                    finalize_failed_proposal(
                        state,
                        ctx,
                        spec,
                        proposal_id,
                        FailureOutcome::non_blocking(FAILURE_EXECUTION_FAILED),
                    )?;
                    effects.push(Effect::HumanAlert {
                        code: FAILURE_EXECUTION_FAILED.into(),
                        message: format!(
                            "passed proposal `{proposal_id}` ({}) execution failed: {exec_err}",
                            spec.module.kind
                        ),
                        proposal_id: Some(proposal_id.clone()),
                        seq: ctx.event.seq,
                    });
                    Ok(())
                }
            }
        }
        PolicyOutcome::Failed(failure) => {
            finalize_failed_proposal(state, ctx, spec, proposal_id, failure)
        }
    }
}

fn finalize_failed_proposal(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    spec: &ActionSpec,
    proposal_id: &ProposalId,
    failure: FailureOutcome,
) -> Result<(), GovernorError> {
    let outcome = ResolvedOutcome::Failed(failure);
    let mut proposal = state
        .pending_proposals
        .remove(proposal_id)
        .expect("pending proposal exists");
    proposal.status = ProposalStatus::Resolved {
        outcome: outcome.clone(),
        resolved_at: ctx.event.timestamp,
        resolved_seq: ctx.event.seq,
    };
    let failed_proposal = state.archive_resolved_proposal(proposal)?;
    notify_guards_resolved(state, ctx, spec, &failed_proposal, &outcome)
}

fn notify_guards_resolved(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    spec: &ActionSpec,
    proposal: &ProposalState,
    outcome: &ResolvedOutcome,
) -> Result<(), GovernorError> {
    let effective_guards = ctx.constitution.effective_guards(spec);
    let resolved_ctx = ProposalResolvedCtx {
        constitution: ctx.constitution,
        spec,
        effective_guards: &effective_guards,
        proposal,
        outcome,
        now: ctx.event.timestamp,
    };
    for g in &effective_guards {
        let guard = ctx.engine.require_proposal_guard(&g.kind)?;
        guard.on_resolved(state, &resolved_ctx, &g.config)?;
    }
    Ok(())
}

fn apply_juror_replaced(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    payload: JurorReplacedPayload,
) -> Result<(), GovernorError> {
    let proposal = state.require_pending_proposal(&payload.proposal_id)?;
    if ctx.event.timestamp >= proposal.stage_expires_at {
        return Err(GovernorError::InvalidJurorReplacement(format!(
            "proposal `{}` active stage has expired (expires_at {}, now {})",
            payload.proposal_id, proposal.stage_expires_at, ctx.event.timestamp
        )));
    }

    let spec = ctx
        .constitution
        .actions
        .get(&proposal.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(proposal.action_type.clone()))?;

    let leaf_state = proposal.leaves.get(&payload.sub_policy_id).ok_or_else(|| {
        GovernorError::InvalidSubPolicy {
            proposal: payload.proposal_id.clone(),
            sub_policy_id: payload.sub_policy_id.clone(),
        }
    })?;
    if leaf_state.stage_idx != proposal.active_stage {
        return Err(GovernorError::InvalidJurorReplacement(
            "target leaf is not in the currently active stage".into(),
        ));
    }
    if leaf_state.outcome != PolicyOutcome::Pending {
        return Err(GovernorError::InvalidJurorReplacement(
            "target leaf has already finalized".into(),
        ));
    }
    let sortition = leaf_state.sortition.as_ref().ok_or_else(|| {
        GovernorError::InvalidJurorReplacement(
            "JurorReplaced is only valid for sortition leaves".into(),
        )
    })?;
    if !leaf_state.weights.contains_key(&payload.old_juror) {
        return Err(GovernorError::InvalidJurorReplacement(format!(
            "`{}` is not currently seated in `{}`",
            payload.old_juror, payload.sub_policy_id
        )));
    }
    if leaf_state.ballots.contains_key(&payload.old_juror) {
        return Err(GovernorError::InvalidJurorReplacement(format!(
            "`{}` has already voted and cannot be replaced",
            payload.old_juror
        )));
    }

    // Verify replacement trigger condition.
    match payload.reason {
        JurorReplacementReason::SilentTimeout => {
            let assigned_at = sortition.seat_assigned_at[&payload.old_juror];
            let t_replace = ctx.constitution.resolved_t_replace(spec) as i64;
            if ctx.event.timestamp.saturating_sub(assigned_at) < t_replace {
                return Err(GovernorError::InvalidJurorReplacement(format!(
                    "silent timeout T_replace ({t_replace}s) not yet elapsed for `{}`",
                    payload.old_juror
                )));
            }
        }
        JurorReplacementReason::VoterSanctioned => {
            let old_node = state
                .org_graph
                .agents
                .get(&payload.old_juror)
                .ok_or_else(|| GovernorError::UnknownAgent(payload.old_juror.clone()))?;
            if old_node.status.is_active() {
                return Err(GovernorError::InvalidJurorReplacement(format!(
                    "`{}` is still Active (cannot replace with reason VoterSanctioned)",
                    payload.old_juror
                )));
            }
        }
    }

    // Deterministically compute exact #1 reserve candidate from the existing `sortition_seed`.
    let leaf_spec = spec
        .policy
        .find_stage_leaf(proposal.active_stage, &payload.sub_policy_id)
        .ok_or_else(|| GovernorError::InvalidSubPolicy {
            proposal: payload.proposal_id.clone(),
            sub_policy_id: payload.sub_policy_id.clone(),
        })?;

    let mut reserve = state
        .org_graph
        .active_members_of_group(leaf_spec.target_group());
    for ex in &proposal.excluded_voters {
        reserve.remove(ex);
    }
    for seated in &sortition.ever_seated {
        reserve.remove(seated);
    }

    let seed = proposal
        .sortition_seed
        .ok_or_else(|| {
            GovernorError::InvalidServerMeta("missing sortition_seed on sortition proposal".into())
        })?
        .0;
    let ranked = rank_sortition_candidates(&seed, &proposal.id, &payload.sub_policy_id, &reserve);
    let expected_new_juror = ranked.first().ok_or_else(|| {
        GovernorError::InvalidJurorReplacement("no eligible reserve juror remaining".into())
    })?;
    if expected_new_juror != &payload.new_juror {
        return Err(GovernorError::InvalidJurorReplacement(format!(
            "cherry-picked replacement rejected: expected `{expected_new_juror}`, got `{}`",
            payload.new_juror
        )));
    }

    // Perform 1-for-1 uncast seat swap preserving Weight::ONE and total eligible weight.
    let leaf_mut = state
        .pending_proposals
        .get_mut(&payload.proposal_id)
        .expect("checked above")
        .leaves
        .get_mut(&payload.sub_policy_id)
        .expect("checked above");
    leaf_mut.weights.remove(&payload.old_juror);
    leaf_mut
        .weights
        .insert(payload.new_juror.clone(), Weight::ONE);
    let sort_mut = leaf_mut.sortition.as_mut().expect("checked above");
    sort_mut.seat_assigned_at.remove(&payload.old_juror);
    sort_mut
        .seat_assigned_at
        .insert(payload.new_juror.clone(), ctx.event.timestamp);
    sort_mut.ever_seated.insert(payload.new_juror);

    Ok(())
}
