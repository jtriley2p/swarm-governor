//! Registry-driven, pure two-stage deterministic governance transition engine.
//!
//! Configure a [`GovernorEngine`] via [`EngineBuilder`] with signature schemes, a weight resolver,
//! voting rules, action modules, and proposal guards, then drive transitions with:
//! - [`GovernorEngine::ingest`] — authenticate, validate, attach `seq`/`prev_hash`/`timestamp`/`sortition_seed`, return [`Event`].
//! - [`GovernorEngine::apply_event`] — pure replay with no clock or RNG, returning `(State, Vec<Effect>)`.
//! - [`GovernorEngine::verify_event_chain`] — full linear ledger replay from Genesis `#0`.
//! - Deterministic hash helpers: [`event_hash`], [`compute_params_hash`], [`derive_command_id`].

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

    /// Look up a registered [`SignatureScheme`] by algorithm ID.
    pub fn signature_scheme(&self, id: &str) -> Option<&Arc<dyn SignatureScheme>> {
        self.signature_schemes.get(id)
    }

    /// Borrow all registered [`SignatureScheme`]s keyed by algorithm ID.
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

    /// Borrow the active [`WeightResolver`] configured on this engine.
    pub fn weight_resolver(&self) -> &Arc<dyn WeightResolver> {
        &self.weight_resolver
    }

    /// Look up a registered [`VotingRulePlugin`] by plugin ID.
    pub fn voting_rule(&self, id: &str) -> Option<&Arc<dyn VotingRulePlugin>> {
        self.voting_rules.get(id)
    }

    /// Look up a registered [`ActionModule`] by plugin ID.
    pub fn action_module(&self, id: &str) -> Option<&Arc<dyn ActionModule>> {
        self.action_modules.get(id)
    }

    /// Look up a registered [`ProposalGuard`] by plugin ID.
    pub fn proposal_guard(&self, id: &str) -> Option<&Arc<dyn ProposalGuard>> {
        self.proposal_guards.get(id)
    }

    /// Borrow all registered [`VotingRulePlugin`]s keyed by plugin ID.
    pub fn voting_rules(&self) -> &BTreeMap<String, Arc<dyn VotingRulePlugin>> {
        &self.voting_rules
    }

    /// Borrow all registered [`ActionModule`]s keyed by plugin ID.
    pub fn action_modules(&self) -> &BTreeMap<String, Arc<dyn ActionModule>> {
        &self.action_modules
    }

    /// Borrow all registered [`ProposalGuard`]s keyed by plugin ID.
    pub fn proposal_guards(&self) -> &BTreeMap<String, Arc<dyn ProposalGuard>> {
        &self.proposal_guards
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
                apply_pause(&mut next, event.timestamp)?;
            }
            EventKind::EmergencyResume => {
                let _: EmergencyResumePayload = from_canonical_cbor(raw_payload)?;
                apply_resume(&mut next, event.timestamp)?;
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
                apply_reset_strikes(&mut next, payload)?;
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
                apply_action_outcome(&mut next, payload, event.seq, &mut effects)?;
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
}

mod validation;
use validation::*;

mod operations;
use operations::*;

mod proposals;
use proposals::*;

mod sortition;
use sortition::*;

mod voting;
use voting::*;

mod resolution;
use resolution::*;
