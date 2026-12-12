//! Pure two-stage deterministic governance transition engine:
//! - `ingest(&State, SignedCommand, Now, Entropy, &dyn PqcVerifier) -> Result<Event>`
//! - `apply_event(&State, &Event, &dyn PqcVerifier) -> Result<(State, Vec<Effect>)>`
//! - `verify_event_chain(&[Event], &dyn PqcVerifier) -> Result<State>`

use std::collections::{BTreeMap, BTreeSet};

use crate::canonical::{canonical_hash, from_cbor};
use crate::constitution::{
    ActionKind, ActionSpec, Constitution, OperationalParamField, ProposerPolicy,
    resolve_excluded_voters, validate_action_params, validate_evidence_refs,
};
use crate::crypto::{PqcVerifier, verify_signed_command};
use crate::error::GovernorError;
use crate::graph::{
    AgentNode, AgentStatus, DefaultWeightResolver, OrgGraph, WeightContext, WeightResolver,
    rank_sortition_candidates,
};
use crate::math::Weight;
use crate::payloads::{
    ActionOutcomePayload, EmergencyPausePayload, EmergencyResumePayload, EscalatePayload,
    ExpelPayload, GenesisPayload, HumanGraphMutationPayload, JurorReplacedPayload,
    LiftSanctionPayload, ProposalExpiredPayload, ProposalPayload, RegisterAgentPayload,
    ResetStrikesPayload, RotateAgentKeyPayload, SuspensionLiftedPayload, VotePayload,
};
use crate::state::{
    BallotRecord, CooldownKey, GovernanceMode, HashBytes, LeafState, ProposalState, ProposalStatus,
    ResolvedOutcome, State,
};
use crate::types::{
    ActionCommand, ActionOutcomeStatus, ActionType, AgentId, CommandId, Effect, Event, EventAuthor,
    EventKind, GroupId, Hash, JurorReplacementReason, PendingEffect, PqcPublicKey, ProposalId,
    SanctionMode, ServerEventMeta, SignedCommand, TypedParams, TypedValue, ZERO_HASH,
};
use crate::voting::{
    FailureReason, LeafPolicy, Policy, PolicyOutcome, TallyScore, evaluate_leaf,
    evaluate_policy_tree,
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

/// Compute the constitutional `dedup_key = BLAKE3(CanonicalCBOR((action_type, selected_values)))`.
/// Returns `None` when `spec.dedup_fields` is empty.
pub fn compute_dedup_key(
    action_type: &ActionType,
    spec: &ActionSpec,
    params: &TypedParams,
) -> Result<Option<Hash>, GovernorError> {
    if spec.dedup_fields.is_empty() {
        return Ok(None);
    }
    let selected: Vec<(&String, Option<&TypedValue>)> = spec
        .dedup_fields
        .iter()
        .map(|f| (f, params.get(f)))
        .collect();
    let hash = canonical_hash(&(action_type, selected))?;
    Ok(Some(hash))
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

/// Stage 1: Pure command ingestion.
///
/// Verifies the command's PQC signature, nonce, `recent_checkpoint`, monotonic `now`,
/// and all domain preconditions; assigns `seq`, `prev_hash`, `timestamp`, and any
/// `server_meta` (such as `sortition_seed`) **outside** the verbatim `SignedCommand`.
///
/// Validation-rejected commands return `Err(...)` and are never logged.
pub fn ingest(
    state: &State,
    command: SignedCommand,
    now: i64,
    entropy: [u8; 32],
    verifier: &dyn PqcVerifier,
) -> Result<Event, GovernorError> {
    if state.initialized && now < state.last_timestamp {
        return Err(GovernorError::NonMonotonicTimestamp {
            prev: state.last_timestamp,
            got: now,
        });
    }

    // Determine whether this command needs a host-supplied `sortition_seed`.
    let server_meta = if state.initialized && command.kind == EventKind::Proposal {
        let constitution = state.constitution()?;
        let payload: ProposalPayload = from_cbor(command.payload.as_slice())?;
        if let Some(spec) = constitution.actions.get(&payload.action_type) {
            if spec.policy.contains_sortition() {
                Some(ServerEventMeta {
                    sortition_seed: Some(entropy),
                })
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let event = Event {
        seq: state.next_seq(),
        prev_hash: if state.initialized {
            state.head_hash.0
        } else {
            ZERO_HASH
        },
        timestamp: now,
        server_meta,
        command,
    };

    // Dry-run through `apply_event` to guarantee 100% parity between `ingest` validation
    // and deterministic replay (fail-closed before persistence).
    let _ = apply_event(state, &event, verifier)?;

    Ok(event)
}

/// Stage 2: Pure, deterministic event replay.
///
/// Takes NO wall-clock `Now` and NO `Entropy`. Verifies chain linkage (`seq`, `prev_hash`),
/// monotonic `timestamp`, verbatim embedded `SignedCommand` PQC signature, strict sequential
/// nonce, rolling checkpoint membership, and all domain invariants; folds the event into
/// a new `State` and emits `Vec<Effect>`.
pub fn apply_event(
    state: &State,
    event: &Event,
    verifier: &dyn PqcVerifier,
) -> Result<(State, Vec<Effect>), GovernorError> {
    apply_event_with_resolver(state, event, verifier, &DefaultWeightResolver)
}

/// Same as [`apply_event`], parameterized by a custom [`WeightResolver`] implementation.
pub fn apply_event_with_resolver(
    state: &State,
    event: &Event,
    verifier: &dyn PqcVerifier,
    resolver: &dyn WeightResolver,
) -> Result<(State, Vec<Effect>), GovernorError> {
    if !state.initialized {
        return apply_genesis(event, verifier);
    }

    if event.command.kind == EventKind::Genesis {
        return Err(GovernorError::AlreadyInitialized);
    }

    // 1. Chain linkage & monotonic timestamp checks.
    let expected_seq = state.next_seq();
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
    let expected_nonce = state.expected_next_nonce(&event.command.author);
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
    verify_author_and_signature(state, &event.command, verifier)?;

    // 4. Reject unexpected `server_meta` on non-Proposal events.
    if event.command.kind != EventKind::Proposal && event.server_meta.is_some() {
        return Err(GovernorError::InvalidServerMeta(
            "server_meta is only permitted on Proposal events".into(),
        ));
    }

    // 5. Enforce EmergencyPause gate on operational Agent commands.
    if state.mode == GovernanceMode::Paused && matches!(event.command.author, EventAuthor::Agent(_))
    {
        return Err(GovernorError::SystemPaused);
    }

    let ev_hash = event_hash(event)?;
    let mut next = state.clone();
    let mut effects = Vec::new();

    // 6. Dispatch domain transition by `EventKind`.
    match event.command.kind {
        EventKind::Genesis => unreachable!("handled above"),
        EventKind::EmergencyPause => {
            let _payload: EmergencyPausePayload = from_cbor(event.command.payload.as_slice())?;
            if next.mode == GovernanceMode::Paused {
                return Err(GovernorError::SystemPaused);
            }
            next.mode = GovernanceMode::Paused;
        }
        EventKind::EmergencyResume => {
            let _payload: EmergencyResumePayload = from_cbor(event.command.payload.as_slice())?;
            if next.mode != GovernanceMode::Paused {
                return Err(GovernorError::SystemNotPaused);
            }
            next.mode = GovernanceMode::Active;
        }
        EventKind::RegisterAgent => {
            let payload: RegisterAgentPayload = from_cbor(event.command.payload.as_slice())?;
            apply_register_agent(&mut next, payload, None)?;
        }
        EventKind::Expel => {
            let payload: ExpelPayload = from_cbor(event.command.payload.as_slice())?;
            let effect = apply_expel_agent(&mut next, &payload.agent_id, event.seq)?;
            effects.push(effect);
        }
        EventKind::RotateAgentKey => {
            let payload: RotateAgentKeyPayload = from_cbor(event.command.payload.as_slice())?;
            apply_rotate_agent_key(&mut next, payload, event.seq, &mut effects)?;
        }
        EventKind::LiftSanction => {
            let payload: LiftSanctionPayload = from_cbor(event.command.payload.as_slice())?;
            let agent = next
                .org_graph
                .agents
                .get_mut(&payload.agent_id)
                .ok_or_else(|| GovernorError::UnknownAgent(payload.agent_id.clone()))?;
            match agent.status {
                AgentStatus::Suspended { .. } => {
                    agent.status = AgentStatus::Active;
                }
                AgentStatus::Expelled => {
                    return Err(GovernorError::AgentExpelled(payload.agent_id));
                }
                AgentStatus::Active => {
                    return Err(GovernorError::AgentNotSuspended(payload.agent_id));
                }
            }
        }
        EventKind::ResetStrikes => {
            let payload: ResetStrikesPayload = from_cbor(event.command.payload.as_slice())?;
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
            let payload: HumanGraphMutationPayload = from_cbor(event.command.payload.as_slice())?;
            let max_weight = next.constitution()?.max_weight();
            next.org_graph
                .apply_human_mutation(&payload.mutation, max_weight)?;
        }
        EventKind::Proposal => {
            let proposer = match &event.command.author {
                EventAuthor::Agent(id) => id.clone(),
                _ => unreachable!("verified above"),
            };
            let payload: ProposalPayload = from_cbor(event.command.payload.as_slice())?;
            apply_proposal(
                &mut next,
                proposer,
                payload,
                event,
                ev_hash,
                resolver,
                &mut effects,
            )?;
        }
        EventKind::Vote => {
            let voter = match &event.command.author {
                EventAuthor::Agent(id) => id.clone(),
                _ => unreachable!("verified above"),
            };
            let payload: VotePayload = from_cbor(event.command.payload.as_slice())?;
            apply_vote(
                &mut next,
                voter,
                payload,
                event,
                ev_hash,
                resolver,
                &mut effects,
            )?;
        }
        EventKind::Escalate => {
            let agent_id = match &event.command.author {
                EventAuthor::Agent(id) => id.clone(),
                _ => unreachable!("verified above"),
            };
            let payload: EscalatePayload = from_cbor(event.command.payload.as_slice())?;
            apply_escalate(&mut next, agent_id, payload, event, ev_hash, &mut effects)?;
        }
        EventKind::ProposalExpired => {
            let payload: ProposalExpiredPayload = from_cbor(event.command.payload.as_slice())?;
            apply_proposal_expired(&mut next, payload, event, ev_hash, resolver, &mut effects)?;
        }
        EventKind::JurorReplaced => {
            let payload: JurorReplacedPayload = from_cbor(event.command.payload.as_slice())?;
            apply_juror_replaced(&mut next, payload, event)?;
        }
        EventKind::SuspensionLifted => {
            let payload: SuspensionLiftedPayload = from_cbor(event.command.payload.as_slice())?;
            let agent = next
                .org_graph
                .agents
                .get_mut(&payload.agent_id)
                .ok_or_else(|| GovernorError::UnknownAgent(payload.agent_id.clone()))?;
            match agent.status {
                AgentStatus::Suspended { until } => {
                    if event.timestamp < until {
                        return Err(GovernorError::SuspensionNotExpired {
                            agent: payload.agent_id,
                            until,
                            now: event.timestamp,
                        });
                    }
                    agent.status = AgentStatus::Active;
                }
                AgentStatus::Expelled => {
                    return Err(GovernorError::AgentExpelled(payload.agent_id));
                }
                AgentStatus::Active => {
                    return Err(GovernorError::AgentNotSuspended(payload.agent_id));
                }
            }
        }
        EventKind::ActionOutcome => {
            let payload: ActionOutcomePayload = from_cbor(event.command.payload.as_slice())?;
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
            let body: crate::types::CheckpointBody = from_cbor(event.command.payload.as_slice())?;
            let expected_cp_id = state.last_checkpoint_id + 1;
            if body.checkpoint_id != expected_cp_id {
                return Err(GovernorError::InvalidCheckpoint(format!(
                    "expected checkpoint_id {expected_cp_id}, got {}",
                    body.checkpoint_id
                )));
            }
            if body.covers_seq != state.last_seq {
                return Err(GovernorError::InvalidCheckpoint(format!(
                    "expected covers_seq {}, got {}",
                    state.last_seq, body.covers_seq
                )));
            }
            if body.covers_head_hash != state.head_hash.0 {
                return Err(GovernorError::InvalidCheckpoint(
                    "covers_head_hash does not match current head_hash".into(),
                ));
            }
            let expected_root = state.state_root_hash()?;
            if body.state_root_hash != expected_root {
                return Err(GovernorError::InvalidCheckpoint(
                    "state_root_hash mismatch".into(),
                ));
            }
            let cp_hash = canonical_hash(&body)?;
            next.push_checkpoint_hash(cp_hash);
            next.last_checkpoint_id = body.checkpoint_id;
        }
    }

    // 7. Commit chain metadata and author nonce.
    next.last_seq = event.seq;
    next.head_hash = HashBytes(ev_hash);
    next.last_timestamp = event.timestamp;
    next.author_nonces
        .insert(event.command.author.clone(), event.command.author_nonce);

    Ok((next, effects))
}

/// Replay and cryptographically verify an entire linear event chain from Genesis #0.
pub fn verify_event_chain(
    events: &[Event],
    verifier: &dyn PqcVerifier,
) -> Result<State, GovernorError> {
    if events.is_empty() {
        return Err(GovernorError::Uninitialized);
    }
    let mut state = State::uninitialized();
    for event in events {
        let (next, _) = apply_event(&state, event, verifier)?;
        state = next;
    }
    Ok(state)
}

fn apply_genesis(
    event: &Event,
    verifier: &dyn PqcVerifier,
) -> Result<(State, Vec<Effect>), GovernorError> {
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

    let payload: GenesisPayload = from_cbor(event.command.payload.as_slice())?;
    let constitution = payload.constitution;
    constitution.validate()?;

    let root_pk = constitution
        .human_root_pubkeys
        .get(&key_id)
        .ok_or_else(|| GovernorError::UnknownHumanRootKey(key_id.clone()))?;
    verify_signed_command(&event.command, root_pk, verifier)?;

    let ev_hash = event_hash(event)?;
    let mut state = State::uninitialized();
    state.initialized = true;
    state.last_seq = 0;
    state.head_hash = HashBytes(ev_hash);
    state.last_timestamp = event.timestamp;
    state.mode = GovernanceMode::Active;
    state.org_graph = constitution.swarm_graph_genesis.clone();
    state.operational_params = constitution.operational_params_genesis.clone();
    state.constitution = Some(constitution);
    state
        .author_nonces
        .insert(EventAuthor::HumanRoot(key_id), 0);
    // Bootstrap 64-entry rolling checkpoint ring buffer with Genesis #0's event_hash.
    state.push_checkpoint_hash(ev_hash);

    Ok((state, Vec::new()))
}

fn verify_author_and_signature(
    state: &State,
    cmd: &SignedCommand,
    verifier: &dyn PqcVerifier,
) -> Result<(), GovernorError> {
    let constitution = state.constitution()?;
    match (&cmd.author, cmd.kind) {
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
            verify_signed_command(cmd, pk, verifier)
        }
        (EventAuthor::Server, EventKind::Checkpoint) => {
            verify_signed_command(cmd, &constitution.server_checkpoint_pubkey, verifier)
        }
        (
            EventAuthor::Server,
            EventKind::ProposalExpired
            | EventKind::JurorReplaced
            | EventKind::SuspensionLifted
            | EventKind::ActionOutcome,
        ) => verify_signed_command(cmd, &constitution.server_pubkey, verifier),
        (
            EventAuthor::Agent(agent_id),
            EventKind::Proposal | EventKind::Vote | EventKind::Escalate,
        ) => {
            let agent = state
                .org_graph
                .agents
                .get(agent_id)
                .ok_or_else(|| GovernorError::UnknownAgent(agent_id.clone()))?;
            verify_signed_command(cmd, &agent.pubkey, verifier)
        }
        (author, kind) => Err(GovernorError::UnauthorizedAuthor {
            author: author.to_string(),
            kind,
        }),
    }
}

fn apply_register_agent(
    state: &mut State,
    payload: RegisterAgentPayload,
    allowed_groups: Option<&BTreeSet<GroupId>>,
) -> Result<(), GovernorError> {
    let constitution = state.constitution()?.clone();
    if state.org_graph.agents.contains_key(&payload.agent_id) {
        return Err(GovernorError::DuplicateAgent(payload.agent_id));
    }
    if !matches!(payload.pubkey, PqcPublicKey::MlDsa65(_)) {
        return Err(GovernorError::SignatureAlgorithmMismatch);
    }
    if state.revoked_pubkeys.contains(&payload.pubkey)
        || state.org_graph.contains_pubkey(&payload.pubkey)
        || payload.pubkey == constitution.server_pubkey
    {
        return Err(GovernorError::DuplicateOrRevokedPublicKey);
    }

    if let Some(allowlist) = allowed_groups {
        for g in &payload.groups {
            if !allowlist.contains(g) {
                return Err(GovernorError::ImmutableGraphGuardrail(format!(
                    "group `{g}` not in constitutional allowed_groups"
                )));
            }
            if state.org_graph.is_or_under_jury_pool(g) {
                return Err(GovernorError::ImmutableGraphGuardrail(format!(
                    "cannot register into JuryPool group `{g}` via agent action"
                )));
            }
        }
    }

    let mut next_graph = state.org_graph.clone();
    next_graph.agents.insert(
        payload.agent_id.clone(),
        AgentNode {
            id: payload.agent_id.clone(),
            pubkey: payload.pubkey,
            status: AgentStatus::Active,
            strikes: 0,
            metadata: payload.metadata,
        },
    );
    if !payload.groups.is_empty() {
        next_graph
            .member_of
            .insert(payload.agent_id.clone(), payload.groups);
    }
    next_graph.validate(constitution.max_weight())?;
    state.org_graph = next_graph;
    Ok(())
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
    let constitution = state.constitution()?.clone();
    if !matches!(payload.new_pubkey, PqcPublicKey::MlDsa65(_)) {
        return Err(GovernorError::SignatureAlgorithmMismatch);
    }
    if state.revoked_pubkeys.contains(&payload.new_pubkey)
        || state.org_graph.contains_pubkey(&payload.new_pubkey)
        || payload.new_pubkey == constitution.server_pubkey
    {
        return Err(GovernorError::DuplicateOrRevokedPublicKey);
    }
    let agent = state
        .org_graph
        .agents
        .get_mut(&payload.agent_id)
        .ok_or_else(|| GovernorError::UnknownAgent(payload.agent_id.clone()))?;
    if agent.status.is_expelled() {
        return Err(GovernorError::AgentExpelled(payload.agent_id));
    }
    agent.pubkey = payload.new_pubkey;
    effects.push(Effect::ForceRehandshake {
        agent_id: payload.agent_id,
        seq,
    });
    Ok(())
}

fn apply_escalate(
    state: &mut State,
    agent_id: AgentId,
    payload: EscalatePayload,
    event: &Event,
    ev_hash: Hash,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let constitution = state.constitution()?.clone();
    if !constitution.invariants.always_allow_human_escalation {
        return Err(GovernorError::EscalationDisabled);
    }

    let agent = state
        .org_graph
        .agents
        .get(&agent_id)
        .ok_or_else(|| GovernorError::UnknownAgent(agent_id.clone()))?;
    if !agent.status.is_active() {
        return Err(GovernorError::AgentNotActive(agent_id));
    }

    let caps = constitution.payload_caps();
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

    // Deterministic rolling-window per-agent rate limit.
    let rate = constitution.escalation_rate_limit();
    let window = rate.window_secs as i64;
    let cutoff = event.timestamp.saturating_sub(window);
    let history = state
        .escalation_history
        .entry(agent_id.clone())
        .or_default();
    history.retain(|&ts| ts > cutoff);
    if history.len() >= rate.max_count as usize {
        let oldest = history[0];
        let retry_after = oldest.saturating_add(window);
        return Err(GovernorError::EscalationRateLimited { retry_after });
    }
    history.push(event.timestamp);

    let mut params = TypedParams::new();
    params.insert("proposer".into(), TypedValue::AgentId(agent_id));
    params.insert("severity".into(), TypedValue::String(payload.severity));
    params.insert("summary".into(), TypedValue::String(payload.summary));
    params.insert(
        "evidence_refs".into(),
        TypedValue::EvidenceRefList(payload.evidence_refs),
    );
    let params_hash = compute_params_hash(&params)?;
    let command_id = derive_command_id(event.seq, ev_hash, 0)?;
    let cmd = ActionCommand {
        command_id,
        proposal_id: None,
        action_type: ActionType::new("builtin.escalate"),
        handler_id: "builtin.escalate".into(),
        params,
        params_hash,
        resolving_seq: event.seq,
        resolving_event_hash: ev_hash,
    };
    state.pending_effects.insert(
        command_id,
        PendingEffect {
            command: cmd.clone(),
            emitted_at: event.timestamp,
        },
    );
    effects.push(Effect::DispatchAction(cmd));
    Ok(())
}

fn apply_proposal(
    state: &mut State,
    proposer: AgentId,
    payload: ProposalPayload,
    event: &Event,
    ev_hash: Hash,
    resolver: &dyn WeightResolver,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let constitution = state.constitution()?.clone();

    // 1. Verify proposer is Active.
    let proposer_node = state
        .org_graph
        .agents
        .get(&proposer)
        .ok_or_else(|| GovernorError::UnknownAgent(proposer.clone()))?;
    if !proposer_node.status.is_active() {
        return Err(GovernorError::AgentNotActive(proposer));
    }

    // 2. Lookup action spec in closed Action Registry & verify proposer authorization.
    let spec = constitution
        .actions
        .get(&payload.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(payload.action_type.clone()))?
        .clone();

    match &spec.proposers {
        ProposerPolicy::Group(g) => {
            if !state.org_graph.is_active_member_of(&proposer, g) {
                return Err(GovernorError::NotAuthorizedProposer {
                    agent: proposer,
                    action: payload.action_type,
                });
            }
        }
    }

    // 3. Validate params against schema, payload caps, and action-specific rules.
    validate_action_params(&constitution, &spec, &payload.params)?;

    // Reject sanction proposals targeting unknown or already-Expelled agents at ingest.
    if matches!(spec.kind, ActionKind::BuiltinSanction)
        && let Some(TypedValue::AgentId(target)) = payload.params.get("target_agent")
    {
        let target_node = state
            .org_graph
            .agents
            .get(target)
            .ok_or_else(|| GovernorError::UnknownAgent(target.clone()))?;
        if target_node.status.is_expelled() {
            return Err(GovernorError::AgentExpelled(target.clone()));
        }
    }

    // Reject agent-governed RegisterAgent proposals with duplicate/revoked agent_id or pubkey early.
    if matches!(spec.kind, ActionKind::BuiltinRegisterAgent { .. }) {
        if let Some(TypedValue::AgentId(aid)) = payload.params.get("agent_id")
            && state.org_graph.agents.contains_key(aid)
        {
            return Err(GovernorError::DuplicateAgent(aid.clone()));
        }
        if let Some(TypedValue::Bytes(pk_bytes)) = payload.params.get("pubkey") {
            let pk = PqcPublicKey::MlDsa65(pk_bytes.clone());
            if state.revoked_pubkeys.contains(&pk)
                || state.org_graph.contains_pubkey(&pk)
                || pk == constitution.server_pubkey
            {
                return Err(GovernorError::DuplicateOrRevokedPublicKey);
            }
        }
    }

    // 4. Verify `sortition_seed` presence strictly matches `spec.policy.contains_sortition()`.
    let needs_sortition = spec.policy.contains_sortition();
    let sortition_seed = match (&event.server_meta, needs_sortition) {
        (
            Some(ServerEventMeta {
                sortition_seed: Some(seed),
            }),
            true,
        ) => Some(*seed),
        (None, false)
        | (
            Some(ServerEventMeta {
                sortition_seed: None,
            }),
            false,
        ) => None,
        (_, true) => {
            return Err(GovernorError::InvalidServerMeta(
                "sortition policy proposal requires server_meta.sortition_seed".into(),
            ));
        }
        (_, false) => {
            return Err(GovernorError::InvalidServerMeta(
                "non-sortition proposal must not carry sortition_seed".into(),
            ));
        }
    };

    // 5. Enforce active proposal cap.
    let cap = constitution.resolved_max_active_proposals(&spec);
    if !matches!(spec.policy, Policy::Immediate) && state.active_proposal_count(&proposer) >= cap {
        return Err(GovernorError::ActiveProposalCapExceeded(proposer));
    }

    // 6. Compute deterministic params_hash and optional dedup_key.
    let params_hash = compute_params_hash(&payload.params)?;
    let dedup_key = compute_dedup_key(&payload.action_type, &spec, &payload.params)?;
    if let Some(dk) = dedup_key
        && state.active_dedup_keys.contains_key(&HashBytes(dk))
    {
        return Err(GovernorError::DuplicatePendingDedupKey(payload.action_type));
    }

    // 7. Validate optional `supersedes` revision lineage or enforce post-failure cooldown.
    let mut revision_depth: u32 = 0;
    if let Some(ref prev_id) = payload.supersedes {
        let prev = state.proposals.get(prev_id).ok_or_else(|| {
            GovernorError::InvalidSupersedes(format!("target proposal `{prev_id}` does not exist"))
        })?;
        let (resolved_at, block_driven) = match prev.status {
            ProposalStatus::Resolved {
                outcome: ResolvedOutcome::Failed { block_driven, .. },
                resolved_at,
                ..
            } => (resolved_at, block_driven),
            _ => {
                return Err(GovernorError::InvalidSupersedes(
                    "target proposal did not fail with a blocking objection".into(),
                ));
            }
        };
        if !block_driven {
            return Err(GovernorError::InvalidSupersedes(
                "supersedes waiver applies only to block/objection-driven failures".into(),
            ));
        }
        if prev.proposer != proposer {
            return Err(GovernorError::InvalidSupersedes(
                "supersedes target has a different proposer".into(),
            ));
        }
        if prev.action_type != payload.action_type {
            return Err(GovernorError::InvalidSupersedes(
                "supersedes target has a different action_type".into(),
            ));
        }
        if prev.dedup_key.map(|h| h.0) != dedup_key {
            return Err(GovernorError::InvalidSupersedes(
                "supersedes target has a different dedup_key".into(),
            ));
        }
        if prev.superseded_by.is_some() {
            return Err(GovernorError::InvalidSupersedes(
                "target proposal has already been superseded".into(),
            ));
        }
        let next_depth = prev
            .revision_depth
            .checked_add(1)
            .ok_or(GovernorError::ArithmeticOverflow)?;
        let max_revisions = constitution.resolved_max_revisions(&spec);
        if next_depth > max_revisions {
            return Err(GovernorError::InvalidSupersedes(format!(
                "revision depth {next_depth} exceeds max_revisions {max_revisions}"
            )));
        }
        let rev_window = constitution.resolved_revision_window(&spec) as i64;
        if event.timestamp.saturating_sub(resolved_at) > rev_window {
            return Err(GovernorError::InvalidSupersedes(
                "supersedes revision_window has expired".into(),
            ));
        }
        if params_hash == prev.params_hash.0 {
            return Err(GovernorError::InvalidSupersedes(
                "superseding proposal must materially change params_hash".into(),
            ));
        }
        revision_depth = next_depth;
    } else {
        let ck = CooldownKey {
            proposer: proposer.clone(),
            action_type: payload.action_type.clone(),
            dedup_key: dedup_key.map(HashBytes),
        };
        if let Some(&until) = state.failure_cooldowns.get(&ck)
            && event.timestamp < until
        {
            return Err(GovernorError::CooldownActive { retry_after: until });
        }
    }

    // 8. Build proposal ID, excluded voters, and open Stage 0 (fail-closed on insufficient voters).
    let proposal_id = ProposalId::new(format!("prop-{}", event.seq));
    let excluded_voters = resolve_excluded_voters(&spec, &proposer, &payload.params);
    let ttl = constitution.resolved_ttl(&spec, &state.operational_params) as i64;
    let stage_expires_at = event.timestamp.saturating_add(ttl);

    let mut proposal = ProposalState {
        id: proposal_id.clone(),
        proposer,
        action_type: payload.action_type.clone(),
        params: payload.params,
        params_hash: HashBytes(params_hash),
        dedup_key: dedup_key.map(HashBytes),
        created_seq: event.seq,
        created_at: event.timestamp,
        sortition_seed: sortition_seed.map(HashBytes),
        excluded_voters,
        active_stage: 0,
        stage_opened_at: event.timestamp,
        stage_expires_at,
        leaves: BTreeMap::new(),
        status: ProposalStatus::Pending,
        supersedes: payload.supersedes.clone(),
        superseded_by: None,
        revision_depth,
    };

    // Mark superseded parent if linked.
    if let Some(ref prev_id) = payload.supersedes
        && let Some(prev) = state.proposals.get_mut(prev_id)
    {
        prev.superseded_by = Some(proposal_id.clone());
    }

    // Handle `Policy::Immediate` (e.g. `escalate_to_human` via `gov_propose`).
    if matches!(spec.policy, Policy::Immediate) {
        if matches!(spec.kind, ActionKind::BuiltinEscalate) {
            // Also enforce per-agent escalation rate limit when proposed via `Proposal`.
            let rate = constitution.escalation_rate_limit();
            let window = rate.window_secs as i64;
            let cutoff = event.timestamp.saturating_sub(window);
            let history = state
                .escalation_history
                .entry(proposal.proposer.clone())
                .or_default();
            history.retain(|&ts| ts > cutoff);
            if history.len() >= rate.max_count as usize {
                let retry_after = history[0].saturating_add(window);
                return Err(GovernorError::EscalationRateLimited { retry_after });
            }
            history.push(event.timestamp);
        }

        proposal.status = ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Passed,
            resolved_at: event.timestamp,
            resolved_seq: event.seq,
        };
        let passed_proposal = proposal.clone();
        state.proposals.insert(proposal_id, proposal);
        execute_passed_proposal(
            state,
            &constitution,
            &spec,
            &passed_proposal,
            event,
            ev_hash,
            effects,
        )?;
        return Ok(());
    }

    // Open Stage 0 leaves; fail-closed with `InsufficientEligibleVoters` at proposal creation.
    open_stage_leaves(
        &state.org_graph,
        &spec,
        &mut proposal,
        0,
        event.timestamp,
        resolver,
    )?;

    if let Some(dk) = dedup_key {
        state
            .active_dedup_keys
            .insert(HashBytes(dk), proposal_id.clone());
    }
    state.proposals.insert(proposal_id, proposal);
    Ok(())
}

/// Snapshot eligible voters/weights and seat sortition jurors for `stage_idx`.
fn open_stage_leaves(
    graph: &OrgGraph,
    spec: &ActionSpec,
    proposal: &mut ProposalState,
    stage_idx: usize,
    opened_at: i64,
    resolver: &dyn WeightResolver,
) -> Result<(), GovernorError> {
    let (stage_policy, prefix) = spec
        .policy
        .stage_policy(stage_idx)
        .ok_or_else(|| GovernorError::InvalidPolicy(format!("invalid stage {stage_idx}")))?;
    let indexed = stage_policy.collect_leaves(&prefix);

    for item in indexed {
        let mut eligible = graph.active_members_of_group(item.leaf.target_group());
        for ex in &proposal.excluded_voters {
            eligible.remove(ex);
        }

        let (weights, seat_assigned_at, ever_seated, is_sortition) = match item.leaf {
            LeafPolicy::Sortition { k, .. } => {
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
                let mut assigned = BTreeMap::new();
                let mut seated = BTreeSet::new();
                for juror in ranked.into_iter().take(k_usize) {
                    w.insert(juror.clone(), Weight::ONE);
                    assigned.insert(juror.clone(), opened_at);
                    seated.insert(juror);
                }
                (w, assigned, seated, true)
            }
            _ => {
                let ctx = WeightContext {
                    target_group: item.leaf.target_group(),
                    action_scope: spec.scope.as_deref(),
                };
                let w = resolver.resolve_weights(graph, &ctx, &eligible);
                // Keep only strictly positive weights.
                let w: BTreeMap<AgentId, Weight> =
                    w.into_iter().filter(|(_, wt)| *wt > Weight::ZERO).collect();
                if w.is_empty() {
                    return Err(GovernorError::InsufficientEligibleVoters(item.id));
                }
                (w, BTreeMap::new(), BTreeSet::new(), false)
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

        proposal.leaves.insert(
            item.id.clone(),
            LeafState {
                sub_policy_id: item.id,
                stage_idx,
                is_sortition,
                weights,
                seat_assigned_at,
                ever_seated,
                ballots: BTreeMap::new(),
                tally: TallyScore::new(eligible_weight),
                outcome: PolicyOutcome::Pending,
            },
        );
    }

    Ok(())
}

fn apply_vote(
    state: &mut State,
    voter: AgentId,
    payload: VotePayload,
    event: &Event,
    ev_hash: Hash,
    resolver: &dyn WeightResolver,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let constitution = state.constitution()?.clone();

    // 1. Live Active gate on new votes (§4.3).
    let voter_node = state
        .org_graph
        .agents
        .get(&voter)
        .ok_or_else(|| GovernorError::UnknownAgent(voter.clone()))?;
    if !voter_node.status.is_active() {
        return Err(GovernorError::AgentNotActive(voter));
    }

    // 2. Lookup proposal and ensure PENDING.
    let proposal = state
        .proposals
        .get(&payload.proposal_id)
        .ok_or_else(|| GovernorError::UnknownProposal(payload.proposal_id.clone()))?;
    if !proposal.status.is_pending() {
        return Err(GovernorError::ProposalNotPending(payload.proposal_id));
    }

    let spec = constitution
        .actions
        .get(&proposal.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(proposal.action_type.clone()))?
        .clone();

    // 3. Resolve target `sub_policy_id` per §4.3:
    //    Omission is allowed iff voter is eligible in EXACTLY 1 active leaf (regardless of already voted).
    let target_sub_policy_id = match payload.sub_policy_id {
        Some(id) => {
            let leaf_state =
                proposal
                    .leaves
                    .get(&id)
                    .ok_or_else(|| GovernorError::InvalidSubPolicy {
                        proposal: payload.proposal_id.clone(),
                        sub_policy_id: id.clone(),
                    })?;
            if leaf_state.stage_idx != proposal.active_stage {
                return Err(GovernorError::InvalidSubPolicy {
                    proposal: payload.proposal_id.clone(),
                    sub_policy_id: id,
                });
            }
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
                1 => eligible_leaves[0].clone(),
                _ => {
                    return Err(GovernorError::AmbiguousSubPolicy {
                        voter,
                        proposal: payload.proposal_id,
                    });
                }
            }
        }
    };

    // 4. Find leaf policy spec and validate ballot choice + reason.
    let (stage_policy, prefix) = spec
        .policy
        .stage_policy(proposal.active_stage)
        .ok_or_else(|| GovernorError::InvalidPolicy("invalid active stage".into()))?;
    let leaf_spec = stage_policy
        .collect_leaves(&prefix)
        .into_iter()
        .find(|il| il.id == target_sub_policy_id)
        .ok_or_else(|| GovernorError::InvalidSubPolicy {
            proposal: payload.proposal_id.clone(),
            sub_policy_id: target_sub_policy_id.clone(),
        })?
        .leaf
        .clone();

    let allowed = leaf_spec.allowed_choices();
    if !allowed.contains(&payload.choice) {
        return Err(GovernorError::InvalidBallotChoice {
            choice: payload.choice,
            allowed: allowed.to_vec(),
        });
    }

    let caps = constitution.payload_caps();
    let validated_reason = match payload.reason {
        Some(r) => {
            let trimmed = r.trim();
            if trimmed.len() > caps.max_reason_bytes {
                return Err(GovernorError::ReasonTooLong {
                    len: trimmed.len(),
                    max: caps.max_reason_bytes,
                });
            }
            if payload.choice.is_blocking() && trimmed.is_empty() {
                return Err(GovernorError::MissingReason(payload.choice));
            }
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => {
            if payload.choice.is_blocking() {
                return Err(GovernorError::MissingReason(payload.choice));
            }
            None
        }
    };

    // 5. Record ballot (checking duplicate) and update leaf tally.
    let proposal_mut = state
        .proposals
        .get_mut(&payload.proposal_id)
        .expect("checked above");
    let leaf_state = proposal_mut
        .leaves
        .get_mut(&target_sub_policy_id)
        .expect("checked above");
    if leaf_state.ballots.contains_key(&voter) {
        return Err(GovernorError::DuplicateBallot {
            voter,
            proposal: payload.proposal_id,
            sub_policy_id: target_sub_policy_id,
        });
    }
    let weight = *leaf_state
        .weights
        .get(&voter)
        .expect("eligibility checked above");
    leaf_state
        .tally
        .record_ballot(&leaf_spec, payload.choice, weight)?;
    leaf_state.ballots.insert(
        voter.clone(),
        BallotRecord {
            voter,
            choice: payload.choice,
            reason: validated_reason,
            cast_at: event.timestamp,
            weight,
        },
    );

    // 6. Re-evaluate active stage (with is_expired = false) and advance/resolve if decided.
    evaluate_and_progress_proposal(
        state,
        &constitution,
        &spec,
        &payload.proposal_id,
        false,
        event,
        ev_hash,
        resolver,
        effects,
    )
}

fn apply_proposal_expired(
    state: &mut State,
    payload: ProposalExpiredPayload,
    event: &Event,
    ev_hash: Hash,
    resolver: &dyn WeightResolver,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let constitution = state.constitution()?.clone();
    let proposal = state
        .proposals
        .get(&payload.proposal_id)
        .ok_or_else(|| GovernorError::UnknownProposal(payload.proposal_id.clone()))?;
    if !proposal.status.is_pending() {
        return Err(GovernorError::ProposalNotPending(payload.proposal_id));
    }
    if event.timestamp < proposal.stage_expires_at {
        return Err(GovernorError::ProposalNotExpired {
            proposal: payload.proposal_id,
            expires_at: proposal.stage_expires_at,
            now: event.timestamp,
        });
    }
    let spec = constitution
        .actions
        .get(&proposal.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(proposal.action_type.clone()))?
        .clone();

    evaluate_and_progress_proposal(
        state,
        &constitution,
        &spec,
        &payload.proposal_id,
        true,
        event,
        ev_hash,
        resolver,
        effects,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_and_progress_proposal(
    state: &mut State,
    constitution: &Constitution,
    spec: &ActionSpec,
    proposal_id: &ProposalId,
    is_expired: bool,
    event: &Event,
    ev_hash: Hash,
    resolver: &dyn WeightResolver,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let early_finalize = constitution.resolved_early_finalize(spec);
    let default_quorum = constitution.default_quorum();

    let (active_stage, stage_outcome) = {
        let proposal = state
            .proposals
            .get_mut(proposal_id)
            .expect("proposal exists");
        let stage_idx = proposal.active_stage;
        let (stage_policy, prefix) = spec
            .policy
            .stage_policy(stage_idx)
            .ok_or_else(|| GovernorError::InvalidPolicy("invalid stage".into()))?;
        let indexed = stage_policy.collect_leaves(&prefix);

        let mut leaf_outcomes = BTreeMap::new();
        for item in &indexed {
            let ls = proposal
                .leaves
                .get_mut(&item.id)
                .ok_or_else(|| GovernorError::InvalidPolicy("missing leaf state".into()))?;
            let out = evaluate_leaf(
                item.leaf,
                &ls.tally,
                default_quorum,
                early_finalize,
                is_expired,
            )?;
            ls.outcome = out;
            leaf_outcomes.insert(item.id.clone(), out);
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
        PolicyOutcome::Pending => Ok(()),
        PolicyOutcome::Passed => {
            let total_stages = spec.policy.stage_count();
            if active_stage + 1 < total_stages {
                // Advance to next Sequential stage purely inside `apply_event`!
                let next_stage = active_stage + 1;
                let ttl = constitution.resolved_ttl(spec, &state.operational_params) as i64;
                let open_res = {
                    let proposal = state
                        .proposals
                        .get_mut(proposal_id)
                        .expect("proposal exists");
                    proposal.active_stage = next_stage;
                    proposal.stage_opened_at = event.timestamp;
                    proposal.stage_expires_at = event.timestamp.saturating_add(ttl);
                    open_stage_leaves(
                        &state.org_graph,
                        spec,
                        proposal,
                        next_stage,
                        event.timestamp,
                        resolver,
                    )
                };
                match open_res {
                    Ok(()) => Ok(()),
                    Err(GovernorError::InsufficientEligibleVoters(sub_id)) => {
                        // §4.3 fail-closed: Stage 2+ pool exhaustion resolves Failed(InsufficientEligibleVoters)
                        // and emits a human escalation alert.
                        finalize_failed_proposal(
                            state,
                            constitution,
                            spec,
                            proposal_id,
                            FailureReason::InsufficientEligibleVoters,
                            false,
                            event,
                        );
                        effects.push(Effect::HumanAlert {
                            code: "stage_insufficient_eligible_voters".into(),
                            message: format!(
                                "Sequential proposal `{proposal_id}` stage {} leaf `{sub_id}` has insufficient eligible voters",
                                next_stage + 1
                            ),
                            proposal_id: Some(proposal_id.clone()),
                            seq: event.seq,
                        });
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            } else {
                // Final stage passed: resolve Passed and execute internal + outbox effects.
                let passed_proposal = {
                    let proposal = state
                        .proposals
                        .get_mut(proposal_id)
                        .expect("proposal exists");
                    proposal.status = ProposalStatus::Resolved {
                        outcome: ResolvedOutcome::Passed,
                        resolved_at: event.timestamp,
                        resolved_seq: event.seq,
                    };
                    if let Some(dk) = proposal.dedup_key {
                        state.active_dedup_keys.remove(&dk);
                    }
                    proposal.clone()
                };
                execute_passed_proposal(
                    state,
                    constitution,
                    spec,
                    &passed_proposal,
                    event,
                    ev_hash,
                    effects,
                )
            }
        }
        PolicyOutcome::Failed {
            reason,
            block_driven,
        } => {
            finalize_failed_proposal(
                state,
                constitution,
                spec,
                proposal_id,
                reason,
                block_driven,
                event,
            );
            Ok(())
        }
    }
}

fn finalize_failed_proposal(
    state: &mut State,
    constitution: &Constitution,
    spec: &ActionSpec,
    proposal_id: &ProposalId,
    reason: FailureReason,
    block_driven: bool,
    event: &Event,
) {
    let cooldown_secs = constitution.resolved_cooldown(spec) as i64;
    let proposal = state
        .proposals
        .get_mut(proposal_id)
        .expect("proposal exists");
    proposal.status = ProposalStatus::Resolved {
        outcome: ResolvedOutcome::Failed {
            reason,
            block_driven,
        },
        resolved_at: event.timestamp,
        resolved_seq: event.seq,
    };
    if let Some(dk) = proposal.dedup_key {
        state.active_dedup_keys.remove(&dk);
    }
    if cooldown_secs > 0 {
        let ck = CooldownKey {
            proposer: proposal.proposer.clone(),
            action_type: proposal.action_type.clone(),
            dedup_key: proposal.dedup_key,
        };
        state
            .failure_cooldowns
            .insert(ck, event.timestamp.saturating_add(cooldown_secs));
    }
}

fn execute_passed_proposal(
    state: &mut State,
    constitution: &Constitution,
    spec: &ActionSpec,
    proposal: &ProposalState,
    event: &Event,
    ev_hash: Hash,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let mut effect_index: u32 = 0;

    match &spec.kind {
        ActionKind::BuiltinSanction => {
            let target = match proposal.params.get("target_agent") {
                Some(TypedValue::AgentId(a)) => a.clone(),
                _ => unreachable!("validated at proposal creation"),
            };
            let mode = match proposal.params.get("mode") {
                Some(TypedValue::Enum(m)) => SanctionMode::from_str_variant(m)?,
                _ => unreachable!("validated at proposal creation"),
            };

            // If target was already expelled by another proposal in the meantime, do nothing destructive.
            let should_emit_revoke = if let Some(agent) = state.org_graph.agents.get_mut(&target) {
                if agent.status.is_expelled() {
                    None
                } else {
                    match mode {
                        SanctionMode::Admonish => {
                            agent.strikes = agent.strikes.saturating_add(1);
                            if let Some(max_s) = constitution.max_strikes() {
                                if agent.strikes >= max_s {
                                    agent.status = AgentStatus::Expelled;
                                    Some(agent.pubkey.clone())
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        }
                        SanctionMode::Suspend => {
                            let duration = match proposal.params.get("duration_secs") {
                                Some(TypedValue::U64(d)) => *d as i64,
                                _ => unreachable!("validated at proposal creation"),
                            };
                            agent.strikes = agent.strikes.saturating_add(1);
                            if let Some(max_s) = constitution.max_strikes() {
                                if agent.strikes >= max_s {
                                    agent.status = AgentStatus::Expelled;
                                    Some(agent.pubkey.clone())
                                } else {
                                    let new_until = event.timestamp.saturating_add(duration);
                                    let prev_until = match agent.status {
                                        AgentStatus::Suspended { until } => until,
                                        _ => i64::MIN,
                                    };
                                    agent.status = AgentStatus::Suspended {
                                        until: prev_until.max(new_until),
                                    };
                                    None
                                }
                            } else {
                                let new_until = event.timestamp.saturating_add(duration);
                                let prev_until = match agent.status {
                                    AgentStatus::Suspended { until } => until,
                                    _ => i64::MIN,
                                };
                                agent.status = AgentStatus::Suspended {
                                    until: prev_until.max(new_until),
                                };
                                None
                            }
                        }
                        SanctionMode::Expel => {
                            agent.status = AgentStatus::Expelled;
                            Some(agent.pubkey.clone())
                        }
                    }
                }
            } else {
                None
            };

            if let Some(revoked_pk) = should_emit_revoke {
                state.revoked_pubkeys.insert(revoked_pk.clone());
                effects.push(Effect::RevokeAgent {
                    agent_id: target,
                    pubkey: revoked_pk,
                    seq: event.seq,
                });
            }

            // Also emit an ActionCommand outbox entry for external enforcement hooks (e.g., killing sandbox/token).
            emit_action_command(
                state,
                proposal,
                "builtin.sanction",
                event,
                ev_hash,
                &mut effect_index,
                effects,
            )?;
        }
        ActionKind::BuiltinUpdateParam { .. } => {
            let caps = constitution.payload_caps();
            let field_name = match proposal.params.get("param") {
                Some(TypedValue::Enum(s)) => s.as_str(),
                _ => unreachable!("validated at proposal creation"),
            };
            let field = OperationalParamField::from_str_variant(field_name)?;
            match field {
                OperationalParamField::DefaultProposalTtlSecs => {
                    if let Some(TypedValue::U64(v)) = proposal.params.get("u64_value") {
                        state.operational_params.default_proposal_ttl_secs = *v;
                    }
                }
                OperationalParamField::BannedKeywords => {
                    apply_list_param_update(
                        &mut state.operational_params.banned_keywords,
                        &proposal.params,
                        caps.max_list_items,
                    );
                }
                OperationalParamField::OperationalRules => {
                    apply_list_param_update(
                        &mut state.operational_params.operational_rules,
                        &proposal.params,
                        caps.max_list_items,
                    );
                }
            }
        }
        ActionKind::BuiltinRegisterAgent { allowed_groups } => {
            let agent_id = match proposal.params.get("agent_id") {
                Some(TypedValue::AgentId(a)) => a.clone(),
                _ => unreachable!("validated at proposal creation"),
            };
            let pubkey_bytes = match proposal.params.get("pubkey") {
                Some(TypedValue::Bytes(b)) => b.clone(),
                _ => unreachable!("validated at proposal creation"),
            };
            let groups: BTreeSet<GroupId> = match proposal.params.get("groups") {
                Some(TypedValue::StringList(gs)) => gs.iter().cloned().map(GroupId::new).collect(),
                _ => BTreeSet::new(),
            };
            let reg = RegisterAgentPayload {
                agent_id,
                pubkey: PqcPublicKey::MlDsa65(pubkey_bytes),
                groups,
                metadata: BTreeMap::new(),
            };
            // If concurrent mutations made registration invalid (e.g., duplicate key or new isolation),
            // emit a human alert rather than failing the already-decided vote replay.
            if let Err(err) = apply_register_agent(state, reg, Some(allowed_groups)) {
                effects.push(Effect::HumanAlert {
                    code: "register_agent_conflict".into(),
                    message: format!(
                        "passed RegisterAgent proposal `{}` could not be applied: {err}",
                        proposal.id
                    ),
                    proposal_id: Some(proposal.id.clone()),
                    seq: event.seq,
                });
            }
        }
        ActionKind::BuiltinEscalate => {
            emit_action_command(
                state,
                proposal,
                "builtin.escalate",
                event,
                ev_hash,
                &mut effect_index,
                effects,
            )?;
        }
        ActionKind::ExternalHandler { handler_id } => {
            emit_action_command(
                state,
                proposal,
                handler_id,
                event,
                ev_hash,
                &mut effect_index,
                effects,
            )?;
        }
    }

    Ok(())
}

fn apply_list_param_update(list: &mut Vec<String>, params: &TypedParams, max_items: usize) {
    let op = match params.get("op") {
        Some(TypedValue::Enum(s)) => s.as_str(),
        _ => return,
    };
    match op {
        "add" => {
            if let Some(TypedValue::String(item)) = params.get("item")
                && !list.contains(item)
                && list.len() < max_items
            {
                list.push(item.clone());
            }
        }
        "remove" => {
            if let Some(TypedValue::String(item)) = params.get("item") {
                list.retain(|x| x != item);
            }
        }
        "clear" => list.clear(),
        _ => {}
    }
}

fn emit_action_command(
    state: &mut State,
    proposal: &ProposalState,
    handler_id: &str,
    event: &Event,
    ev_hash: Hash,
    effect_index: &mut u32,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    let command_id = derive_command_id(event.seq, ev_hash, *effect_index)?;
    *effect_index = effect_index
        .checked_add(1)
        .ok_or(GovernorError::ArithmeticOverflow)?;
    let cmd = ActionCommand {
        command_id,
        proposal_id: Some(proposal.id.clone()),
        action_type: proposal.action_type.clone(),
        handler_id: handler_id.to_owned(),
        params: proposal.params.clone(),
        params_hash: proposal.params_hash.0,
        resolving_seq: event.seq,
        resolving_event_hash: ev_hash,
    };
    state.pending_effects.insert(
        command_id,
        PendingEffect {
            command: cmd.clone(),
            emitted_at: event.timestamp,
        },
    );
    effects.push(Effect::DispatchAction(cmd));
    Ok(())
}

fn apply_juror_replaced(
    state: &mut State,
    payload: JurorReplacedPayload,
    event: &Event,
) -> Result<(), GovernorError> {
    let constitution = state.constitution()?.clone();
    let proposal = state
        .proposals
        .get(&payload.proposal_id)
        .ok_or_else(|| GovernorError::UnknownProposal(payload.proposal_id.clone()))?;
    if !proposal.status.is_pending() {
        return Err(GovernorError::ProposalNotPending(payload.proposal_id));
    }

    let spec = constitution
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
    if !leaf_state.is_sortition {
        return Err(GovernorError::InvalidJurorReplacement(
            "JurorReplaced is only valid for sortition leaves".into(),
        ));
    }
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
            let assigned_at = leaf_state
                .seat_assigned_at
                .get(&payload.old_juror)
                .copied()
                .ok_or_else(|| {
                    GovernorError::InvalidJurorReplacement("missing seat_assigned_at".into())
                })?;
            let t_replace = constitution.resolved_t_replace(spec) as i64;
            if event.timestamp.saturating_sub(assigned_at) < t_replace {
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
    let (stage_policy, prefix) = spec
        .policy
        .stage_policy(proposal.active_stage)
        .ok_or_else(|| GovernorError::InvalidPolicy("invalid active stage".into()))?;
    let leaf_spec = stage_policy
        .collect_leaves(&prefix)
        .into_iter()
        .find(|il| il.id == payload.sub_policy_id)
        .ok_or_else(|| GovernorError::InvalidSubPolicy {
            proposal: payload.proposal_id.clone(),
            sub_policy_id: payload.sub_policy_id.clone(),
        })?
        .leaf;

    let mut reserve = state
        .org_graph
        .active_members_of_group(leaf_spec.target_group());
    for ex in &proposal.excluded_voters {
        reserve.remove(ex);
    }
    for seated in &leaf_state.ever_seated {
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

    // Perform 1-for-1 uncast seat swap preserving Weight::ONE and `eligible_weight`.
    let prop_mut = state
        .proposals
        .get_mut(&payload.proposal_id)
        .expect("checked above");
    let leaf_mut = prop_mut
        .leaves
        .get_mut(&payload.sub_policy_id)
        .expect("checked above");
    leaf_mut.weights.remove(&payload.old_juror);
    leaf_mut.seat_assigned_at.remove(&payload.old_juror);
    leaf_mut
        .weights
        .insert(payload.new_juror.clone(), Weight::ONE);
    leaf_mut
        .seat_assigned_at
        .insert(payload.new_juror.clone(), event.timestamp);
    leaf_mut.ever_seated.insert(payload.new_juror);

    Ok(())
}
