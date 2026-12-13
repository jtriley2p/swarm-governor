//! Pure two-stage deterministic governance transition engine:
//! - `ingest(&State, SignedCommand, Now, Entropy, &dyn PqcVerifier) -> Result<Event>`
//! - `apply_event(&State, &Event, &dyn PqcVerifier) -> Result<(State, Vec<Effect>)>`
//! - `verify_event_chain(&[Event], &dyn PqcVerifier) -> Result<State>`

use std::collections::{BTreeMap, BTreeSet};

use crate::canonical::{canonical_hash, from_cbor};
use crate::constitution::{
    ActionKind, ActionSpec, Constitution, ListParamOp, OperationalParamField, RegisterAgentParams,
    SanctionParams, UpdateParamRequest, resolve_excluded_voters, validate_action_params,
    validate_evidence_refs,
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
    BallotRecord, CooldownKey, GovernanceMode, LeafState, ProposalState, ProposalStatus,
    ResolvedOutcome, SortitionLeafState, State,
};
use crate::types::{
    ActionCommand, ActionOutcomeStatus, ActionType, AgentId, CheckpointBody, CommandId, Effect,
    Event, EventAuthor, EventKind, GroupId, Hash, HashBytes, JurorReplacementReason, PendingEffect,
    PqcPublicKey, ProposalId, SanctionMode, ServerEventMeta, SignedCommand, TypedParams,
    TypedValue, ZERO_HASH,
};
use crate::voting::{
    FailureReason, Policy, PolicyOutcome, TallyScore, VoterTarget, evaluate_leaf,
    evaluate_policy_tree,
};

struct ApplyCtx<'a> {
    constitution: &'a Constitution,
    event: &'a Event,
    ev_hash: Hash,
    resolver: &'a dyn WeightResolver,
}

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
    Ok(Some(canonical_hash(&(action_type, selected))?))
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
    if state.is_initialized() && now < state.last_timestamp {
        return Err(GovernorError::NonMonotonicTimestamp {
            prev: state.last_timestamp,
            got: now,
        });
    }

    // Determine whether this command needs a host-supplied `sortition_seed`.
    let server_meta = if state.is_initialized() && command.kind == EventKind::Proposal {
        let constitution = state.constitution()?;
        let payload: ProposalPayload = from_cbor(command.payload.as_slice())?;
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
        seq: state.next_seq(),
        prev_hash: if state.is_initialized() {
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
    if !state.is_initialized() {
        return apply_genesis(event, verifier);
    }

    if event.command.kind == EventKind::Genesis {
        return Err(GovernorError::AlreadyInitialized);
    }

    let constitution = state.constitution()?;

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
    verify_author_and_signature(state, constitution, &event.command, verifier)?;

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

    let ctx = ApplyCtx {
        constitution,
        event,
        ev_hash: event_hash(event)?,
        resolver,
    };
    let mut next = state.clone();
    let mut effects = Vec::new();
    let raw_payload = event.command.payload.as_slice();

    // 6. Dispatch domain transition by `EventKind`.
    match event.command.kind {
        EventKind::Genesis => unreachable!("handled above"),
        EventKind::EmergencyPause => {
            let _: EmergencyPausePayload = from_cbor(raw_payload)?;
            if next.mode == GovernanceMode::Paused {
                return Err(GovernorError::SystemPaused);
            }
            next.mode = GovernanceMode::Paused;
        }
        EventKind::EmergencyResume => {
            let _: EmergencyResumePayload = from_cbor(raw_payload)?;
            if next.mode != GovernanceMode::Paused {
                return Err(GovernorError::SystemNotPaused);
            }
            next.mode = GovernanceMode::Active;
        }
        EventKind::RegisterAgent => {
            let payload: RegisterAgentPayload = from_cbor(raw_payload)?;
            apply_register_agent(&mut next, constitution, payload, None)?;
        }
        EventKind::Expel => {
            let payload: ExpelPayload = from_cbor(raw_payload)?;
            effects.push(apply_expel_agent(&mut next, &payload.agent_id, event.seq)?);
        }
        EventKind::RotateAgentKey => {
            let payload: RotateAgentKeyPayload = from_cbor(raw_payload)?;
            apply_rotate_agent_key(&mut next, constitution, payload, event.seq, &mut effects)?;
        }
        EventKind::LiftSanction => {
            let payload: LiftSanctionPayload = from_cbor(raw_payload)?;
            lift_suspension(&mut next, payload.agent_id, None)?;
        }
        EventKind::ResetStrikes => {
            let payload: ResetStrikesPayload = from_cbor(raw_payload)?;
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
            let payload: HumanGraphMutationPayload = from_cbor(raw_payload)?;
            next.org_graph
                .apply_human_mutation(&payload.mutation, constitution.max_weight())?;
        }
        EventKind::Proposal => {
            let payload: ProposalPayload = from_cbor(raw_payload)?;
            apply_proposal(&mut next, &ctx, agent_author(event), payload, &mut effects)?;
        }
        EventKind::Vote => {
            let payload: VotePayload = from_cbor(raw_payload)?;
            apply_vote(&mut next, &ctx, agent_author(event), payload, &mut effects)?;
        }
        EventKind::Escalate => {
            let payload: EscalatePayload = from_cbor(raw_payload)?;
            apply_escalate(&mut next, &ctx, agent_author(event), payload, &mut effects)?;
        }
        EventKind::ProposalExpired => {
            let payload: ProposalExpiredPayload = from_cbor(raw_payload)?;
            apply_proposal_expired(&mut next, &ctx, payload, &mut effects)?;
        }
        EventKind::JurorReplaced => {
            let payload: JurorReplacedPayload = from_cbor(raw_payload)?;
            apply_juror_replaced(&mut next, &ctx, payload)?;
        }
        EventKind::SuspensionLifted => {
            let payload: SuspensionLiftedPayload = from_cbor(raw_payload)?;
            lift_suspension(&mut next, payload.agent_id, Some(event.timestamp))?;
        }
        EventKind::ActionOutcome => {
            let payload: ActionOutcomePayload = from_cbor(raw_payload)?;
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
            let body: CheckpointBody = from_cbor(raw_payload)?;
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

fn validate_new_agent_pubkey(
    state: &State,
    constitution: &Constitution,
    pubkey: &PqcPublicKey,
) -> Result<(), GovernorError> {
    if !matches!(pubkey, PqcPublicKey::MlDsa65(_)) {
        return Err(GovernorError::SignatureAlgorithmMismatch);
    }
    if state.revoked_pubkeys.contains(pubkey)
        || state.org_graph.contains_pubkey(pubkey)
        || pubkey == &constitution.server_pubkey
    {
        return Err(GovernorError::DuplicateOrRevokedPublicKey);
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

fn record_escalation(
    state: &mut State,
    constitution: &Constitution,
    agent_id: &AgentId,
    now: i64,
) -> Result<(), GovernorError> {
    let rate = constitution.escalation_rate_limit();
    let window = rate.window_secs as i64;
    let cutoff = now.saturating_sub(window);
    let history = state
        .escalation_history
        .entry(agent_id.clone())
        .or_default();
    history.retain(|&ts| ts > cutoff);
    if history.len() >= rate.max_count as usize {
        let retry_after = history[0].saturating_add(window);
        return Err(GovernorError::EscalationRateLimited { retry_after });
    }
    history.push(now);
    Ok(())
}

fn apply_checkpoint(
    prev: &State,
    next: &mut State,
    body: CheckpointBody,
) -> Result<(), GovernorError> {
    let expected_cp_id = prev.last_checkpoint_id + 1;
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
    constitution: &Constitution,
    cmd: &SignedCommand,
    verifier: &dyn PqcVerifier,
) -> Result<(), GovernorError> {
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
    constitution: &Constitution,
    payload: RegisterAgentPayload,
    allowed_groups: Option<&BTreeSet<GroupId>>,
) -> Result<(), GovernorError> {
    if state.org_graph.agents.contains_key(&payload.agent_id) {
        return Err(GovernorError::DuplicateAgent(payload.agent_id));
    }
    validate_new_agent_pubkey(state, constitution, &payload.pubkey)?;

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
            pubkey: payload.pubkey,
            status: AgentStatus::Active,
            strikes: 0,
            metadata: payload.metadata,
        },
    );
    if !payload.groups.is_empty() {
        next_graph
            .member_of
            .insert(payload.agent_id, payload.groups);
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
    constitution: &Constitution,
    payload: RotateAgentKeyPayload,
    seq: u64,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    validate_new_agent_pubkey(state, constitution, &payload.new_pubkey)?;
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
    record_escalation(state, ctx.constitution, &agent_id, ctx.event.timestamp)?;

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
    push_action_command(
        state,
        ctx,
        ActionCommand {
            command_id: derive_command_id(ctx.event.seq, ctx.ev_hash, 0)?,
            proposal_id: None,
            action_type: ActionType::new("builtin.escalate"),
            handler_id: "builtin.escalate".into(),
            params,
            params_hash,
            resolving_seq: ctx.event.seq,
            resolving_event_hash: ctx.ev_hash,
        },
        effects,
    );
    Ok(())
}

fn validate_supersedes(
    state: &State,
    ctx: &ApplyCtx<'_>,
    spec: &ActionSpec,
    proposer: &AgentId,
    payload: &ProposalPayload,
    dedup_key: Option<Hash>,
    params_hash: Hash,
) -> Result<u32, GovernorError> {
    let prev_id = payload
        .supersedes
        .as_ref()
        .expect("called when supersedes is Some");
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
    if &prev.proposer != proposer {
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
    let max_revisions = ctx.constitution.resolved_max_revisions(spec);
    if next_depth > max_revisions {
        return Err(GovernorError::InvalidSupersedes(format!(
            "revision depth {next_depth} exceeds max_revisions {max_revisions}"
        )));
    }
    let rev_window = ctx.constitution.resolved_revision_window(spec) as i64;
    if ctx.event.timestamp.saturating_sub(resolved_at) > rev_window {
        return Err(GovernorError::InvalidSupersedes(
            "supersedes revision_window has expired".into(),
        ));
    }
    if params_hash == prev.params_hash.0 {
        return Err(GovernorError::InvalidSupersedes(
            "superseding proposal must materially change params_hash".into(),
        ));
    }
    Ok(next_depth)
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

    // 3. Validate params against schema, payload caps, and action-specific rules.
    validate_action_params(ctx.constitution, spec, &payload.params)?;

    match &spec.kind {
        ActionKind::BuiltinSanction => {
            let parsed = SanctionParams::parse(&payload.params)?;
            let target_node = state
                .org_graph
                .agents
                .get(&parsed.target_agent)
                .ok_or_else(|| GovernorError::UnknownAgent(parsed.target_agent.clone()))?;
            if target_node.status.is_expelled() {
                return Err(GovernorError::AgentExpelled(parsed.target_agent));
            }
        }
        ActionKind::BuiltinRegisterAgent { .. } => {
            let parsed = RegisterAgentParams::parse(&payload.params)?;
            if state.org_graph.agents.contains_key(&parsed.agent_id) {
                return Err(GovernorError::DuplicateAgent(parsed.agent_id));
            }
            validate_new_agent_pubkey(state, ctx.constitution, &parsed.pubkey)?;
        }
        _ => {}
    }

    // 4. Verify `sortition_seed` presence strictly matches `spec.policy.contains_sortition()`.
    let sortition_seed = match (
        ctx.event
            .server_meta
            .as_ref()
            .and_then(|m| m.sortition_seed),
        spec.policy.contains_sortition(),
    ) {
        (Some(seed), true) => Some(seed),
        (None, false) => None,
        (None, true) => {
            return Err(GovernorError::InvalidServerMeta(
                "sortition policy proposal requires server_meta.sortition_seed".into(),
            ));
        }
        (Some(_), false) => {
            return Err(GovernorError::InvalidServerMeta(
                "non-sortition proposal must not carry sortition_seed".into(),
            ));
        }
    };

    // 5. Enforce active proposal cap.
    let cap = ctx.constitution.resolved_max_active_proposals(spec);
    if !matches!(spec.policy, Policy::Immediate) && state.active_proposal_count(&proposer) >= cap {
        return Err(GovernorError::ActiveProposalCapExceeded(proposer));
    }

    // 6. Compute deterministic params_hash and optional dedup_key.
    let params_hash = compute_params_hash(&payload.params)?;
    let dedup_key = compute_dedup_key(&payload.action_type, spec, &payload.params)?;
    if let Some(dk) = dedup_key
        && state.active_dedup_keys.contains_key(&HashBytes(dk))
    {
        return Err(GovernorError::DuplicatePendingDedupKey(payload.action_type));
    }

    // 7. Validate optional `supersedes` revision lineage or enforce post-failure cooldown.
    let revision_depth = if payload.supersedes.is_some() {
        validate_supersedes(
            state,
            ctx,
            spec,
            &proposer,
            &payload,
            dedup_key,
            params_hash,
        )?
    } else {
        let ck = CooldownKey {
            proposer: proposer.clone(),
            action_type: payload.action_type.clone(),
            dedup_key: dedup_key.map(HashBytes),
        };
        if let Some(&until) = state.failure_cooldowns.get(&ck)
            && ctx.event.timestamp < until
        {
            return Err(GovernorError::CooldownActive { retry_after: until });
        }
        0
    };

    // 8. Build proposal ID, excluded voters, and open Stage 0 (fail-closed on insufficient voters).
    let proposal_id = ProposalId::new(format!("prop-{}", ctx.event.seq));
    let excluded_voters = resolve_excluded_voters(spec, &proposer, &payload.params);
    let ttl = ctx
        .constitution
        .resolved_ttl(spec, &state.operational_params) as i64;
    let stage_expires_at = ctx.event.timestamp.saturating_add(ttl);

    let mut proposal = ProposalState {
        id: proposal_id.clone(),
        proposer,
        action_type: payload.action_type,
        params: payload.params,
        params_hash: HashBytes(params_hash),
        dedup_key: dedup_key.map(HashBytes),
        created_seq: ctx.event.seq,
        created_at: ctx.event.timestamp,
        sortition_seed,
        excluded_voters,
        active_stage: 0,
        stage_opened_at: ctx.event.timestamp,
        stage_expires_at,
        leaves: BTreeMap::new(),
        status: ProposalStatus::Pending,
        supersedes: payload.supersedes.clone(),
        superseded_by: None,
        revision_depth,
    };

    if let Some(ref prev_id) = payload.supersedes
        && let Some(prev) = state.proposals.get_mut(prev_id)
    {
        prev.superseded_by = Some(proposal_id.clone());
    }

    // Handle `Policy::Immediate` (e.g. `escalate_to_human` via `gov_propose`).
    if matches!(spec.policy, Policy::Immediate) {
        if matches!(spec.kind, ActionKind::BuiltinEscalate) {
            record_escalation(
                state,
                ctx.constitution,
                &proposal.proposer,
                ctx.event.timestamp,
            )?;
        }
        proposal.status = ProposalStatus::Resolved {
            outcome: ResolvedOutcome::Passed,
            resolved_at: ctx.event.timestamp,
            resolved_seq: ctx.event.seq,
        };
        execute_passed_proposal(state, ctx, spec, &proposal, effects)?;
        state.proposals.insert(proposal_id, proposal);
        return Ok(());
    }

    // Open Stage 0 leaves; fail-closed with `InsufficientEligibleVoters` at proposal creation.
    open_stage_leaves(
        &state.org_graph,
        spec,
        &mut proposal,
        0,
        ctx.event.timestamp,
        ctx.resolver,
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
                let ctx = WeightContext {
                    target_group: group,
                    action_scope: spec.scope.as_deref(),
                };
                let w: BTreeMap<AgentId, Weight> = resolver
                    .resolve_weights(graph, &ctx, &eligible)
                    .into_iter()
                    .filter(|(_, wt)| *wt > Weight::ZERO)
                    .collect();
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

        proposal.leaves.insert(
            item.id,
            LeafState {
                stage_idx,
                weights,
                sortition,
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
    ctx: &ApplyCtx<'_>,
    voter: AgentId,
    payload: VotePayload,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    // 1. Live Active gate on new votes (§4.3).
    require_active_agent(state, &voter)?;

    // 2. Lookup proposal and ensure PENDING.
    let proposal = state
        .proposals
        .get_mut(&payload.proposal_id)
        .ok_or_else(|| GovernorError::UnknownProposal(payload.proposal_id.clone()))?;
    if !proposal.status.is_pending() {
        return Err(GovernorError::ProposalNotPending(payload.proposal_id));
    }

    let spec = ctx
        .constitution
        .actions
        .get(&proposal.action_type)
        .ok_or_else(|| GovernorError::UnknownAction(proposal.action_type.clone()))?;

    // 3. Resolve target `sub_policy_id` per §4.3:
    //    Omission is allowed iff voter is eligible in EXACTLY 1 active leaf (regardless of already voted).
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

    // 4. Find leaf policy spec and validate ballot choice + reason.
    let leaf_spec = spec
        .policy
        .find_stage_leaf(proposal.active_stage, &target_sub_policy_id)
        .ok_or_else(|| GovernorError::InvalidSubPolicy {
            proposal: payload.proposal_id.clone(),
            sub_policy_id: target_sub_policy_id.clone(),
        })?;

    let allowed = leaf_spec.allowed_choices();
    if !allowed.contains(&payload.choice) {
        return Err(GovernorError::InvalidBallotChoice {
            choice: payload.choice,
            allowed: allowed.to_vec(),
        });
    }

    let max_reason = ctx.constitution.payload_caps().max_reason_bytes;
    let trimmed = payload.reason.as_deref().map(str::trim).unwrap_or("");
    if trimmed.len() > max_reason {
        return Err(GovernorError::ReasonTooLong {
            len: trimmed.len(),
            max: max_reason,
        });
    }
    if trimmed.is_empty() && payload.choice.is_blocking() {
        return Err(GovernorError::MissingReason(payload.choice));
    }
    let validated_reason = (!trimmed.is_empty()).then(|| trimmed.to_owned());

    // 5. Record ballot (checking duplicate) and update leaf tally.
    let leaf_state = proposal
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
    let weight = leaf_state.weights[&voter];
    leaf_state
        .tally
        .record_ballot(leaf_spec, payload.choice, weight)?;
    leaf_state.ballots.insert(
        voter,
        BallotRecord {
            choice: payload.choice,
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
    let proposal = state
        .proposals
        .get(&payload.proposal_id)
        .ok_or_else(|| GovernorError::UnknownProposal(payload.proposal_id.clone()))?;
    if !proposal.status.is_pending() {
        return Err(GovernorError::ProposalNotPending(payload.proposal_id));
    }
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
    let default_quorum = ctx.constitution.default_quorum();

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

        let mut leaf_outcomes = BTreeMap::new();
        for item in stage_policy.collect_leaves(&prefix) {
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
        PolicyOutcome::Pending => Ok(()),
        PolicyOutcome::Passed if active_stage + 1 < spec.policy.stage_count() => {
            // Advance to next Sequential stage purely inside `apply_event`.
            let next_stage = active_stage + 1;
            let ttl = ctx
                .constitution
                .resolved_ttl(spec, &state.operational_params) as i64;
            let open_res = {
                let proposal = state
                    .proposals
                    .get_mut(proposal_id)
                    .expect("proposal exists");
                proposal.active_stage = next_stage;
                proposal.stage_opened_at = ctx.event.timestamp;
                proposal.stage_expires_at = ctx.event.timestamp.saturating_add(ttl);
                open_stage_leaves(
                    &state.org_graph,
                    spec,
                    proposal,
                    next_stage,
                    ctx.event.timestamp,
                    ctx.resolver,
                )
            };
            match open_res {
                Ok(()) => Ok(()),
                Err(GovernorError::InsufficientEligibleVoters(sub_id)) => {
                    // §4.3 fail-closed: Stage 2+ pool exhaustion resolves Failed(InsufficientEligibleVoters)
                    // and emits a human escalation alert.
                    finalize_failed_proposal(
                        state,
                        ctx,
                        spec,
                        proposal_id,
                        FailureReason::InsufficientEligibleVoters,
                        false,
                    );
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
            // Final stage passed: resolve Passed and execute internal + outbox effects.
            let passed_proposal = {
                let proposal = state
                    .proposals
                    .get_mut(proposal_id)
                    .expect("proposal exists");
                proposal.status = ProposalStatus::Resolved {
                    outcome: ResolvedOutcome::Passed,
                    resolved_at: ctx.event.timestamp,
                    resolved_seq: ctx.event.seq,
                };
                if let Some(dk) = proposal.dedup_key {
                    state.active_dedup_keys.remove(&dk);
                }
                proposal.clone()
            };
            execute_passed_proposal(state, ctx, spec, &passed_proposal, effects)
        }
        PolicyOutcome::Failed {
            reason,
            block_driven,
        } => {
            finalize_failed_proposal(state, ctx, spec, proposal_id, reason, block_driven);
            Ok(())
        }
    }
}

fn finalize_failed_proposal(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    spec: &ActionSpec,
    proposal_id: &ProposalId,
    reason: FailureReason,
    block_driven: bool,
) {
    let cooldown_secs = ctx.constitution.resolved_cooldown(spec) as i64;
    let proposal = state
        .proposals
        .get_mut(proposal_id)
        .expect("proposal exists");
    proposal.status = ProposalStatus::Resolved {
        outcome: ResolvedOutcome::Failed {
            reason,
            block_driven,
        },
        resolved_at: ctx.event.timestamp,
        resolved_seq: ctx.event.seq,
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
            .insert(ck, ctx.event.timestamp.saturating_add(cooldown_secs));
    }
}

fn execute_passed_proposal(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    spec: &ActionSpec,
    proposal: &ProposalState,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    match &spec.kind {
        ActionKind::BuiltinSanction => {
            let parsed = SanctionParams::parse(&proposal.params)?;

            // If target was already expelled by another proposal in the meantime, do nothing destructive.
            let revoked_pk = state
                .org_graph
                .agents
                .get_mut(&parsed.target_agent)
                .filter(|agent| !agent.status.is_expelled())
                .and_then(|agent| match parsed.mode {
                    SanctionMode::Expel => {
                        agent.status = AgentStatus::Expelled;
                        Some(agent.pubkey.clone())
                    }
                    SanctionMode::Admonish | SanctionMode::Suspend => {
                        agent.strikes = agent.strikes.saturating_add(1);
                        if ctx
                            .constitution
                            .max_strikes()
                            .is_some_and(|max_s| agent.strikes >= max_s)
                        {
                            agent.status = AgentStatus::Expelled;
                            Some(agent.pubkey.clone())
                        } else {
                            if let (SanctionMode::Suspend, Some(d)) =
                                (parsed.mode, parsed.duration_secs)
                            {
                                let new_until = ctx.event.timestamp.saturating_add(d as i64);
                                let prev_until = match agent.status {
                                    AgentStatus::Suspended { until } => until,
                                    _ => i64::MIN,
                                };
                                agent.status = AgentStatus::Suspended {
                                    until: prev_until.max(new_until),
                                };
                            }
                            None
                        }
                    }
                });

            if let Some(pk) = revoked_pk {
                state.revoked_pubkeys.insert(pk.clone());
                effects.push(Effect::RevokeAgent {
                    agent_id: parsed.target_agent,
                    pubkey: pk,
                    seq: ctx.event.seq,
                });
            }

            // Also emit an ActionCommand outbox entry for external enforcement hooks (e.g., killing sandbox/token).
            emit_proposal_action(state, ctx, proposal, "builtin.sanction", effects)?;
        }
        ActionKind::BuiltinUpdateParam { .. } => {
            let caps = ctx.constitution.payload_caps();
            match UpdateParamRequest::parse(&proposal.params, &caps)? {
                UpdateParamRequest::DefaultProposalTtlSecs(v) => {
                    state.operational_params.default_proposal_ttl_secs = v;
                }
                UpdateParamRequest::List { field, op } => {
                    let list = match field {
                        OperationalParamField::BannedKeywords => {
                            &mut state.operational_params.banned_keywords
                        }
                        OperationalParamField::OperationalRules => {
                            &mut state.operational_params.operational_rules
                        }
                        OperationalParamField::DefaultProposalTtlSecs => unreachable!(),
                    };
                    match op {
                        ListParamOp::Add(item) => {
                            if !list.contains(&item) && list.len() < caps.max_list_items {
                                list.push(item);
                            }
                        }
                        ListParamOp::Remove(item) => list.retain(|x| x != &item),
                        ListParamOp::Clear => list.clear(),
                    }
                }
            }
        }
        ActionKind::BuiltinRegisterAgent { allowed_groups } => {
            let parsed = RegisterAgentParams::parse(&proposal.params)?;
            let reg = RegisterAgentPayload {
                agent_id: parsed.agent_id,
                pubkey: parsed.pubkey,
                groups: parsed.groups,
                metadata: BTreeMap::new(),
            };
            // If concurrent mutations made registration invalid (e.g., duplicate key or new isolation),
            // emit a human alert rather than failing the already-decided vote replay.
            if let Err(err) =
                apply_register_agent(state, ctx.constitution, reg, Some(allowed_groups))
            {
                effects.push(Effect::HumanAlert {
                    code: "register_agent_conflict".into(),
                    message: format!(
                        "passed RegisterAgent proposal `{}` could not be applied: {err}",
                        proposal.id
                    ),
                    proposal_id: Some(proposal.id.clone()),
                    seq: ctx.event.seq,
                });
            }
        }
        ActionKind::BuiltinEscalate => {
            emit_proposal_action(state, ctx, proposal, "builtin.escalate", effects)?;
        }
        ActionKind::ExternalHandler { handler_id } => {
            emit_proposal_action(state, ctx, proposal, handler_id, effects)?;
        }
    }

    Ok(())
}

fn emit_proposal_action(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    proposal: &ProposalState,
    handler_id: &str,
    effects: &mut Vec<Effect>,
) -> Result<(), GovernorError> {
    push_action_command(
        state,
        ctx,
        ActionCommand {
            command_id: derive_command_id(ctx.event.seq, ctx.ev_hash, 0)?,
            proposal_id: Some(proposal.id.clone()),
            action_type: proposal.action_type.clone(),
            handler_id: handler_id.to_owned(),
            params: proposal.params.clone(),
            params_hash: proposal.params_hash.0,
            resolving_seq: ctx.event.seq,
            resolving_event_hash: ctx.ev_hash,
        },
        effects,
    );
    Ok(())
}

fn push_action_command(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    cmd: ActionCommand,
    effects: &mut Vec<Effect>,
) {
    state.pending_effects.insert(
        cmd.command_id,
        PendingEffect {
            command: cmd.clone(),
            emitted_at: ctx.event.timestamp,
        },
    );
    effects.push(Effect::DispatchAction(cmd));
}

fn apply_juror_replaced(
    state: &mut State,
    ctx: &ApplyCtx<'_>,
    payload: JurorReplacedPayload,
) -> Result<(), GovernorError> {
    let proposal = state
        .proposals
        .get(&payload.proposal_id)
        .ok_or_else(|| GovernorError::UnknownProposal(payload.proposal_id.clone()))?;
    if !proposal.status.is_pending() {
        return Err(GovernorError::ProposalNotPending(payload.proposal_id));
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

    // Perform 1-for-1 uncast seat swap preserving Weight::ONE and `eligible_weight`.
    let leaf_mut = state
        .proposals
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
