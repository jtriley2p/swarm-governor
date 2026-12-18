//! Structured error types returned by `swarm-governor-core` and registered plugins.
//!
//! All kernel validation, cryptographic, graph-invariant, and plugin errors surface through
//! [`GovernorError`].

use thiserror::Error;

use crate::types::{
    ActionType, AgentId, CommandId, EventKind, GroupId, KeyId, ProposalId, SubPolicyId,
};

/// All errors returned by the deterministic governance kernel and registered plugins.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GovernorError {
    // --- Lifecycle & Initialization ---
    /// Operation requires an initialized state, but Genesis `#0` has not been applied.
    #[error("governance state is not initialized (Genesis #0 has not been applied)")]
    Uninitialized,
    /// Genesis `#0` was submitted against an already-initialized state.
    #[error("Genesis #0 has already been applied")]
    AlreadyInitialized,
    /// Operational command or timer event rejected while [`crate::GovernanceMode::Paused`] is active.
    #[error("governance system is currently paused")]
    SystemPaused,
    /// `EmergencyResume` submitted while governance is already active.
    #[error("governance system is not currently paused")]
    SystemNotPaused,

    // --- Plugin Registry & Manifest ---
    /// A plugin ID referenced by the constitution or manifest is not registered on the engine.
    #[error("missing required plugin `{0}`")]
    MissingPlugin(String),
    /// A registered plugin's version does not match [`crate::Constitution::plugin_manifest`].
    #[error("plugin version mismatch for `{id}`: expected `{expected}`, got `{got}`")]
    PluginVersionMismatch {
        /// Plugin identifier.
        id: String,
        /// Version pinned in the constitution manifest.
        expected: String,
        /// Version reported by the registered plugin.
        got: String,
    },
    /// Plugin configuration failed compilation or schema validation.
    #[error("invalid plugin config for `{plugin}`: {message}")]
    InvalidPluginConfig {
        /// Plugin identifier.
        plugin: String,
        /// Validation failure detail.
        message: String,
    },
    /// An [`crate::ActionModule`] rejected a proposal or execution command.
    #[error("action module `{module}` rejected command: {message}")]
    ActionRejected {
        /// Action module identifier.
        module: String,
        /// Rejection detail.
        message: String,
    },
    /// A [`crate::ProposalGuard`] rejected proposal admission.
    #[error("proposal guard `{guard}` rejected proposal: {message}")]
    GuardRejected {
        /// Proposal guard identifier.
        guard: String,
        /// Rejection detail.
        message: String,
        /// Earliest Unix timestamp when retrying may succeed, if applicable (e.g. cooldown).
        retry_after: Option<i64>,
    },

    // --- Canonical Encoding & Serialization ---
    /// Canonical CBOR serialization failed or exceeded structural limits.
    #[error("canonical CBOR encoding error: {0}")]
    CanonicalEncoding(String),
    /// CBOR decoding failed, violated canonical encoding, had trailing bytes, or exceeded depth limits.
    #[error("canonical CBOR decoding error: {0}")]
    CanonicalDecoding(String),
    /// An IEEE-754 floating-point value was encountered in a float-free boundary.
    #[error("floating-point values are forbidden in swarm-governor-core")]
    FloatForbidden,

    // --- Math / Parsing ---
    /// Weight literal failed exact fixed-point parsing.
    #[error("invalid weight literal: {0}")]
    InvalidWeight(String),
    /// Ratio literal failed parsing or violated `[0, 1]` / GCD-normalization invariants.
    #[error("invalid ratio literal or invariant violation: {0}")]
    InvalidRatio(String),
    /// Checked integer arithmetic overflowed or underflowed.
    #[error("checked arithmetic overflow")]
    ArithmeticOverflow,

    // --- Cryptographic & Chain Integrity ---
    /// Public key encoding or cryptographic signature verification failed.
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    /// Key or signature algorithm does not match the expected principal role or pinned scheme.
    #[error("signature algorithm mismatch for author/kind")]
    SignatureAlgorithmMismatch,
    /// Referenced human root key ID is not in [`crate::Constitution::human_root_pubkeys`].
    #[error("unknown human root key: {0}")]
    UnknownHumanRootKey(KeyId),
    /// Referenced agent ID does not exist in [`crate::OrgGraph::agents`].
    #[error("unknown agent: {0}")]
    UnknownAgent(AgentId),
    /// Agent ID is already registered in [`crate::OrgGraph::agents`].
    #[error("duplicate agent ID: {0}")]
    DuplicateAgent(AgentId),
    /// Public key collides with an existing key across any role or is in [`crate::State::revoked_pubkeys`].
    #[error("duplicate or revoked public key")]
    DuplicateOrRevokedPublicKey,
    /// Principal is not permitted to author commands of this [`EventKind`].
    #[error("unauthorized author {author} for event kind {kind:?}")]
    UnauthorizedAuthor {
        /// Formatted author principal.
        author: String,
        /// Attempted event kind.
        kind: EventKind,
    },
    /// Command `author_nonce` did not match the strict sequential next nonce.
    #[error("nonce mismatch: expected {expected}, got {got}")]
    NonceMismatch {
        /// Next expected sequential nonce.
        expected: u64,
        /// Nonce carried in the command.
        got: u64,
    },
    /// Command `recent_checkpoint` is not present in [`crate::State::recent_checkpoints`].
    #[error("stale or unknown recent_checkpoint hash")]
    StaleCheckpoint,
    /// Event timestamp moved backward relative to [`crate::State::last_timestamp`].
    #[error("non-monotonic timestamp: prev {prev}, got {got}")]
    NonMonotonicTimestamp {
        /// Previous committed event timestamp (Unix seconds).
        prev: i64,
        /// Submitted event timestamp (Unix seconds).
        got: i64,
    },
    /// Event sequence number did not match `last_seq + 1` (or `0` at Genesis).
    #[error("sequence mismatch: expected {expected}, got {got}")]
    SequenceMismatch {
        /// Expected sequence number.
        expected: u64,
        /// Sequence number on the event.
        got: u64,
    },
    /// Event `prev_hash` did not match [`crate::State::head_hash`] (or [`crate::ZERO_HASH`] at Genesis).
    #[error("previous event hash mismatch")]
    PrevHashMismatch,
    /// Host-attached [`crate::ServerEventMeta`] was missing when required or present when forbidden.
    #[error("unexpected or missing server_meta: {0}")]
    InvalidServerMeta(String),
    /// `EventKind::Checkpoint` body failed sequence, head-hash, or state-root verification.
    #[error("checkpoint validation failed: {0}")]
    InvalidCheckpoint(String),

    // --- Constitution & OrgGraph Invariants ---
    /// Constitution violated version, invariant, key, or action-spec validation rules.
    #[error("invalid constitution: {0}")]
    InvalidConstitution(String),
    /// Reserved virtual group [`crate::ALL_ACTIVE_GROUP`] was used where a concrete group is required.
    #[error("reserved virtual group `{0}` cannot be used as a graph node or edge endpoint")]
    ReservedGroupName(GroupId),
    /// Referenced group ID does not exist in [`crate::OrgGraph::groups`].
    #[error("unknown group: {0}")]
    UnknownGroup(GroupId),
    /// Group ID already exists in [`crate::OrgGraph::groups`].
    #[error("duplicate group: {0}")]
    DuplicateGroup(GroupId),
    /// Adding or validating `SubGroupOf` edges produced a cycle.
    #[error("SubGroupOf cycle detected involving group `{0}`")]
    SubGroupCycle(GroupId),
    /// `IsolatedFrom` pair was malformed or an agent belonged to two isolated groups.
    #[error("IsolatedFrom violation: {0}")]
    IsolationViolation(String),
    /// Agent action attempted a mutation reserved for `HumanRoot` (e.g. `JuryPool` or disallowed group).
    #[error("JuryPool and IsolatedFrom mutations are HumanRoot-only: {0}")]
    ImmutableGraphGuardrail(String),
    /// `AuthorityOver` edge weight was zero or exceeded `Constitution::max_weight()`.
    #[error("AuthorityOver weight out of constitutional bounds (0 < weight <= max_weight): {0}")]
    WeightOutOfBounds(u64),
    /// Policy tree failed structural validation or evaluation invariants.
    #[error("invalid policy tree: {0}")]
    InvalidPolicy(String),

    // --- Agent Lifecycle Status ---
    /// Operation requires an [`crate::AgentStatus::Active`] agent.
    #[error("agent `{0}` is not Active")]
    AgentNotActive(AgentId),
    /// Agent is permanently [`crate::AgentStatus::Expelled`].
    #[error("agent `{0}` is permanently Expelled")]
    AgentExpelled(AgentId),
    /// Attempted to lift a suspension on an agent that is not [`crate::AgentStatus::Suspended`].
    #[error("agent `{0}` is not currently Suspended")]
    AgentNotSuspended(AgentId),
    /// Server-triggered `SuspensionLifted` arrived before the suspension's `until` timestamp.
    #[error("suspension for `{agent}` has not expired yet (until {until}, now {now})")]
    SuspensionNotExpired {
        /// Suspended agent ID.
        agent: AgentId,
        /// Suspension expiry timestamp (Unix seconds).
        until: i64,
        /// Event timestamp (Unix seconds).
        now: i64,
    },

    // --- Proposals & Kernel Safety Valve ---
    /// Proposed [`ActionType`] is not registered in [`crate::Constitution::actions`].
    #[error("unknown action type: {0}")]
    UnknownAction(ActionType),
    /// Proposer is not an active member of the action's `proposers` group.
    #[error("agent `{agent}` is not authorized to propose action `{action}`")]
    NotAuthorizedProposer {
        /// Proposing agent ID.
        agent: AgentId,
        /// Target action type.
        action: ActionType,
    },
    /// Action or escalation parameters failed schema, bounds, or module validation.
    #[error("parameter validation failed: {0}")]
    InvalidParams(String),
    /// Leaf policy had zero eligible weight or fewer than `k` sortition candidates.
    #[error("insufficient eligible voters for policy leaf `{0}`")]
    InsufficientEligibleVoters(SubPolicyId),
    /// Agent exceeded the rolling constitutional [`crate::EscalationRateLimit`].
    #[error("escalation rate limit exceeded; retry after {retry_after}")]
    EscalationRateLimited {
        /// Earliest Unix timestamp when the rolling window frees a slot.
        retry_after: i64,
    },
    /// Human escalation is disabled by [`crate::ConstitutionInvariants::always_allow_human_escalation`].
    #[error("human escalation is disabled by constitution")]
    EscalationDisabled,

    // --- Voting & Lifecycle ---
    /// Referenced [`ProposalId`] does not exist in pending or archived proposals.
    #[error("unknown proposal: {0}")]
    UnknownProposal(ProposalId),
    /// Proposal is already resolved and no longer accepts votes, expiry, or juror swaps.
    #[error("proposal `{0}` is not PENDING")]
    ProposalNotPending(ProposalId),
    /// `ProposalExpired` arrived before `stage_expires_at`.
    #[error("proposal `{proposal}` has not expired yet (expires_at {expires_at}, now {now})")]
    ProposalNotExpired {
        /// Pending proposal ID.
        proposal: ProposalId,
        /// Active stage expiration timestamp (Unix seconds).
        expires_at: i64,
        /// Event timestamp (Unix seconds).
        now: i64,
    },
    /// Agent is not in the snapshotted voter set for the target proposal/leaf.
    #[error("voter `{voter}` is not eligible on proposal `{proposal}`")]
    NotEligibleVoter {
        /// Voting agent ID.
        voter: AgentId,
        /// Target proposal ID.
        proposal: ProposalId,
    },
    /// Voter is eligible in multiple concurrent active leaves and omitted `sub_policy_id`.
    #[error(
        "voter `{voter}` is eligible in multiple active leaves of `{proposal}`; explicit sub_policy_id required"
    )]
    AmbiguousSubPolicy {
        /// Voting agent ID.
        voter: AgentId,
        /// Target proposal ID.
        proposal: ProposalId,
    },
    /// Specified `sub_policy_id` does not exist or is not in the proposal's active stage.
    #[error("unknown or inactive sub_policy_id `{sub_policy_id}` on proposal `{proposal}`")]
    InvalidSubPolicy {
        /// Target proposal ID.
        proposal: ProposalId,
        /// Requested leaf identifier.
        sub_policy_id: SubPolicyId,
    },
    /// Voter already cast a ballot on this proposal leaf.
    #[error("duplicate ballot by `{voter}` on `{proposal}` / `{sub_policy_id}`")]
    DuplicateBallot {
        /// Voting agent ID.
        voter: AgentId,
        /// Target proposal ID.
        proposal: ProposalId,
        /// Target leaf identifier.
        sub_policy_id: SubPolicyId,
    },
    /// Ballot value violated the leaf's [`crate::BallotSchema`], arrived after expiry, or targeted a closed leaf.
    #[error("invalid ballot: {0}")]
    InvalidBallot(String),
    /// Choice requires a non-empty trimmed rationale per [`crate::BallotChoiceSpec::requires_reason`].
    #[error("non-empty reason is required for ballot `{0}`")]
    MissingReason(String),
    /// Ballot rationale exceeded [`crate::PayloadCaps::max_reason_bytes`].
    #[error("reason exceeds max_reason_bytes ({len} > {max})")]
    ReasonTooLong {
        /// Byte length of the submitted reason.
        len: usize,
        /// Configured byte cap.
        max: usize,
    },

    // --- Sortition Juror Replacement ---
    /// `JurorReplaced` violated sortition preconditions, timeout/sanction triggers, or deterministic reserve order.
    #[error("invalid juror replacement: {0}")]
    InvalidJurorReplacement(String),

    // --- Action Outcomes / Outbox ---
    /// `ActionOutcome` referenced a [`CommandId`] not present in [`crate::State::pending_effects`].
    #[error("unknown pending effect command_id: {0}")]
    UnknownPendingEffect(CommandId),
}
