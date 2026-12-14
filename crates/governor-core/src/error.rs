//! Structured error types for `governor-core`.

use thiserror::Error;

use crate::types::{
    ActionType, AgentId, CommandId, EventKind, GroupId, KeyId, ProposalId, SubPolicyId,
};

/// All errors returned by the deterministic governance core and registered plugins.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GovernorError {
    // --- Lifecycle & Initialization ---
    #[error("governance state is not initialized (Genesis #0 has not been applied)")]
    Uninitialized,
    #[error("Genesis #0 has already been applied")]
    AlreadyInitialized,
    #[error("governance system is currently paused")]
    SystemPaused,
    #[error("governance system is not currently paused")]
    SystemNotPaused,

    // --- Plugin Registry & Manifest ---
    #[error("missing required plugin `{0}`")]
    MissingPlugin(String),
    #[error("plugin version mismatch for `{id}`: expected `{expected}`, got `{got}`")]
    PluginVersionMismatch {
        id: String,
        expected: String,
        got: String,
    },
    #[error("invalid plugin config for `{plugin}`: {message}")]
    InvalidPluginConfig { plugin: String, message: String },
    #[error("action module `{module}` rejected command: {message}")]
    ActionRejected { module: String, message: String },
    #[error("proposal guard `{guard}` rejected proposal: {message}")]
    GuardRejected {
        guard: String,
        message: String,
        retry_after: Option<i64>,
    },

    // --- Canonical Encoding & Serialization ---
    #[error("canonical CBOR encoding error: {0}")]
    CanonicalEncoding(String),
    #[error("canonical CBOR decoding error: {0}")]
    CanonicalDecoding(String),
    #[error("floating-point values are forbidden in governor-core")]
    FloatForbidden,

    // --- Math / Parsing ---
    #[error("invalid weight literal: {0}")]
    InvalidWeight(String),
    #[error("invalid ratio literal or invariant violation: {0}")]
    InvalidRatio(String),
    #[error("checked arithmetic overflow")]
    ArithmeticOverflow,

    // --- Cryptographic & Chain Integrity ---
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("signature algorithm mismatch for author/kind")]
    SignatureAlgorithmMismatch,
    #[error("unknown human root key: {0}")]
    UnknownHumanRootKey(KeyId),
    #[error("unknown agent: {0}")]
    UnknownAgent(AgentId),
    #[error("duplicate agent ID: {0}")]
    DuplicateAgent(AgentId),
    #[error("duplicate or revoked public key")]
    DuplicateOrRevokedPublicKey,
    #[error("unauthorized author {author} for event kind {kind:?}")]
    UnauthorizedAuthor { author: String, kind: EventKind },
    #[error("nonce mismatch: expected {expected}, got {got}")]
    NonceMismatch { expected: u64, got: u64 },
    #[error("stale or unknown recent_checkpoint hash")]
    StaleCheckpoint,
    #[error("non-monotonic timestamp: prev {prev}, got {got}")]
    NonMonotonicTimestamp { prev: i64, got: i64 },
    #[error("sequence mismatch: expected {expected}, got {got}")]
    SequenceMismatch { expected: u64, got: u64 },
    #[error("previous event hash mismatch")]
    PrevHashMismatch,
    #[error("unexpected or missing server_meta: {0}")]
    InvalidServerMeta(String),
    #[error("checkpoint validation failed: {0}")]
    InvalidCheckpoint(String),

    // --- Constitution & OrgGraph Invariants ---
    #[error("invalid constitution: {0}")]
    InvalidConstitution(String),
    #[error("reserved virtual group `{0}` cannot be used as a graph node or edge endpoint")]
    ReservedGroupName(GroupId),
    #[error("unknown group: {0}")]
    UnknownGroup(GroupId),
    #[error("duplicate group: {0}")]
    DuplicateGroup(GroupId),
    #[error("SubGroupOf cycle detected involving group `{0}`")]
    SubGroupCycle(GroupId),
    #[error("IsolatedFrom violation: {0}")]
    IsolationViolation(String),
    #[error("JuryPool and IsolatedFrom mutations are HumanRoot-only: {0}")]
    ImmutableGraphGuardrail(String),
    #[error("AuthorityOver weight out of constitutional bounds (0 < weight <= max_weight): {0}")]
    WeightOutOfBounds(u64),
    #[error("invalid policy tree: {0}")]
    InvalidPolicy(String),

    // --- Agent Lifecycle Status ---
    #[error("agent `{0}` is not Active")]
    AgentNotActive(AgentId),
    #[error("agent `{0}` is permanently Expelled")]
    AgentExpelled(AgentId),
    #[error("agent `{0}` is not currently Suspended")]
    AgentNotSuspended(AgentId),
    #[error("suspension for `{agent}` has not expired yet (until {until}, now {now})")]
    SuspensionNotExpired {
        agent: AgentId,
        until: i64,
        now: i64,
    },

    // --- Proposals & Kernel Safety Valve ---
    #[error("unknown action type: {0}")]
    UnknownAction(ActionType),
    #[error("agent `{agent}` is not authorized to propose action `{action}`")]
    NotAuthorizedProposer { agent: AgentId, action: ActionType },
    #[error("parameter validation failed: {0}")]
    InvalidParams(String),
    #[error("insufficient eligible voters for policy leaf `{0}`")]
    InsufficientEligibleVoters(SubPolicyId),
    #[error("escalation rate limit exceeded; retry after {retry_after}")]
    EscalationRateLimited { retry_after: i64 },
    #[error("human escalation is disabled by constitution")]
    EscalationDisabled,

    // --- Voting & Lifecycle ---
    #[error("unknown proposal: {0}")]
    UnknownProposal(ProposalId),
    #[error("proposal `{0}` is not PENDING")]
    ProposalNotPending(ProposalId),
    #[error("proposal `{proposal}` has not expired yet (expires_at {expires_at}, now {now})")]
    ProposalNotExpired {
        proposal: ProposalId,
        expires_at: i64,
        now: i64,
    },
    #[error("voter `{voter}` is not eligible on proposal `{proposal}`")]
    NotEligibleVoter {
        voter: AgentId,
        proposal: ProposalId,
    },
    #[error(
        "voter `{voter}` is eligible in multiple active leaves of `{proposal}`; explicit sub_policy_id required"
    )]
    AmbiguousSubPolicy {
        voter: AgentId,
        proposal: ProposalId,
    },
    #[error("unknown or inactive sub_policy_id `{sub_policy_id}` on proposal `{proposal}`")]
    InvalidSubPolicy {
        proposal: ProposalId,
        sub_policy_id: SubPolicyId,
    },
    #[error("duplicate ballot by `{voter}` on `{proposal}` / `{sub_policy_id}`")]
    DuplicateBallot {
        voter: AgentId,
        proposal: ProposalId,
        sub_policy_id: SubPolicyId,
    },
    #[error("invalid ballot: {0}")]
    InvalidBallot(String),
    #[error("non-empty reason is required for ballot `{0}`")]
    MissingReason(String),
    #[error("reason exceeds max_reason_bytes ({len} > {max})")]
    ReasonTooLong { len: usize, max: usize },

    // --- Sortition Juror Replacement ---
    #[error("invalid juror replacement: {0}")]
    InvalidJurorReplacement(String),

    // --- Action Outcomes / Outbox ---
    #[error("unknown pending effect command_id: {0}")]
    UnknownPendingEffect(CommandId),
}
