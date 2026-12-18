//! Core domain types, strongly-typed identifiers, parameter schemas, evidence references, events, and effects.
//!
//! Includes:
//! - Hash & identifier newtypes ([`HashBytes`], [`AgentId`], [`GroupId`], [`KeyId`], [`ProposalId`],
//!   [`SubPolicyId`], [`ActionType`], [`CommandId`], [`CanonicalBytes`]).
//! - Constitutional parameter schemas & float-free values ([`ParamType`], [`ParamFieldSpec`],
//!   [`ParamsSchema`], [`TypedValue`], [`TypedParams`]).
//! - Cryptographic & ledger wire envelopes ([`PublicKey`], [`Signature`], [`EventAuthor`],
//!   [`EventKind`], [`SignedCommand`], [`ServerEventMeta`], [`Event`], [`CheckpointBody`]).
//! - Outbox commands & pure transition effects ([`ActionCommand`], [`PendingEffect`], [`Effect`]).

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// 32-byte BLAKE3 or SHA-256 digest.
pub type Hash = [u8; 32];

/// All-zero 32-byte sentinel hash (used for Genesis #0 `prev_hash` and `recent_checkpoint`).
pub const ZERO_HASH: Hash = [0u8; 32];

/// Wrapper for 32-byte hashes serialized compactly as CBOR byte strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HashBytes(
    /// Raw 32-byte digest.
    #[serde(with = "bytes32")]
    pub Hash,
);

impl Default for HashBytes {
    fn default() -> Self {
        Self(ZERO_HASH)
    }
}

/// Helper macro for strongly-typed string identifiers.
macro_rules! string_id {
    ($name:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(
            /// Underlying UTF-8 identifier string.
            pub String,
        );

        impl $name {
            /// Construct from any owned or borrowed string.
            pub fn new(s: impl Into<String>) -> Self {
                Self(s.into())
            }

            /// Borrow the underlying string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                Self(s.to_owned())
            }
        }

        impl From<String> for $name {
            fn from(s: String) -> Self {
                Self(s)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

string_id!(AgentId, "Unique identifier for an operational AI agent.");
string_id!(GroupId, "Unique identifier for an organizational group.");
string_id!(KeyId, "Unique identifier for a HumanRoot key.");
string_id!(
    ProposalId,
    "Deterministic identifier for a governance proposal."
);

impl ProposalId {
    /// Derive the canonical deterministic `ProposalId` from its creating event's `seq`.
    pub fn from_seq(seq: u64) -> Self {
        Self(format!("prop-{seq}"))
    }
}
string_id!(
    SubPolicyId,
    "Auto-derived deterministic identifier for a leaf inside a policy tree."
);
string_id!(
    ActionType,
    "Name of a constitutionally registered action type."
);

/// Deterministic identifier for an emitted `ActionCommand` (32-byte BLAKE3 hash).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CommandId(
    /// Raw 32-byte BLAKE3 command digest.
    #[serde(with = "bytes32")]
    pub Hash,
);

impl fmt::Display for CommandId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Raw canonical CBOR payload bytes carried verbatim inside `SignedCommand`,
/// `PluginSpec`, `LeafState.tally`, and `State.module_state`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CanonicalBytes(
    /// Canonical RFC 8949 §4.2 CBOR byte vector.
    #[serde(with = "serde_bytes")]
    pub Vec<u8>,
);

impl CanonicalBytes {
    /// Borrow the raw CBOR byte slice.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

/// Supported digest algorithms for `EvidenceRef`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestAlg {
    /// 32-byte BLAKE3 content digest.
    Blake3,
    /// 32-byte SHA-256 content digest.
    Sha256,
}

/// Content-addressed reference to external evidence (purely validated in `swarm-governor-core`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// Evidence location URI (confined by the host evidence fetcher; never dereferenced in core).
    pub uri: String,
    /// Hash algorithm used to compute `digest`.
    pub digest_alg: DigestAlg,
    /// Expected 32-byte content digest verified before returning bytes to voters.
    #[serde(with = "bytes32")]
    pub digest: [u8; 32],
    /// Optional MIME `type/subtype` hint.
    pub media_type: Option<String>,
    /// Optional human-readable label (untrusted data).
    pub label: Option<String>,
}

/// Declared parameter types for constitutional `params_schema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamType {
    /// UTF-8 string capped at `max_bytes` (or [`crate::PayloadCaps::max_summary_bytes`]).
    String {
        /// Optional per-field byte cap override.
        max_bytes: Option<usize>,
    },
    /// List of UTF-8 strings with optional count and per-item byte caps.
    StringList {
        /// Optional maximum element count override.
        max_items: Option<usize>,
        /// Optional maximum byte length per item override.
        max_item_bytes: Option<usize>,
    },
    /// Raw byte string capped at `max_bytes` (default 4096).
    Bytes {
        /// Optional per-field byte cap override.
        max_bytes: Option<usize>,
    },
    /// Unsigned 64-bit integer with optional inclusive `[min, max]` bounds.
    U64 {
        /// Optional inclusive lower bound.
        min: Option<u64>,
        /// Optional inclusive upper bound.
        max: Option<u64>,
    },
    /// Boolean value.
    Bool,
    /// Non-empty [`AgentId`] reference.
    AgentId,
    /// List of non-empty [`AgentId`] references.
    AgentIdList {
        /// Optional maximum element count override.
        max_items: Option<usize>,
    },
    /// List of content-addressed [`EvidenceRef`] entries.
    EvidenceRefList,
    /// Closed set of allowed string variants.
    Enum {
        /// Permitted enum variant strings.
        variants: Vec<String>,
    },
}

/// Schema specification for a single parameter field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamFieldSpec {
    /// Declared value type and optional bounds.
    pub ty: ParamType,
    /// Whether proposals must supply this parameter.
    pub required: bool,
}

/// Constitutional schema mapping parameter names to their typed definitions.
pub type ParamsSchema = BTreeMap<String, ParamFieldSpec>;

/// Strongly-typed parameter values (zero floats permitted).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypedValue {
    /// UTF-8 string parameter.
    String(String),
    /// List of UTF-8 strings.
    StringList(Vec<String>),
    /// Raw byte buffer (serialized as CBOR byte string).
    Bytes(#[serde(with = "serde_bytes")] Vec<u8>),
    /// Unsigned 64-bit integer.
    U64(u64),
    /// Boolean flag.
    Bool(bool),
    /// Single agent reference.
    AgentId(AgentId),
    /// List of agent references.
    AgentIdList(Vec<AgentId>),
    /// List of external evidence references.
    EvidenceRefList(Vec<EvidenceRef>),
    /// Selected variant from a [`ParamType::Enum`] field.
    Enum(String),
}

/// Typed parameter map passed in proposals and actions.
pub type TypedParams = BTreeMap<String, TypedValue>;

/// Ballot and failure-reason visibility policy after a proposal resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BallotVisibility {
    /// Individual ballots and attributed blocking reasons are visible to agents after close.
    Public,
    /// Only aggregate tallies and anonymized, hash-sorted blocking reasons are visible after close.
    TallyOnly,
    /// Hidden from agents after resolution; visible only to human operators and auditors.
    AuditorOnly,
}

/// Author principal of a signed command/event.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventAuthor {
    /// Offline human operator identified by a key in [`crate::Constitution::human_root_pubkeys`].
    HumanRoot(KeyId),
    /// Governance server operational or checkpoint key.
    Server,
    /// Registered operational agent in [`crate::OrgGraph::agents`].
    Agent(AgentId),
}

impl fmt::Display for EventAuthor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HumanRoot(k) => write!(f, "human_root:{k}"),
            Self::Server => write!(f, "server"),
            Self::Agent(a) => write!(f, "agent:{a}"),
        }
    }
}

/// Cryptographic public key bytes tagged by algorithm identifier (e.g. `"ml-dsa-65"`,
/// `"slh-dsa-sha2-128s"`, `"ecdsa-p384"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PublicKey {
    /// Canonical [`crate::SignatureScheme::id`] algorithm identifier.
    pub alg: String,
    /// Raw algorithm-specific verifying key bytes.
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}

impl PublicKey {
    /// Construct a tagged [`PublicKey`] from an algorithm identifier and raw verifying key bytes.
    pub fn new(alg: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            alg: alg.into(),
            bytes,
        }
    }

    /// Canonical algorithm identifier string.
    pub fn alg(&self) -> &str {
        &self.alg
    }

    /// Raw algorithm-specific verifying key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Cryptographic signature bytes tagged by algorithm identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Signature {
    /// Canonical [`crate::SignatureScheme::id`] algorithm identifier.
    pub alg: String,
    /// Raw algorithm-specific signature bytes.
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}

impl Signature {
    /// Construct a tagged [`Signature`] from an algorithm identifier and raw signature bytes.
    pub fn new(alg: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            alg: alg.into(),
            bytes,
        }
    }

    /// Empty placeholder signature tagged with `alg` prior to signing.
    pub fn empty(alg: impl Into<String>) -> Self {
        Self {
            alg: alg.into(),
            bytes: Vec::new(),
        }
    }

    /// Canonical algorithm identifier string.
    pub fn alg(&self) -> &str {
        &self.alg
    }

    /// Raw signature bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// All command / event kinds in the governance ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Initial Genesis `#0` event installing the immutable constitution (`HumanRoot`).
    Genesis,
    /// Freeze agent commands and proposal/juror timers (`HumanRoot`).
    EmergencyPause,
    /// Resume governance and shift pending deadlines by pause duration (`HumanRoot`).
    EmergencyResume,
    /// Register a new active agent directly into `OrgGraph` (`HumanRoot`).
    RegisterAgent,
    /// Permanently expel an agent and revoke its public key (`HumanRoot`).
    Expel,
    /// Replace a non-expelled agent's verifying key and revoke the old key (`HumanRoot`).
    RotateAgentKey,
    /// Lift an active suspension early (`HumanRoot`).
    LiftSanction,
    /// Reset a non-expelled agent's strike counter to zero (`HumanRoot`).
    ResetStrikes,
    /// Apply an atomic [`crate::HumanGraphMutation`] to `OrgGraph` (`HumanRoot`).
    HumanGraphMutation,
    /// Submit a governance proposal for a registered action (`Agent`).
    Proposal,
    /// Cast a ballot on an active proposal leaf (`Agent`).
    Vote,
    /// Trigger the direct human escalation safety valve (`Agent`).
    Escalate,
    /// Finalize an active proposal stage whose TTL has elapsed (`Server`).
    ProposalExpired,
    /// Deterministically swap a silent or sanctioned unvoted sortition juror 1-for-1 (`Server`).
    JurorReplaced,
    /// Automatically restore an agent to `Active` after suspension expiry (`Server`).
    SuspensionLifted,
    /// Acknowledge terminal dispatch status for a [`PendingEffect`] (`Server`).
    ActionOutcome,
    /// Periodic or post-resolution ledger checkpoint committing `state_root_hash` (`Server` checkpoint key).
    Checkpoint,
}

/// Verbatim author-signed command envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCommand {
    /// Principal authoring and signing this command.
    pub author: EventAuthor,
    /// Strictly sequential per-author replay-protection nonce (`0` at Genesis, `1..` thereafter).
    pub author_nonce: u64,
    /// Recent checkpoint hash binding the command to a live ledger prefix (or [`ZERO_HASH`] at Genesis).
    #[serde(with = "bytes32")]
    pub recent_checkpoint: Hash,
    /// Command type determining authorization and payload decoding.
    pub kind: EventKind,
    /// Canonical CBOR encoding of the payload struct for `kind`.
    pub payload: CanonicalBytes,
    /// Detached signature over [`crate::command_signing_bytes`].
    pub author_sig: Signature,
}

/// Host-supplied deterministic replay metadata attached outside `SignedCommand.payload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEventMeta {
    /// 32-byte entropy seed attached by [`crate::GovernorEngine::ingest`] iff a proposal's policy uses sortition.
    pub sortition_seed: Option<HashBytes>,
}

/// Sequenced event committed into the linear hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Monotonic ledger sequence number (`0` for Genesis).
    pub seq: u64,
    /// `event_hash` of `seq - 1` (or [`ZERO_HASH`] for Genesis `#0`).
    #[serde(with = "bytes32")]
    pub prev_hash: Hash,
    /// Non-decreasing Unix timestamp in seconds assigned at ingest.
    pub timestamp: i64,
    /// Optional host replay metadata (present only for sortition proposals).
    pub server_meta: Option<ServerEventMeta>,
    /// Verbatim author-signed command envelope.
    pub command: SignedCommand,
}

/// Payload body for `EventKind::Checkpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointBody {
    /// Strictly sequential checkpoint identifier (`1..`).
    pub checkpoint_id: u64,
    /// Highest ledger sequence number covered by this checkpoint (`prev.last_seq`).
    pub covers_seq: u64,
    /// `event_hash` of the event at `covers_seq`.
    #[serde(with = "bytes32")]
    pub covers_head_hash: Hash,
    /// Deterministic [`crate::State::state_root_hash`] immediately prior to this checkpoint event.
    #[serde(with = "bytes32")]
    pub state_root_hash: Hash,
}

/// Reason a sortition juror was replaced 1-for-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JurorReplacementReason {
    /// Seated juror did not vote within the action's `t_replace` timeout.
    SilentTimeout,
    /// Seated juror was suspended or expelled before voting.
    VoterSanctioned,
}

/// Outcome status reported by `swarm-governor-mcp` for a dispatched `ActionCommand`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOutcomeStatus {
    /// Downstream handler succeeded.
    Succeeded,
    /// Downstream handler failed permanently or exhausted retries (raises a `HumanAlert`).
    PermanentFailure,
}

/// Pure, unsigned action command emitted by `apply_event` into the outbox (`State.pending_effects`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionCommand {
    /// Deterministic idempotency key derived via [`crate::derive_command_id`].
    pub command_id: CommandId,
    /// Originating proposal ID (`None` for direct kernel `EventKind::Escalate`).
    pub proposal_id: Option<ProposalId>,
    /// Constitutional action type (or `"builtin.escalate"` for direct escalations).
    pub action_type: ActionType,
    /// Static target handler identifier in the host dispatcher registry.
    pub handler_id: String,
    /// Typed action parameters passed to the handler.
    pub params: TypedParams,
    /// Canonical BLAKE3 hash of `params`.
    #[serde(with = "bytes32")]
    pub params_hash: Hash,
    /// Ledger sequence number of the resolving or escalating event.
    pub resolving_seq: u64,
    /// `event_hash` of the event at `resolving_seq`.
    #[serde(with = "bytes32")]
    pub resolving_event_hash: Hash,
}

/// Entry persisted inside `State.pending_effects` until cleared by `ActionOutcome`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingEffect {
    /// Outbox action command awaiting host dispatch and acknowledgement.
    pub command: ActionCommand,
    /// Unix timestamp (seconds) when the effect was emitted.
    pub emitted_at: i64,
}

/// Pure effects returned by `apply_event` for `swarm-governor-mcp` to dispatch or react to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// External/builtin action command tracked in `State.pending_effects`.
    DispatchAction(ActionCommand),
    /// Immediate session termination & key revocation notice on `Expel`.
    RevokeAgent {
        /// Expelled agent identifier.
        agent_id: AgentId,
        /// Permanently revoked verifying key.
        pubkey: PublicKey,
        /// Ledger sequence number of the expelling event.
        seq: u64,
    },
    /// Notice requiring MCP session re-handshake on `RotateAgentKey`.
    ForceRehandshake {
        /// Agent whose key was rotated.
        agent_id: AgentId,
        /// Ledger sequence number of the rotation event.
        seq: u64,
    },
    /// Operational alert for human operators (e.g., Stage 2+ pool exhaustion or PermanentFailure).
    HumanAlert {
        /// Machine-readable alert code.
        code: String,
        /// Human-readable alert description.
        message: String,
        /// Related proposal ID, if any.
        proposal_id: Option<ProposalId>,
        /// Ledger sequence number that triggered the alert.
        seq: u64,
    },
}

pub(crate) mod bytes32 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(val: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serde_bytes::serialize(val.as_slice(), serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let buf: serde_bytes::ByteBuf = serde::Deserialize::deserialize(deserializer)?;
        buf.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32-byte array"))
    }
}
