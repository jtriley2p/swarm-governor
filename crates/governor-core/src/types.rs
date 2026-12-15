//! Core domain types, identifiers, typed parameters, evidence references, events, and effects.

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
pub struct HashBytes(#[serde(with = "bytes32")] pub Hash);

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
        pub struct $name(pub String);

        impl $name {
            pub fn new(s: impl Into<String>) -> Self {
                Self(s.into())
            }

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
string_id!(KeyId, "Unique identifier for a HumanRoot SLH-DSA key.");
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
pub struct CommandId(#[serde(with = "bytes32")] pub Hash);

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
pub struct CanonicalBytes(#[serde(with = "serde_bytes")] pub Vec<u8>);

impl CanonicalBytes {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

/// Supported digest algorithms for `EvidenceRef`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestAlg {
    Blake3,
    Sha256,
}

/// Content-addressed reference to external evidence (purely validated in `governor-core`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub uri: String,
    pub digest_alg: DigestAlg,
    #[serde(with = "bytes32")]
    pub digest: [u8; 32],
    pub media_type: Option<String>,
    pub label: Option<String>,
}

/// Declared parameter types for constitutional `params_schema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamType {
    String {
        max_bytes: Option<usize>,
    },
    StringList {
        max_items: Option<usize>,
        max_item_bytes: Option<usize>,
    },
    Bytes {
        max_bytes: Option<usize>,
    },
    U64 {
        min: Option<u64>,
        max: Option<u64>,
    },
    Bool,
    AgentId,
    AgentIdList {
        max_items: Option<usize>,
    },
    EvidenceRefList,
    Enum {
        variants: Vec<String>,
    },
}

/// Schema specification for a single parameter field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamFieldSpec {
    pub ty: ParamType,
    pub required: bool,
}

/// Constitutional schema mapping parameter names to their typed definitions.
pub type ParamsSchema = BTreeMap<String, ParamFieldSpec>;

/// Strongly-typed parameter values (zero floats permitted).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypedValue {
    String(String),
    StringList(Vec<String>),
    Bytes(#[serde(with = "serde_bytes")] Vec<u8>),
    U64(u64),
    Bool(bool),
    AgentId(AgentId),
    AgentIdList(Vec<AgentId>),
    EvidenceRefList(Vec<EvidenceRef>),
    Enum(String),
}

/// Typed parameter map passed in proposals and actions.
pub type TypedParams = BTreeMap<String, TypedValue>;

/// Ballot and failure-reason visibility policy after a proposal resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BallotVisibility {
    Public,
    TallyOnly,
    AuditorOnly,
}

/// Author principal of a signed command/event.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventAuthor {
    HumanRoot(KeyId),
    Server,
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
    pub alg: String,
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}

impl PublicKey {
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
    pub alg: String,
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}

impl Signature {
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
    Genesis,
    EmergencyPause,
    EmergencyResume,
    RegisterAgent,
    Expel,
    RotateAgentKey,
    LiftSanction,
    ResetStrikes,
    HumanGraphMutation,
    Proposal,
    Vote,
    Escalate,
    ProposalExpired,
    JurorReplaced,
    SuspensionLifted,
    ActionOutcome,
    Checkpoint,
}

/// Verbatim author-signed command envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCommand {
    pub author: EventAuthor,
    pub author_nonce: u64,
    #[serde(with = "bytes32")]
    pub recent_checkpoint: Hash,
    pub kind: EventKind,
    pub payload: CanonicalBytes,
    pub author_sig: Signature,
}

/// Host-supplied deterministic replay metadata attached outside `SignedCommand.payload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEventMeta {
    pub sortition_seed: Option<HashBytes>,
}

/// Sequenced event committed into the linear hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    #[serde(with = "bytes32")]
    pub prev_hash: Hash,
    pub timestamp: i64,
    pub server_meta: Option<ServerEventMeta>,
    pub command: SignedCommand,
}

/// Payload body for `EventKind::Checkpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointBody {
    pub checkpoint_id: u64,
    pub covers_seq: u64,
    #[serde(with = "bytes32")]
    pub covers_head_hash: Hash,
    #[serde(with = "bytes32")]
    pub state_root_hash: Hash,
}

/// Reason a sortition juror was replaced 1-for-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JurorReplacementReason {
    SilentTimeout,
    VoterSanctioned,
}

/// Outcome status reported by `governor-mcp` for a dispatched `ActionCommand`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOutcomeStatus {
    Succeeded,
    PermanentFailure,
}

/// Pure, unsigned action command emitted by `apply_event` into the outbox (`State.pending_effects`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionCommand {
    pub command_id: CommandId,
    pub proposal_id: Option<ProposalId>,
    pub action_type: ActionType,
    pub handler_id: String,
    pub params: TypedParams,
    #[serde(with = "bytes32")]
    pub params_hash: Hash,
    pub resolving_seq: u64,
    #[serde(with = "bytes32")]
    pub resolving_event_hash: Hash,
}

/// Entry persisted inside `State.pending_effects` until cleared by `ActionOutcome`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingEffect {
    pub command: ActionCommand,
    pub emitted_at: i64,
}

/// Pure effects returned by `apply_event` for `governor-mcp` to dispatch or react to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// External/builtin action command tracked in `State.pending_effects`.
    DispatchAction(ActionCommand),
    /// Immediate session termination & key revocation notice on `Expel`.
    RevokeAgent {
        agent_id: AgentId,
        pubkey: PublicKey,
        seq: u64,
    },
    /// Notice requiring MCP session re-handshake on `RotateAgentKey`.
    ForceRehandshake { agent_id: AgentId, seq: u64 },
    /// Operational alert for human operators (e.g., Stage 2+ pool exhaustion or PermanentFailure).
    HumanAlert {
        code: String,
        message: String,
        proposal_id: Option<ProposalId>,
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
