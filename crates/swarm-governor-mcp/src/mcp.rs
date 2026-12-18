//! Agent-facing MCP JSON-RPC 2.0 protocol surface, auth handshake endpoints, and payload parsers.
//!
//! [`build_agent_router`] serves `/auth/challenge`, `/auth/verify`, `/agent/checkpoint`,
//! `/agent/nonce`, and `/mcp` with strict session-to-author binding and checkpoint piggybacking.
//! [`handle_mcp_request`] dispatches role-filtered tools (`gov_status`, `gov_propose`, `gov_vote`,
//! `gov_fetch_evidence`, `gov_escalate`), and re-exports [`build_admin_router`] from [`crate::admin`].

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Request, State as AxumState};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use swarm_governor_core::payloads::{EscalatePayload, ProposalPayload, VotePayload};
use swarm_governor_core::{
    ActionType, AgentId, BallotValue, CanonicalValue, DigestAlg, EventAuthor, EventKind,
    EvidenceRef, HashBytes, ParamType, ParamsSchema, ProposalId, SignedCommand, SubPolicyId,
    TypedParams, TypedValue, from_cbor,
};
use tokio::sync::Semaphore;

use crate::error::{McpError, McpResult};
use crate::keys::{AgentCheckpointHeader, decode_hash32};
use crate::projection::{build_agent_status_projection, visible_tools_for_agent};
use crate::runtime::{GovernorRuntime, unix_now_secs};

/// MCP protocol revision advertised in `initialize` responses.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
/// JSON-RPC error code signaling that the agent's key rotated and a fresh handshake is required.
pub const ERR_REHANDSHAKE_REQUIRED: i64 = -32001;
/// JSON-RPC error code signaling missing, expired, or invalid authentication.
pub const ERR_AUTH_REQUIRED: i64 = -32002;
/// JSON-RPC error code signaling denied authorization or permanent agent expulsion.
pub const ERR_FORBIDDEN: i64 = -32003;
/// Compact base64-CBOR signed `AgentCheckpointHeader` piggybacked on `POST /mcp` responses
/// whenever the client's known checkpoint ID is absent or behind the server's latest checkpoint.
pub const HEADER_CHECKPOINT: &str = "x-governor-checkpoint";
/// Optional client request header carrying its latest locally-verified `checkpoint_id`.
pub const HEADER_CHECKPOINT_ID: &str = "x-governor-checkpoint-id";

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 & Auth Wire Types
// ---------------------------------------------------------------------------

/// Inbound JSON-RPC 2.0 request envelope for MCP calls.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    /// JSON-RPC version string (expected `"2.0"`).
    pub jsonrpc: String,
    /// Request correlation identifier (`None` for notifications).
    #[serde(default)]
    pub id: Option<JsonValue>,
    /// RPC method name (e.g. `"initialize"`, `"tools/list"`, `"tools/call"`).
    pub method: String,
    /// Optional method parameters object.
    #[serde(default)]
    pub params: Option<JsonValue>,
}

/// JSON-RPC 2.0 error object attached to failed [`JsonRpcResponse`]s.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Standard or custom (`ERR_*`) JSON-RPC error code.
    pub code: i64,
    /// Human-readable error message.
    pub message: String,
    /// Optional structured metadata (e.g. `rehandshake_required`, `expelled`, `revocation_receipt`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<JsonValue>,
}

/// Outbound JSON-RPC 2.0 response envelope for MCP calls.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// JSON-RPC version string (`"2.0"`).
    pub jsonrpc: String,
    /// Echoed request correlation identifier (or `null`).
    pub id: JsonValue,
    /// Success result payload (`Some` iff `error` is `None`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<JsonValue>,
    /// Failure error object (`Some` iff `result` is `None`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Build a successful JSON-RPC 2.0 response for `id`.
    pub fn ok(id: JsonValue, result: JsonValue) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Build a JSON-RPC 2.0 error response for `id`.
    pub fn err(
        id: JsonValue,
        code: i64,
        message: impl Into<String>,
        data: Option<JsonValue>,
    ) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }

    /// Returns `true` when the server explicitly signaled that the calling agent is expelled.
    pub fn is_expelled(&self) -> bool {
        self.error
            .as_ref()
            .and_then(|e| e.data.as_ref())
            .and_then(|d| d.get("expelled"))
            .and_then(JsonValue::as_bool)
            == Some(true)
    }
}

/// Request body for `POST /auth/challenge`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeRequest {
    /// Claimed agent identifier initiating a session handshake.
    pub agent_id: AgentId,
}

/// Response body from `POST /auth/challenge`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    /// Opaque one-time challenge handle returned on `/auth/verify`.
    pub challenge_id: String,
    /// 64-char hex random 32-byte challenge nonce to sign under `SESSION_AUTH_DOMAIN`.
    pub challenge_hex: String,
    /// Unix timestamp (seconds) after which the challenge expires.
    pub expires_at: i64,
}

/// Request body for `POST /auth/verify`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRequest {
    /// Agent identifier matching the issued challenge.
    pub agent_id: AgentId,
    /// Opaque challenge handle from [`ChallengeResponse::challenge_id`].
    pub challenge_id: String,
    /// Hex-encoded signature over [`crate::session_auth_signing_bytes`].
    pub signature_hex: String,
}

/// Response body from `POST /auth/verify` upon successful cryptographic handshake.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyResponse {
    /// Opaque bearer token bound to `agent_id` for subsequent `/mcp` calls.
    pub session_token: String,
    /// Authenticated agent identifier.
    pub agent_id: AgentId,
    /// Agent's last committed sequential `author_nonce` for replay recovery.
    pub last_nonce: u64,
    /// Initial server-signed compact checkpoint header for local verification.
    pub agent_checkpoint: AgentCheckpointHeader,
    /// Constitutional `ParamsSchema` map for actions this agent is allowed to propose.
    pub actions: BTreeMap<String, ParamsSchema>,
}

/// Response body from `GET /agent/nonce`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NonceResponse {
    /// Authenticated agent identifier.
    pub agent_id: AgentId,
    /// Last committed `author_nonce` recorded in ledger state.
    pub last_nonce: u64,
}

/// Request body for `POST /admin/command` submitting a `HumanRoot`-signed envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCommandRequest {
    /// Hex-encoded canonical CBOR `SignedCommand` authored by a `HumanRoot` key.
    pub signed_command_cbor_hex: String,
}

// ---------------------------------------------------------------------------
// JSON <-> TypedParams / Payload Helpers (Shared by SigningClient & Server)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RawEvidenceRef {
    uri: String,
    digest_alg: DigestAlg,
    digest: String,
    #[serde(default)]
    media_type: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize)]
struct ProposeArgs {
    action_type: String,
    params: serde_json::Map<String, JsonValue>,
    #[serde(default)]
    supersedes: Option<ProposalId>,
}

#[derive(Deserialize)]
struct VoteArgs {
    proposal_id: ProposalId,
    #[serde(default)]
    sub_policy_id: Option<SubPolicyId>,
    #[serde(alias = "ballot")]
    choice: JsonValue,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    params_hash: Option<String>,
}

fn default_severity() -> String {
    "high".into()
}

#[derive(Deserialize)]
struct EscalateArgs {
    #[serde(default = "default_severity")]
    severity: String,
    summary: String,
    #[serde(default)]
    evidence_refs: Option<Vec<JsonValue>>,
}

#[derive(Deserialize)]
struct FetchEvidenceArgs {
    proposal_id: ProposalId,
    digest: String,
}

#[derive(Deserialize)]
struct ToolCallMeta {
    #[serde(default)]
    signed_command_cbor_hex: Option<String>,
}

#[derive(Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<JsonValue>,
    #[serde(default, rename = "_meta")]
    meta: Option<ToolCallMeta>,
}

/// Encode JSON `params` into `swarm_governor_core::TypedParams` guided by the constitutional `ParamsSchema`.
pub fn json_to_typed_params(
    schema: &ParamsSchema,
    obj: &serde_json::Map<String, JsonValue>,
) -> McpResult<TypedParams> {
    let mut out = TypedParams::new();
    for (k, v) in obj {
        if v.is_null() {
            continue;
        }
        let field_spec = schema.get(k).ok_or_else(|| {
            McpError::Protocol(format!(
                "unexpected parameter `{k}` not in action params_schema"
            ))
        })?;
        let typed = match &field_spec.ty {
            ParamType::String { .. } => TypedValue::String(
                v.as_str()
                    .ok_or_else(|| McpError::Protocol(format!("param `{k}` must be a string")))?
                    .to_owned(),
            ),
            ParamType::StringList { .. } => {
                TypedValue::StringList(serde_json::from_value(v.clone()).map_err(|_| {
                    McpError::Protocol(format!("param `{k}` must be an array of strings"))
                })?)
            }
            ParamType::Bytes { .. } => {
                let s = v.as_str().ok_or_else(|| {
                    McpError::Protocol(format!("bytes param `{k}` must be a hex string"))
                })?;
                let bytes = hex::decode(s).map_err(|e| {
                    McpError::Protocol(format!("invalid hex in bytes param `{k}`: {e}"))
                })?;
                TypedValue::Bytes(bytes)
            }
            ParamType::U64 { .. } => TypedValue::U64(v.as_u64().ok_or_else(|| {
                McpError::Protocol(format!("param `{k}` must be an unsigned integer"))
            })?),
            ParamType::Bool => TypedValue::Bool(
                v.as_bool()
                    .ok_or_else(|| McpError::Protocol(format!("param `{k}` must be a boolean")))?,
            ),
            ParamType::AgentId => {
                TypedValue::AgentId(AgentId::new(v.as_str().ok_or_else(|| {
                    McpError::Protocol(format!("param `{k}` must be an agent_id string"))
                })?))
            }
            ParamType::AgentIdList { .. } => {
                TypedValue::AgentIdList(serde_json::from_value(v.clone()).map_err(|_| {
                    McpError::Protocol(format!("param `{k}` must be an array of agent_ids"))
                })?)
            }
            ParamType::EvidenceRefList => {
                let arr = v.as_array().ok_or_else(|| {
                    McpError::Protocol(format!("param `{k}` must be a list of EvidenceRef objects"))
                })?;
                TypedValue::EvidenceRefList(
                    arr.iter()
                        .map(parse_evidence_ref_json)
                        .collect::<McpResult<Vec<_>>>()?,
                )
            }
            ParamType::Enum { .. } => TypedValue::Enum(
                v.as_str()
                    .ok_or_else(|| {
                        McpError::Protocol(format!("enum param `{k}` must be a string"))
                    })?
                    .to_owned(),
            ),
        };
        out.insert(k.clone(), typed);
    }
    Ok(out)
}

/// Parse a JSON object into a core [`EvidenceRef`], validating its 64-char hex digest.
pub fn parse_evidence_ref_json(v: &JsonValue) -> McpResult<EvidenceRef> {
    let raw: RawEvidenceRef = serde_json::from_value(v.clone())
        .map_err(|e| McpError::Protocol(format!("invalid EvidenceRef: {e}")))?;
    Ok(EvidenceRef {
        uri: raw.uri,
        digest_alg: raw.digest_alg,
        digest: decode_hash32(&raw.digest)?,
        media_type: raw.media_type,
        label: raw.label,
    })
}

/// Parse LLM-supplied arguments for `gov_propose` into a `ProposalPayload`.
pub fn parse_propose_args(
    args: &JsonValue,
    schemas: &BTreeMap<String, ParamsSchema>,
) -> McpResult<ProposalPayload> {
    let parsed: ProposeArgs = serde_json::from_value(args.clone())
        .map_err(|e| McpError::Protocol(format!("invalid gov_propose arguments: {e}")))?;
    let schema = schemas.get(&parsed.action_type).ok_or_else(|| {
        McpError::Protocol(format!(
            "unknown constitutional action_type `{}`",
            parsed.action_type
        ))
    })?;
    let params = json_to_typed_params(schema, &parsed.params)?;
    Ok(ProposalPayload {
        action_type: ActionType::new(parsed.action_type),
        params,
        supersedes: parsed.supersedes,
    })
}

/// Convert a JSON value into a float-free [`CanonicalValue`] for structured ballots.
pub fn json_to_canonical_value(v: &JsonValue) -> McpResult<CanonicalValue> {
    CanonicalValue::deserialize(v).map_err(|e| {
        McpError::Protocol(format!(
            "invalid float-free ballot value (use exact integers or strings): {e}"
        ))
    })
}

/// Parse LLM-supplied arguments for `gov_vote` into a `VotePayload`.
///
/// Supports both discrete string choices (`BallotValue::Choice`) and float-free structured
/// JSON ballots (`BallotValue::Structured`), delegating authoritative validation to the leaf's
/// registered `VotingRulePlugin` during `apply_event`.
pub fn parse_vote_args(args: &JsonValue) -> McpResult<VotePayload> {
    let parsed: VoteArgs = serde_json::from_value(args.clone())
        .map_err(|e| McpError::Protocol(format!("invalid gov_vote arguments: {e}")))?;
    let value = match &parsed.choice {
        JsonValue::String(s) if !s.trim().is_empty() => BallotValue::Choice(s.clone()),
        JsonValue::String(_) => {
            return Err(McpError::Protocol(
                "gov_vote `choice` string must be non-empty".into(),
            ));
        }
        JsonValue::Null => {
            return Err(McpError::Protocol(
                "gov_vote `choice` must not be null".into(),
            ));
        }
        other => BallotValue::Structured(json_to_canonical_value(other)?),
    };
    let params_hash = parsed
        .params_hash
        .as_deref()
        .map(decode_hash32)
        .transpose()?
        .map(HashBytes);
    Ok(VotePayload {
        proposal_id: parsed.proposal_id,
        sub_policy_id: parsed.sub_policy_id,
        value,
        reason: parsed.reason,
        params_hash,
    })
}

/// Parse LLM-supplied arguments for `gov_escalate` into an `EscalatePayload`.
pub fn parse_escalate_args(args: &JsonValue) -> McpResult<EscalatePayload> {
    let parsed: EscalateArgs = serde_json::from_value(args.clone())
        .map_err(|e| McpError::Protocol(format!("invalid gov_escalate arguments: {e}")))?;
    let evidence_refs = parsed
        .evidence_refs
        .unwrap_or_default()
        .iter()
        .map(parse_evidence_ref_json)
        .collect::<McpResult<Vec<_>>>()?;
    Ok(EscalatePayload {
        severity: parsed.severity,
        summary: parsed.summary,
        evidence_refs,
    })
}

// ---------------------------------------------------------------------------
// Clean LLM-Facing MCP Tool Schemas (Zero `agent_id`, Zero Crypto Fields)
// ---------------------------------------------------------------------------

fn tool_descriptor(name: &str) -> JsonValue {
    match name {
        "gov_propose" => json!({
            "name": "gov_propose",
            "description": "Submit a governance proposal for a constitutionally registered action type. Never auto-casts a ballot.",
            "inputSchema": {
                "type": "object",
                "required": ["action_type", "params"],
                "properties": {
                    "action_type": { "type": "string", "description": "Constitutional action type name." },
                    "params": { "type": "object", "description": "Typed parameters matching the action's constitutional params_schema." },
                    "supersedes": { "type": ["string", "null"], "description": "Optional ProposalId of a prior block/objection-failed proposal being revised." }
                }
            }
        }),
        "gov_vote" => json!({
            "name": "gov_vote",
            "description": "Cast a ballot on a PENDING governance proposal where you are an eligible active voter. Check `gov_status.my_pending_votes` for each seat's `allowed_choices`, `ballot_schema`, and `requires_reason_for`.",
            "inputSchema": {
                "type": "object",
                "required": ["proposal_id", "choice"],
                "properties": {
                    "proposal_id": { "type": "string" },
                    "sub_policy_id": { "type": ["string", "null"], "description": "Optional iff eligible in exactly 1 active leaf; required if eligible in >=2 concurrent leaves." },
                    "choice": {
                        "description": "Discrete choice tag string (from the seat's `allowed_choices`) or a float-free structured JSON object/array matching the seat's `ballot_schema`."
                    },
                    "reason": { "type": ["string", "null"], "description": "Required non-empty trimmed rationale for choices listed in the seat's `requires_reason_for`; optional otherwise." },
                    "params_hash": { "type": ["string", "null"], "description": "Optional 64-char hex BLAKE3 params_hash from `my_pending_votes` to cryptographically bind this ballot to the reviewed proposal parameters." }
                }
            }
        }),
        "gov_status" => json!({
            "name": "gov_status",
            "description": "Read your role-appropriate governance summary, pending vote seats (with per-seat ballot schemas), completed receipts, redacted proposals, plugin module views, and proxy-verified governor_health.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        "gov_fetch_evidence" => json!({
            "name": "gov_fetch_evidence",
            "description": "Fetch digest-verified read-only evidence attached to a PENDING proposal where you are currently an eligible active voter. Content is wrapped in untrusted-data framing.",
            "inputSchema": {
                "type": "object",
                "required": ["proposal_id", "digest"],
                "properties": {
                    "proposal_id": { "type": "string" },
                    "digest": { "type": "string", "description": "64-character lowercase hex digest matching an EvidenceRef on the proposal." }
                }
            }
        }),
        "gov_escalate" => json!({
            "name": "gov_escalate",
            "description": "Raise an immediate alert directly to human operators (subject to per-agent escalation_rate_limit).",
            "inputSchema": {
                "type": "object",
                "required": ["summary"],
                "properties": {
                    "severity": { "type": "string", "enum": ["low", "medium", "high", "critical"], "default": "high" },
                    "summary": { "type": "string" },
                    "evidence_refs": { "type": "array", "items": { "type": "object" }, "default": [] }
                }
            }
        }),
        _ => json!({ "name": name }),
    }
}

// ---------------------------------------------------------------------------
// Core MCP JSON-RPC Dispatch (Authenticated Session Bound)
// ---------------------------------------------------------------------------

/// Process an authenticated MCP JSON-RPC request for `caller` (derived strictly from session token).
pub async fn handle_mcp_request(
    runtime: &Arc<GovernorRuntime>,
    caller: &AgentId,
    req: JsonRpcRequest,
) -> JsonRpcResponse {
    let id = req.id.clone().unwrap_or(JsonValue::Null);
    match req.method.as_str() {
        "initialize" => JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "swarm-governor-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "notifications/initialized" | "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => {
            let st = runtime.state_snapshot();
            let names =
                visible_tools_for_agent(&st, caller, runtime.evidence_source().is_configured());
            let tools: Vec<JsonValue> = names.into_iter().map(tool_descriptor).collect();
            JsonRpcResponse::ok(id, json!({ "tools": tools }))
        }
        "tools/call" => handle_tool_call(runtime, caller, id, req.params).await,
        other => JsonRpcResponse::err(id, -32601, format!("method not found: `{other}`"), None),
    }
}

async fn handle_tool_call(
    runtime: &Arc<GovernorRuntime>,
    caller: &AgentId,
    id: JsonValue,
    params: Option<JsonValue>,
) -> JsonRpcResponse {
    let parsed: ToolCallParams = match params
        .ok_or_else(|| "tools/call requires params object".to_owned())
        .and_then(|v| {
            serde_json::from_value(v).map_err(|e| format!("invalid tools/call params: {e}"))
        }) {
        Ok(p) => p,
        Err(msg) => return JsonRpcResponse::err(id, -32602, msg, None),
    };
    let tool_name = parsed.name.as_str();
    let arguments = parsed.arguments.unwrap_or_else(|| json!({}));

    // Live role/status gate on every tool call (§5.2, §8).
    let st = runtime.state_snapshot();
    let visible = visible_tools_for_agent(&st, caller, runtime.evidence_source().is_configured());
    if !visible.contains(&tool_name) {
        return JsonRpcResponse::err(
            id,
            ERR_FORBIDDEN,
            format!("tool `{tool_name}` is not permitted for agent `{caller}`"),
            None,
        );
    }

    match tool_name {
        "gov_status" => match build_agent_status_projection(&st, runtime.engine(), caller)
            .and_then(|proj| Ok(serde_json::to_value(&proj)?))
        {
            Ok(val) => mcp_tool_ok(id, val),
            Err(e) => mcp_tool_err(id, e),
        },
        "gov_fetch_evidence" => {
            let args: FetchEvidenceArgs = match serde_json::from_value(arguments) {
                Ok(a) => a,
                Err(e) => {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        format!("invalid gov_fetch_evidence arguments: {e}"),
                        None,
                    );
                }
            };
            match runtime
                .evidence_source()
                .fetch_for_voter(&st, caller, &args.proposal_id, &args.digest)
                .await
                .and_then(|resp| Ok(serde_json::to_value(&resp)?))
            {
                Ok(val) => mcp_tool_ok(id, val),
                Err(e) => mcp_tool_err(id, e),
            }
        }
        "gov_propose" | "gov_vote" | "gov_escalate" => {
            let expected_kind = match tool_name {
                "gov_propose" => EventKind::Proposal,
                "gov_vote" => EventKind::Vote,
                "gov_escalate" => EventKind::Escalate,
                _ => unreachable!(),
            };
            let Some(hex_str) = parsed.meta.and_then(|m| m.signed_command_cbor_hex) else {
                return JsonRpcResponse::err(
                    id,
                    ERR_AUTH_REQUIRED,
                    format!(
                        "mutation `{tool_name}` requires a host-signed SignedCommand envelope (route via `governor proxy` or `governor signer`)"
                    ),
                    None,
                );
            };
            let cmd: SignedCommand = match hex::decode(&hex_str)
                .map_err(|e| format!("invalid signed_command_cbor_hex: {e}"))
                .and_then(|raw| {
                    from_cbor(&raw).map_err(|e| format!("failed decoding SignedCommand CBOR: {e}"))
                }) {
                Ok(c) => c,
                Err(msg) => return JsonRpcResponse::err(id, -32602, msg, None),
            };

            // Enforce strict session-to-author binding (§5.2).
            if cmd.author != EventAuthor::Agent(caller.clone()) {
                return JsonRpcResponse::err(
                    id,
                    ERR_FORBIDDEN,
                    format!(
                        "session-to-author mismatch: session bound to `{caller}`, SignedCommand claims `{}`",
                        cmd.author
                    ),
                    None,
                );
            }
            if cmd.kind != expected_kind {
                return JsonRpcResponse::err(
                    id,
                    -32602,
                    format!(
                        "SignedCommand kind `{:?}` does not match tool `{tool_name}`",
                        cmd.kind
                    ),
                    None,
                );
            }

            match runtime.submit_signed_command(cmd, unix_now_secs()).await {
                Ok(commit) => {
                    // Return clean acknowledgement without raw ledger sequence/hash metadata (§6.2).
                    let body = match tool_name {
                        "gov_propose" => json!({
                            "accepted": true,
                            "proposal_id": ProposalId::from_seq(commit.event.seq),
                            "timestamp": commit.event.timestamp,
                        }),
                        "gov_vote" => {
                            let vote: Option<VotePayload> =
                                from_cbor(commit.event.command.payload.as_slice()).ok();
                            let choice_json = vote.as_ref().map(|v| match &v.value {
                                BallotValue::Choice(tag) => json!(tag),
                                BallotValue::Structured(val) => {
                                    serde_json::to_value(val).unwrap_or(JsonValue::Null)
                                }
                            });
                            json!({
                                "accepted": true,
                                "proposal_id": vote.as_ref().map(|v| v.proposal_id.as_str()),
                                "choice": choice_json,
                                "ballot": vote.as_ref().map(|v| &v.value),
                                "timestamp": commit.event.timestamp,
                            })
                        }
                        "gov_escalate" => json!({
                            "accepted": true,
                            "escalated": true,
                            "timestamp": commit.event.timestamp,
                        }),
                        _ => unreachable!(),
                    };
                    mcp_tool_ok(id, body)
                }
                Err(e) => mcp_tool_err(id, e),
            }
        }
        other => JsonRpcResponse::err(id, -32602, format!("unknown tool `{other}`"), None),
    }
}

fn mcp_tool_ok(id: JsonValue, structured: JsonValue) -> JsonRpcResponse {
    let text = serde_json::to_string_pretty(&structured).unwrap_or_default();
    JsonRpcResponse::ok(
        id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": structured,
            "isError": false
        }),
    )
}

const MAX_AUTH_BODY_BYTES: usize = 64 * 1024;
const MAX_AUTH_SIGNATURE_HEX_LEN: usize = 32 * 1024;
const MAX_MCP_BODY_BYTES: usize = 2 * 1024 * 1024;

fn mcp_tool_err(id: JsonValue, err: McpError) -> JsonRpcResponse {
    let msg = match &err {
        McpError::Protocol(_)
        | McpError::Config(_)
        | McpError::Core(_)
        | McpError::Evidence(_)
        | McpError::Auth(_)
        | McpError::Forbidden(_)
        | McpError::Expelled(_)
        | McpError::RehandshakeRequired(_)
        | McpError::RateLimited(_)
        | McpError::CheckpointInvalid(_) => err.to_string(),
        _ => {
            tracing::error!(error = %err, "internal MCP tool error");
            "internal server error".to_owned()
        }
    };
    JsonRpcResponse::ok(
        id,
        json!({
            "content": [{ "type": "text", "text": msg }],
            "structuredContent": { "error": msg },
            "isError": true
        }),
    )
}

// ---------------------------------------------------------------------------
// Axum Error Mapping, Auth Extractors & Routers
// ---------------------------------------------------------------------------

impl IntoResponse for McpError {
    fn into_response(self) -> Response {
        if let Self::Expelled(_) = &self {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": "expelled",
                    "expelled": true,
                    "error": self.to_string(),
                })),
            )
                .into_response();
        }
        let (status, code, public_msg) = match &self {
            Self::Auth(_) => (StatusCode::UNAUTHORIZED, "unauthorized", self.to_string()),
            Self::RehandshakeRequired(_) => (
                StatusCode::CONFLICT,
                "rehandshake_required",
                self.to_string(),
            ),
            Self::RateLimited(_) => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                self.to_string(),
            ),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden", self.to_string()),
            Self::CheckpointInvalid(_) => (
                StatusCode::BAD_GATEWAY,
                "checkpoint_invalid",
                self.to_string(),
            ),
            Self::Protocol(_) | Self::Config(_) | Self::Core(_) | Self::Evidence(_) => {
                (StatusCode::BAD_REQUEST, "error", self.to_string())
            }
            _ => {
                tracing::error!(error = %self, "internal server error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "error",
                    "internal server error".to_owned(),
                )
            }
        };
        (status, Json(json!({ "code": code, "error": public_msg }))).into_response()
    }
}

pub(crate) fn extract_bearer_header(headers: &HeaderMap) -> Option<&str> {
    let auth = headers.get("authorization")?.to_str().ok()?;
    auth.strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(str::trim)
}

pub(crate) fn extract_session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-governor-session")
        .and_then(|h| h.to_str().ok())
        .map(str::trim)
        .or_else(|| extract_bearer_header(headers))
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // Compare fixed-size 32-byte BLAKE3 digests so token length is never leaked by early return;
    // `blake3::Hash::eq` performs constant-time comparison across all 32 bytes.
    blake3::hash(a) == blake3::hash(b)
}

struct AuthenticatedAgent(AgentId);

impl FromRequestParts<Arc<GovernorRuntime>> for AuthenticatedAgent {
    type Rejection = McpError;

    async fn from_request_parts(
        parts: &mut Parts,
        runtime: &Arc<GovernorRuntime>,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_session_token(&parts.headers)
            .ok_or_else(|| McpError::Auth("missing session token".into()))?;
        runtime.authenticate_session(token).map(Self)
    }
}

/// Default per-request timeout on the agent-facing MCP HTTP router.
pub const DEFAULT_AGENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Default maximum concurrent in-flight HTTP requests on the agent-facing MCP router.
pub const DEFAULT_MAX_CONCURRENT_AGENT_REQUESTS: usize = 256;

/// Configuration options for the agent-facing MCP HTTP router (`build_agent_router_with_config`).
#[derive(Debug, Clone, Copy)]
pub struct AgentRouterConfig {
    /// Per-request deadline applied across all agent HTTP routes.
    pub request_timeout: Duration,
    /// Maximum concurrent in-flight HTTP requests permitted before returning `503 Service Unavailable`.
    pub max_concurrent_requests: usize,
}

impl Default for AgentRouterConfig {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_AGENT_REQUEST_TIMEOUT,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_AGENT_REQUESTS,
        }
    }
}

/// Build the agent-facing MCP HTTP router (`governor serve --bind ...`) with default timeout and concurrency limits.
/// Never exposes admin/auditor controls, raw `seq`, raw checkpoints, or unredacted state.
pub fn build_agent_router(runtime: Arc<GovernorRuntime>) -> Router {
    build_agent_router_with_config(runtime, AgentRouterConfig::default())
}

/// Build the agent-facing MCP HTTP router with explicit timeout and concurrency configuration.
pub fn build_agent_router_with_config(
    runtime: Arc<GovernorRuntime>,
    config: AgentRouterConfig,
) -> Router {
    let permits = Arc::new(Semaphore::new(config.max_concurrent_requests.max(1)));
    let timeout = config.request_timeout;
    Router::new()
        .route(
            "/auth/challenge",
            post(agent_auth_challenge).layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES)),
        )
        .route(
            "/auth/verify",
            post(agent_auth_verify).layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES)),
        )
        .route("/agent/checkpoint", get(agent_get_checkpoint))
        .route("/agent/nonce", get(agent_get_nonce))
        .route("/mcp", post(agent_mcp_endpoint))
        .with_state(runtime)
        .layer(middleware::from_fn_with_state(
            timeout,
            agent_timeout_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            permits,
            agent_concurrency_limit_middleware,
        ))
}

async fn agent_concurrency_limit_middleware(
    AxumState(permits): AxumState<Arc<Semaphore>>,
    req: Request,
    next: Next,
) -> Response {
    let Ok(_permit) = permits.try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "code": "service_overloaded",
                "error": "agent server concurrency limit reached; retry later"
            })),
        )
            .into_response();
    };
    next.run(req).await
}

async fn agent_timeout_middleware(
    AxumState(timeout): AxumState<Duration>,
    req: Request,
    next: Next,
) -> Response {
    match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({
                "code": "request_timeout",
                "error": "agent request timed out"
            })),
        )
            .into_response(),
    }
}

async fn agent_auth_challenge(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    extensions: Extensions,
    Json(req): Json<ChallengeRequest>,
) -> McpResult<Json<ChallengeResponse>> {
    if req.agent_id.as_str().is_empty()
        || req.agent_id.as_str().len() > crate::runtime::MAX_AUTH_AGENT_ID_LEN
    {
        return Err(McpError::Protocol(format!(
            "agent_id must be 1..={} bytes",
            crate::runtime::MAX_AUTH_AGENT_ID_LEN
        )));
    }
    let client_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string());
    let (challenge_id, challenge, expires_at) = runtime.issue_auth_challenge_with_ip(
        req.agent_id,
        client_ip.as_deref(),
        unix_now_secs(),
    )?;
    Ok(Json(ChallengeResponse {
        challenge_id,
        challenge_hex: hex::encode(challenge),
        expires_at,
    }))
}

async fn agent_auth_verify(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Json(req): Json<VerifyRequest>,
) -> Response {
    if req.agent_id.as_str().is_empty()
        || req.agent_id.as_str().len() > crate::runtime::MAX_AUTH_AGENT_ID_LEN
        || req.signature_hex.len() > MAX_AUTH_SIGNATURE_HEX_LEN
        || !runtime.has_pending_challenge(&req.challenge_id)
    {
        return McpError::Auth("authentication failed".into()).into_response();
    }
    let Ok(sig) = hex::decode(&req.signature_hex) else {
        return McpError::Auth("authentication failed".into()).into_response();
    };
    let (session, last_nonce, agent_checkpoint) = match runtime
        .verify_auth_challenge(&req.agent_id, &req.challenge_id, &sig, unix_now_secs())
        .await
    {
        Ok(res) => res,
        Err(McpError::Expelled(msg)) => {
            let receipt = runtime.latest_revocation_receipt_for_agent(&req.agent_id);
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": "expelled",
                    "expelled": true,
                    "error": msg,
                    "revocation_receipt": receipt,
                })),
            )
                .into_response();
        }
        Err(e) => return e.into_response(),
    };
    let st = runtime.state_snapshot();
    if st.constitution().is_err() {
        return McpError::Config("uninitialized".into()).into_response();
    }
    let actions = crate::projection::visible_action_schemas_for_agent(&st, &session.agent_id);
    Json(VerifyResponse {
        session_token: session.session_token,
        agent_id: session.agent_id,
        last_nonce,
        agent_checkpoint,
        actions,
    })
    .into_response()
}

async fn agent_get_checkpoint(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    AuthenticatedAgent(_): AuthenticatedAgent,
) -> Json<AgentCheckpointHeader> {
    Json(runtime.agent_checkpoint_header())
}

async fn agent_get_nonce(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    AuthenticatedAgent(agent_id): AuthenticatedAgent,
) -> Json<NonceResponse> {
    let last_nonce = runtime
        .state_snapshot()
        .last_nonce(&EventAuthor::Agent(agent_id.clone()));
    Json(NonceResponse {
        agent_id,
        last_nonce,
    })
}

async fn agent_mcp_endpoint(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    req: Request,
) -> Response {
    // Authenticate the session token BEFORE reading or buffering the HTTP request body.
    let (parts, body_stream) = req.into_parts();
    let headers = parts.headers;
    let Some(token) = extract_session_token(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(JsonRpcResponse::err(
                JsonValue::Null,
                ERR_AUTH_REQUIRED,
                "missing MCP session token",
                None,
            )),
        )
            .into_response();
    };
    let caller = match runtime.authenticate_session(token) {
        Ok(aid) => aid,
        Err(McpError::RehandshakeRequired(msg)) => {
            return (
                StatusCode::CONFLICT,
                Json(JsonRpcResponse::err(
                    JsonValue::Null,
                    ERR_REHANDSHAKE_REQUIRED,
                    msg,
                    Some(json!({ "rehandshake_required": true })),
                )),
            )
                .into_response();
        }
        Err(McpError::Expelled(msg)) => {
            let receipt = runtime
                .session_agent_id(token)
                .and_then(|aid| runtime.latest_revocation_receipt_for_agent(&aid));
            return (
                StatusCode::FORBIDDEN,
                Json(JsonRpcResponse::err(
                    JsonValue::Null,
                    ERR_FORBIDDEN,
                    msg,
                    Some(json!({ "expelled": true, "revocation_receipt": receipt })),
                )),
            )
                .into_response();
        }
        Err(McpError::Forbidden(msg)) => {
            return (
                StatusCode::FORBIDDEN,
                Json(JsonRpcResponse::err(
                    JsonValue::Null,
                    ERR_FORBIDDEN,
                    msg,
                    None,
                )),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(JsonRpcResponse::err(
                    JsonValue::Null,
                    ERR_AUTH_REQUIRED,
                    e.to_string(),
                    None,
                )),
            )
                .into_response();
        }
    };
    let body = match axum::body::to_bytes(body_stream, MAX_MCP_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(JsonRpcResponse::err(
                    JsonValue::Null,
                    -32600,
                    "MCP request body exceeds maximum size limit",
                    None,
                )),
            )
                .into_response();
        }
    };
    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(JsonRpcResponse::err(
                    JsonValue::Null,
                    -32700,
                    format!("invalid JSON-RPC payload: {e}"),
                    None,
                )),
            )
                .into_response();
        }
    };

    let client_cp_id = headers
        .get(HEADER_CHECKPOINT_ID)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    runtime.record_mcp_request();
    let mut resp = Json(handle_mcp_request(&runtime, &caller, req).await).into_response();
    let cp = runtime.agent_checkpoint_header();
    if client_cp_id != Some(cp.checkpoint_id)
        && let Ok(encoded) = cp.encode_header_value()
        && let Ok(val) = HeaderValue::from_str(&encoded)
    {
        resp.headers_mut()
            .insert(HeaderName::from_static(HEADER_CHECKPOINT), val);
    }
    resp
}

// ---------------------------------------------------------------------------
// Separate Human Operator / Auditor Admin Router (re-exported from `crate::admin`)
// ---------------------------------------------------------------------------

pub use crate::admin::{AdminRouterConfig, build_admin_router, build_admin_router_with_config};
