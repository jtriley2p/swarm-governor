//! MCP JSON-RPC 2.0 protocol surface, role-filtered tools, session-to-author binding,
//! and separate Agent MCP vs. Human/Auditor Admin HTTP routers (§5.2, §6.2, §7.3, §8).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{FromRequestParts, Request, State as AxumState};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use governor_core::payloads::{EscalatePayload, ProposalPayload, VotePayload};
use governor_core::{
    ActionType, AgentId, BallotValue, CanonicalValue, DigestAlg, EventAuthor, EventKind,
    EvidenceRef, ParamType, ParamsSchema, ProposalId, SignedCommand, SubPolicyId, TypedParams,
    TypedValue, from_cbor, to_canonical_cbor,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};

use crate::error::{McpError, McpResult};
use crate::keys::{AgentCheckpointHeader, decode_hash32};
use crate::projection::{build_agent_status_projection, visible_tools_for_agent};
use crate::runtime::{GovernorRuntime, extract_raw_checkpoints, unix_now_secs};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const ERR_REHANDSHAKE_REQUIRED: i64 = -32001;
pub const ERR_AUTH_REQUIRED: i64 = -32002;
pub const ERR_FORBIDDEN: i64 = -32003;
/// Compact base64-CBOR signed `AgentCheckpointHeader` piggybacked on `POST /mcp` responses
/// whenever the client's known checkpoint ID is absent or behind the server's latest checkpoint.
pub const HEADER_CHECKPOINT: &str = "x-governor-checkpoint";
/// Optional client request header carrying its latest locally-verified `checkpoint_id`.
pub const HEADER_CHECKPOINT_ID: &str = "x-governor-checkpoint-id";

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 & Auth Wire Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<JsonValue>,
    pub method: String,
    #[serde(default)]
    pub params: Option<JsonValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<JsonValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: JsonValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<JsonValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: JsonValue, result: JsonValue) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: Some(result),
            error: None,
        }
    }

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeRequest {
    pub agent_id: AgentId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub challenge_hex: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRequest {
    pub agent_id: AgentId,
    pub challenge_id: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyResponse {
    pub session_token: String,
    pub agent_id: AgentId,
    pub last_nonce: u64,
    pub agent_checkpoint: AgentCheckpointHeader,
    pub actions: BTreeMap<String, ParamsSchema>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NonceResponse {
    pub agent_id: AgentId,
    pub last_nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCommandRequest {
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

/// Encode JSON `params` into `governor_core::TypedParams` guided by the constitutional `ParamsSchema`.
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
            ParamType::StringList { .. } => TypedValue::StringList(
                serde_json::from_value(v.clone()).map_err(|_| {
                    McpError::Protocol(format!("param `{k}` must be an array of strings"))
                })?,
            ),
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
            ParamType::AgentId => TypedValue::AgentId(AgentId::new(v.as_str().ok_or_else(
                || McpError::Protocol(format!("param `{k}` must be an agent_id string")),
            )?)),
            ParamType::AgentIdList { .. } => TypedValue::AgentIdList(
                serde_json::from_value(v.clone()).map_err(|_| {
                    McpError::Protocol(format!("param `{k}` must be an array of agent_ids"))
                })?,
            ),
            ParamType::EvidenceRefList => {
                let arr = v.as_array().ok_or_else(|| {
                    McpError::Protocol(format!(
                        "param `{k}` must be a list of EvidenceRef objects"
                    ))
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
    Ok(VotePayload {
        proposal_id: parsed.proposal_id,
        sub_policy_id: parsed.sub_policy_id,
        value,
        reason: parsed.reason,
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
                    "reason": { "type": ["string", "null"], "description": "Required non-empty trimmed rationale for choices listed in the seat's `requires_reason_for`; optional otherwise." }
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
                    "name": "governor-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "notifications/initialized" | "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => {
            let st = runtime.state_snapshot();
            let names = visible_tools_for_agent(
                &st,
                caller,
                runtime.evidence_source().is_configured(),
            );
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
        .and_then(|v| serde_json::from_value(v).map_err(|e| format!("invalid tools/call params: {e}")))
    {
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

fn mcp_tool_err(id: JsonValue, err: McpError) -> JsonRpcResponse {
    let msg = err.to_string();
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
        let (status, code) = match &self {
            Self::Auth(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::RehandshakeRequired(_) => (StatusCode::CONFLICT, "rehandshake_required"),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            Self::Protocol(_) | Self::Config(_) | Self::Core(_) | Self::Evidence(_) => {
                (StatusCode::BAD_REQUEST, "error")
            }
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "error"),
        };
        (status, Json(json!({ "code": code, "error": self.to_string() }))).into_response()
    }
}

pub(crate) fn extract_bearer_header(headers: &HeaderMap) -> Option<&str> {
    let auth = headers.get("authorization")?.to_str().ok()?;
    auth.strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(str::trim)
}

fn extract_session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-governor-session")
        .and_then(|h| h.to_str().ok())
        .map(str::trim)
        .or_else(|| extract_bearer_header(headers))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

/// Build the agent-facing MCP HTTP router (`governor serve --bind ...`).
/// Never exposes admin/auditor controls, raw `seq`, raw checkpoints, or unredacted state.
pub fn build_agent_router(runtime: Arc<GovernorRuntime>) -> Router {
    Router::new()
        .route("/auth/challenge", post(agent_auth_challenge))
        .route("/auth/verify", post(agent_auth_verify))
        .route("/agent/checkpoint", get(agent_get_checkpoint))
        .route("/agent/nonce", get(agent_get_nonce))
        .route("/mcp", post(agent_mcp_endpoint))
        .with_state(runtime)
}

async fn agent_auth_challenge(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Json(req): Json<ChallengeRequest>,
) -> McpResult<Json<ChallengeResponse>> {
    let (challenge_id, challenge, expires_at) =
        runtime.issue_auth_challenge(req.agent_id, unix_now_secs())?;
    Ok(Json(ChallengeResponse {
        challenge_id,
        challenge_hex: hex::encode(challenge),
        expires_at,
    }))
}

async fn agent_auth_verify(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Json(req): Json<VerifyRequest>,
) -> McpResult<Json<VerifyResponse>> {
    let sig = hex::decode(&req.signature_hex)
        .map_err(|e| McpError::Auth(format!("invalid signature_hex: {e}")))?;
    let (session, last_nonce, agent_checkpoint) = runtime.verify_auth_challenge(
        &req.agent_id,
        &req.challenge_id,
        &sig,
        unix_now_secs(),
    )?;
    let st = runtime.state_snapshot();
    let constitution = st
        .constitution()
        .map_err(|_| McpError::Config("uninitialized".into()))?;
    let actions = constitution
        .actions
        .iter()
        .map(|(k, spec)| (k.as_str().to_owned(), spec.params_schema.clone()))
        .collect();
    Ok(Json(VerifyResponse {
        session_token: session.session_token,
        agent_id: session.agent_id,
        last_nonce,
        agent_checkpoint,
        actions,
    }))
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
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    let id = req.id.clone().unwrap_or(JsonValue::Null);
    let Some(token) = extract_session_token(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(JsonRpcResponse::err(
                id,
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
                    id,
                    ERR_REHANDSHAKE_REQUIRED,
                    msg,
                    Some(json!({ "rehandshake_required": true })),
                )),
            )
                .into_response();
        }
        Err(McpError::Forbidden(msg)) => {
            return (
                StatusCode::FORBIDDEN,
                Json(JsonRpcResponse::err(
                    id,
                    ERR_FORBIDDEN,
                    msg,
                    Some(json!({ "expelled": true })),
                )),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(JsonRpcResponse::err(
                    id,
                    ERR_AUTH_REQUIRED,
                    e.to_string(),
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
// Separate Human Operator / Auditor Admin Router (§6.2, §8)
// ---------------------------------------------------------------------------

async fn admin_auth_middleware(
    AxumState(expected_token): AxumState<Option<String>>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(ref expected) = expected_token {
        let authorized = extract_session_token(req.headers())
            .is_some_and(|provided| constant_time_eq(provided.as_bytes(), expected.as_bytes()));
        if !authorized {
            return McpError::Auth("invalid or missing admin bearer token".into()).into_response();
        }
    }
    next.run(req).await
}

/// Build the separate human operator / auditor HTTP router (`governor serve --admin-bind ...`).
pub fn build_admin_router(runtime: Arc<GovernorRuntime>, admin_token: Option<String>) -> Router {
    let normalized_token = admin_token.and_then(|t| {
        let trimmed = t.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    });
    Router::new()
        .route("/admin/health", get(admin_health))
        .route("/admin/events", get(admin_events))
        .route("/admin/state", get(admin_state))
        .route("/admin/checkpoints", get(admin_checkpoints))
        .route("/admin/verify", get(admin_verify))
        .route("/admin/alerts", get(admin_alerts))
        .route("/admin/revocations", get(admin_revocations))
        .route("/admin/command", post(admin_submit_command))
        .layer(middleware::from_fn_with_state(
            normalized_token,
            admin_auth_middleware,
        ))
        .with_state(runtime)
}

async fn admin_health(AxumState(runtime): AxumState<Arc<GovernorRuntime>>) -> Json<JsonValue> {
    let snap = runtime.state_snapshot();
    let root = snap.state_root_hash().map(hex::encode).unwrap_or_default();
    Json(json!({
        "mode": snap.mode,
        "last_seq": snap.last_seq,
        "head_hash_hex": hex::encode(snap.head_hash.0),
        "state_root_hash_hex": root,
        "last_checkpoint_id": snap.last_checkpoint_id,
        "agent_count": snap.org_graph.agents.len(),
        "proposal_count": snap.proposal_count(),
        "pending_effects_count": snap.pending_effects.len(),
    }))
}

async fn admin_events(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> McpResult<Json<JsonValue>> {
    let events = runtime.store().load_all_events()?;
    let items: Vec<JsonValue> = events
        .iter()
        .map(|ev| {
            let cbor_hex = to_canonical_cbor(ev).map(hex::encode).unwrap_or_default();
            json!({
                "seq": ev.seq,
                "prev_hash_hex": hex::encode(ev.prev_hash),
                "timestamp": ev.timestamp,
                "author": ev.command.author.to_string(),
                "author_nonce": ev.command.author_nonce,
                "kind": ev.command.kind,
                "cbor_hex": cbor_hex,
            })
        })
        .collect();
    Ok(Json(json!({ "events": items })))
}

async fn admin_state(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> McpResult<Json<JsonValue>> {
    let snap = runtime.state_snapshot();
    // Project `State` into JSON-safe maps (converting non-string map keys `EventAuthor` and
    // `CommandId` into canonical string keys so `serde_json` succeeds on every initialized state).
    let author_nonces: BTreeMap<String, u64> = snap
        .author_nonces
        .iter()
        .map(|(author, &nonce)| (author.to_string(), nonce))
        .collect();
    let pending_effects: BTreeMap<String, &governor_core::PendingEffect> = snap
        .pending_effects
        .iter()
        .map(|(cmd_id, eff)| (cmd_id.to_string(), eff))
        .collect();
    let resolved_proposals: BTreeMap<String, &governor_core::ProposalState> = snap
        .resolved_proposals()
        .map(|(pid, prop)| (pid.as_str().to_owned(), prop))
        .collect();
    let recent_checkpoints: Vec<String> = snap
        .recent_checkpoints
        .iter()
        .map(|h| hex::encode(h.0))
        .collect();
    let module_state: BTreeMap<String, String> = snap
        .module_state
        .iter()
        .map(|(k, v)| (k.clone(), hex::encode(v.as_slice())))
        .collect();
    let state_root_hash_hex = snap.state_root_hash().map(hex::encode).unwrap_or_default();

    Ok(Json(json!({
        "last_seq": snap.last_seq,
        "head_hash_hex": hex::encode(snap.head_hash.0),
        "state_root_hash_hex": state_root_hash_hex,
        "last_timestamp": snap.last_timestamp,
        "mode": snap.mode,
        "paused_at": snap.paused_at,
        "constitution": snap.constitution().ok(),
        "constitution_hash_hex": snap.constitution_hash().map(hex::encode),
        "org_graph": snap.org_graph,
        "revoked_pubkeys": snap.revoked_pubkeys,
        "author_nonces": author_nonces,
        "recent_checkpoints": recent_checkpoints,
        "last_checkpoint_id": snap.last_checkpoint_id,
        "pending_proposals": snap.pending_proposals,
        "resolved_proposals": resolved_proposals,
        "resolved_proposals_digest_hex": hex::encode(snap.resolved_proposals_digest()),
        "escalation_history": snap.escalation_history,
        "pending_effects": pending_effects,
        "module_state_cbor_hex": module_state,
    })))
}

async fn admin_checkpoints(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> McpResult<Json<JsonValue>> {
    let events = runtime.store().load_all_events()?;
    let cps = extract_raw_checkpoints(&events)?;
    Ok(Json(json!({ "checkpoints": cps })))
}

async fn admin_verify(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> McpResult<Json<crate::store::VerificationReport>> {
    Ok(Json(runtime.store().verify_ledger(runtime.engine())?))
}

async fn admin_alerts(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> McpResult<Json<JsonValue>> {
    let alerts = runtime.store().list_alerts(100)?;
    Ok(Json(json!({ "alerts": alerts })))
}

async fn admin_revocations(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> McpResult<Json<JsonValue>> {
    let receipts = runtime.store().list_revocation_receipts()?;
    Ok(Json(json!({ "revocations": receipts })))
}

async fn admin_submit_command(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Json(req): Json<AdminCommandRequest>,
) -> McpResult<Json<JsonValue>> {
    let raw = hex::decode(&req.signed_command_cbor_hex)
        .map_err(|e| McpError::Protocol(format!("invalid CBOR hex: {e}")))?;
    let cmd: SignedCommand = from_cbor(&raw)
        .map_err(|e| McpError::Protocol(format!("invalid SignedCommand: {e}")))?;
    if !matches!(cmd.author, EventAuthor::HumanRoot(_)) {
        return Err(McpError::Forbidden(
            "admin/command endpoint only accepts HumanRoot-signed commands".into(),
        ));
    }
    let commit = runtime.submit_signed_command(cmd, unix_now_secs()).await?;
    Ok(Json(json!({
        "accepted": true,
        "seq": commit.event.seq,
        "event_hash_hex": hex::encode(commit.event_hash),
        "timestamp": commit.event.timestamp,
    })))
}
