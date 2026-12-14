//! MCP JSON-RPC 2.0 protocol surface, role-filtered tools, session-to-author binding,
//! and separate Agent MCP vs. Human/Auditor Admin HTTP routers (§5.2, §6.2, §7.3, §8).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State as AxumState;
use axum::http::{HeaderMap, StatusCode};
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

    pub fn err(id: JsonValue, code: i64, message: impl Into<String>, data: Option<JsonValue>) -> Self {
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NonceResponse {
    pub agent_id: AgentId,
    pub last_nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionSchemasResponse {
    pub actions: BTreeMap<String, ParamsSchema>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCommandRequest {
    pub signed_command_cbor_hex: String,
}

// ---------------------------------------------------------------------------
// JSON <-> TypedParams / Payload Helpers (Shared by SigningClient & Server)
// ---------------------------------------------------------------------------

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
            McpError::Protocol(format!("unexpected parameter `{k}` not in action params_schema"))
        })?;
        let typed = match &field_spec.ty {
            ParamType::String { .. } => {
                let s = v
                    .as_str()
                    .ok_or_else(|| McpError::Protocol(format!("param `{k}` must be a string")))?;
                TypedValue::String(s.to_owned())
            }
            ParamType::StringList { .. } => {
                let arr = v.as_array().ok_or_else(|| {
                    McpError::Protocol(format!("param `{k}` must be an array of strings"))
                })?;
                let mut list = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        McpError::Protocol(format!("items in `{k}` must be strings"))
                    })?;
                    list.push(s.to_owned());
                }
                TypedValue::StringList(list)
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
            ParamType::U64 { .. } => {
                let n = v
                    .as_u64()
                    .ok_or_else(|| McpError::Protocol(format!("param `{k}` must be an unsigned integer")))?;
                TypedValue::U64(n)
            }
            ParamType::Bool => {
                let b = v
                    .as_bool()
                    .ok_or_else(|| McpError::Protocol(format!("param `{k}` must be a boolean")))?;
                TypedValue::Bool(b)
            }
            ParamType::AgentId => {
                let s = v.as_str().ok_or_else(|| {
                    McpError::Protocol(format!("param `{k}` must be an agent_id string"))
                })?;
                TypedValue::AgentId(AgentId::new(s))
            }
            ParamType::AgentIdList { .. } => {
                let arr = v.as_array().ok_or_else(|| {
                    McpError::Protocol(format!("param `{k}` must be an array of agent_ids"))
                })?;
                let mut list = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        McpError::Protocol(format!("items in `{k}` must be agent_id strings"))
                    })?;
                    list.push(AgentId::new(s));
                }
                TypedValue::AgentIdList(list)
            }
            ParamType::EvidenceRefList => {
                let arr = v.as_array().ok_or_else(|| {
                    McpError::Protocol(format!("param `{k}` must be a list of EvidenceRef objects"))
                })?;
                let mut refs = Vec::with_capacity(arr.len());
                for item in arr {
                    refs.push(parse_evidence_ref_json(item)?);
                }
                TypedValue::EvidenceRefList(refs)
            }
            ParamType::Enum { .. } => {
                let s = v.as_str().ok_or_else(|| {
                    McpError::Protocol(format!("enum param `{k}` must be a string"))
                })?;
                TypedValue::Enum(s.to_owned())
            }
        };
        out.insert(k.clone(), typed);
    }
    Ok(out)
}

pub fn parse_evidence_ref_json(v: &JsonValue) -> McpResult<EvidenceRef> {
    let obj = v
        .as_object()
        .ok_or_else(|| McpError::Protocol("EvidenceRef must be a JSON object".into()))?;
    let uri = obj
        .get("uri")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| McpError::Protocol("EvidenceRef missing string `uri`".into()))?
        .to_owned();
    let alg_str = obj
        .get("digest_alg")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| McpError::Protocol("EvidenceRef missing `digest_alg`".into()))?;
    let digest_alg = match alg_str {
        "blake3" => DigestAlg::Blake3,
        "sha256" => DigestAlg::Sha256,
        other => {
            return Err(McpError::Protocol(format!(
                "invalid EvidenceRef.digest_alg `{other}` (expected `blake3` or `sha256`)"
            )));
        }
    };
    let digest_hex = obj
        .get("digest")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| McpError::Protocol("EvidenceRef missing 64-char hex `digest`".into()))?;
    let digest = decode_hash32(digest_hex)?;
    let media_type = obj
        .get("media_type")
        .filter(|x| !x.is_null())
        .map(|x| {
            x.as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| McpError::Protocol("EvidenceRef.media_type must be string".into()))
        })
        .transpose()?;
    let label = obj
        .get("label")
        .filter(|x| !x.is_null())
        .map(|x| {
            x.as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| McpError::Protocol("EvidenceRef.label must be string".into()))
        })
        .transpose()?;
    Ok(EvidenceRef {
        uri,
        digest_alg,
        digest,
        media_type,
        label,
    })
}

/// Parse LLM-supplied arguments for `gov_propose` into a `ProposalPayload`.
pub fn parse_propose_args(
    args: &JsonValue,
    schemas: &BTreeMap<String, ParamsSchema>,
) -> McpResult<ProposalPayload> {
    let obj = args
        .as_object()
        .ok_or_else(|| McpError::Protocol("gov_propose arguments must be a JSON object".into()))?;
    let action_type_str = obj
        .get("action_type")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| McpError::Protocol("gov_propose missing string `action_type`".into()))?;
    let schema = schemas.get(action_type_str).ok_or_else(|| {
        McpError::Protocol(format!(
            "unknown constitutional action_type `{action_type_str}`"
        ))
    })?;
    let params_obj = obj
        .get("params")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| McpError::Protocol("gov_propose missing object `params`".into()))?;
    let params = json_to_typed_params(schema, params_obj)?;
    let supersedes = obj
        .get("supersedes")
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_str()
                .map(ProposalId::new)
                .ok_or_else(|| McpError::Protocol("`supersedes` must be a string".into()))
        })
        .transpose()?;

    Ok(ProposalPayload {
        action_type: ActionType::new(action_type_str),
        params,
        supersedes,
    })
}

/// Convert a JSON value into a float-free [`CanonicalValue`] for structured ballots.
pub fn json_to_canonical_value(v: &JsonValue) -> McpResult<CanonicalValue> {
    match v {
        JsonValue::Null => Ok(CanonicalValue::Null),
        JsonValue::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        JsonValue::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(CanonicalValue::Int(i128::from(u)))
            } else if let Some(i) = n.as_i64() {
                Ok(CanonicalValue::Int(i128::from(i)))
            } else {
                Err(McpError::Protocol(format!(
                    "floating-point JSON value `{n}` is forbidden in ballots; use exact integers or strings"
                )))
            }
        }
        JsonValue::String(s) => Ok(CanonicalValue::String(s.clone())),
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_canonical_value(item)?);
            }
            Ok(CanonicalValue::Array(out))
        }
        JsonValue::Object(entries) => {
            let mut map = BTreeMap::new();
            for (k, val) in entries {
                map.insert(k.clone(), json_to_canonical_value(val)?);
            }
            Ok(CanonicalValue::Map(map))
        }
    }
}

/// Parse LLM-supplied arguments for `gov_vote` into a `VotePayload`.
///
/// Supports both discrete string choices (`BallotValue::Choice`) and float-free structured
/// JSON ballots (`BallotValue::Structured`), delegating authoritative validation to the leaf's
/// registered `VotingRulePlugin` during `apply_event`.
pub fn parse_vote_args(args: &JsonValue) -> McpResult<VotePayload> {
    let obj = args
        .as_object()
        .ok_or_else(|| McpError::Protocol("gov_vote arguments must be a JSON object".into()))?;
    let proposal_id = ProposalId::new(
        obj.get("proposal_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| McpError::Protocol("gov_vote missing string `proposal_id`".into()))?,
    );
    let sub_policy_id = obj
        .get("sub_policy_id")
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_str()
                .map(SubPolicyId::new)
                .ok_or_else(|| McpError::Protocol("`sub_policy_id` must be a string".into()))
        })
        .transpose()?;
    let raw_ballot = obj
        .get("choice")
        .or_else(|| obj.get("ballot"))
        .ok_or_else(|| McpError::Protocol("gov_vote missing `choice`".into()))?;
    let value = match raw_ballot {
        JsonValue::String(s) if !s.trim().is_empty() => BallotValue::Choice(s.clone()),
        JsonValue::String(_) => {
            return Err(McpError::Protocol(
                "gov_vote `choice` string must be non-empty".into(),
            ));
        }
        JsonValue::Null => {
            return Err(McpError::Protocol("gov_vote `choice` must not be null".into()));
        }
        other => BallotValue::Structured(json_to_canonical_value(other)?),
    };
    let reason = obj
        .get("reason")
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| McpError::Protocol("`reason` must be a string".into()))
        })
        .transpose()?;
    Ok(VotePayload {
        proposal_id,
        sub_policy_id,
        value,
        reason,
    })
}

/// Parse LLM-supplied arguments for `gov_escalate` into an `EscalatePayload`.
pub fn parse_escalate_args(args: &JsonValue) -> McpResult<EscalatePayload> {
    let obj = args
        .as_object()
        .ok_or_else(|| McpError::Protocol("gov_escalate arguments must be a JSON object".into()))?;
    let severity = obj
        .get("severity")
        .and_then(JsonValue::as_str)
        .unwrap_or("high")
        .to_owned();
    let summary = obj
        .get("summary")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| McpError::Protocol("gov_escalate missing string `summary`".into()))?
        .to_owned();
    let evidence_refs = match obj.get("evidence_refs") {
        None | Some(JsonValue::Null) => Vec::new(),
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                McpError::Protocol("`evidence_refs` must be an array of EvidenceRef".into())
            })?;
            arr.iter()
                .map(parse_evidence_ref_json)
                .collect::<McpResult<Vec<_>>>()?
        }
    };
    Ok(EscalatePayload {
        severity,
        summary,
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
    let Some(params_obj) = params.and_then(|v| v.as_object().cloned()) else {
        return JsonRpcResponse::err(id, -32602, "tools/call requires params object", None);
    };
    let Some(tool_name) = params_obj.get("name").and_then(JsonValue::as_str) else {
        return JsonRpcResponse::err(id, -32602, "tools/call missing tool `name`", None);
    };
    let arguments = params_obj
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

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
        "gov_status" => match build_agent_status_projection(&st, runtime.engine(), caller) {
            Ok(proj) => mcp_tool_ok(id, serde_json::to_value(&proj).unwrap()),
            Err(e) => mcp_tool_err(id, e),
        },
        "gov_fetch_evidence" => {
            let Some(args_obj) = arguments.as_object() else {
                return JsonRpcResponse::err(id, -32602, "gov_fetch_evidence requires object args", None);
            };
            let Some(pid) = args_obj.get("proposal_id").and_then(JsonValue::as_str) else {
                return JsonRpcResponse::err(id, -32602, "missing `proposal_id`", None);
            };
            let Some(digest) = args_obj.get("digest").and_then(JsonValue::as_str) else {
                return JsonRpcResponse::err(id, -32602, "missing `digest`", None);
            };
            match runtime
                .evidence_source()
                .fetch_for_voter(&st, caller, &ProposalId::new(pid), digest)
                .await
            {
                Ok(resp) => mcp_tool_ok(id, serde_json::to_value(&resp).unwrap()),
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
            // Extract verbatim host-signed `SignedCommand` attached by `SigningClient` in `_meta`.
            let signed_hex = params_obj
                .get("_meta")
                .and_then(|m| m.get("signed_command_cbor_hex"))
                .and_then(JsonValue::as_str);
            let Some(hex_str) = signed_hex else {
                return JsonRpcResponse::err(
                    id,
                    ERR_AUTH_REQUIRED,
                    format!(
                        "mutation `{tool_name}` requires a host-signed SignedCommand envelope (route via `governor proxy` or `governor signer`)"
                    ),
                    None,
                );
            };
            let raw = match hex::decode(hex_str) {
                Ok(b) => b,
                Err(e) => {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        format!("invalid signed_command_cbor_hex: {e}"),
                        None,
                    );
                }
            };
            let cmd: SignedCommand = match from_cbor(&raw) {
                Ok(c) => c,
                Err(e) => {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        format!("failed decoding SignedCommand CBOR: {e}"),
                        None,
                    );
                }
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

            let now = unix_now_secs();
            match runtime.submit_signed_command(cmd, now).await {
                Ok(commit) => {
                    // Return clean, seq-free acknowledgement to the agent (§6.2).
                    let body = match tool_name {
                        "gov_propose" => {
                            let proposal_id = format!("prop-{}", commit.event.seq);
                            json!({
                                "accepted": true,
                                "proposal_id": proposal_id,
                                "timestamp": commit.event.timestamp,
                            })
                        }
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
                        "gov_escalate" => {
                            json!({
                                "accepted": true,
                                "escalated": true,
                                "timestamp": commit.event.timestamp,
                            })
                        }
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
    let structured = json!({
        "error": err.to_string(),
    });
    JsonRpcResponse::ok(
        id,
        json!({
            "content": [{ "type": "text", "text": err.to_string() }],
            "structuredContent": structured,
            "isError": true
        }),
    )
}

// ---------------------------------------------------------------------------
// Axum HTTP Routers: Agent MCP Surface vs. Separate Admin/Auditor Surface
// ---------------------------------------------------------------------------

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers.get("x-governor-session").and_then(|h| h.to_str().ok()) {
        return Some(v.trim().to_owned());
    }
    let auth = headers.get("authorization")?.to_str().ok()?;
    auth.strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(|s| s.trim().to_owned())
}

fn error_response(err: McpError) -> Response {
    let status = match &err {
        McpError::Auth(_) => StatusCode::UNAUTHORIZED,
        McpError::RehandshakeRequired(_) => StatusCode::CONFLICT,
        McpError::Forbidden(_) => StatusCode::FORBIDDEN,
        McpError::Protocol(_) | McpError::Config(_) | McpError::Core(_) | McpError::Evidence(_) => {
            StatusCode::BAD_REQUEST
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let code = match &err {
        McpError::RehandshakeRequired(_) => "rehandshake_required",
        McpError::Auth(_) => "unauthorized",
        McpError::Forbidden(_) => "forbidden",
        _ => "error",
    };
    (status, Json(json!({ "code": code, "error": err.to_string() }))).into_response()
}

/// Build the agent-facing MCP HTTP router (`governor serve --bind ...`).
/// Never exposes admin/auditor controls, raw `seq`, raw checkpoints, or unredacted state.
pub fn build_agent_router(runtime: Arc<GovernorRuntime>) -> Router {
    Router::new()
        .route("/auth/challenge", post(agent_auth_challenge))
        .route("/auth/verify", post(agent_auth_verify))
        .route("/agent/checkpoint", get(agent_get_checkpoint))
        .route("/agent/nonce", get(agent_get_nonce))
        .route("/agent/schema", get(agent_get_schema))
        .route("/mcp", post(agent_mcp_endpoint))
        .with_state(runtime)
}

async fn agent_auth_challenge(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Json(req): Json<ChallengeRequest>,
) -> Response {
    match runtime.issue_auth_challenge(req.agent_id, unix_now_secs()) {
        Ok((challenge_id, challenge, expires_at)) => Json(ChallengeResponse {
            challenge_id,
            challenge_hex: hex::encode(challenge),
            expires_at,
        })
        .into_response(),
        Err(e) => error_response(e),
    }
}

async fn agent_auth_verify(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Json(req): Json<VerifyRequest>,
) -> Response {
    let sig = match hex::decode(&req.signature_hex) {
        Ok(b) => b,
        Err(e) => return error_response(McpError::Auth(format!("invalid signature_hex: {e}"))),
    };
    match runtime.verify_auth_challenge(&req.agent_id, &req.challenge_id, &sig, unix_now_secs()) {
        Ok((session, last_nonce, agent_checkpoint)) => Json(VerifyResponse {
            session_token: session.session_token,
            agent_id: session.agent_id,
            last_nonce,
            agent_checkpoint,
        })
        .into_response(),
        Err(e) => error_response(e),
    }
}

async fn agent_get_checkpoint(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    headers: HeaderMap,
) -> Response {
    let Some(token) = extract_bearer(&headers) else {
        return error_response(McpError::Auth("missing session token".into()));
    };
    match runtime.authenticate_session(&token) {
        Ok(_) => Json(runtime.agent_checkpoint_header()).into_response(),
        Err(e) => error_response(e),
    }
}

async fn agent_get_nonce(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    headers: HeaderMap,
) -> Response {
    let Some(token) = extract_bearer(&headers) else {
        return error_response(McpError::Auth("missing session token".into()));
    };
    match runtime.authenticate_session(&token) {
        Ok(agent_id) => {
            let st = runtime.state_snapshot();
            let last_nonce = st.last_nonce(&EventAuthor::Agent(agent_id.clone()));
            Json(NonceResponse {
                agent_id,
                last_nonce,
            })
            .into_response()
        }
        Err(e) => error_response(e),
    }
}

async fn agent_get_schema(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    headers: HeaderMap,
) -> Response {
    let Some(token) = extract_bearer(&headers) else {
        return error_response(McpError::Auth("missing session token".into()));
    };
    match runtime.authenticate_session(&token) {
        Ok(_) => {
            let st = runtime.state_snapshot();
            let Ok(constitution) = st.constitution() else {
                return error_response(McpError::Config("uninitialized".into()));
            };
            let actions = constitution
                .actions
                .iter()
                .map(|(k, spec)| (k.as_str().to_owned(), spec.params_schema.clone()))
                .collect();
            Json(ActionSchemasResponse { actions }).into_response()
        }
        Err(e) => error_response(e),
    }
}

async fn agent_mcp_endpoint(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    let id = req.id.clone().unwrap_or(JsonValue::Null);
    let Some(token) = extract_bearer(&headers) else {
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
    let caller = match runtime.authenticate_session(&token) {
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
                Json(JsonRpcResponse::err(id, ERR_FORBIDDEN, msg, None)),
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

    let resp = handle_mcp_request(&runtime, &caller, req).await;
    Json(resp).into_response()
}

// ---------------------------------------------------------------------------
// Separate Human Operator / Auditor Admin Router (§6.2, §8)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct AdminState {
    runtime: Arc<GovernorRuntime>,
    admin_token: Option<String>,
}

fn check_admin_auth(state: &AdminState, headers: &HeaderMap) -> Result<(), Response> {
    if let Some(ref expected) = state.admin_token {
        let provided = extract_bearer(headers);
        if provided.as_deref() != Some(expected.as_str()) {
            return Err(error_response(McpError::Auth(
                "invalid or missing admin bearer token".into(),
            )));
        }
    }
    Ok(())
}

/// Build the separate human operator / auditor HTTP router (`governor serve --admin-bind ...`).
pub fn build_admin_router(runtime: Arc<GovernorRuntime>, admin_token: Option<String>) -> Router {
    let st = AdminState {
        runtime,
        admin_token,
    };
    Router::new()
        .route("/admin/health", get(admin_health))
        .route("/admin/events", get(admin_events))
        .route("/admin/state", get(admin_state))
        .route("/admin/checkpoints", get(admin_checkpoints))
        .route("/admin/verify", get(admin_verify))
        .route("/admin/alerts", get(admin_alerts))
        .route("/admin/revocations", get(admin_revocations))
        .route("/admin/command", post(admin_submit_command))
        .with_state(st)
}

async fn admin_health(AxumState(st): AxumState<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let snap = st.runtime.state_snapshot();
    let root = snap.state_root_hash().map(hex::encode).unwrap_or_default();
    Json(json!({
        "mode": snap.mode,
        "last_seq": snap.last_seq,
        "head_hash_hex": hex::encode(snap.head_hash.0),
        "state_root_hash_hex": root,
        "last_checkpoint_id": snap.last_checkpoint_id,
        "agent_count": snap.org_graph.agents.len(),
        "proposal_count": snap.proposals.len(),
        "pending_effects_count": snap.pending_effects.len(),
    }))
    .into_response()
}

async fn admin_events(AxumState(st): AxumState<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.runtime.store().load_all_events() {
        Ok(events) => {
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
            Json(json!({ "events": items })).into_response()
        }
        Err(e) => error_response(e),
    }
}

async fn admin_state(AxumState(st): AxumState<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let snap = st.runtime.state_snapshot();
    Json(snap).into_response()
}

async fn admin_checkpoints(AxumState(st): AxumState<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st
        .runtime
        .store()
        .load_all_events()
        .and_then(|evs| extract_raw_checkpoints(&evs))
    {
        Ok(cps) => Json(json!({ "checkpoints": cps })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn admin_verify(AxumState(st): AxumState<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.runtime.store().verify_ledger(st.runtime.engine()) {
        Ok(report) => Json(report).into_response(),
        Err(e) => error_response(e),
    }
}

async fn admin_alerts(AxumState(st): AxumState<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.runtime.store().list_alerts(100) {
        Ok(alerts) => Json(json!({ "alerts": alerts })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn admin_revocations(AxumState(st): AxumState<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.runtime.store().list_revocation_receipts() {
        Ok(receipts) => Json(json!({ "revocations": receipts })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn admin_submit_command(
    AxumState(st): AxumState<AdminState>,
    headers: HeaderMap,
    Json(req): Json<AdminCommandRequest>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let raw = match hex::decode(&req.signed_command_cbor_hex) {
        Ok(b) => b,
        Err(e) => return error_response(McpError::Protocol(format!("invalid CBOR hex: {e}"))),
    };
    let cmd: SignedCommand = match from_cbor(&raw) {
        Ok(c) => c,
        Err(e) => return error_response(McpError::Protocol(format!("invalid SignedCommand: {e}"))),
    };
    // Admin endpoint only accepts HumanRoot commands.
    if !matches!(cmd.author, EventAuthor::HumanRoot(_)) {
        return error_response(McpError::Forbidden(
            "admin/command endpoint only accepts HumanRoot-signed commands".into(),
        ));
    }
    match st.runtime.submit_signed_command(cmd, unix_now_secs()).await {
        Ok(commit) => Json(json!({
            "accepted": true,
            "seq": commit.event.seq,
            "event_hash_hex": hex::encode(commit.event_hash),
            "timestamp": commit.event.timestamp,
        }))
        .into_response(),
        Err(e) => error_response(e),
    }
}
