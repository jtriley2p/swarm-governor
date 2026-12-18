//! Host-side [`SigningClient`] shared by `governor proxy` and `governor signer`.
//!
//! Manages one authenticated upstream MCP session per `AgentId`: performs cryptographic
//! challenge-response handshakes, serializes sequential nonces with startup/error recovery,
//! verifies piggybacked [`AgentCheckpointHeader`]s monotonically against the pinned server key,
//! wraps mutation tool calls in canonical `SignedCommand` envelopes, and folds verified
//! `governor_health` into `gov_status` responses.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value as JsonValue, json};
use swarm_governor_core::{
    AgentId, CanonicalBytes, EventAuthor, EventKind, ParamsSchema, PublicKey, SignedCommand,
    to_canonical_cbor,
};
use tokio::sync::Mutex;

use crate::error::{McpError, McpResult};
use crate::keys::{
    AgentCheckpointHeader, KeyBackend, RevocationReceipt, decode_hash32, session_auth_signing_bytes,
};
use crate::mcp::{
    ChallengeRequest, ChallengeResponse, ERR_AUTH_REQUIRED, ERR_FORBIDDEN,
    ERR_REHANDSHAKE_REQUIRED, HEADER_CHECKPOINT, HEADER_CHECKPOINT_ID, JsonRpcRequest,
    JsonRpcResponse, NonceResponse, VerifyRequest, VerifyResponse, parse_escalate_args,
    parse_propose_args, parse_vote_args,
};

type ExpelledHook = Arc<dyn Fn(&AgentId) + Send + Sync>;
type RehandshakeHook = Arc<dyn Fn(&AgentId) + Send + Sync>;

/// Hard upper bound on upstream HTTP response body bytes buffered by `SigningClient`.
/// Prevents a malicious or MITM upstream server from OOM-killing `governor signer`.
pub const MAX_UPSTREAM_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERROR_PREVIEW_BYTES: usize = 512;

async fn read_bounded_http_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> McpResult<Vec<u8>> {
    if let Some(content_len) = resp.content_length()
        && content_len > max_bytes as u64
    {
        return Err(McpError::Protocol(format!(
            "{label} response exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(64 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| McpError::Protocol(format!("failed reading {label} response body: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(McpError::Protocol(format!(
                "{label} response exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn truncate_error_preview(bytes: &[u8]) -> String {
    let slice = if bytes.len() > MAX_ERROR_PREVIEW_BYTES {
        &bytes[..MAX_ERROR_PREVIEW_BYTES]
    } else {
        bytes
    };
    let mut out = String::from_utf8_lossy(slice).into_owned();
    if bytes.len() > MAX_ERROR_PREVIEW_BYTES {
        out.push_str("...[truncated]");
    }
    out
}

struct ClientInner {
    session_token: Option<String>,
    last_nonce: u64,
    verified_checkpoint: Option<AgentCheckpointHeader>,
    action_schemas: BTreeMap<String, ParamsSchema>,
}

/// Host-side PQC signing client maintaining one dedicated upstream MCP session for one `AgentId`.
pub struct SigningClient {
    agent_id: AgentId,
    server_url: String,
    pinned_server_pubkey: PublicKey,
    key_backend: Arc<dyn KeyBackend>,
    http: reqwest::Client,
    inner: Mutex<ClientInner>,
    on_expelled: Option<ExpelledHook>,
    on_rehandshake: Option<RehandshakeHook>,
}

impl SigningClient {
    /// Construct a signing client for `agent_id` talking to `server_url`, pinning
    /// `pinned_server_pubkey` for checkpoint and revocation-receipt verification.
    pub fn new(
        agent_id: AgentId,
        server_url: impl Into<String>,
        pinned_server_pubkey: PublicKey,
        key_backend: Arc<dyn KeyBackend>,
    ) -> McpResult<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| McpError::Protocol(format!("failed building HTTP client: {e}")))?;
        Ok(Self {
            agent_id,
            server_url: server_url.into().trim_end_matches('/').to_owned(),
            pinned_server_pubkey,
            key_backend,
            http,
            inner: Mutex::new(ClientInner {
                session_token: None,
                last_nonce: 0,
                verified_checkpoint: None,
                action_schemas: BTreeMap::new(),
            }),
            on_expelled: None,
            on_rehandshake: None,
        })
    }

    /// Attach a reactive callback invoked if the server reports this agent is permanently expelled.
    pub fn with_expelled_hook(mut self, hook: ExpelledHook) -> Self {
        self.on_expelled = Some(hook);
        self
    }

    /// Attach a reactive callback invoked before re-handshaking after a key rotation
    /// (`ERR_REHANDSHAKE_REQUIRED`), allowing callers such as `MultiplexedSigner` to reload
    /// updated key material from disk before authenticating.
    pub fn with_rehandshake_hook(mut self, hook: RehandshakeHook) -> Self {
        self.on_rehandshake = Some(hook);
        self
    }

    /// Borrow the bound [`AgentId`] for this signing client.
    pub fn agent_id(&self) -> &AgentId {
        &self.agent_id
    }

    fn trigger_expelled_hook(&self) {
        if let Some(ref hook) = self.on_expelled {
            hook(&self.agent_id);
        }
    }

    /// Force-clear cached session state so the next call re-handshakes (e.g., after `RotateAgentKey`).
    pub async fn invalidate_session(&self) {
        self.inner.lock().await.session_token = None;
    }

    /// Perform ML-DSA-65 challenge-response handshake, recover `last_nonce`, fetch action schemas,
    /// and verify the initial `AgentCheckpointHeader` against `pinned_server_pubkey`.
    pub async fn connect_and_authenticate(&self) -> McpResult<()> {
        let mut guard = self.inner.lock().await;
        self.authenticate_locked(&mut guard).await
    }

    /// Verify that an HTTP/JSON-RPC expulsion claim carries a cryptographically valid
    /// server-signed [`RevocationReceipt`] bound to `self.agent_id` (and current pubkey if still
    /// present in `self.keys`) before allowing destructive key zeroization.
    fn verify_revocation_receipt_value(&self, val: &JsonValue) -> bool {
        let receipt_val = val.get("revocation_receipt").or_else(|| {
            val.get("error")
                .and_then(|e| e.get("data"))
                .and_then(|d| d.get("revocation_receipt"))
        });
        let Some(receipt_val) = receipt_val else {
            return false;
        };
        let Ok(receipt) = serde_json::from_value::<RevocationReceipt>(receipt_val.clone()) else {
            return false;
        };
        if receipt.agent_id != self.agent_id {
            return false;
        }
        if let Ok(seed) = self.key_backend.get_agent_key(&self.agent_id) {
            let current_pk = seed.public_key();
            if receipt.pubkey_alg != current_pk.alg()
                || receipt.pubkey_hex != hex::encode(current_pk.as_bytes())
            {
                return false;
            }
        }
        receipt.verify(&self.pinned_server_pubkey).is_ok()
    }

    fn verify_expelled_body(&self, body: &str) -> bool {
        let Ok(val) = serde_json::from_str::<JsonValue>(body) else {
            return false;
        };
        is_structured_expelled_value(&val) && self.verify_revocation_receipt_value(&val)
    }

    fn verify_expelled_jsonrpc(&self, resp: &JsonRpcResponse) -> bool {
        if !resp.is_expelled() {
            return false;
        }
        let Some(data) = resp.error.as_ref().and_then(|e| e.data.as_ref()) else {
            return false;
        };
        self.verify_revocation_receipt_value(data)
    }

    async fn decode_http_json<T: DeserializeOwned>(
        &self,
        resp: reqwest::Response,
        label: &str,
    ) -> McpResult<T> {
        let status = resp.status();
        if status == reqwest::StatusCode::CONFLICT {
            return Err(McpError::RehandshakeRequired(
                "session requires re-handshake".into(),
            ));
        }
        let body_bytes = read_bounded_http_body(resp, MAX_UPSTREAM_RESPONSE_BYTES, label).await?;
        if status == reqwest::StatusCode::FORBIDDEN {
            let txt = String::from_utf8_lossy(&body_bytes);
            let preview = truncate_error_preview(&body_bytes);
            if self.verify_expelled_body(&txt) {
                return Err(McpError::Expelled(format!("{label} forbidden: {preview}")));
            }
            if is_structured_expelled_body(&txt) {
                tracing::warn!(
                    agent_id = %self.agent_id,
                    label,
                    "ignoring unverified expelled claim without valid server-signed RevocationReceipt"
                );
            }
            return Err(McpError::Forbidden(format!("{label} forbidden: {preview}")));
        }
        if !status.is_success() {
            let preview = truncate_error_preview(&body_bytes);
            return Err(McpError::Auth(format!(
                "{label} rejected ({status}): {preview}"
            )));
        }
        serde_json::from_slice(&body_bytes)
            .map_err(|e| McpError::Protocol(format!("invalid {label} response: {e}")))
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        token: Option<&str>,
        body: &Req,
        label: &str,
    ) -> McpResult<Resp> {
        let mut req = self
            .http
            .post(format!("{}{path}", self.server_url))
            .json(body);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| McpError::Protocol(format!("{label} request failed: {e}")))?;
        self.decode_http_json(resp, label).await
    }

    async fn get_json<Resp: DeserializeOwned>(
        &self,
        path: &str,
        token: &str,
        label: &str,
    ) -> McpResult<Resp> {
        let resp = self
            .http
            .get(format!("{}{path}", self.server_url))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| McpError::Protocol(format!("{label} request failed: {e}")))?;
        self.decode_http_json(resp, label).await
    }

    async fn authenticate_locked(&self, inner: &mut ClientInner) -> McpResult<()> {
        let seed = self.key_backend.get_agent_key(&self.agent_id)?;

        // 1. Request random challenge nonce.
        let challenge: ChallengeResponse = self
            .post_json(
                "/auth/challenge",
                None,
                &ChallengeRequest {
                    agent_id: self.agent_id.clone(),
                },
                "auth challenge",
            )
            .await?;

        // 2. Sign CanonicalCBOR(domain="governor.session_auth.v1", agent_id, challenge).
        let challenge_bytes = decode_hash32(&challenge.challenge_hex)?;
        let sign_msg = session_auth_signing_bytes(&self.agent_id, challenge_bytes)?;
        let sig = seed.sign_raw(&sign_msg);

        // 3. Exchange signed challenge for session token, last_nonce, and agent checkpoint header.
        let verified: VerifyResponse = self
            .post_json(
                "/auth/verify",
                None,
                &VerifyRequest {
                    agent_id: self.agent_id.clone(),
                    challenge_id: challenge.challenge_id,
                    signature_hex: hex::encode(sig),
                },
                "auth verify",
            )
            .await?;

        // 4. Verify server's compact agent checkpoint header locally against pinned `server_pubkey`
        //    and enforce monotonicity against any previously verified checkpoint.
        verified
            .agent_checkpoint
            .verify(&self.pinned_server_pubkey)
            .map_err(|e| McpError::CheckpointInvalid(e.to_string()))?;
        validate_checkpoint_monotonicity(
            inner.verified_checkpoint.as_ref(),
            &verified.agent_checkpoint,
        )?;

        inner.action_schemas = verified.actions;
        inner.session_token = Some(verified.session_token);
        inner.last_nonce = verified.last_nonce;
        inner.verified_checkpoint = Some(verified.agent_checkpoint);
        Ok(())
    }

    async fn recover_nonce_locked(&self, inner: &mut ClientInner) -> McpResult<u64> {
        let token = inner
            .session_token
            .as_deref()
            .ok_or_else(|| McpError::Auth("not authenticated".into()))?;
        if let Ok(nr) = self
            .get_json::<NonceResponse>("/agent/nonce", token, "nonce recovery")
            .await
        {
            inner.last_nonce = nr.last_nonce;
        }
        Ok(inner.last_nonce)
    }

    /// Process a single LLM-facing MCP JSON-RPC 2.0 request transparently:
    /// - Serializes outgoing requests per `agent_id` (ensuring strict sequential nonces)
    /// - Signs mutations (`gov_propose`, `gov_vote`, `gov_escalate`) as `SignedCommand` envelopes
    /// - Verifies agent checkpoint locally and folds `governor_health` into `gov_status`
    /// - Retries once automatically after re-handshake if the agent's key was rotated
    pub async fn handle_jsonrpc(&self, req: JsonRpcRequest) -> JsonRpcResponse {
        let id = req.id.clone().unwrap_or(JsonValue::Null);
        let mut guard = self.inner.lock().await;

        if guard.session_token.is_none()
            && let Err(e) = self.authenticate_locked(&mut guard).await
        {
            return self.auth_err_response(id, e);
        }

        // Try once; if server indicates re-handshake required or returns a fresher verified
        // checkpoint on a stale-checkpoint rejection, retry once automatically.
        for attempt in 0..2 {
            let outcome = self.dispatch_once_locked(&mut guard, &req).await;
            let needs_rehandshake = match &outcome {
                Ok((resp, _)) => resp.error.as_ref().is_some_and(|e| {
                    e.code == ERR_REHANDSHAKE_REQUIRED || e.code == ERR_AUTH_REQUIRED
                }),
                Err(McpError::RehandshakeRequired(_)) | Err(McpError::Auth(_)) => true,
                Err(_) => false,
            };

            if needs_rehandshake && attempt == 0 {
                if let Some(ref hook) = self.on_rehandshake {
                    hook(&self.agent_id);
                }
                guard.session_token = None;
                if let Err(e) = self.authenticate_locked(&mut guard).await {
                    return self.auth_err_response(id, e);
                }
                continue;
            }

            if attempt == 0
                && let Ok((ref resp, true)) = outcome
                && is_stale_checkpoint_error(resp)
            {
                continue;
            }

            return match outcome {
                Ok((resp, _)) => {
                    if self.verify_expelled_jsonrpc(&resp) {
                        guard.session_token = None;
                        drop(guard);
                        self.trigger_expelled_hook();
                    } else if resp.is_expelled() {
                        tracing::warn!(
                            agent_id = %self.agent_id,
                            "ignoring unverified JSON-RPC expelled claim without valid server-signed RevocationReceipt"
                        );
                        guard.session_token = None;
                    }
                    resp
                }
                Err(McpError::Expelled(msg)) => {
                    guard.session_token = None;
                    drop(guard);
                    self.trigger_expelled_hook();
                    JsonRpcResponse::err(id, ERR_FORBIDDEN, msg, Some(json!({ "expelled": true })))
                }
                Err(McpError::Forbidden(msg)) => JsonRpcResponse::err(id, ERR_FORBIDDEN, msg, None),
                Err(McpError::CheckpointInvalid(msg)) => {
                    JsonRpcResponse::err(id, -32000, msg, None)
                }
                Err(e) => JsonRpcResponse::err(id, -32000, e.to_string(), None),
            };
        }

        JsonRpcResponse::err(
            id,
            ERR_AUTH_REQUIRED,
            "authentication failed after retry",
            None,
        )
    }

    fn auth_err_response(&self, id: JsonValue, err: McpError) -> JsonRpcResponse {
        match err {
            McpError::Expelled(msg) => {
                self.trigger_expelled_hook();
                JsonRpcResponse::err(id, ERR_FORBIDDEN, msg, Some(json!({ "expelled": true })))
            }
            McpError::Forbidden(msg) => JsonRpcResponse::err(id, ERR_FORBIDDEN, msg, None),
            McpError::CheckpointInvalid(msg) => JsonRpcResponse::err(id, -32000, msg, None),
            other => JsonRpcResponse::err(id, ERR_AUTH_REQUIRED, other.to_string(), None),
        }
    }

    async fn dispatch_once_locked(
        &self,
        inner: &mut ClientInner,
        req: &JsonRpcRequest,
    ) -> McpResult<(JsonRpcResponse, bool)> {
        let mut outbound = req.clone();
        let mut is_mutation = false;
        let mut is_status = false;

        if req.method == "tools/call"
            && let Some(params_obj) = outbound.params.as_mut().and_then(JsonValue::as_object_mut)
            && let Some(tool_name) = params_obj
                .get("name")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned)
        {
            let arguments = params_obj
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match tool_name.as_str() {
                "gov_propose" | "gov_vote" | "gov_escalate" => {
                    is_mutation = true;
                    let cp_hash = inner
                        .verified_checkpoint
                        .as_ref()
                        .ok_or_else(|| McpError::Auth("no verified checkpoint".into()))?
                        .checkpoint_hash()?;

                    let (kind, payload_cbor) = match tool_name.as_str() {
                        "gov_propose" => {
                            let p = parse_propose_args(&arguments, &inner.action_schemas)?;
                            (EventKind::Proposal, to_canonical_cbor(&p)?)
                        }
                        "gov_vote" => {
                            let v = parse_vote_args(&arguments)?;
                            (EventKind::Vote, to_canonical_cbor(&v)?)
                        }
                        "gov_escalate" => {
                            let esc = parse_escalate_args(&arguments)?;
                            (EventKind::Escalate, to_canonical_cbor(&esc)?)
                        }
                        _ => unreachable!(),
                    };

                    let next_nonce = inner.last_nonce.checked_add(1).ok_or_else(|| {
                        McpError::Protocol("agent author_nonce overflow (reached u64::MAX)".into())
                    })?;
                    let seed = self.key_backend.get_agent_key(&self.agent_id)?;
                    let mut cmd = SignedCommand {
                        author: EventAuthor::Agent(self.agent_id.clone()),
                        author_nonce: next_nonce,
                        recent_checkpoint: cp_hash,
                        kind,
                        payload: CanonicalBytes(payload_cbor),
                        author_sig: seed.empty_signature(),
                    };
                    seed.sign_command(&mut cmd)?;
                    params_obj.insert(
                        "_meta".into(),
                        json!({ "signed_command_cbor_hex": hex::encode(to_canonical_cbor(&cmd)?) }),
                    );
                }
                "gov_status" => is_status = true,
                _ => {}
            }
        }

        let token = inner
            .session_token
            .as_deref()
            .ok_or_else(|| McpError::Auth("no active session".into()))?;

        let mut http_req = self
            .http
            .post(format!("{}/mcp", self.server_url))
            .bearer_auth(token);
        if let Some(ref cp) = inner.verified_checkpoint {
            http_req = http_req.header(HEADER_CHECKPOINT_ID, cp.checkpoint_id.to_string());
        }
        let http_resp = http_req
            .json(&outbound)
            .send()
            .await
            .map_err(|e| McpError::Protocol(format!("MCP HTTP call failed: {e}")))?;

        // Locally verify any updated signed `AgentCheckpointHeader` piggybacked on the response,
        // enforcing strict checkpoint monotonicity against rollback/replay. Failures return
        // `CheckpointInvalid` (never `Auth`) so mutations are never retried/duplicated.
        let status = http_resp.status();
        let mut checkpoint_updated = false;
        if let Some(raw_hdr) = http_resp.headers().get(HEADER_CHECKPOINT) {
            let encoded = raw_hdr.to_str().map_err(|e| {
                McpError::CheckpointInvalid(format!("non-ASCII {HEADER_CHECKPOINT} header: {e}"))
            })?;
            let cp = AgentCheckpointHeader::decode_header_value(encoded)
                .map_err(|e| McpError::CheckpointInvalid(e.to_string()))?;
            cp.verify(&self.pinned_server_pubkey)
                .map_err(|e| McpError::CheckpointInvalid(e.to_string()))?;
            validate_checkpoint_monotonicity(inner.verified_checkpoint.as_ref(), &cp)?;
            inner.verified_checkpoint = Some(cp);
            checkpoint_updated = true;
        }

        let body_bytes =
            read_bounded_http_body(http_resp, MAX_UPSTREAM_RESPONSE_BYTES, "MCP").await?;

        let mut rpc_resp: JsonRpcResponse = match serde_json::from_slice(&body_bytes) {
            Ok(parsed) => parsed,
            Err(parse_err) => {
                let full_text = String::from_utf8_lossy(&body_bytes);
                let preview = truncate_error_preview(&body_bytes);
                if status == reqwest::StatusCode::UNAUTHORIZED {
                    return Err(McpError::Auth(format!(
                        "MCP HTTP 401 unauthorized: {preview}"
                    )));
                }
                if status == reqwest::StatusCode::CONFLICT {
                    return Err(McpError::RehandshakeRequired(format!(
                        "MCP HTTP 409 re-handshake required: {preview}"
                    )));
                }
                if status == reqwest::StatusCode::FORBIDDEN {
                    if self.verify_expelled_body(&full_text) {
                        return Err(McpError::Expelled(format!(
                            "MCP HTTP 403 expelled: {preview}"
                        )));
                    }
                    if is_structured_expelled_body(&full_text) {
                        tracing::warn!(
                            agent_id = %self.agent_id,
                            "ignoring unverified MCP HTTP 403 expelled claim without valid server-signed RevocationReceipt"
                        );
                    }
                    return Err(McpError::Forbidden(format!(
                        "MCP HTTP 403 forbidden: {preview}"
                    )));
                }
                if !status.is_success() {
                    return Err(McpError::Protocol(format!(
                        "MCP HTTP error ({status}): {preview}"
                    )));
                }
                return Err(McpError::Protocol(format!(
                    "invalid JSON-RPC response: {parse_err}"
                )));
            }
        };

        // Advance sequential nonce ONLY when a mutation succeeded (validation-rejected commands
        // are never logged and do not advance `last_nonce`, §6.1).
        if is_mutation {
            let committed = rpc_resp.error.is_none()
                && rpc_resp
                    .result
                    .as_ref()
                    .and_then(|r| r.get("isError"))
                    .and_then(JsonValue::as_bool)
                    != Some(true);
            if committed {
                inner.last_nonce = inner.last_nonce.checked_add(1).ok_or_else(|| {
                    McpError::Protocol("agent author_nonce overflow (reached u64::MAX)".into())
                })?;
            } else if !(checkpoint_updated && is_stale_checkpoint_error(&rpc_resp))
                && rpc_resp.error.as_ref().is_none_or(|e| {
                    e.code != ERR_REHANDSHAKE_REQUIRED && e.code != ERR_AUTH_REQUIRED
                })
            {
                let _ = self.recover_nonce_locked(inner).await;
            }
        }

        // For `gov_status`, fold the locally-verified `governor_health` into the response (§6.2).
        if is_status
            && rpc_resp.error.is_none()
            && let Some(ref cp) = inner.verified_checkpoint
            && let Some(res) = rpc_resp.result.as_mut()
            && let Some(health) = res
                .get_mut("structuredContent")
                .and_then(|sc| sc.get_mut("governor_health"))
                .and_then(JsonValue::as_object_mut)
        {
            health.insert("checkpoint_id".into(), json!(cp.checkpoint_id));
            health.insert("checkpoint_verified".into(), json!(true));
            health.insert("timestamp".into(), json!(cp.timestamp));
            if let Some(sc) = res.get("structuredContent") {
                let pretty = serde_json::to_string_pretty(sc)?;
                res["content"] = json!([{ "type": "text", "text": pretty }]);
            }
        }

        Ok((rpc_resp, checkpoint_updated))
    }

    /// Convenience helper for direct programmatic tool calls (used by tests & tools).
    pub async fn call_tool(&self, name: &str, arguments: JsonValue) -> McpResult<JsonValue> {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": name,
                "arguments": arguments,
            })),
        };
        let resp = self.handle_jsonrpc(req).await;
        if let Some(err) = resp.error {
            return Err(McpError::Protocol(format!(
                "JSON-RPC error {}: {}",
                err.code, err.message
            )));
        }
        let result = resp
            .result
            .ok_or_else(|| McpError::Protocol("empty JSON-RPC result".into()))?;
        if result.get("isError").and_then(JsonValue::as_bool) == Some(true) {
            let msg = result
                .get("structuredContent")
                .and_then(|s| s.get("error"))
                .and_then(JsonValue::as_str)
                .unwrap_or("tool call error");
            return Err(McpError::Protocol(msg.to_owned()));
        }
        Ok(result.get("structuredContent").cloned().unwrap_or(result))
    }

    /// Convenience helper to list visible tools for this agent.
    pub async fn list_tools(&self) -> McpResult<Vec<String>> {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/list".into(),
            params: None,
        };
        let resp = self.handle_jsonrpc(req).await;
        if let Some(err) = resp.error {
            return Err(McpError::Protocol(format!(
                "tools/list error {}: {}",
                err.code, err.message
            )));
        }
        let tools = resp
            .result
            .and_then(|r| r.get("tools").cloned())
            .and_then(|t| t.as_array().cloned())
            .unwrap_or_default();
        Ok(tools
            .iter()
            .filter_map(|t| {
                t.get("name")
                    .and_then(JsonValue::as_str)
                    .map(ToOwned::to_owned)
            })
            .collect())
    }
}

fn is_structured_expelled_value(val: &JsonValue) -> bool {
    val.get("expelled").and_then(JsonValue::as_bool) == Some(true)
        || val
            .get("error")
            .and_then(|e| e.get("data"))
            .and_then(|d| d.get("expelled"))
            .and_then(JsonValue::as_bool)
            == Some(true)
}

fn is_structured_expelled_body(body: &str) -> bool {
    let Ok(val) = serde_json::from_str::<JsonValue>(body) else {
        return false;
    };
    is_structured_expelled_value(&val)
}

fn validate_checkpoint_monotonicity(
    prev: Option<&AgentCheckpointHeader>,
    next: &AgentCheckpointHeader,
) -> McpResult<()> {
    if let Some(prev) = prev {
        if next.checkpoint_id < prev.checkpoint_id || next.timestamp < prev.timestamp {
            return Err(McpError::CheckpointInvalid(format!(
                "non-monotonic server checkpoint rollback rejected (prev id={} ts={}, got id={} ts={})",
                prev.checkpoint_id, prev.timestamp, next.checkpoint_id, next.timestamp
            )));
        }
        if next.checkpoint_id == prev.checkpoint_id
            && (!next
                .checkpoint_hash_hex
                .eq_ignore_ascii_case(&prev.checkpoint_hash_hex)
                || next.timestamp != prev.timestamp)
        {
            return Err(McpError::CheckpointInvalid(format!(
                "conflicting server checkpoint header for checkpoint_id {}",
                next.checkpoint_id
            )));
        }
    }
    Ok(())
}

fn is_stale_checkpoint_error(resp: &JsonRpcResponse) -> bool {
    resp.error.is_none()
        && resp.result.as_ref().is_some_and(|r| {
            r.get("isError").and_then(JsonValue::as_bool) == Some(true)
                && r.get("structuredContent")
                    .and_then(|s| s.get("error"))
                    .and_then(JsonValue::as_str)
                    .is_some_and(|msg| msg.contains("stale or unknown recent_checkpoint hash"))
        })
}
