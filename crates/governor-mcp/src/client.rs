//! Unified host-side `SigningClient` shared by `governor proxy` and `governor signer` (§5.2, §6.2):
//! - ML-DSA-65 challenge-response MCP session authentication
//! - Per-agent serialized sequential nonce management + startup `last_nonce` recovery
//! - Local ML-DSA-65 verification of `AgentCheckpointHeader` against the pinned `server_pubkey`
//! - `recent_checkpoint` replay binding and canonical `SignedCommand` wrapping on mutations
//! - Automatic folding of locally verified `governor_health` into `gov_status` responses
//! - Automatic key reload & session re-handshake on `RotateAgentKey`

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use governor_core::{
    AgentId, CanonicalBytes, EventAuthor, EventKind, ParamsSchema, PublicKey, SignedCommand,
    to_canonical_cbor,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value as JsonValue, json};
use tokio::sync::Mutex;

use crate::error::{McpError, McpResult};
use crate::keys::{AgentCheckpointHeader, KeyBackend, decode_hash32, session_auth_signing_bytes};
use crate::mcp::{
    ChallengeRequest, ChallengeResponse, ERR_AUTH_REQUIRED, ERR_FORBIDDEN,
    ERR_REHANDSHAKE_REQUIRED, HEADER_CHECKPOINT, HEADER_CHECKPOINT_ID, JsonRpcRequest,
    JsonRpcResponse, NonceResponse, VerifyRequest, VerifyResponse, parse_escalate_args,
    parse_propose_args, parse_vote_args,
};

type ExpelledHook = Arc<dyn Fn(&AgentId) + Send + Sync>;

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
}

impl SigningClient {
    pub fn new(
        agent_id: AgentId,
        server_url: impl Into<String>,
        pinned_server_pubkey: PublicKey,
        key_backend: Arc<dyn KeyBackend>,
    ) -> McpResult<Self> {
        let http = reqwest::Client::builder()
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
        })
    }

    /// Attach a reactive callback invoked if the server reports this agent is permanently expelled.
    pub fn with_expelled_hook(mut self, hook: ExpelledHook) -> Self {
        self.on_expelled = Some(hook);
        self
    }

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

    async fn decode_http_json<T: DeserializeOwned>(
        resp: reqwest::Response,
        label: &str,
    ) -> McpResult<T> {
        let status = resp.status();
        if status == reqwest::StatusCode::CONFLICT {
            return Err(McpError::RehandshakeRequired(
                "session requires re-handshake".into(),
            ));
        }
        if status == reqwest::StatusCode::FORBIDDEN {
            let txt = resp.text().await.unwrap_or_default();
            return Err(McpError::Forbidden(format!("{label} forbidden: {txt}")));
        }
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(McpError::Auth(format!("{label} rejected ({status}): {txt}")));
        }
        resp.json()
            .await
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
        Self::decode_http_json(resp, label).await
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
        Self::decode_http_json(resp, label).await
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
        verified.agent_checkpoint.verify(&self.pinned_server_pubkey)?;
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
                    if resp.is_expelled() {
                        guard.session_token = None;
                        drop(guard);
                        self.trigger_expelled_hook();
                    }
                    resp
                }
                Err(McpError::Forbidden(msg)) => {
                    guard.session_token = None;
                    drop(guard);
                    self.trigger_expelled_hook();
                    JsonRpcResponse::err(id, ERR_FORBIDDEN, msg, Some(json!({ "expelled": true })))
                }
                Err(e) => JsonRpcResponse::err(id, -32000, e.to_string(), None),
            };
        }

        JsonRpcResponse::err(id, ERR_AUTH_REQUIRED, "authentication failed after retry", None)
    }

    fn auth_err_response(&self, id: JsonValue, err: McpError) -> JsonRpcResponse {
        match err {
            McpError::Forbidden(msg) => {
                self.trigger_expelled_hook();
                JsonRpcResponse::err(id, ERR_FORBIDDEN, msg, Some(json!({ "expelled": true })))
            }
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

                    let seed = self.key_backend.get_agent_key(&self.agent_id)?;
                    let mut cmd = SignedCommand {
                        author: EventAuthor::Agent(self.agent_id.clone()),
                        author_nonce: inner.last_nonce + 1,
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
        // enforcing strict checkpoint monotonicity against rollback/replay.
        let mut checkpoint_updated = false;
        if let Some(raw_hdr) = http_resp.headers().get(HEADER_CHECKPOINT) {
            let encoded = raw_hdr.to_str().map_err(|e| {
                McpError::Protocol(format!("non-ASCII {HEADER_CHECKPOINT} header: {e}"))
            })?;
            let cp = AgentCheckpointHeader::decode_header_value(encoded)?;
            cp.verify(&self.pinned_server_pubkey)?;
            validate_checkpoint_monotonicity(inner.verified_checkpoint.as_ref(), &cp)?;
            inner.verified_checkpoint = Some(cp);
            checkpoint_updated = true;
        }

        let mut rpc_resp: JsonRpcResponse = http_resp
            .json()
            .await
            .map_err(|e| McpError::Protocol(format!("invalid JSON-RPC response: {e}")))?;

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
                inner.last_nonce += 1;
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
        Ok(result
            .get("structuredContent")
            .cloned()
            .unwrap_or(result))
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

fn validate_checkpoint_monotonicity(
    prev: Option<&AgentCheckpointHeader>,
    next: &AgentCheckpointHeader,
) -> McpResult<()> {
    if let Some(prev) = prev {
        if next.checkpoint_id < prev.checkpoint_id || next.timestamp < prev.timestamp {
            return Err(McpError::Auth(format!(
                "non-monotonic server checkpoint rollback rejected (prev id={} ts={}, got id={} ts={})",
                prev.checkpoint_id, prev.timestamp, next.checkpoint_id, next.timestamp
            )));
        }
        if next.checkpoint_id == prev.checkpoint_id
            && (next.checkpoint_hash_hex != prev.checkpoint_hash_hex
                || next.timestamp != prev.timestamp)
        {
            return Err(McpError::Auth(format!(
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
