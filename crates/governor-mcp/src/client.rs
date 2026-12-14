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
    AgentId, CanonicalBytes, EventAuthor, EventKind, ParamsSchema, PqcPublicKey, PqcSignature,
    SignedCommand, to_canonical_cbor,
};
use serde_json::{Value as JsonValue, json};
use tokio::sync::Mutex;

use crate::error::{McpError, McpResult};
use crate::keys::{AgentCheckpointHeader, KeyBackend, decode_hash32, session_auth_signing_bytes};
use crate::mcp::{
    ActionSchemasResponse, ChallengeRequest, ChallengeResponse, ERR_AUTH_REQUIRED,
    ERR_REHANDSHAKE_REQUIRED, JsonRpcRequest, JsonRpcResponse, NonceResponse, VerifyRequest,
    VerifyResponse, parse_escalate_args, parse_propose_args, parse_vote_args,
};
use crate::projection::AgentStatusProjection;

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
    pinned_server_pubkey: PqcPublicKey,
    key_backend: Arc<dyn KeyBackend>,
    http: reqwest::Client,
    inner: Mutex<ClientInner>,
}

impl SigningClient {
    pub fn new(
        agent_id: AgentId,
        server_url: impl Into<String>,
        pinned_server_pubkey: PqcPublicKey,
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
        })
    }

    pub fn agent_id(&self) -> &AgentId {
        &self.agent_id
    }

    /// Force-clear cached session state so the next call re-handshakes (e.g., after `RotateAgentKey`).
    pub async fn invalidate_session(&self) {
        let mut guard = self.inner.lock().await;
        guard.session_token = None;
    }

    /// Perform ML-DSA-65 challenge-response handshake, recover `last_nonce`, fetch action schemas,
    /// and verify the initial `AgentCheckpointHeader` against `pinned_server_pubkey`.
    pub async fn connect_and_authenticate(&self) -> McpResult<()> {
        let mut guard = self.inner.lock().await;
        self.authenticate_locked(&mut guard).await
    }

    async fn authenticate_locked(&self, inner: &mut ClientInner) -> McpResult<()> {
        let seed = self.key_backend.get_agent_key(&self.agent_id)?;

        // 1. Request random challenge nonce.
        let ch_resp = self
            .http
            .post(format!("{}/auth/challenge", self.server_url))
            .json(&ChallengeRequest {
                agent_id: self.agent_id.clone(),
            })
            .send()
            .await
            .map_err(|e| McpError::Auth(format!("challenge request failed: {e}")))?;
        if !ch_resp.status().is_success() {
            let txt = ch_resp.text().await.unwrap_or_default();
            return Err(McpError::Auth(format!("challenge rejected: {txt}")));
        }
        let challenge: ChallengeResponse = ch_resp
            .json()
            .await
            .map_err(|e| McpError::Auth(format!("invalid challenge response: {e}")))?;

        // 2. Sign CanonicalCBOR(domain="governor.session_auth.v1", agent_id, challenge).
        let challenge_bytes = decode_hash32(&challenge.challenge_hex)?;
        let sign_msg = session_auth_signing_bytes(&self.agent_id, challenge_bytes)?;
        let sig = seed.sign_raw(&sign_msg);

        // 3. Exchange signed challenge for session token, last_nonce, and agent checkpoint header.
        let ver_resp = self
            .http
            .post(format!("{}/auth/verify", self.server_url))
            .json(&VerifyRequest {
                agent_id: self.agent_id.clone(),
                challenge_id: challenge.challenge_id,
                signature_hex: hex::encode(sig),
            })
            .send()
            .await
            .map_err(|e| McpError::Auth(format!("auth verify request failed: {e}")))?;
        if !ver_resp.status().is_success() {
            let txt = ver_resp.text().await.unwrap_or_default();
            return Err(McpError::Auth(format!("auth verify rejected: {txt}")));
        }
        let verified: VerifyResponse = ver_resp
            .json()
            .await
            .map_err(|e| McpError::Auth(format!("invalid verify response: {e}")))?;

        // 4. Verify server's compact agent checkpoint header locally against pinned `server_pubkey`.
        verified.agent_checkpoint.verify(&self.pinned_server_pubkey)?;

        // 5. Fetch constitutional action schemas for deterministic TypedParams encoding.
        let schema_resp = self
            .http
            .get(format!("{}/agent/schema", self.server_url))
            .bearer_auth(&verified.session_token)
            .send()
            .await
            .map_err(|e| McpError::Protocol(format!("failed fetching action schemas: {e}")))?;
        if schema_resp.status().is_success() {
            let schemas: ActionSchemasResponse = schema_resp
                .json()
                .await
                .map_err(|e| McpError::Protocol(format!("invalid schema response: {e}")))?;
            inner.action_schemas = schemas.actions;
        }

        inner.session_token = Some(verified.session_token);
        inner.last_nonce = verified.last_nonce;
        inner.verified_checkpoint = Some(verified.agent_checkpoint);
        Ok(())
    }

    async fn refresh_checkpoint_locked(
        &self,
        inner: &mut ClientInner,
    ) -> McpResult<AgentCheckpointHeader> {
        let token = inner
            .session_token
            .as_ref()
            .ok_or_else(|| McpError::Auth("not authenticated".into()))?
            .clone();
        let resp = self
            .http
            .get(format!("{}/agent/checkpoint", self.server_url))
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| McpError::Protocol(format!("checkpoint fetch failed: {e}")))?;
        if resp.status() == reqwest::StatusCode::CONFLICT {
            return Err(McpError::RehandshakeRequired("session requires re-handshake".into()));
        }
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(McpError::Auth(format!("checkpoint fetch rejected: {txt}")));
        }
        let header: AgentCheckpointHeader = resp
            .json()
            .await
            .map_err(|e| McpError::Protocol(format!("invalid checkpoint header: {e}")))?;
        header.verify(&self.pinned_server_pubkey)?;
        inner.verified_checkpoint = Some(header.clone());
        Ok(header)
    }

    async fn recover_nonce_locked(&self, inner: &mut ClientInner) -> McpResult<u64> {
        let token = inner
            .session_token
            .as_ref()
            .ok_or_else(|| McpError::Auth("not authenticated".into()))?
            .clone();
        let resp = self
            .http
            .get(format!("{}/agent/nonce", self.server_url))
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| McpError::Protocol(format!("nonce recovery failed: {e}")))?;
        if resp.status().is_success() {
            let nr: NonceResponse = resp
                .json()
                .await
                .map_err(|e| McpError::Protocol(format!("invalid nonce response: {e}")))?;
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
            return JsonRpcResponse::err(id, ERR_AUTH_REQUIRED, e.to_string(), None);
        }

        // Try once; if server indicates key rotation / re-handshake required, re-auth and retry once.
        for attempt in 0..2 {
            match self.dispatch_once_locked(&mut guard, &req).await {
                Ok(resp) => {
                    let needs_rehandshake = resp
                        .error
                        .as_ref()
                        .is_some_and(|e| e.code == ERR_REHANDSHAKE_REQUIRED);
                    if needs_rehandshake && attempt == 0 {
                        guard.session_token = None;
                        if let Err(e) = self.authenticate_locked(&mut guard).await {
                            return JsonRpcResponse::err(
                                id,
                                ERR_AUTH_REQUIRED,
                                format!("re-handshake failed: {e}"),
                                None,
                            );
                        }
                        continue;
                    }
                    return resp;
                }
                Err(McpError::RehandshakeRequired(_)) if attempt == 0 => {
                    guard.session_token = None;
                    if let Err(e) = self.authenticate_locked(&mut guard).await {
                        return JsonRpcResponse::err(
                            id,
                            ERR_AUTH_REQUIRED,
                            format!("re-handshake failed: {e}"),
                            None,
                        );
                    }
                    continue;
                }
                Err(e) => {
                    return JsonRpcResponse::err(id, -32000, e.to_string(), None);
                }
            }
        }

        JsonRpcResponse::err(id, ERR_AUTH_REQUIRED, "authentication failed after retry", None)
    }

    async fn dispatch_once_locked(
        &self,
        inner: &mut ClientInner,
        req: &JsonRpcRequest,
    ) -> McpResult<JsonRpcResponse> {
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
                    let cp = self.refresh_checkpoint_locked(inner).await?;
                    let cp_hash = cp.checkpoint_hash()?;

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

                    let next_nonce = inner.last_nonce + 1;
                    let mut cmd = SignedCommand {
                        author: EventAuthor::Agent(self.agent_id.clone()),
                        author_nonce: next_nonce,
                        recent_checkpoint: cp_hash,
                        kind,
                        payload: CanonicalBytes(payload_cbor),
                        author_sig: PqcSignature::MlDsa65(Vec::new()),
                    };
                    let seed = self.key_backend.get_agent_key(&self.agent_id)?;
                    seed.sign_command(&mut cmd)?;
                    let cmd_cbor_hex = hex::encode(to_canonical_cbor(&cmd)?);

                    params_obj.insert(
                        "_meta".into(),
                        json!({ "signed_command_cbor_hex": cmd_cbor_hex }),
                    );
                }
                "gov_status" => {
                    is_status = true;
                }
                _ => {}
            }
        }

        let token = inner
            .session_token
            .as_ref()
            .ok_or_else(|| McpError::Auth("no active session".into()))?
            .clone();

        let http_resp = self
            .http
            .post(format!("{}/mcp", self.server_url))
            .bearer_auth(&token)
            .json(&outbound)
            .send()
            .await
            .map_err(|e| McpError::Protocol(format!("MCP HTTP call failed: {e}")))?;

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
            } else {
                // Re-sync nonce on error in case of external/restart skew.
                let _ = self.recover_nonce_locked(inner).await;
            }
        }

        // For `gov_status`, verify the server's compact agent checkpoint header locally
        // against the pinned `server_pubkey` and fold `governor_health` into the response (§6.2).
        if is_status
            && rpc_resp.error.is_none()
            && let Ok(cp) = self.refresh_checkpoint_locked(inner).await
            && let Some(res) = rpc_resp.result.as_mut()
            && let Some(sc) = res.get("structuredContent")
            && let Ok(mut proj) = serde_json::from_value::<AgentStatusProjection>(sc.clone())
        {
            proj.governor_health.checkpoint_id = Some(cp.checkpoint_id);
            proj.governor_health.checkpoint_verified = true;
            proj.governor_health.timestamp = Some(cp.timestamp);
            let updated = serde_json::to_value(&proj)?;
            let pretty = serde_json::to_string_pretty(&updated)?;
            res["structuredContent"] = updated;
            res["content"] = json!([{ "type": "text", "text": pretty }]);
        }

        Ok(rpc_resp)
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
            .filter_map(|t| t.get("name").and_then(JsonValue::as_str).map(ToOwned::to_owned))
            .collect())
    }
}
