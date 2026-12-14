//! Multiplexed host signer daemon (`governor signer`, §5.2):
//! - Holds an in-memory ML-DSA-65 keypool (`InMemoryKeyBackend`) for tens to hundreds of agents.
//! - Infers `agent_id` strictly from the transport boundary:
//!   - Linux containers: per-agent Unix domain sockets (`{socket_dir}/{agent_id}.sock`).
//!   - macOS / Docker Desktop / cross-VM fallback: localhost HTTP listener (`POST /mcp`)
//!     with per-agent opaque local bearer token mapped strictly to `agent_id`.
//! - Maintains a **dedicated upstream authenticated MCP session (`SigningClient`) per `agent_id`**.
//! - Dynamically closes listeners/sessions and **zeroizes keys in RAM** on `Expel` revocation,
//!   and rotates keys + re-handshakes on `RotateAgentKey`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use axum::extract::State as AxumState;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use governor_core::{AgentId, PqcPublicKey};
use tokio::io::BufReader;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::client::SigningClient;
use crate::error::{McpError, McpResult};
use crate::keys::{InMemoryKeyBackend, KeyBackend, MlDsa65Seed};
use crate::mcp::{ERR_AUTH_REQUIRED, JsonRpcRequest, JsonRpcResponse};
use crate::proxy::run_stdio_bridge;

#[cfg(unix)]
use tokio::net::UnixListener;

struct ManagedAgent {
    client: Arc<SigningClient>,
    bearer_token: Option<String>,
    socket_path: Option<PathBuf>,
    socket_task: Option<JoinHandle<()>>,
}

/// Host-side multiplexed signer managing dedicated per-agent upstream MCP sessions and RAM keypool.
pub struct MultiplexedSigner {
    server_url: String,
    pinned_server_pubkey: PqcPublicKey,
    keypool: Arc<InMemoryKeyBackend>,
    agents: RwLock<BTreeMap<AgentId, ManagedAgent>>,
    token_to_agent: RwLock<BTreeMap<String, AgentId>>,
}

impl MultiplexedSigner {
    pub fn new(
        server_url: impl Into<String>,
        pinned_server_pubkey: PqcPublicKey,
        keypool: Arc<InMemoryKeyBackend>,
    ) -> Arc<Self> {
        Arc::new(Self {
            server_url: server_url.into(),
            pinned_server_pubkey,
            keypool,
            agents: RwLock::new(BTreeMap::new()),
            token_to_agent: RwLock::new(BTreeMap::new()),
        })
    }

    pub fn keypool(&self) -> &Arc<InMemoryKeyBackend> {
        &self.keypool
    }

    /// Register an agent in the multiplexed signer with its own dedicated upstream `SigningClient`,
    /// optional opaque localhost HTTP bearer token, and optional per-agent Unix domain socket.
    pub fn register_agent(
        self: &Arc<Self>,
        agent_id: AgentId,
        seed: MlDsa65Seed,
        bearer_token: Option<String>,
        socket_path: Option<PathBuf>,
    ) -> McpResult<()> {
        self.keypool.set_agent_key(&agent_id, seed)?;
        let client = Arc::new(SigningClient::new(
            agent_id.clone(),
            self.server_url.clone(),
            self.pinned_server_pubkey.clone(),
            Arc::clone(&self.keypool) as Arc<dyn KeyBackend>,
        )?);

        let socket_task = if let Some(ref sp) = socket_path {
            Some(Self::spawn_unix_socket_listener(
                agent_id.clone(),
                Arc::clone(&client),
                sp,
            )?)
        } else {
            None
        };

        if let Some(ref tok) = bearer_token {
            self.token_to_agent
                .write()
                .unwrap()
                .insert(tok.clone(), agent_id.clone());
        }

        self.agents.write().unwrap().insert(
            agent_id,
            ManagedAgent {
                client,
                bearer_token,
                socket_path,
                socket_task,
            },
        );
        Ok(())
    }

    #[cfg(unix)]
    fn spawn_unix_socket_listener(
        agent_id: AgentId,
        client: Arc<SigningClient>,
        socket_path: &Path,
    ) -> McpResult<JoinHandle<()>> {
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(socket_path);
        }
        let listener = UnixListener::bind(socket_path).map_err(|e| {
            McpError::Io(std::io::Error::other(format!(
                "failed binding Unix socket `{}`: {e}",
                socket_path.display()
            )))
        })?;
        // Restrict socket permissions on host (containers bind-mount only their own socket).
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));
        }

        info!(agent_id = %agent_id, socket = %socket_path.display(), "listening on per-agent Unix socket");

        Ok(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let c = Arc::clone(&client);
                        tokio::spawn(async move {
                            let (read_half, write_half) = stream.into_split();
                            let reader = BufReader::new(read_half);
                            if let Err(e) = run_stdio_bridge(c, reader, write_half).await {
                                warn!(error = %e, "Unix socket agent bridge terminated");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(agent_id = %agent_id, error = %e, "Unix socket accept error");
                        break;
                    }
                }
            }
        }))
    }

    #[cfg(not(unix))]
    fn spawn_unix_socket_listener(
        _agent_id: AgentId,
        _client: Arc<SigningClient>,
        _socket_path: &Path,
    ) -> McpResult<JoinHandle<()>> {
        Err(McpError::Config(
            "Unix domain sockets are only supported on Unix platforms; use localhost HTTP token mode"
                .into(),
        ))
    }

    /// Handle `Expel` revocation immediately: close socket listener, remove socket file,
    /// invalidate bearer token and upstream session, and **zeroize key in RAM** (§5.2).
    pub fn revoke_and_zeroize_agent(&self, agent_id: &AgentId) -> McpResult<bool> {
        let removed_agent = self.agents.write().unwrap().remove(agent_id);
        let key_removed = self.keypool.remove_and_zeroize_agent_key(agent_id)?;

        if let Some(managed) = removed_agent {
            if let Some(handle) = managed.socket_task {
                handle.abort();
            }
            if let Some(sp) = managed.socket_path {
                let _ = std::fs::remove_file(&sp);
            }
            if let Some(tok) = managed.bearer_token {
                self.token_to_agent.write().unwrap().remove(&tok);
            }
            info!(agent_id = %agent_id, "closed agent listeners/session and zeroized key in RAM");
            Ok(true)
        } else {
            Ok(key_removed)
        }
    }

    /// Handle `RotateAgentKey`: swap the agent's ML-DSA-65 seed in RAM and force upstream re-handshake.
    pub async fn rotate_agent_key(
        &self,
        agent_id: &AgentId,
        new_seed: MlDsa65Seed,
    ) -> McpResult<()> {
        self.keypool.set_agent_key(agent_id, new_seed)?;
        let client = self
            .agents
            .read()
            .unwrap()
            .get(agent_id)
            .map(|m| Arc::clone(&m.client));
        if let Some(client) = client {
            client.invalidate_session().await;
            client.connect_and_authenticate().await?;
        }
        Ok(())
    }

    /// Retrieve the dedicated `SigningClient` for `agent_id`, if active.
    pub fn client_for(&self, agent_id: &AgentId) -> Option<Arc<SigningClient>> {
        self.agents
            .read()
            .unwrap()
            .get(agent_id)
            .map(|m| Arc::clone(&m.client))
    }

    /// Build the localhost HTTP fallback router (maps per-agent opaque bearer token -> dedicated `SigningClient`).
    pub fn build_http_router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/mcp", post(signer_http_mcp))
            .with_state(self)
    }
}

async fn signer_http_mcp(
    AxumState(signer): AxumState<Arc<MultiplexedSigner>>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    let id = req.id.clone().unwrap_or(serde_json::Value::Null);
    let token = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim);

    let Some(token) = token else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(JsonRpcResponse::err(
                id,
                ERR_AUTH_REQUIRED,
                "missing per-agent bearer token",
                None,
            )),
        )
            .into_response();
    };

    let client = {
        let map = signer.token_to_agent.read().unwrap();
        let Some(agent_id) = map.get(token).cloned() else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(JsonRpcResponse::err(
                    id,
                    ERR_AUTH_REQUIRED,
                    "invalid or revoked agent bearer token",
                    None,
                )),
            )
                .into_response();
        };
        signer.client_for(&agent_id)
    };

    let Some(client) = client else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(JsonRpcResponse::err(
                id,
                ERR_AUTH_REQUIRED,
                "agent session terminated",
                None,
            )),
        )
            .into_response();
    };

    Json(client.handle_jsonrpc(req).await).into_response()
}
