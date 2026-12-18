//! Multiplexed host signer daemon (`governor signer`).
//!
//! [`MultiplexedSigner`] holds an in-memory [`InMemoryKeyBackend`] for many agents, binds each
//! caller's `AgentId` strictly at the transport boundary (per-agent Unix domain sockets or
//! localhost HTTP bearer tokens), maintains a dedicated upstream [`SigningClient`] per agent, and
//! immediately revokes listeners/sessions and zeroizes keys on `Expel` or reloads on key rotation.

use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::extract::{Request, State as AxumState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use swarm_governor_core::{AgentId, PublicKey};
use tokio::io::BufReader;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::client::SigningClient;
use crate::error::{McpError, McpResult};
use crate::keys::{FileKeyBackend, InMemoryKeyBackend, KeyBackend, SigningKeySeed};
use crate::mcp::{ERR_AUTH_REQUIRED, JsonRpcRequest, JsonRpcResponse, extract_bearer_header};
use crate::proxy::run_stdio_bridge;

#[cfg(unix)]
use tokio::net::UnixListener;

/// Maximum concurrent client connections accepted per agent Unix domain socket.
const MAX_CONCURRENT_CONNS_PER_SOCKET: usize = 32;

struct ManagedAgent {
    client: Arc<SigningClient>,
    bearer_token_hash: Option<blake3::Hash>,
    socket_path: Option<PathBuf>,
    socket_task: Option<JoinHandle<()>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

/// Host-side multiplexed signer managing dedicated per-agent upstream MCP sessions and RAM keypool.
pub struct MultiplexedSigner {
    server_url: String,
    pinned_server_pubkey: PublicKey,
    keypool: Arc<InMemoryKeyBackend>,
    on_disk_keys_dir: RwLock<Option<PathBuf>>,
    socket_dir: RwLock<Option<PathBuf>>,
    agents: RwLock<BTreeMap<AgentId, ManagedAgent>>,
    token_to_agent: RwLock<HashMap<blake3::Hash, AgentId>>,
}

impl MultiplexedSigner {
    /// Construct a multiplexed signer targeting `server_url` with a pinned server verifying key
    /// and shared in-RAM `keypool`.
    pub fn new(
        server_url: impl Into<String>,
        pinned_server_pubkey: PublicKey,
        keypool: Arc<InMemoryKeyBackend>,
    ) -> Arc<Self> {
        Arc::new(Self {
            server_url: server_url.into(),
            pinned_server_pubkey,
            keypool,
            on_disk_keys_dir: RwLock::new(None),
            socket_dir: RwLock::new(None),
            agents: RwLock::new(BTreeMap::new()),
            token_to_agent: RwLock::new(HashMap::new()),
        })
    }

    /// Configure an optional on-disk key directory so `revoke_and_zeroize_agent` also
    /// overwrites and removes the expelled agent's key file on disk.
    pub fn set_on_disk_keys_dir(&self, dir: PathBuf) {
        *self.on_disk_keys_dir.write().unwrap() = Some(dir);
    }

    /// Configure an optional confinement directory for per-agent Unix domain sockets.
    /// When set, any registered `socket_path` must resolve strictly inside this directory.
    pub fn set_socket_dir(&self, dir: PathBuf) {
        *self.socket_dir.write().unwrap() = Some(dir);
    }

    /// Borrow the underlying in-memory keypool.
    pub fn keypool(&self) -> &Arc<InMemoryKeyBackend> {
        &self.keypool
    }

    /// Return the current in-RAM public key for a registered agent, if present.
    pub fn registered_agent_pubkey(&self, agent_id: &AgentId) -> Option<PublicKey> {
        self.keypool
            .get_agent_key(agent_id)
            .ok()
            .map(|s| s.public_key())
    }

    /// Register an agent in the multiplexed signer with its own dedicated upstream `SigningClient`,
    /// optional opaque localhost HTTP bearer token, and optional per-agent Unix domain socket.
    pub fn register_agent(
        self: &Arc<Self>,
        agent_id: AgentId,
        seed: impl Into<SigningKeySeed>,
        bearer_token: Option<String>,
        socket_path: Option<PathBuf>,
    ) -> McpResult<()> {
        let token_wrapped = bearer_token.map(Zeroizing::new);
        let bearer_token_hash = if let Some(ref tok) = token_wrapped {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                return Err(McpError::Config(format!(
                    "empty bearer token rejected for agent `{agent_id}`"
                )));
            }
            let hash = blake3::hash(trimmed.as_bytes());
            if let Some(existing_owner) = self.token_to_agent.read().unwrap().get(&hash)
                && existing_owner != &agent_id
            {
                return Err(McpError::Config(format!(
                    "duplicate bearer token for agent `{agent_id}` (already assigned to `{existing_owner}`)"
                )));
            }
            Some(hash)
        } else {
            None
        };

        // Clean up any previous registration for `agent_id` so socket tasks and tokens never leak.
        if let Some(prev) = self.agents.write().unwrap().remove(&agent_id) {
            self.cleanup_managed(prev);
        }

        self.keypool.set_agent_key(&agent_id, seed.into())?;
        let weak_self_expel = Arc::downgrade(self);
        let weak_self_rotate = Arc::downgrade(self);
        let client = Arc::new(
            SigningClient::new(
                agent_id.clone(),
                self.server_url.clone(),
                self.pinned_server_pubkey.clone(),
                Arc::clone(&self.keypool) as Arc<dyn KeyBackend>,
            )?
            .with_expelled_hook(Arc::new(move |aid: &AgentId| {
                if let Some(signer) = weak_self_expel.upgrade() {
                    let _ = signer.revoke_and_zeroize_agent(aid);
                }
            }))
            .with_rehandshake_hook(Arc::new(move |aid: &AgentId| {
                if let Some(signer) = weak_self_rotate.upgrade() {
                    signer.reload_agent_key_from_disk_if_changed(aid);
                }
            })),
        );

        let configured_socket_dir = self.socket_dir.read().unwrap().clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (socket_task, bound_socket_path) = if let Some(ref sp) = socket_path {
            match Self::spawn_unix_socket_listener(
                agent_id.clone(),
                Arc::clone(&client),
                sp,
                configured_socket_dir.as_deref(),
                shutdown_rx,
            ) {
                Ok((task, confined_path)) => (Some(task), Some(confined_path)),
                Err(e) => {
                    // Roll back the RAM key seed so failed registrations never leave orphaned keys.
                    let _ = self.keypool.remove_and_zeroize_agent_key(&agent_id);
                    return Err(e);
                }
            }
        } else {
            (None, None)
        };

        let mut managed = ManagedAgent {
            client,
            bearer_token_hash,
            socket_path: bound_socket_path,
            socket_task,
            shutdown_tx,
        };

        if let Some(hash) = bearer_token_hash {
            let mut tok_map = self.token_to_agent.write().unwrap();
            if let Some(existing_owner) = tok_map.get(&hash)
                && existing_owner != &agent_id
            {
                let err_owner = existing_owner.clone();
                drop(tok_map);
                let _ = self.keypool.remove_and_zeroize_agent_key(&agent_id);
                // Do not remove `existing_owner`'s token mapping during rollback cleanup.
                managed.bearer_token_hash = None;
                self.cleanup_managed(managed);
                return Err(McpError::Config(format!(
                    "duplicate bearer token for agent `{agent_id}` (already assigned to `{err_owner}`)"
                )));
            }
            tok_map.insert(hash, agent_id.clone());
        }

        self.agents.write().unwrap().insert(agent_id, managed);
        Ok(())
    }

    fn cleanup_managed(&self, managed: ManagedAgent) {
        let _ = managed.shutdown_tx.send(true);
        if let Some(handle) = managed.socket_task {
            handle.abort();
        }
        if let Some(sp) = managed.socket_path {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if let Ok(meta) = std::fs::symlink_metadata(&sp)
                    && meta.file_type().is_socket()
                {
                    let _ = std::fs::remove_file(&sp);
                }
            }
            #[cfg(not(unix))]
            {
                let _ = std::fs::remove_file(&sp);
            }
        }
        if let Some(hash) = managed.bearer_token_hash {
            self.token_to_agent.write().unwrap().remove(&hash);
        }
    }

    #[cfg(unix)]
    fn confine_socket_path(socket_path: &Path, socket_dir: Option<&Path>) -> McpResult<PathBuf> {
        use std::os::unix::fs::PermissionsExt;

        if socket_path.as_os_str().is_empty()
            || socket_path.to_string_lossy().contains('\0')
            || socket_path
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(McpError::Config(format!(
                "unsafe Unix socket path `{}` (must not be empty, contain NUL, or traverse `..`)",
                socket_path.display()
            )));
        }

        let resolved_input = match socket_dir {
            Some(sdir) if socket_path.is_relative() => {
                if socket_path.starts_with(sdir) {
                    socket_path.to_path_buf()
                } else {
                    sdir.join(socket_path)
                }
            }
            _ => socket_path.to_path_buf(),
        };

        let file_name = resolved_input.file_name().ok_or_else(|| {
            McpError::Config(format!(
                "invalid Unix socket path `{}`: missing socket filename",
                socket_path.display()
            ))
        })?;
        let parent = resolved_input
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                McpError::Config(format!(
                    "invalid Unix socket path `{}`: missing parent directory",
                    socket_path.display()
                ))
            })?;

        if let Some(sdir) = socket_dir {
            std::fs::create_dir_all(sdir)?;
            std::fs::set_permissions(sdir, std::fs::Permissions::from_mode(0o700))?;
            let canon_sdir = std::fs::canonicalize(sdir)?;

            // Verify confinement BEFORE creating any parent directories so an escaping path
            // can never create directories outside `socket_dir`.
            let mut probe = parent;
            while !probe.exists() {
                probe = probe.parent().ok_or_else(|| {
                    McpError::Config(format!(
                        "Unix socket path `{}` escapes configured socket_dir `{}`",
                        socket_path.display(),
                        canon_sdir.display()
                    ))
                })?;
            }
            let canon_probe = std::fs::canonicalize(probe)?;
            if !canon_probe.starts_with(&canon_sdir) {
                return Err(McpError::Config(format!(
                    "Unix socket path `{}` escapes configured socket_dir `{}`",
                    socket_path.display(),
                    canon_sdir.display()
                )));
            }

            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            let canon_parent = std::fs::canonicalize(parent)?;
            if !canon_parent.starts_with(&canon_sdir) {
                return Err(McpError::Config(format!(
                    "Unix socket path `{}` escapes configured socket_dir `{}`",
                    socket_path.display(),
                    canon_sdir.display()
                )));
            }
            Ok(canon_parent.join(file_name))
        } else {
            let parent_existed = parent.exists();
            std::fs::create_dir_all(parent)?;
            if !parent_existed {
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
            let canon_parent = std::fs::canonicalize(parent)?;
            Ok(canon_parent.join(file_name))
        }
    }

    #[cfg(unix)]
    fn spawn_unix_socket_listener(
        agent_id: AgentId,
        client: Arc<SigningClient>,
        socket_path: &Path,
        socket_dir: Option<&Path>,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> McpResult<(JoinHandle<()>, PathBuf)> {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};

        // Confine `socket_path` (rejecting `..` and paths outside `socket_dir`) and secure
        // parent directory with `0o700` BEFORE unlinking or binding the Unix socket.
        let confined_path = Self::confine_socket_path(socket_path, socket_dir)?;

        if let Ok(meta) = std::fs::symlink_metadata(&confined_path) {
            if !meta.file_type().is_socket() {
                return Err(McpError::Config(format!(
                    "refusing to unlink non-socket path `{}`",
                    confined_path.display()
                )));
            }
            std::fs::remove_file(&confined_path)?;
        }
        let listener = UnixListener::bind(&confined_path).map_err(|e| {
            McpError::Io(std::io::Error::other(format!(
                "failed binding Unix socket `{}`: {e}",
                confined_path.display()
            )))
        })?;
        if let Err(e) =
            std::fs::set_permissions(&confined_path, std::fs::Permissions::from_mode(0o600))
        {
            let _ = std::fs::remove_file(&confined_path);
            return Err(McpError::Io(e));
        }

        info!(agent_id = %agent_id, socket = %confined_path.display(), "listening on per-agent Unix socket");

        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS_PER_SOCKET));
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => {
                            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                warn!(agent_id = %agent_id, "dropping Unix socket connection: per-agent concurrency cap reached");
                                drop(stream);
                                continue;
                            };
                            let c = Arc::clone(&client);
                            let mut conn_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let (read_half, write_half) = stream.into_split();
                                let reader = BufReader::new(read_half);
                                tokio::select! {
                                    _ = conn_shutdown.changed() => {}
                                    res = run_stdio_bridge(c, reader, write_half) => {
                                        if let Err(e) = res {
                                            warn!(error = %e, "Unix socket agent bridge terminated");
                                        }
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            warn!(agent_id = %agent_id, error = %e, "Unix socket accept error; retrying after backoff");
                            tokio::select! {
                                _ = shutdown_rx.changed() => {
                                    if *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                            }
                        }
                    }
                }
            }
        });
        Ok((task, confined_path))
    }

    #[cfg(not(unix))]
    fn spawn_unix_socket_listener(
        _agent_id: AgentId,
        _client: Arc<SigningClient>,
        _socket_path: &Path,
        _socket_dir: Option<&Path>,
        _shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> McpResult<(JoinHandle<()>, PathBuf)> {
        Err(McpError::Config(
            "Unix domain sockets are only supported on Unix platforms; use localhost HTTP token mode"
                .into(),
        ))
    }

    /// Handle `Expel` revocation immediately: close socket listener, remove socket file,
    /// invalidate bearer token and upstream session, **zeroize key in RAM**, and remove/zeroize
    /// the agent's on-disk key file if an on-disk keys directory is configured.
    pub fn revoke_and_zeroize_agent(&self, agent_id: &AgentId) -> McpResult<bool> {
        let removed_agent = self.agents.write().unwrap().remove(agent_id);
        let key_removed = self.keypool.remove_and_zeroize_agent_key(agent_id)?;

        // Immediately sever live Unix socket listener and bearer token BEFORE disk I/O.
        let had_managed = if let Some(managed) = removed_agent {
            self.cleanup_managed(managed);
            true
        } else {
            false
        };

        // Zeroize and delete the agent's on-disk key file directly under `{dir}/agents/`
        // without creating or chmod-ing `dir` or `roots/`, logging any failure explicitly.
        if let Some(dir) = self.on_disk_keys_dir.read().unwrap().clone()
            && let Err(e) = FileKeyBackend::delete_and_zeroize_agent_key_in_dir(&dir, agent_id)
        {
            warn!(
                agent_id = %agent_id,
                keys_dir = %dir.display(),
                error = %e,
                "failed zeroizing expelled agent key on disk"
            );
        }

        if had_managed {
            info!(agent_id = %agent_id, "closed agent listeners/session and zeroized key in RAM");
            Ok(true)
        } else {
            Ok(key_removed)
        }
    }

    /// Reload an agent's key seed from `on_disk_keys_dir` into the in-RAM keypool when the
    /// on-disk public key differs from the currently loaded key (used on reactive re-handshake
    /// after `RotateAgentKey` in standalone `governor signer` mode).
    pub fn reload_agent_key_from_disk_if_changed(&self, agent_id: &AgentId) -> bool {
        let Some(dir) = self.on_disk_keys_dir.read().unwrap().clone() else {
            return false;
        };
        let new_seed = match FileKeyBackend::new(&dir).and_then(|fk| fk.get_agent_key(agent_id)) {
            Ok(seed) => seed,
            Err(e) => {
                warn!(agent_id = %agent_id, error = %e, "failed reloading agent key from disk during re-handshake");
                return false;
            }
        };
        if self.registered_agent_pubkey(agent_id).as_ref() == Some(&new_seed.public_key()) {
            return false;
        }
        match self.keypool.set_agent_key(agent_id, new_seed) {
            Ok(()) => {
                info!(agent_id = %agent_id, "reloaded rotated agent key from disk into signer keypool");
                true
            }
            Err(e) => {
                warn!(agent_id = %agent_id, error = %e, "failed storing reloaded agent key into signer keypool");
                false
            }
        }
    }

    /// Gracefully stop all agent Unix socket listeners, remove their socket files, and revoke tokens.
    pub fn shutdown_all(&self) {
        let managed_agents: Vec<ManagedAgent> = {
            let mut guard = self.agents.write().unwrap();
            std::mem::take(&mut *guard).into_values().collect()
        };
        for managed in managed_agents {
            self.cleanup_managed(managed);
        }
    }

    /// Handle `RotateAgentKey`: swap the agent's signing key seed in RAM and force upstream re-handshake.
    pub async fn rotate_agent_key(
        &self,
        agent_id: &AgentId,
        new_seed: impl Into<SigningKeySeed>,
    ) -> McpResult<()> {
        self.keypool.set_agent_key(agent_id, new_seed.into())?;
        if let Some(client) = self.client_for(agent_id) {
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

fn unauthorized_jsonrpc(id: serde_json::Value, msg: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(JsonRpcResponse::err(id, ERR_AUTH_REQUIRED, msg, None)),
    )
        .into_response()
}

const MAX_SIGNER_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;

async fn signer_http_mcp(
    AxumState(signer): AxumState<Arc<MultiplexedSigner>>,
    req: Request,
) -> Response {
    // Authenticate per-agent bearer token BEFORE buffering or parsing untrusted request bodies.
    let (parts, body_stream) = req.into_parts();
    let Some(token) = extract_bearer_header(&parts.headers) else {
        return unauthorized_jsonrpc(serde_json::Value::Null, "missing per-agent bearer token");
    };
    let token_hash = blake3::hash(token.as_bytes());

    let Some(agent_id) = signer
        .token_to_agent
        .read()
        .unwrap()
        .get(&token_hash)
        .cloned()
    else {
        return unauthorized_jsonrpc(
            serde_json::Value::Null,
            "invalid or revoked agent bearer token",
        );
    };

    let client = {
        let agents = signer.agents.read().unwrap();
        agents
            .get(&agent_id)
            .filter(|m| m.bearer_token_hash == Some(token_hash))
            .map(|m| Arc::clone(&m.client))
    };
    let Some(client) = client else {
        return unauthorized_jsonrpc(serde_json::Value::Null, "agent session terminated");
    };

    let body = match axum::body::to_bytes(body_stream, MAX_SIGNER_HTTP_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(JsonRpcResponse::err(
                    serde_json::Value::Null,
                    -32600,
                    "signer MCP request body exceeds maximum size limit",
                    None,
                )),
            )
                .into_response();
        }
    };
    let rpc_req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(JsonRpcResponse::err(
                    serde_json::Value::Null,
                    -32700,
                    format!("invalid JSON-RPC payload: {e}"),
                    None,
                )),
            )
                .into_response();
        }
    };

    Json(client.handle_jsonrpc(rpc_req).await).into_response()
}
