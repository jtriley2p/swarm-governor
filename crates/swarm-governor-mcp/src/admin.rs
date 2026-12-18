//! Human Operator / Auditor Admin HTTP router.
//!
//! Exposes a separate admin surface via [`build_admin_router`] and [`build_admin_router_with_config`]:
//! - Real-time SSE stream (`GET /admin/stream`) with composite `Last-Event-ID` catch-up and resync signaling.
//! - Paginated inspection endpoints (`/admin/health`, `/admin/org/summary`, `/admin/agents`,
//!   `/admin/proposals`, `/admin/events`, `/admin/effects`, `/admin/state`, `/admin/checkpoints`,
//!   `/admin/verify`, `/admin/alerts`, `/admin/revocations`) and `POST /admin/command` for `HumanRoot` commands.
//! - Bearer-token auth, DNS-rebinding `Host` allowlist, optional CORS allowlist, security headers,
//!   and optional static SPA UI hosting (`--ui-dir`).

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, Request, State as AxumState};
use axum::http::header::{self, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_core::Stream;
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
use swarm_governor_core::payloads::{
    ActionOutcomePayload, AgentReasonPayload, EscalatePayload, GenesisPayload,
    HumanGraphMutationPayload, JurorReplacedPayload, ProposalExpiredPayload, ProposalPayload,
    ReasonPayload, RegisterAgentPayload, RotateAgentKeyPayload, SuspensionLiftedPayload,
    VotePayload,
};
use swarm_governor_core::{
    ActionSpec, AgentId, AgentStatus, AuthoritySource, CheckpointBody, Constitution, Event,
    EventAuthor, EventKind, EvidenceRef, GroupId, OrgGraph, ProposalId, ProposalState,
    ProposalStatus, SignedCommand, TypedParams, TypedValue, VoterTarget, format_scaled_u128,
    from_cbor, to_canonical_cbor,
};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::error::{McpError, McpResult};
use crate::mcp::{AdminCommandRequest, constant_time_eq, extract_session_token};
use crate::runtime::{AdminStreamEvent, GovernorRuntime, extract_raw_checkpoints, unix_now_secs};
use crate::store::{EventQuery, extract_event_proposal_id};

/// Maximum number of historical events replayed inline over a single SSE catch-up before
/// asking the client to perform a fresh paginated resync.
const MAX_SSE_CATCHUP_EVENTS: usize = 500;
/// Maximum concurrent `/admin/stream` SSE connections permitted per admin router instance.
const MAX_ADMIN_SSE_STREAMS: usize = 64;
/// Request timeout applied to non-streaming admin REST endpoints.
const ADMIN_REST_TIMEOUT: Duration = Duration::from_secs(60);

fn is_within_escalation_window(ts: i64, now: i64, window_secs: u64) -> bool {
    let cutoff = i128::from(now) - i128::from(window_secs);
    i128::from(ts) > cutoff
}

/// Configuration options for the human operator / auditor admin HTTP router.
#[derive(Clone, Default)]
pub struct AdminRouterConfig {
    /// Optional bearer token required on all `/admin/*` endpoints (compared in constant time).
    pub admin_token: Option<String>,
    /// Explicit CORS origins allowed to call the admin API (wildcards `*` are ignored).
    pub cors_origins: Vec<String>,
    /// Optional built web dashboard directory served as a fallback static SPA.
    pub ui_dir: Option<PathBuf>,
    /// Additional explicitly permitted `Host` header hostnames (beyond loopback defaults
    /// `localhost`, `127.0.0.1`, `::1`). Used to mitigate DNS rebinding attacks.
    pub allowed_hosts: Vec<String>,
}

impl std::fmt::Debug for AdminRouterConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminRouterConfig")
            .field(
                "admin_token",
                &self.admin_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("cors_origins", &self.cors_origins)
            .field("ui_dir", &self.ui_dir)
            .field("allowed_hosts", &self.allowed_hosts)
            .finish()
    }
}

/// Build the separate human operator / auditor HTTP router (`governor serve --admin-bind ...`).
pub fn build_admin_router(runtime: Arc<GovernorRuntime>, admin_token: Option<String>) -> Router {
    build_admin_router_with_config(
        runtime,
        AdminRouterConfig {
            admin_token,
            cors_origins: Vec::new(),
            ui_dir: None,
            allowed_hosts: Vec::new(),
        },
    )
}

/// Build the admin HTTP router with full Phase 1 configuration (bearer token, optional CORS
/// allowlist for Vite dev, DNS-rebinding `Host` allowlist, and optional static `--ui-dir` SPA hosting).
pub fn build_admin_router_with_config(
    runtime: Arc<GovernorRuntime>,
    config: AdminRouterConfig,
) -> Router {
    let normalized_token = config.admin_token.and_then(|t| {
        let trimmed = t.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    });

    // Reject wildcard `"*"` entries defensively so arbitrary `Origin` headers are never reflected.
    let normalized_origins: Arc<Vec<String>> = Arc::new(
        config
            .cors_origins
            .into_iter()
            .flat_map(|entry| {
                entry
                    .split(',')
                    .map(|s| s.trim().trim_end_matches('/').to_owned())
                    .filter(|s| !s.is_empty() && s != "*")
                    .collect::<Vec<_>>()
            })
            .collect(),
    );

    let normalized_hosts: Arc<Vec<String>> = Arc::new(
        config
            .allowed_hosts
            .into_iter()
            .flat_map(|entry| {
                entry
                    .split(',')
                    .filter_map(normalize_host_for_allowlist)
                    .collect::<Vec<_>>()
            })
            .collect(),
    );

    let sse_permits = Arc::new(Semaphore::new(MAX_ADMIN_SSE_STREAMS));

    let rest_routes = Router::new()
        .route("/admin/health", get(admin_health))
        .route("/admin/metrics", get(admin_metrics))
        .route("/admin/analytics", get(analytics::admin_analytics))
        .route("/admin/org/summary", get(admin_org_summary))
        .route("/admin/agents", get(admin_agents))
        .route("/admin/agents/{agent_id}", get(admin_agent_detail))
        .route("/admin/proposals", get(admin_proposals))
        .route("/admin/events", get(admin_events))
        .route("/admin/effects", get(admin_effects))
        .route("/admin/state", get(admin_state))
        .route("/admin/checkpoints", get(admin_checkpoints))
        .route("/admin/verify", get(admin_verify))
        .route("/admin/alerts", get(admin_alerts))
        .route("/admin/revocations", get(admin_revocations))
        .route("/admin/command", post(admin_submit_command))
        .layer(axum::Extension(Arc::clone(&sse_permits)))
        .layer(middleware::from_fn(admin_rest_timeout_middleware));

    let stream_routes = Router::new()
        .route("/admin/stream", get(admin_stream))
        .layer(axum::Extension(sse_permits));

    let api_router = rest_routes
        .merge(stream_routes)
        .layer(middleware::from_fn_with_state(
            normalized_token,
            admin_auth_middleware,
        ))
        .with_state(Arc::clone(&runtime));

    let probe_router = Router::new()
        .route("/livez", get(probe_livez))
        .route("/readyz", get(probe_readyz))
        .with_state(runtime);

    let mut router = api_router.merge(probe_router);

    if let Some(ui_dir) = config.ui_dir {
        let ui_root = Arc::new(ui_dir);
        router = router.fallback(move |req: Request| {
            let root = Arc::clone(&ui_root);
            async move { serve_static_ui(root, req).await }
        });
    }

    if !normalized_origins.is_empty() {
        router = router.layer(middleware::from_fn_with_state(
            normalized_origins,
            admin_cors_middleware,
        ));
    }

    // Apply baseline security headers across all admin API and static UI responses.
    router = router.layer(middleware::from_fn(admin_security_headers_middleware));

    // Enforce Host allowlist across the entire admin router (mitigates DNS rebinding).
    router.layer(middleware::from_fn_with_state(
        normalized_hosts,
        admin_host_middleware,
    ))
}

const ADMIN_API_CSP: &str = "default-src 'none'; frame-ancestors 'none'";
const ADMIN_UI_CSP: &str = "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; img-src 'self' data:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self' https: http://127.0.0.1:* http://localhost:* http://[::1]:*;";

async fn admin_security_headers_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let is_api_path = path.starts_with("/admin/") || path == "/livez" || path == "/readyz";
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    headers
        .entry(header::X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("DENY"));
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("no-referrer"));
    if is_api_path {
        headers
            .entry(header::CACHE_CONTROL)
            .or_insert(HeaderValue::from_static("no-store"));
        headers
            .entry(header::CONTENT_SECURITY_POLICY)
            .or_insert(HeaderValue::from_static(ADMIN_API_CSP));
    } else {
        headers
            .entry(header::CONTENT_SECURITY_POLICY)
            .or_insert(HeaderValue::from_static(ADMIN_UI_CSP));
    }
    resp
}

// ---------------------------------------------------------------------------
// Auth, Host, CORS & Static UI Hosting Middleware / Handlers
// ---------------------------------------------------------------------------

fn normalize_host_for_allowlist(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let host_part = if let Some(rest) = trimmed.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        if !after.is_empty() {
            let port = after.strip_prefix(':')?;
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        inside
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        // Distinguish host:port from bare IPv6 literal (which contains multiple ':').
        if h.contains(':') {
            trimmed
        } else {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            h
        }
    } else {
        trimmed
    };
    let lower = host_part.to_ascii_lowercase();
    (!lower.is_empty() && lower != "*").then_some(lower)
}

async fn admin_host_middleware(
    AxumState(allowed_hosts): AxumState<Arc<Vec<String>>>,
    req: Request,
    next: Next,
) -> Response {
    let host_headers: Vec<&HeaderValue> = req.headers().get_all(header::HOST).iter().collect();
    let raw_host = match host_headers.len() {
        1 => host_headers[0].to_str().ok(),
        0 => req.uri().authority().map(|a| a.as_str()),
        _ => None, // Reject ambiguous duplicate Host headers.
    };
    let allowed = raw_host
        .and_then(normalize_host_for_allowlist)
        .is_some_and(|host| {
            matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1")
                || allowed_hosts.iter().any(|h| h == &host)
        });
    if !allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": "forbidden_host",
                "error": "disallowed or missing Host header"
            })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn admin_rest_timeout_middleware(req: Request, next: Next) -> Response {
    match tokio::time::timeout(ADMIN_REST_TIMEOUT, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({
                "code": "request_timeout",
                "error": "admin request timed out"
            })),
        )
            .into_response(),
    }
}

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

async fn admin_cors_middleware(
    AxumState(allowed_origins): AxumState<Arc<Vec<String>>>,
    req: Request,
    next: Next,
) -> Response {
    let matched_origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|origin| allowed_origins.iter().any(|allowed| allowed == origin))
        .map(str::to_owned);

    if req.method() == Method::OPTIONS
        && let Some(ref origin) = matched_origin
    {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        apply_cors_headers(resp.headers_mut(), origin);
        return resp;
    }

    let mut resp = next.run(req).await;
    if let Some(ref origin) = matched_origin {
        apply_cors_headers(resp.headers_mut(), origin);
    }
    resp
}

fn apply_cors_headers(headers: &mut HeaderMap, origin: &str) {
    if let Ok(val) = HeaderValue::from_str(origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "authorization, cache-control, content-type, last-event-id, x-governor-session",
        ),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("last-event-id"),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("600"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
}

async fn serve_static_ui(ui_root: Arc<PathBuf>, req: Request) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(json!({ "code": "method_not_allowed", "error": "method not allowed" })),
        )
            .into_response();
    }

    let raw_path = req.uri().path();
    // Never mask unknown `/admin/*` API endpoints behind `index.html`.
    if raw_path == "/admin" || raw_path.starts_with("/admin/") {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "code": "not_found", "error": "admin endpoint not found" })),
        )
            .into_response();
    }

    let Ok(canonical_root) = tokio::fs::canonicalize(ui_root.as_ref()).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "code": "ui_not_found", "error": "configured --ui-dir does not exist" })),
        )
            .into_response();
    };

    let rel_str = raw_path.trim_start_matches('/');
    let mut candidate = canonical_root.clone();
    if rel_str.is_empty() {
        candidate.push("index.html");
    } else {
        for comp in Path::new(rel_str).components() {
            match comp {
                Component::Normal(seg) => candidate.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return StatusCode::BAD_REQUEST.into_response();
                }
            }
        }
    }

    let resolved = match tokio::fs::canonicalize(&candidate).await {
        Ok(p) if p.starts_with(&canonical_root) && p.is_file() => p,
        _ => {
            // SPA fallback to `index.html` only for extensionless client routes.
            let has_ext = Path::new(rel_str).extension().is_some();
            if has_ext {
                return StatusCode::NOT_FOUND.into_response();
            }
            let index = canonical_root.join("index.html");
            match tokio::fs::canonicalize(&index).await {
                Ok(p) if p.starts_with(&canonical_root) && p.is_file() => p,
                _ => return StatusCode::NOT_FOUND.into_response(),
            }
        }
    };

    let mime = guess_mime_type(&resolved);
    let is_head = req.method() == Method::HEAD;
    let is_index = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "index.html");

    if is_head {
        return match tokio::fs::metadata(&resolved).await {
            Ok(meta) => {
                let mut builder = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, mime)
                    .header(header::CONTENT_LENGTH, meta.len())
                    .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                    .header(header::X_FRAME_OPTIONS, "DENY");
                if is_index {
                    builder = builder.header(header::CACHE_CONTROL, "no-cache");
                }
                builder
                    .body(Body::empty())
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
            }
            Err(_) => StatusCode::NOT_FOUND.into_response(),
        };
    }

    match tokio::fs::read(&resolved).await {
        Ok(bytes) => {
            let mut builder = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime)
                .header(header::CONTENT_LENGTH, bytes.len())
                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header(header::X_FRAME_OPTIONS, "DENY");
            if is_index {
                builder = builder.header(header::CACHE_CONTROL, "no-cache");
            }
            builder
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

fn guess_mime_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("txt") => "text/plain; charset=utf-8",
        Some("map") => "application/json; charset=utf-8",
        _ => "application/octet-stream",
    }
}

async fn admin_submit_command(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Json(req): Json<AdminCommandRequest>,
) -> McpResult<Json<JsonValue>> {
    let raw = hex::decode(&req.signed_command_cbor_hex)
        .map_err(|e| McpError::Protocol(format!("invalid CBOR hex: {e}")))?;
    let cmd: SignedCommand =
        from_cbor(&raw).map_err(|e| McpError::Protocol(format!("invalid SignedCommand: {e}")))?;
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

mod stream;
use stream::*;

mod analytics;
mod health;
use health::*;

mod agents;
use agents::*;

mod proposals;
use proposals::*;

mod ledger;
use ledger::*;

mod effects;
use effects::*;

mod contracts;
use contracts::*;
