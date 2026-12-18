//! Human Operator / Auditor Admin HTTP router:
//! - Streaming SSE event bus (`GET /admin/stream` with `Last-Event-ID` / `?after_seq=` catch-up)
//! - Scale-safe paginated & summary endpoints (`/admin/org/summary`, `/admin/agents`,
//!   `/admin/proposals`, `/admin/events`, `/admin/effects`, `/admin/alerts`)
//! - Optional CORS allowlist (`--admin-cors-origin`) and built UI static hosting (`--ui-dir`).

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
use governor_core::payloads::{
    ActionOutcomePayload, AgentReasonPayload, EscalatePayload, GenesisPayload,
    HumanGraphMutationPayload, JurorReplacedPayload, ProposalExpiredPayload, ProposalPayload,
    ReasonPayload, RegisterAgentPayload, RotateAgentKeyPayload, SuspensionLiftedPayload,
    VotePayload,
};
use governor_core::{
    ActionSpec, AgentId, AgentStatus, AuthoritySource, CheckpointBody, Constitution, Event,
    EventAuthor, EventKind, EvidenceRef, GroupId, OrgGraph, ProposalId, ProposalState,
    ProposalStatus, SignedCommand, TypedParams, TypedValue, VoterTarget, format_scaled_u128,
    from_cbor, to_canonical_cbor,
};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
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
    pub admin_token: Option<String>,
    pub cors_origins: Vec<String>,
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
                    .filter_map(|s| normalize_host_for_allowlist(s))
                    .collect::<Vec<_>>()
            })
            .collect(),
    );

    let sse_permits = Arc::new(Semaphore::new(MAX_ADMIN_SSE_STREAMS));

    let rest_routes = Router::new()
        .route("/admin/health", get(admin_health))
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
        .with_state(runtime);

    let mut router = api_router;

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
    let is_api_path = req.uri().path().starts_with("/admin/");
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

// ---------------------------------------------------------------------------
// SSE Stream Endpoint (`GET /admin/stream`)
// ---------------------------------------------------------------------------

struct ChannelStream<T>(mpsc::Receiver<T>);

impl<T> Stream for ChannelStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

#[derive(Debug, Deserialize)]
struct StreamQuery {
    after_seq: Option<u64>,
}

/// Composite SSE cursor (`"{seq}:{alert_id}:{rev_seq}"`) preventing shared-`seq` frame drops
/// and making out-of-band alerts (such as `sortition_reserve_exhausted`) strictly replayable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SseCursor {
    seq: u64,
    /// Highest delivered `human_alerts.id` (`-1` when parsed from a legacy numeric `seq`-only cursor).
    alert_id: i64,
    /// Highest delivered `revocation_receipts.revoked_seq`.
    rev_seq: u64,
}

impl SseCursor {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let mut parts = trimmed.split(':');
        let first = parts.next()?;
        let seq = first.parse::<u64>().ok()?;
        match (parts.next(), parts.next(), parts.next()) {
            (None, None, None) => Some(Self {
                seq,
                alert_id: -1,
                rev_seq: seq,
            }),
            (Some(a), Some(r), None) => {
                let alert_id = a.parse::<i64>().ok()?;
                let rev_seq = r.parse::<u64>().ok()?;
                Some(Self {
                    seq,
                    alert_id,
                    rev_seq,
                })
            }
            _ => None,
        }
    }

    fn encode(self) -> String {
        format!("{}:{}:{}", self.seq, self.alert_id.max(0), self.rev_seq)
    }
}

fn admin_stream_event_to_sse(
    notice: &AdminStreamEvent,
    cursor: &mut SseCursor,
) -> Option<SseEvent> {
    let data = serde_json::to_string(notice).ok()?;
    let mut ev = SseEvent::default()
        .event(notice.sse_event_name())
        .data(data);
    match notice {
        AdminStreamEvent::EventCommitted { seq, kind, .. } => {
            // For Checkpoint events, a paired `Checkpoint` frame immediately follows at the same `seq`;
            // withhold advancing the cursor `seq` until the trailing `Checkpoint` frame is delivered.
            if *kind != EventKind::Checkpoint {
                cursor.seq = cursor.seq.max(*seq);
                ev = ev.id(cursor.encode());
            }
        }
        AdminStreamEvent::Checkpoint { seq, .. } => {
            cursor.seq = cursor.seq.max(*seq);
            ev = ev.id(cursor.encode());
        }
        AdminStreamEvent::HumanAlert { alert } => {
            cursor.alert_id = cursor.alert_id.max(alert.id);
            ev = ev.id(cursor.encode());
        }
        AdminStreamEvent::Revocation { receipt } => {
            cursor.rev_seq = cursor.rev_seq.max(receipt.revoked_seq);
            ev = ev.id(cursor.encode());
        }
        AdminStreamEvent::EffectStatus { .. } => {}
    }
    Some(ev)
}

async fn admin_stream(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    axum::Extension(sse_permits): axum::Extension<Arc<Semaphore>>,
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
) -> Response {
    let permit: OwnedSemaphorePermit = match sse_permits.try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "code": "too_many_streams",
                    "error": "maximum concurrent admin SSE streams reached"
                })),
            )
                .into_response();
        }
    };

    // Subscribe BEFORE querying catch-up rows so no live events are missed in the gap.
    let mut rx = runtime.subscribe_admin_events();

    let requested_cursor = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(SseCursor::parse)
        .or_else(|| {
            query.after_seq.map(|seq| SseCursor {
                seq,
                alert_id: -1,
                rev_seq: seq,
            })
        });
    let after_seq = requested_cursor.map(|c| c.seq);

    let (tx, stream_rx) = mpsc::channel::<Result<SseEvent, Infallible>>(256);

    tokio::spawn(async move {
        let _sse_permit = permit;
        let snap = runtime.state_snapshot();
        let store = Arc::clone(runtime.store());
        let snap_last_seq = snap.last_seq;
        let (snap_alert_id, snap_rev_seq, legacy_base_alert_id, snap_store_err) =
            tokio::task::spawn_blocking(move || {
                let (snap_alert_id, alert_snap_err) =
                    match store.latest_alert_id_up_to_seq(snap_last_seq) {
                        Ok(id) => (id, false),
                        Err(_) => (0, true),
                    };
                let (snap_rev_seq, rev_snap_err) =
                    match store.latest_revocation_seq_up_to_seq(snap_last_seq) {
                        Ok(seq) => (seq, false),
                        Err(_) => (0, true),
                    };
                let mut err = alert_snap_err || rev_snap_err;
                let legacy_base_alert_id = match requested_cursor {
                    Some(c) if c.alert_id < 0 => match store.latest_alert_id_up_to_seq(c.seq) {
                        Ok(id) => id,
                        Err(_) => {
                            err = true;
                            0
                        }
                    },
                    Some(c) => c.alert_id,
                    None => snap_alert_id,
                };
                (snap_alert_id, snap_rev_seq, legacy_base_alert_id, err)
            })
            .await
            .unwrap_or((0, 0, 0, true));

        let ahead = requested_cursor.is_some_and(|c| {
            c.seq > snap.last_seq
                || (c.alert_id >= 0 && (c.alert_id > snap_alert_id || c.rev_seq > snap_rev_seq))
        });
        let catchup_pending = match requested_cursor {
            Some(c) => {
                snap_store_err
                    || ahead
                    || snap.last_seq > c.seq
                    || snap_alert_id > legacy_base_alert_id
                    || snap_rev_seq > c.rev_seq
            }
            None => false,
        };

        let mut cursor = match requested_cursor {
            Some(c) => SseCursor {
                seq: c.seq,
                alert_id: legacy_base_alert_id.max(0),
                rev_seq: c.rev_seq.min(snap_rev_seq),
            },
            None => SseCursor {
                seq: snap.last_seq,
                alert_id: snap_alert_id,
                rev_seq: snap_rev_seq,
            },
        };

        let sync_payload = json!({
            "type": "sync",
            "last_seq": snap.last_seq,
            "last_checkpoint_id": snap.last_checkpoint_id,
            "mode": snap.mode,
            "caught_up_from": after_seq,
            "catchup_pending": catchup_pending,
            "server_time": unix_now_secs(),
        });
        // Do NOT attach `id:` to `sync` while catch-up replay is pending so a disconnect mid-replay
        // cannot advance the client's Last-Event-ID past unreceived catch-up frames.
        let mut sync_ev = SseEvent::default()
            .event("sync")
            .data(sync_payload.to_string());
        if !catchup_pending {
            sync_ev = sync_ev.id(cursor.encode());
        }
        if tx.send(Ok(sync_ev)).await.is_err() {
            return;
        }

        let mut replayed_seq = if let Some(c) = requested_cursor {
            c.seq
        } else {
            snap.last_seq
        };
        let mut replayed_alert_id = if requested_cursor.is_some() {
            legacy_base_alert_id
        } else {
            snap_alert_id
        };
        let mut replayed_rev_seq = if let Some(c) = requested_cursor {
            c.rev_seq
        } else {
            snap_rev_seq
        };
        let mut replayed_alert_ids = BTreeSet::new();
        let mut replayed_revocation_seqs = BTreeSet::new();

        if let Some(req_cursor) = requested_cursor {
            let mut need_resync_reason: Option<&'static str> = snap_store_err
                .then_some("catchup_watermark_read_error")
                .or_else(|| ahead.then_some("cursor_ahead"));

            if need_resync_reason.is_none() && snap.last_seq > req_cursor.seq {
                let store = Arc::clone(runtime.store());
                let after = req_cursor.seq;
                let events_res = tokio::task::spawn_blocking(move || {
                    store.load_events_after(after, MAX_SSE_CATCHUP_EVENTS + 1)
                })
                .await
                .unwrap_or_else(|_| Err(McpError::Storage("sse catchup task failed".into())));
                match events_res {
                    Ok(rows) if rows.len() > MAX_SSE_CATCHUP_EVENTS => {
                        need_resync_reason = Some("catchup_limit_exceeded");
                    }
                    Ok(rows) => {
                        for (ev, ev_hash) in rows {
                            replayed_seq = replayed_seq.max(ev.seq);
                            let committed = AdminStreamEvent::EventCommitted {
                                seq: ev.seq,
                                event_hash_hex: hex::encode(ev_hash),
                                timestamp: ev.timestamp,
                                kind: ev.command.kind,
                                author: ev.command.author.to_string(),
                                proposal_id: extract_event_proposal_id(&ev),
                                mode: snap.mode,
                            };
                            if let Some(sse) = admin_stream_event_to_sse(&committed, &mut cursor)
                                && tx.send(Ok(sse)).await.is_err()
                            {
                                return;
                            }
                            if ev.command.kind == EventKind::Checkpoint
                                && let Ok(body) =
                                    from_cbor::<CheckpointBody>(ev.command.payload.as_slice())
                            {
                                let cp = AdminStreamEvent::Checkpoint {
                                    seq: ev.seq,
                                    checkpoint_id: body.checkpoint_id,
                                    covers_seq: body.covers_seq,
                                    state_root_hash_hex: hex::encode(body.state_root_hash),
                                    timestamp: ev.timestamp,
                                };
                                if let Some(sse) = admin_stream_event_to_sse(&cp, &mut cursor)
                                    && tx.send(Ok(sse)).await.is_err()
                                {
                                    return;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        need_resync_reason = Some("catchup_read_error");
                    }
                }
            }

            if need_resync_reason.is_none() {
                let store = Arc::clone(runtime.store());
                let alerts_res = tokio::task::spawn_blocking(move || {
                    if req_cursor.alert_id >= 0 {
                        store.list_alerts_after_id(req_cursor.alert_id, MAX_SSE_CATCHUP_EVENTS + 1)
                    } else {
                        store.list_alerts_after_seq(req_cursor.seq, MAX_SSE_CATCHUP_EVENTS + 1)
                    }
                })
                .await
                .unwrap_or_else(|_| Err(McpError::Storage("sse alert catchup task failed".into())));
                match alerts_res {
                    Ok(alerts) if alerts.len() > MAX_SSE_CATCHUP_EVENTS => {
                        need_resync_reason = Some("catchup_alerts_limit_exceeded");
                    }
                    Ok(alerts) => {
                        for alert in alerts {
                            replayed_alert_id = replayed_alert_id.max(alert.id);
                            replayed_alert_ids.insert(alert.id);
                            let notice = AdminStreamEvent::HumanAlert { alert };
                            if let Some(sse) = admin_stream_event_to_sse(&notice, &mut cursor)
                                && tx.send(Ok(sse)).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        need_resync_reason = Some("catchup_alerts_read_error");
                    }
                }
            }

            if need_resync_reason.is_none() {
                let store = Arc::clone(runtime.store());
                let rev_seq = req_cursor.rev_seq;
                let rev_res = tokio::task::spawn_blocking(move || {
                    store.list_revocations_after_seq(rev_seq, MAX_SSE_CATCHUP_EVENTS + 1)
                })
                .await
                .unwrap_or_else(|_| Err(McpError::Storage("sse rev catchup task failed".into())));
                match rev_res {
                    Ok(receipts) if receipts.len() > MAX_SSE_CATCHUP_EVENTS => {
                        need_resync_reason = Some("catchup_revocations_limit_exceeded");
                    }
                    Ok(receipts) => {
                        for receipt in receipts {
                            replayed_rev_seq = replayed_rev_seq.max(receipt.revoked_seq);
                            replayed_revocation_seqs.insert(receipt.revoked_seq);
                            let notice = AdminStreamEvent::Revocation { receipt };
                            if let Some(sse) = admin_stream_event_to_sse(&notice, &mut cursor)
                                && tx.send(Ok(sse)).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        need_resync_reason = Some("catchup_revocations_read_error");
                    }
                }
            }

            if let Some(reason) = need_resync_reason {
                let cur = runtime.state_snapshot();
                let store = Arc::clone(runtime.store());
                let cur_last_seq = cur.last_seq;
                let (alert_wm, rev_wm) = tokio::task::spawn_blocking(move || {
                    (
                        store
                            .latest_alert_id_up_to_seq(cur_last_seq)
                            .unwrap_or(snap_alert_id),
                        store
                            .latest_revocation_seq_up_to_seq(cur_last_seq)
                            .unwrap_or(snap_rev_seq),
                    )
                })
                .await
                .unwrap_or((snap_alert_id, snap_rev_seq));
                cursor = SseCursor {
                    seq: cur.last_seq,
                    alert_id: alert_wm,
                    rev_seq: rev_wm,
                };
                replayed_seq = cursor.seq;
                replayed_alert_id = cursor.alert_id;
                replayed_rev_seq = cursor.rev_seq;
                let resync_ev = SseEvent::default()
                    .event("resync_required")
                    .id(cursor.encode())
                    .data(
                        json!({
                            "type": "resync_required",
                            "reason": reason,
                            "after_seq": req_cursor.seq,
                            "last_seq": cur.last_seq,
                        })
                        .to_string(),
                    );
                if tx.send(Ok(resync_ev)).await.is_err() {
                    return;
                }
            }
        }

        loop {
            tokio::select! {
                _ = tx.closed() => break,
                recv = rx.recv() => {
                    match recv {
                        Ok(notice) => {
                            let duplicate = match &notice {
                                AdminStreamEvent::EventCommitted { seq, .. }
                                | AdminStreamEvent::Checkpoint { seq, .. } => {
                                    *seq <= replayed_seq
                                }
                                AdminStreamEvent::HumanAlert { alert } => {
                                    alert.id <= replayed_alert_id
                                        || replayed_alert_ids.contains(&alert.id)
                                }
                                AdminStreamEvent::Revocation { receipt } => {
                                    receipt.revoked_seq <= replayed_rev_seq
                                        || replayed_revocation_seqs.contains(&receipt.revoked_seq)
                                }
                                AdminStreamEvent::EffectStatus { .. } => false,
                            };
                            if duplicate {
                                continue;
                            }
                            if let Some(sse) = admin_stream_event_to_sse(&notice, &mut cursor)
                                && tx.send(Ok(sse)).await.is_err()
                            {
                                break;
                            }
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            let cur = runtime.state_snapshot();
                            let store = Arc::clone(runtime.store());
                            let cur_last_seq = cur.last_seq;
                            let prev_alert_id = cursor.alert_id;
                            let prev_rev_seq = cursor.rev_seq;
                            let (latest_alert, latest_rev) =
                                tokio::task::spawn_blocking(move || {
                                    (
                                        store
                                            .latest_alert_id_up_to_seq(cur_last_seq)
                                            .unwrap_or(prev_alert_id),
                                        store
                                            .latest_revocation_seq_up_to_seq(cur_last_seq)
                                            .unwrap_or(prev_rev_seq),
                                    )
                                })
                                .await
                                .unwrap_or((prev_alert_id, prev_rev_seq));
                            cursor = SseCursor {
                                seq: cur.last_seq,
                                alert_id: latest_alert,
                                rev_seq: latest_rev,
                            };
                            replayed_seq = cursor.seq;
                            replayed_alert_id = cursor.alert_id;
                            replayed_rev_seq = cursor.rev_seq;
                            let resync = SseEvent::default()
                                .event("resync_required")
                                .id(cursor.encode())
                                .data(json!({
                                    "type": "resync_required",
                                    "reason": "broadcast_lagged",
                                    "skipped": skipped,
                                    "last_seq": cur.last_seq,
                                }).to_string());
                            if tx.send(Ok(resync)).await.is_err() {
                                break;
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    Sse::new(ChannelStream(stream_rx))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("heartbeat"),
        )
        .into_response()
}

// ---------------------------------------------------------------------------
// Scale-Safe Summary & Paginated Endpoints
// ---------------------------------------------------------------------------

async fn admin_health(AxumState(runtime): AxumState<Arc<GovernorRuntime>>) -> Json<JsonValue> {
    let snap = runtime.state_snapshot();
    let root = snap.state_root_hash().map(hex::encode).unwrap_or_default();
    let esc_limit = snap.constitution().ok().map(|c| c.escalation_rate_limit());
    Json(json!({
        "mode": snap.mode,
        "paused_at": snap.paused_at,
        "last_seq": snap.last_seq,
        "last_timestamp": snap.last_timestamp,
        "head_hash_hex": hex::encode(snap.head_hash.0),
        "state_root_hash_hex": root,
        "last_checkpoint_id": snap.last_checkpoint_id,
        "agent_count": snap.org_graph.agents.len(),
        "group_count": snap.org_graph.groups.len(),
        "proposal_count": snap.proposal_count(),
        "pending_proposals_count": snap.pending_proposals.len(),
        "resolved_proposals_count": snap.resolved_proposals_len(),
        "pending_effects_count": snap.pending_effects.len(),
        "escalation_rate_limit": esc_limit,
        "server_time": unix_now_secs(),
    }))
}

/// Precompute transitive `SubGroupOf` ancestors for every concrete group once (`O(|G| * (|G| + |E|))`).
fn precompute_group_ancestors(graph: &OrgGraph) -> BTreeMap<GroupId, BTreeSet<GroupId>> {
    graph
        .groups
        .keys()
        .map(|gid| (gid.clone(), graph.group_ancestors(gid)))
        .collect()
}

fn effective_groups_fast(
    graph: &OrgGraph,
    ancestors: &BTreeMap<GroupId, BTreeSet<GroupId>>,
    agent_id: &governor_core::AgentId,
) -> BTreeSet<GroupId> {
    let mut out = BTreeSet::new();
    if let Some(direct) = graph.member_of.get(agent_id) {
        for g in direct {
            if let Some(anc) = ancestors.get(g) {
                out.extend(anc.iter().cloned());
            } else {
                out.insert(g.clone());
            }
        }
    }
    out
}

#[derive(Default)]
struct GroupCounts {
    direct: usize,
    active: usize,
    suspended: usize,
    expelled: usize,
    total_strikes: u64,
}

async fn admin_org_summary(AxumState(runtime): AxumState<Arc<GovernorRuntime>>) -> Json<JsonValue> {
    let snap = runtime.state_snapshot();
    let graph = &snap.org_graph;
    let ancestors = precompute_group_ancestors(graph);

    let mut counts: BTreeMap<&GroupId, GroupCounts> = graph
        .groups
        .keys()
        .map(|gid| (gid, GroupCounts::default()))
        .collect();

    let mut total_active = 0usize;
    let mut total_suspended = 0usize;
    let mut total_expelled = 0usize;
    let mut total_strikes = 0u64;

    for (aid, node) in &graph.agents {
        total_strikes += u64::from(node.strikes);
        match node.status {
            AgentStatus::Active => total_active += 1,
            AgentStatus::Suspended { .. } => total_suspended += 1,
            AgentStatus::Expelled => total_expelled += 1,
        }

        if let Some(direct) = graph.member_of.get(aid) {
            for gid in direct {
                if let Some(entry) = counts.get_mut(gid) {
                    entry.direct += 1;
                }
            }
        }
        let eff = effective_groups_fast(graph, &ancestors, aid);
        for gid in &eff {
            if let Some(entry) = counts.get_mut(gid) {
                match node.status {
                    AgentStatus::Active => entry.active += 1,
                    AgentStatus::Suspended { .. } => entry.suspended += 1,
                    AgentStatus::Expelled => entry.expelled += 1,
                }
                entry.total_strikes += u64::from(node.strikes);
            }
        }
    }

    let constitution = snap.constitution().ok();
    let mut group_active_proposals: BTreeMap<GroupId, usize> = BTreeMap::new();
    let mut all_active_proposals = 0usize;
    for prop in snap.pending_proposals.values() {
        let Some(action_spec) = constitution.and_then(|c| c.actions.get(&prop.action_type)) else {
            continue;
        };
        let mut seen_targets: BTreeSet<&GroupId> = BTreeSet::new();
        for (sub_id, leaf) in prop.active_leaves() {
            if let Some(leaf_spec) = action_spec.policy.find_stage_leaf(leaf.stage_idx, sub_id) {
                seen_targets.insert(leaf_spec.target_group());
            }
        }
        for target_group in seen_targets {
            if OrgGraph::is_all_active(target_group) {
                all_active_proposals += 1;
            } else {
                *group_active_proposals
                    .entry(target_group.clone())
                    .or_default() += 1;
            }
        }
    }

    let mut action_scopes_set: BTreeSet<String> = BTreeSet::new();
    let mut actions_json: Vec<JsonValue> = Vec::new();
    if let Some(c) = constitution {
        for (action_type, spec) in &c.actions {
            if let Some(ref sc) = spec.scope {
                let trimmed = sc.trim();
                if !trimmed.is_empty() {
                    action_scopes_set.insert(trimmed.to_owned());
                }
            }
            actions_json.push(json!({
                "action_type": action_type,
                "scope": spec.scope,
                "proposers": spec.proposers,
            }));
        }
    }
    let action_scopes: Vec<String> = action_scopes_set.into_iter().collect();

    let groups_json: Vec<JsonValue> = graph
        .groups
        .iter()
        .map(|(gid, gnode)| {
            let c = counts.get(gid).unwrap();
            json!({
                "id": gid,
                "kind": gnode.kind,
                "metadata": gnode.metadata,
                "direct_member_count": c.direct,
                "active_proposal_count": group_active_proposals.get(gid).copied().unwrap_or(0),
                "counts": {
                    "active": c.active,
                    "suspended": c.suspended,
                    "expelled": c.expelled,
                    "total_strikes": c.total_strikes,
                }
            })
        })
        .collect();

    let mut sub_group_of = Vec::new();
    for (child, parents) in &graph.sub_group_of {
        for parent in parents {
            sub_group_of.push(json!({
                "child": child,
                "parent": parent,
            }));
        }
    }

    let authority_over: Vec<JsonValue> = graph
        .authority_over
        .iter()
        .map(|edge| {
            let source = match &edge.source {
                AuthoritySource::Agent(a) => json!({ "kind": "agent", "id": a }),
                AuthoritySource::Group(g) => json!({ "kind": "group", "id": g }),
            };
            json!({
                "source": source,
                "target": edge.target,
                "weight": edge.weight.to_string(),
                "weight_raw": edge.weight.raw(),
                "scope": edge.scope,
            })
        })
        .collect();

    let isolated_from: Vec<JsonValue> = graph
        .isolated_from
        .iter()
        .map(|(a, b)| json!([a, b]))
        .collect();

    Json(json!({
        "last_seq": snap.last_seq,
        "totals": {
            "agents": graph.agents.len(),
            "active": total_active,
            "suspended": total_suspended,
            "expelled": total_expelled,
            "total_strikes": total_strikes,
            "groups": graph.groups.len(),
        },
        "all_active": {
            "active": total_active,
            "active_proposal_count": all_active_proposals,
        },
        "action_scopes": action_scopes,
        "actions": actions_json,
        "groups": groups_json,
        "sub_group_of": sub_group_of,
        "authority_over": authority_over,
        "isolated_from": isolated_from,
    }))
}

#[derive(Debug, Deserialize)]
struct AgentsQuery {
    group: Option<String>,
    status: Option<String>,
    min_strikes: Option<u32>,
    membership: Option<String>,
    q: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
}

async fn admin_agents(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(query): Query<AgentsQuery>,
) -> Json<JsonValue> {
    let snap = runtime.state_snapshot();
    let graph = &snap.org_graph;
    let ancestors = precompute_group_ancestors(graph);
    let now = unix_now_secs();
    let esc_limit = snap
        .constitution()
        .ok()
        .map(|c| c.escalation_rate_limit())
        .unwrap_or_default();

    let group_filter = query
        .group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let min_strikes = query.min_strikes;
    let membership_filter = query
        .membership
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let q_filter = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let cursor = query
        .cursor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = query.limit.unwrap_or(50).clamp(1, 500);

    let mut total_matched = 0usize;
    let mut page: Vec<JsonValue> = Vec::with_capacity(limit.min(100));
    let mut has_more = false;
    let mut last_id: Option<String> = None;

    for (aid, node) in &graph.agents {
        if let Some(min_s) = min_strikes
            && node.strikes < min_s
        {
            continue;
        }

        if let Some(ref st_filter) = status_filter {
            let matches_status = match (st_filter.as_str(), node.status) {
                ("active", AgentStatus::Active) => true,
                ("suspended", AgentStatus::Suspended { .. }) => true,
                ("expelled", AgentStatus::Expelled) => true,
                _ => false,
            };
            if !matches_status {
                continue;
            }
        }

        if let Some(ref q) = q_filter {
            let id_match = aid.as_str().to_ascii_lowercase().contains(q);
            let meta_match = node.metadata.iter().any(|(k, v)| {
                k.to_ascii_lowercase().contains(q) || v.to_ascii_lowercase().contains(q)
            });
            if !id_match && !meta_match {
                continue;
            }
        }

        let eff_groups = effective_groups_fast(graph, &ancestors, aid);
        if let Some(grp) = group_filter {
            let in_group = if grp == governor_core::ALL_ACTIVE_GROUP {
                node.status.is_active()
            } else {
                let target_gid = GroupId::new(grp);
                let is_direct = graph
                    .member_of
                    .get(aid)
                    .is_some_and(|set| set.contains(&target_gid));
                let is_effective = eff_groups.contains(&target_gid);
                match membership_filter.as_deref() {
                    Some("direct") => is_direct,
                    Some("transitive") => is_effective && !is_direct,
                    _ => is_effective,
                }
            };
            if !in_group {
                continue;
            }
        }

        total_matched += 1;

        if let Some(cur) = cursor
            && aid.as_str() <= cur
        {
            continue;
        }

        if page.len() >= limit {
            has_more = true;
            continue;
        }

        let (status_label, suspended_until) = match node.status {
            AgentStatus::Active => ("active", None),
            AgentStatus::Suspended { until } => ("suspended", Some(until)),
            AgentStatus::Expelled => ("expelled", None),
        };
        let direct_groups: Vec<&str> = graph
            .member_of
            .get(aid)
            .into_iter()
            .flatten()
            .map(GroupId::as_str)
            .collect();
        let effective_groups: Vec<&str> = eff_groups.iter().map(GroupId::as_str).collect();
        let pubkey_prefix_len = node.pubkey.as_bytes().len().min(16);
        let pubkey_hex_prefix = hex::encode(&node.pubkey.as_bytes()[..pubkey_prefix_len]);
        let esc_in_window = snap
            .escalation_history
            .get(aid)
            .map(|ts_list| {
                ts_list
                    .iter()
                    .filter(|&&t| is_within_escalation_window(t, now, esc_limit.window_secs))
                    .count()
            })
            .unwrap_or(0);

        last_id = Some(aid.as_str().to_owned());
        page.push(json!({
            "id": aid,
            "status": status_label,
            "suspended_until": suspended_until,
            "strikes": node.strikes,
            "pubkey_alg": node.pubkey.alg(),
            "pubkey_bytes_len": node.pubkey.as_bytes().len(),
            "pubkey_hex_prefix": pubkey_hex_prefix,
            "direct_groups": direct_groups,
            "effective_groups": effective_groups,
            "metadata": node.metadata,
            "escalation_count_in_window": esc_in_window,
            "escalation_max_count": esc_limit.max_count,
            "escalation_window_secs": esc_limit.window_secs,
        }));
    }

    Json(json!({
        "agents": page,
        "total_matched": total_matched,
        "next_cursor": if has_more { last_id } else { None },
        "has_more": has_more,
    }))
}

async fn admin_agent_detail(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    AxumPath(raw_agent_id): AxumPath<String>,
) -> McpResult<Response> {
    let snap = runtime.state_snapshot();
    let graph = &snap.org_graph;
    let aid = AgentId::new(raw_agent_id);
    let Some(node) = graph.agents.get(&aid) else {
        return Ok((
            StatusCode::NOT_FOUND,
            Json(json!({
                "code": "agent_not_found",
                "error": format!("agent `{aid}` not found"),
            })),
        )
            .into_response());
    };

    let constitution = snap.constitution().ok();
    let now = unix_now_secs();
    let esc_limit = constitution
        .map(|c| c.escalation_rate_limit())
        .unwrap_or_default();

    let (status_label, suspended_until) = match node.status {
        AgentStatus::Active => ("active", None),
        AgentStatus::Suspended { until } => ("suspended", Some(until)),
        AgentStatus::Expelled => ("expelled", None),
    };

    let direct_groups: Vec<&str> = graph
        .member_of
        .get(&aid)
        .into_iter()
        .flatten()
        .map(GroupId::as_str)
        .collect();
    let eff_set = graph.effective_groups_of_agent(&aid);
    let effective_groups: Vec<&str> = eff_set.iter().map(GroupId::as_str).collect();

    let mut direct_authority_edges: Vec<JsonValue> = Vec::new();
    let mut inherited_authority_edges: Vec<JsonValue> = Vec::new();
    for edge in &graph.authority_over {
        match &edge.source {
            AuthoritySource::Agent(src_aid) if src_aid == &aid => {
                direct_authority_edges.push(json!({
                    "source": { "kind": "agent", "id": src_aid },
                    "target": edge.target,
                    "weight": edge.weight.to_string(),
                    "weight_raw": edge.weight.raw(),
                    "scope": edge.scope,
                }));
            }
            AuthoritySource::Group(src_gid) if eff_set.contains(src_gid) => {
                inherited_authority_edges.push(json!({
                    "source": { "kind": "group", "id": src_gid },
                    "target": edge.target,
                    "weight": edge.weight.to_string(),
                    "weight_raw": edge.weight.raw(),
                    "scope": edge.scope,
                }));
            }
            _ => {}
        }
    }

    let all_esc_timestamps: Vec<i64> = snap
        .escalation_history
        .get(&aid)
        .cloned()
        .unwrap_or_default();
    let recent_esc_timestamps: Vec<i64> = all_esc_timestamps
        .iter()
        .copied()
        .filter(|&t| is_within_escalation_window(t, now, esc_limit.window_secs))
        .collect();

    let mut authored_proposals: Vec<&ProposalState> = snap
        .pending_proposals
        .values()
        .chain(snap.resolved_proposals().map(|(_, p)| p))
        .filter(|p| p.proposer == aid)
        .collect();
    authored_proposals.sort_by(|a, b| b.created_seq.cmp(&a.created_seq));
    authored_proposals.truncate(25);
    let recent_proposals: Vec<JsonValue> = authored_proposals
        .into_iter()
        .map(|p| summarize_proposal(&snap, runtime.engine(), constitution, p))
        .collect();

    let exact_author = EventAuthor::Agent(aid.clone());
    let store = Arc::clone(runtime.store());
    let author_str = exact_author.to_string();
    let vote_res = tokio::task::spawn_blocking(move || {
        store.query_events(&EventQuery {
            from_seq: None,
            to_seq: None,
            kind: Some("vote".to_owned()),
            author: None,
            author_exact: Some(author_str),
            proposal_id: None,
            limit: 50,
            descending: true,
        })
    })
    .await
    .map_err(|e| McpError::Storage(format!("agent detail query task failed: {e}")))??;
    let recent_ballots: Vec<JsonValue> = vote_res
        .events
        .iter()
        .filter(|(ev, _)| ev.command.author == exact_author)
        .take(50)
        .map(|(ev, ev_hash)| {
            json!({
                "seq": ev.seq,
                "timestamp": ev.timestamp,
                "proposal_id": extract_event_proposal_id(ev),
                "event_hash_hex": hex::encode(ev_hash),
                "payload": decode_event_payload_json(ev),
            })
        })
        .collect();

    let pubkey_bytes = node.pubkey.as_bytes();
    let pubkey_hash_hex = hex::encode(blake3::hash(pubkey_bytes).as_bytes());

    Ok(Json(json!({
        "id": aid,
        "status": status_label,
        "suspended_until": suspended_until,
        "strikes": node.strikes,
        "pubkey_alg": node.pubkey.alg(),
        "pubkey_bytes_len": pubkey_bytes.len(),
        "pubkey_hex": hex::encode(pubkey_bytes),
        "pubkey_hash_hex": pubkey_hash_hex,
        "direct_groups": direct_groups,
        "effective_groups": effective_groups,
        "metadata": node.metadata,
        "direct_authority_edges": direct_authority_edges,
        "inherited_authority_edges": inherited_authority_edges,
        "escalation": {
            "count_in_window": recent_esc_timestamps.len(),
            "max_count": esc_limit.max_count,
            "window_secs": esc_limit.window_secs,
            "recent_timestamps": recent_esc_timestamps,
            "all_timestamps": all_esc_timestamps,
        },
        "recent_proposals": recent_proposals,
        "recent_ballots": recent_ballots,
        "server_time": now,
    }))
    .into_response())
}

#[derive(Debug, Deserialize)]
struct ProposalsQuery {
    status: Option<String>,
    action_type: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
}

fn parse_proposal_cursor(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed
        .strip_prefix("prop-")
        .unwrap_or(trimmed)
        .parse::<u64>()
        .ok()
}

fn typed_params_to_json(params: &TypedParams) -> BTreeMap<String, JsonValue> {
    let mut out = BTreeMap::new();
    for (k, v) in params {
        let jv = match v {
            TypedValue::String(s) => json!(s),
            TypedValue::StringList(xs) => json!(xs),
            TypedValue::Bytes(b) => json!({ "encoding": "hex", "hex": hex::encode(b) }),
            TypedValue::U64(n) => json!(n),
            TypedValue::Bool(b) => json!(b),
            TypedValue::AgentId(a) => json!(a.as_str()),
            TypedValue::AgentIdList(xs) => {
                json!(xs.iter().map(|a| a.as_str()).collect::<Vec<_>>())
            }
            TypedValue::EvidenceRefList(refs) => {
                json!(refs.iter().map(evidence_ref_to_json).collect::<Vec<_>>())
            }
            TypedValue::Enum(e) => json!(e),
        };
        out.insert(k.clone(), jv);
    }
    out
}

fn evidence_ref_to_json(ev: &EvidenceRef) -> JsonValue {
    json!({
        "uri": ev.uri,
        "digest_alg": ev.digest_alg,
        "digest_hex": hex::encode(ev.digest),
        "media_type": ev.media_type,
        "label": ev.label,
    })
}

fn summarize_proposal(
    snap: &governor_core::State,
    engine: &governor_core::GovernorEngine,
    constitution: Option<&Constitution>,
    prop: &ProposalState,
) -> JsonValue {
    let action_spec: Option<&ActionSpec> =
        constitution.and_then(|c| c.actions.get(&prop.action_type));
    let total_stages = action_spec.map(|s| s.policy.stage_count()).unwrap_or(1);
    let ttl_secs = match (constitution, action_spec) {
        (Some(c), Some(spec)) => Some(c.resolved_ttl(spec)),
        _ => None,
    };
    let t_replace_secs = match (constitution, action_spec) {
        (Some(c), Some(spec)) => Some(c.resolved_t_replace(spec)),
        _ => None,
    };

    let leaves: Vec<JsonValue> = prop
        .leaves
        .iter()
        .map(|(sub_id, leaf)| {
            let leaf_spec =
                action_spec.and_then(|s| s.policy.find_stage_leaf(leaf.stage_idx, sub_id));
            let rule_kind = leaf_spec.map(|ls| ls.rule.kind.as_str());
            let target_group = leaf_spec.map(|ls| ls.target_group().as_str());
            let sortition_k = leaf_spec.and_then(|ls| match &ls.target {
                VoterTarget::Sortition { k, .. } => Some(*k),
                VoterTarget::Group(_) => None,
            });
            let tally_summary = leaf_spec
                .and_then(|ls| {
                    engine
                        .voting_rule(&ls.rule.kind)
                        .and_then(|rule| rule.summarize_tally(&ls.rule.config, &leaf.tally).ok())
                })
                .and_then(|cv| serde_json::to_value(cv).ok());

            let total_weight_raw: u128 = leaf.weights.values().map(|w| w.as_u128()).sum();
            let cast_weight_raw: u128 = leaf.ballots.values().map(|b| b.weight.as_u128()).sum();

            let sortition_json = leaf.sortition.as_ref().map(|sort| {
                let t_rep = t_replace_secs.unwrap_or(0) as i64;
                let seated_jurors: Vec<JsonValue> = leaf
                    .weights
                    .keys()
                    .map(|juror| {
                        let assigned_at = sort
                            .seat_assigned_at
                            .get(juror)
                            .copied()
                            .unwrap_or(prop.stage_opened_at);
                        let has_voted = leaf.ballots.contains_key(juror);
                        let agent_status = snap
                            .org_graph
                            .agents
                            .get(juror)
                            .map(|a| match a.status {
                                AgentStatus::Active => "active",
                                AgentStatus::Suspended { .. } => "suspended",
                                AgentStatus::Expelled => "expelled",
                            })
                            .unwrap_or("unknown");
                        json!({
                            "agent_id": juror,
                            "seat_assigned_at": assigned_at,
                            "replace_at": assigned_at.saturating_add(t_rep),
                            "has_voted": has_voted,
                            "agent_status": agent_status,
                        })
                    })
                    .collect();

                let remaining_reserve_count = leaf_spec.map(|ls| {
                    let mut reserve = snap.org_graph.active_members_of_group(ls.target_group());
                    for ex in &prop.excluded_voters {
                        reserve.remove(ex);
                    }
                    for seated in &sort.ever_seated {
                        reserve.remove(seated);
                    }
                    reserve.len()
                });

                json!({
                    "k": sortition_k,
                    "seated_jurors": seated_jurors,
                    "ever_seated_count": sort.ever_seated.len(),
                    "remaining_reserve_count": remaining_reserve_count,
                })
            });

            json!({
                "sub_policy_id": sub_id,
                "stage_idx": leaf.stage_idx,
                "outcome": leaf.outcome,
                "rule_kind": rule_kind,
                "target_group": target_group,
                "is_sortition": leaf.sortition.is_some(),
                "ballot_count": leaf.ballots.len(),
                "eligible_count": leaf.weights.len(),
                "cast_weight": format_scaled_u128(cast_weight_raw),
                "total_weight": format_scaled_u128(total_weight_raw),
                "tally_summary": tally_summary,
                "sortition": sortition_json,
            })
        })
        .collect();

    let (status_str, outcome_val, resolved_at, resolved_seq) = match &prop.status {
        ProposalStatus::Pending => ("pending", None, None, None),
        ProposalStatus::Resolved {
            outcome,
            resolved_at,
            resolved_seq,
        } => (
            "resolved",
            Some(outcome),
            Some(*resolved_at),
            Some(*resolved_seq),
        ),
    };

    json!({
        "id": prop.id,
        "action_type": prop.action_type,
        "proposer": prop.proposer,
        "created_seq": prop.created_seq,
        "created_at": prop.created_at,
        "active_stage": prop.active_stage,
        "total_stages": total_stages,
        "stage_opened_at": prop.stage_opened_at,
        "stage_expires_at": prop.stage_expires_at,
        "ttl_secs": ttl_secs,
        "t_replace_secs": t_replace_secs,
        "supersedes": prop.supersedes,
        "excluded_voters": prop.excluded_voters,
        "status": status_str,
        "outcome": outcome_val,
        "resolved_at": resolved_at,
        "resolved_seq": resolved_seq,
        "params": typed_params_to_json(&prop.params),
        "leaves": leaves,
    })
}

async fn admin_proposals(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(query): Query<ProposalsQuery>,
) -> Json<JsonValue> {
    let snap = runtime.state_snapshot();
    let constitution = snap.constitution().ok();
    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let action_filter = query
        .action_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cursor_seq = query.cursor.as_deref().and_then(parse_proposal_cursor);
    let limit = query.limit.unwrap_or(50).clamp(1, 200);

    let mut matching: Vec<&ProposalState> = Vec::new();
    match status_filter.as_deref() {
        Some("pending") => {
            matching.extend(snap.pending_proposals.values());
        }
        Some("resolved") => {
            matching.extend(snap.resolved_proposals().map(|(_, p)| p));
        }
        _ => {
            matching.extend(snap.pending_proposals.values());
            matching.extend(snap.resolved_proposals().map(|(_, p)| p));
        }
    }

    if let Some(act) = action_filter {
        matching.retain(|p| p.action_type.as_str() == act);
    }

    // Sort newest first (`created_seq DESC`) for Live Ops triage.
    matching.sort_by(|a, b| b.created_seq.cmp(&a.created_seq));

    let total_matched = matching.len();
    let mut page: Vec<JsonValue> = Vec::with_capacity(limit.min(matching.len()));
    let mut has_more = false;
    let mut last_seq: Option<u64> = None;

    for prop in matching {
        if let Some(cur) = cursor_seq
            && prop.created_seq >= cur
        {
            continue;
        }
        if page.len() >= limit {
            has_more = true;
            break;
        }
        last_seq = Some(prop.created_seq);
        page.push(summarize_proposal(
            &snap,
            runtime.engine(),
            constitution,
            prop,
        ));
    }

    Json(json!({
        "proposals": page,
        "total_matched": total_matched,
        "next_cursor": if has_more { last_seq.map(|s| s.to_string()) } else { None },
        "has_more": has_more,
        "server_time": unix_now_secs(),
    }))
}

#[derive(Debug, Deserialize)]
struct EventsQueryParams {
    from_seq: Option<u64>,
    to_seq: Option<u64>,
    kind: Option<String>,
    author: Option<String>,
    proposal_id: Option<String>,
    limit: Option<usize>,
    order: Option<String>,
    #[serde(default)]
    include_cbor: bool,
}

fn decode_event_payload_json(ev: &Event) -> JsonValue {
    let raw = ev.command.payload.as_slice();
    match ev.command.kind {
        EventKind::Genesis => match from_cbor::<GenesisPayload>(raw) {
            Ok(p) => json!({
                "constitution_version": p.constitution.constitution_version,
                "group_count": p.constitution.swarm_graph_genesis.groups.len(),
                "agent_count": p.constitution.swarm_graph_genesis.agents.len(),
                "action_types": p.constitution.actions.keys().collect::<Vec<_>>(),
                "human_roots": p.constitution.human_root_pubkeys.keys().collect::<Vec<_>>(),
                "defaults": p.constitution.defaults,
                "invariants": p.constitution.invariants,
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::EmergencyPause | EventKind::EmergencyResume => {
            decode_or_err::<ReasonPayload>(raw)
        }
        EventKind::RegisterAgent => match from_cbor::<RegisterAgentPayload>(raw) {
            Ok(p) => json!({
                "agent_id": p.agent_id,
                "pubkey_alg": p.pubkey.alg(),
                "pubkey_hex_prefix": hex::encode(&p.pubkey.as_bytes()[..p.pubkey.as_bytes().len().min(16)]),
                "groups": p.groups,
                "metadata": p.metadata,
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::Expel | EventKind::LiftSanction | EventKind::ResetStrikes => {
            decode_or_err::<AgentReasonPayload>(raw)
        }
        EventKind::RotateAgentKey => match from_cbor::<RotateAgentKeyPayload>(raw) {
            Ok(p) => json!({
                "agent_id": p.agent_id,
                "new_pubkey_alg": p.new_pubkey.alg(),
                "new_pubkey_hex_prefix": hex::encode(&p.new_pubkey.as_bytes()[..p.new_pubkey.as_bytes().len().min(16)]),
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::HumanGraphMutation => decode_or_err::<HumanGraphMutationPayload>(raw),
        EventKind::Proposal => match from_cbor::<ProposalPayload>(raw) {
            Ok(p) => json!({
                "proposal_id": ProposalId::from_seq(ev.seq),
                "action_type": p.action_type,
                "params": typed_params_to_json(&p.params),
                "supersedes": p.supersedes,
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::Vote => decode_or_err::<VotePayload>(raw),
        EventKind::Escalate => match from_cbor::<EscalatePayload>(raw) {
            Ok(p) => json!({
                "severity": p.severity,
                "summary": p.summary,
                "evidence_refs": p.evidence_refs.iter().map(evidence_ref_to_json).collect::<Vec<_>>(),
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::ProposalExpired => decode_or_err::<ProposalExpiredPayload>(raw),
        EventKind::JurorReplaced => decode_or_err::<JurorReplacedPayload>(raw),
        EventKind::SuspensionLifted => decode_or_err::<SuspensionLiftedPayload>(raw),
        EventKind::ActionOutcome => match from_cbor::<ActionOutcomePayload>(raw) {
            Ok(p) => json!({
                "command_id": p.command_id.to_string(),
                "status": p.status,
                "detail": p.detail,
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
        EventKind::Checkpoint => match from_cbor::<CheckpointBody>(raw) {
            Ok(body) => json!({
                "checkpoint_id": body.checkpoint_id,
                "covers_seq": body.covers_seq,
                "covers_head_hash_hex": hex::encode(body.covers_head_hash),
                "state_root_hash_hex": hex::encode(body.state_root_hash),
            }),
            Err(e) => json!({ "decode_error": e.to_string() }),
        },
    }
}

fn decode_or_err<T: serde::de::DeserializeOwned + serde::Serialize>(raw: &[u8]) -> JsonValue {
    match from_cbor::<T>(raw) {
        Ok(val) => serde_json::to_value(val).unwrap_or(JsonValue::Null),
        Err(e) => json!({ "decode_error": e.to_string() }),
    }
}

async fn admin_events(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(params): Query<EventsQueryParams>,
) -> McpResult<Json<JsonValue>> {
    let descending = params
        .order
        .as_deref()
        .is_some_and(|o| o.eq_ignore_ascii_case("desc"));
    let limit = params.limit.unwrap_or(200).clamp(1, 1000);

    let query = EventQuery {
        from_seq: params.from_seq,
        to_seq: params.to_seq,
        kind: params.kind,
        author: params.author,
        author_exact: None,
        proposal_id: params.proposal_id,
        limit,
        descending,
    };
    let store = Arc::clone(runtime.store());
    let res = tokio::task::spawn_blocking(move || store.query_events(&query))
        .await
        .map_err(|e| McpError::Storage(format!("events query task failed: {e}")))??;

    let mut next_from_seq: Option<u64> = None;
    let mut next_to_seq: Option<u64> = None;
    if res.has_more
        && let Some((last_ev, _)) = res.events.last()
    {
        if descending {
            next_to_seq = last_ev.seq.checked_sub(1);
        } else {
            next_from_seq = last_ev.seq.checked_add(1);
        }
    }

    let include_cbor = params.include_cbor;
    let items: Vec<JsonValue> = res
        .events
        .iter()
        .map(|(ev, ev_hash)| {
            let sig_bytes = ev.command.author_sig.as_bytes();
            let sig_prefix = hex::encode(&sig_bytes[..sig_bytes.len().min(24)]);
            let mut sig_obj = json!({
                "alg": ev.command.author_sig.alg(),
                "bytes_len": sig_bytes.len(),
                "hex_prefix": sig_prefix,
            });
            if include_cbor {
                sig_obj["hex"] = json!(hex::encode(sig_bytes));
            }
            let mut item = json!({
                "seq": ev.seq,
                "event_hash_hex": hex::encode(ev_hash),
                "prev_hash_hex": hex::encode(ev.prev_hash),
                "timestamp": ev.timestamp,
                "author": ev.command.author.to_string(),
                "author_nonce": ev.command.author_nonce,
                "recent_checkpoint_hex": hex::encode(ev.command.recent_checkpoint),
                "kind": ev.command.kind,
                "proposal_id": extract_event_proposal_id(ev),
                "signature": sig_obj,
                "payload": decode_event_payload_json(ev),
            });
            if include_cbor {
                let cbor_hex = to_canonical_cbor(ev).map(hex::encode).unwrap_or_default();
                item["cbor_hex"] = json!(cbor_hex);
            }
            item
        })
        .collect();

    Ok(Json(json!({
        "events": items,
        "total_ledger_events": res.total_ledger_events,
        "has_more": res.has_more,
        "next_from_seq": next_from_seq,
        "next_to_seq": next_to_seq,
    })))
}

async fn admin_effects(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> McpResult<Json<JsonValue>> {
    let snap = runtime.state_snapshot();
    let in_flight = runtime.in_flight_command_ids();

    let mut pending: Vec<JsonValue> = snap
        .pending_effects
        .iter()
        .map(|(cmd_id, eff)| {
            json!({
                "command_id": cmd_id.to_string(),
                "proposal_id": eff.command.proposal_id,
                "action_type": eff.command.action_type,
                "handler_id": eff.command.handler_id,
                "resolving_seq": eff.command.resolving_seq,
                "emitted_at": eff.emitted_at,
                "in_flight": in_flight.contains(cmd_id),
                "params": typed_params_to_json(&eff.command.params),
            })
        })
        .collect();
    pending.sort_by_key(|v| v.get("emitted_at").and_then(JsonValue::as_i64).unwrap_or(0));

    let store = Arc::clone(runtime.store());
    let outcome_events =
        tokio::task::spawn_blocking(move || store.load_recent_events_by_kind("action_outcome", 50))
            .await
            .map_err(|e| McpError::Storage(format!("effects query task failed: {e}")))??;
    let recent_outcomes: Vec<JsonValue> = outcome_events
        .iter()
        .filter_map(|ev| {
            let p: ActionOutcomePayload = from_cbor(ev.command.payload.as_slice()).ok()?;
            Some(json!({
                "seq": ev.seq,
                "timestamp": ev.timestamp,
                "command_id": p.command_id.to_string(),
                "status": p.status,
                "detail": p.detail,
            }))
        })
        .collect();

    Ok(Json(json!({
        "pending_effects": pending,
        "recent_outcomes": recent_outcomes,
    })))
}

// ---------------------------------------------------------------------------
// Existing Admin Endpoints (Preserved + Enriched)
// ---------------------------------------------------------------------------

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

#[derive(Debug, Deserialize)]
struct PaginatedListQuery {
    limit: Option<usize>,
    offset: Option<usize>,
    order: Option<String>,
}

async fn admin_checkpoints(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(query): Query<PaginatedListQuery>,
) -> McpResult<Json<JsonValue>> {
    let limit = query.limit.unwrap_or(200).clamp(1, 1000);
    let offset = query.offset.unwrap_or(0);
    let descending = query
        .order
        .as_deref()
        .is_some_and(|o| o.eq_ignore_ascii_case("desc"));
    let store = Arc::clone(runtime.store());
    let (events, total, has_more) = tokio::task::spawn_blocking(move || {
        store.load_events_by_kind_paginated("checkpoint", limit, offset, descending)
    })
    .await
    .map_err(|e| McpError::Storage(format!("checkpoints query task failed: {e}")))??;
    let cps = extract_raw_checkpoints(&events)?;
    Ok(Json(json!({
        "checkpoints": cps,
        "total": total,
        "has_more": has_more,
        "limit": limit,
        "offset": offset,
    })))
}

async fn admin_verify(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
) -> McpResult<Json<crate::store::VerificationReport>> {
    let store = Arc::clone(runtime.store());
    let engine = Arc::clone(runtime.engine());
    let report = tokio::task::spawn_blocking(move || store.verify_ledger(&engine))
        .await
        .map_err(|e| McpError::Storage(format!("verify_ledger task failed: {e}")))??;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
struct AlertsQuery {
    limit: Option<usize>,
}

async fn admin_alerts(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(query): Query<AlertsQuery>,
) -> McpResult<Json<JsonValue>> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let store = Arc::clone(runtime.store());
    let alerts = tokio::task::spawn_blocking(move || store.list_alerts(limit))
        .await
        .map_err(|e| McpError::Storage(format!("alerts query task failed: {e}")))??;
    let snap = runtime.state_snapshot();
    let esc_limit = snap
        .constitution()
        .ok()
        .map(|c| c.escalation_rate_limit())
        .unwrap_or_default();
    let now = unix_now_secs();

    let mut agent_saturation: BTreeMap<String, JsonValue> = BTreeMap::new();
    for (aid, timestamps) in &snap.escalation_history {
        let recent: Vec<i64> = timestamps
            .iter()
            .copied()
            .filter(|&t| is_within_escalation_window(t, now, esc_limit.window_secs))
            .collect();
        if !recent.is_empty() {
            agent_saturation.insert(
                aid.as_str().to_owned(),
                json!({
                    "used": recent.len(),
                    "max_count": esc_limit.max_count,
                    "window_secs": esc_limit.window_secs,
                    "recent_timestamps": recent,
                }),
            );
        }
    }

    Ok(Json(json!({
        "alerts": alerts,
        "escalation_rate_limit": esc_limit,
        "agent_saturation": agent_saturation,
        "server_time": now,
    })))
}

async fn admin_revocations(
    AxumState(runtime): AxumState<Arc<GovernorRuntime>>,
    Query(query): Query<PaginatedListQuery>,
) -> McpResult<Json<JsonValue>> {
    let limit = query.limit.unwrap_or(200).clamp(1, 1000);
    let offset = query.offset.unwrap_or(0);
    let descending = query
        .order
        .as_deref()
        .is_some_and(|o| o.eq_ignore_ascii_case("desc"));
    let store = Arc::clone(runtime.store());
    let (receipts, total, has_more) = tokio::task::spawn_blocking(move || {
        store.list_revocation_receipts_paginated(limit, offset, descending)
    })
    .await
    .map_err(|e| McpError::Storage(format!("revocations query task failed: {e}")))??;
    Ok(Json(json!({
        "revocations": receipts,
        "total": total,
        "has_more": has_more,
        "limit": limit,
        "offset": offset,
    })))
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
