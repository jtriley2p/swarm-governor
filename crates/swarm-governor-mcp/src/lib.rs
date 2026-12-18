//! Authenticated MCP governance server, local signing proxy/daemon, persistent SQLite WAL ledger,
//! YAML v2 constitution compiler, background scheduler, and action effect dispatcher for Swarm Governor.
//!
//! Agents never handle private keys, nonces, or raw ledger metadata; host-side signers
//! ([`proxy`] or [`signer`]) bind transport identity via [`SigningClient`], authenticate with
//! challenge-response signatures, sign mutations, and verify server checkpoints locally.
//!
//! # System Architecture
//!
#![doc = include_str!("../doc/architecture.svg")]
//!
//! # Modules
//! - [`runtime`] — [`GovernorRuntime`] commit pipeline, sessions, scheduler, checkpoints, and dispatch recovery.
//! - [`store`] — Append-only SQLite WAL [`EventStore`], staged outcomes, alerts, revocations, and verification.
//! - [`keys`] — [`KeyBackend`] implementations, zeroizing key seeds, and signed protocol envelopes.
//! - [`config`] — Float-free YAML v2 constitution compiler and workspace bootstrapper (`governor init`).
//! - [`mcp`] — Agent-facing MCP JSON-RPC 2.0 handlers, auth endpoints, and wire schemas.
//! - [`admin`] — Separate Human/Auditor HTTP API, SSE event stream, and optional static UI hosting.
//! - [`projection`] — Secret-ballot, `auditor_only`, and `IsolatedFrom` agent status redaction and prompt framing.
//! - [`evidence`] — Confined, digest-verified read-only evidence retrieval (`gov_fetch_evidence`).
//! - [`dispatcher`] — Static [`HandlerRegistry`], retry backoff, and signed webhook dispatch.
//! - [`client`], [`proxy`], [`signer`] — Host-side [`SigningClient`], stdio proxy, and multiplexed signer daemon.
//! - [`error`] — Unified [`McpError`] and [`McpResult`].

pub mod admin;
pub mod client;
pub mod config;
pub mod dispatcher;
pub mod error;
pub mod evidence;
pub mod keys;
pub mod mcp;
pub mod projection;
pub mod proxy;
pub mod runtime;
pub mod signer;
pub mod store;

use std::sync::Arc;

pub use swarm_governor_core::{EngineBuilder, GovernorEngine, KeyRole, SignatureScheme};
pub use swarm_governor_std::{
    EcdsaP384Scheme, MlDsa65Scheme, SlhDsaScheme, register_std, register_std_plugins,
    register_std_signatures, standard_builder, standard_engine,
};

pub use client::SigningClient;
pub use config::{
    InitSummary, ResearchAgentEntry, ResearchManifest, SignatureSuite,
    default_constitution_template, init_workspace, parse_constitution_yaml,
    yaml_to_canonical_value,
};
pub use dispatcher::{
    ActionHandler, DEFAULT_MAX_CONCURRENT_DISPATCHES, DEFAULT_MAX_DISPATCH_ATTEMPTS, DispatchError,
    DispatcherConfig, EscalateHandler, HandlerRegistry, HttpWebhookHandler,
    MAX_WEBHOOK_ERROR_BODY_BYTES, SanctionHandler, SignedActionDispatch, dispatch_with_retry,
    validate_webhook_url,
};
pub use error::{McpError, McpResult};
pub use evidence::{EvidenceFetchResponse, EvidenceSource, UntrustedEvidenceContent};
pub use keys::{
    AGENT_CHECKPOINT_DOMAIN, ALG_ECDSA_P384, ALG_ML_DSA_65, ALG_SLH_DSA, AgentCheckpointHeader,
    DISPATCH_PROOF_DOMAIN, DispatchProof, EcdsaP384Seed, FileKeyBackend, InMemoryKeyBackend,
    KeyBackend, MlDsa65Seed, REVOCATION_RECEIPT_DOMAIN, RevocationReceipt, SESSION_AUTH_DOMAIN,
    SigningKeySeed, SlhDsaSeed, decode_hash32, format_server_pubkey_file, normalize_alg_name,
    parse_public_key, parse_server_pubkey, public_key_from_alg_and_bytes, random_bytes,
    session_auth_signing_bytes, verify_session_auth, verify_session_auth_with_engine,
    write_atomic_restricted,
};
pub use mcp::{
    AdminRouterConfig, AgentRouterConfig, DEFAULT_AGENT_REQUEST_TIMEOUT,
    DEFAULT_MAX_CONCURRENT_AGENT_REQUESTS, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
    build_admin_router, build_admin_router_with_config, build_agent_router,
    build_agent_router_with_config, handle_mcp_request, json_to_canonical_value,
};
pub use projection::{
    AgentStatusProjection, AttributedBlockingReason, BlockingReasonsView, CompletedVoteReceipt,
    FramedEvidenceRef, GovernorHealthSummary, PendingVoteSeat, PublicBallotView,
    RedactedProposalView, ResolvedLeafView, UntrustedText, build_agent_status_projection,
    visible_tools_for_agent,
};
pub use proxy::{MAX_PROXY_FRAME_BYTES, run_stdio_bridge, run_stdio_proxy};
pub use runtime::{
    AdminCheckpointRecord, AdminStreamEvent, AgentLifecycleNotice, CommitResult, GovernorRuntime,
    RuntimeMetrics, RuntimeMetricsSnapshot, SchedulerConfig, SchedulerTickSummary,
    extract_raw_checkpoints, sortition_leaf_can_still_pass, unix_now_secs,
};
pub use signer::MultiplexedSigner;
pub use store::{
    EventQuery, EventQueryResult, EventStore, LEDGER_SCHEMA_VERSION, NewHumanAlert,
    StoredHumanAlert, VerificationReport, extract_event_proposal_id,
};

/// Construct the stock [`GovernorEngine`] wired with all `swarm-governor-std` plugins and signature schemes.
///
/// Embedders who want to plug custom signature schemes, voting rules, action modules, or proposal
/// guards can start from [`standard_builder`] instead:
/// ```ignore
/// let engine = Arc::new(
///     swarm_governor_mcp::standard_builder()
///         .with_signature_scheme(Arc::new(MyCustomScheme))
///         .with_voting_rule(Arc::new(MyCustomRule))
///         .with_action_module(Arc::new(MyCustomAction))
///         .build(),
/// );
/// ```
pub fn default_engine() -> Arc<GovernorEngine> {
    Arc::new(standard_engine())
}
