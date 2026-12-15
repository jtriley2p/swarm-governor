//! `governor-mcp` — Registry-driven MCP server, unified local PQC signer, persistent WAL ledger,
//! YAML v2 constitution compiler, background scheduler, and action effect runtime for Swarm Governor.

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

pub use governor_core::{EngineBuilder, GovernorEngine, RealPqcVerifier};
pub use governor_std::{register_std, standard_builder, standard_engine};

pub use client::SigningClient;
pub use config::{
    InitSummary, ResearchAgentEntry, ResearchManifest, default_constitution_template,
    init_workspace, parse_constitution_yaml, yaml_to_canonical_value,
};
pub use dispatcher::{
    ActionHandler, DEFAULT_MAX_DISPATCH_ATTEMPTS, DispatchError, DispatcherConfig, EscalateHandler,
    HandlerRegistry, HttpWebhookHandler, SanctionHandler, SignedActionDispatch,
    dispatch_with_retry,
};
pub use error::{McpError, McpResult};
pub use evidence::{EvidenceFetchResponse, EvidenceSource, UntrustedEvidenceContent};
pub use keys::{
    AGENT_CHECKPOINT_DOMAIN, AgentCheckpointHeader, DISPATCH_PROOF_DOMAIN, DispatchProof,
    FileKeyBackend, InMemoryKeyBackend, KeyBackend, MlDsa65Seed, REVOCATION_RECEIPT_DOMAIN,
    RevocationReceipt, SESSION_AUTH_DOMAIN, SlhDsaSeed, decode_hash32, random_bytes,
    session_auth_signing_bytes, verify_session_auth,
};
pub use mcp::{
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, build_admin_router, build_agent_router,
    handle_mcp_request, json_to_canonical_value,
};
pub use projection::{
    AgentStatusProjection, AttributedBlockingReason, BlockingReasonsView, CompletedVoteReceipt,
    FramedEvidenceRef, GovernorHealthSummary, PendingVoteSeat, PublicBallotView,
    RedactedProposalView, ResolvedLeafView, UntrustedText, build_agent_status_projection,
    visible_tools_for_agent,
};
pub use proxy::{run_stdio_bridge, run_stdio_proxy};
pub use runtime::{
    AdminCheckpointRecord, AgentLifecycleNotice, CommitResult, GovernorRuntime, SchedulerConfig,
    SchedulerTickSummary, extract_raw_checkpoints, sortition_leaf_can_still_pass, unix_now_secs,
};
pub use signer::MultiplexedSigner;
pub use store::{EventStore, StoredHumanAlert, VerificationReport};

/// Construct the stock [`GovernorEngine`] wired with [`RealPqcVerifier`] and all `governor-std` plugins.
///
/// Embedders who want to plug custom voting rules, action modules, or proposal guards can start from
/// [`standard_builder`] instead:
/// ```ignore
/// let engine = Arc::new(
///     governor_mcp::standard_builder(Arc::new(governor_mcp::RealPqcVerifier))
///         .with_voting_rule(Arc::new(MyCustomRule))
///         .with_action_module(Arc::new(MyCustomAction))
///         .build(),
/// );
/// ```
pub fn default_engine() -> Arc<GovernorEngine> {
    Arc::new(standard_engine(Arc::new(RealPqcVerifier)))
}
