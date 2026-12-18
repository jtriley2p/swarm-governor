//! Standard library [`swarm_governor_core::ActionModule`] implementations.
//!
//! Includes:
//! - [`sanction`] (`std.sanction`) — graduated sanctions (`admonish`, `suspend`, `expel`) with strike auto-expulsion.
//! - [`register_agent`] (`std.register_agent`) — agent-governed registration restricted to non-`JuryPool` allowlists.
//! - [`escalate`] (`std.escalate`) — proposal-routed human escalations sharing the kernel rate limit.
//! - [`typed_kv`] (`std.typed_kv`) — schema-bounded operational key-value store with provenance tracking.
//! - [`external`] (`std.external_handler`) — emits `Effect::DispatchAction` for static external webhooks/handlers.

pub mod escalate;
pub mod external;
pub mod register_agent;
pub mod sanction;
pub mod typed_kv;

pub use escalate::{ACTION_ESCALATE, EscalateActionModule};
pub use external::{ACTION_EXTERNAL_HANDLER, ExternalHandlerActionModule, ExternalHandlerConfig};
pub use register_agent::{
    ACTION_REGISTER_AGENT, RegisterAgentActionConfig, RegisterAgentActionModule,
};
pub use sanction::{
    ACTION_SANCTION, SanctionActionModule, SanctionGenesisConfig, SanctionMode,
    SanctionModuleState, SanctionRecord,
};
pub use typed_kv::{
    ACTION_TYPED_KV, TypedKvActionConfig, TypedKvActionModule, TypedKvGenesisConfig,
    TypedKvKeySpec, TypedKvKeyType, TypedKvState, TypedKvValue,
};
