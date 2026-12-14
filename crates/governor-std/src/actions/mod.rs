//! Standard library [`governor_core::ActionModule`] implementations.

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
    ACTION_SANCTION, SanctionActionModule, SanctionGenesisConfig, SanctionMode, SanctionModuleState,
    SanctionRecord,
};
pub use typed_kv::{
    ACTION_TYPED_KV, TypedKvActionConfig, TypedKvActionModule, TypedKvGenesisConfig,
    TypedKvKeySpec, TypedKvKeyType, TypedKvState, TypedKvValue,
};
