//! Standard library [`swarm_governor_core::WeightResolver`] implementations.
//!
//! Provides [`AuthorityOverWeightResolver`] (`std.authority_over`) for scope-filtered
//! `AuthorityOver` graph weights and re-exports [`UniformWeightResolver`] (`core.uniform`).

pub mod authority_over;

pub use authority_over::{AuthorityOverWeightResolver, WEIGHT_RESOLVER_AUTHORITY_OVER};
pub use swarm_governor_core::UniformWeightResolver;
