//! Standard library [`governor_core::WeightResolver`] implementations.

pub mod authority_over;

pub use authority_over::{AuthorityOverWeightResolver, WEIGHT_RESOLVER_AUTHORITY_OVER};
pub use governor_core::UniformWeightResolver;
