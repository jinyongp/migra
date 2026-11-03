//! Pure migration semantics. No database, serialization, process or filesystem
//! dependency enters this crate. Raw records remain distinct from validated data.
#![forbid(unsafe_code)]

pub mod authorization;
mod domain;
pub mod execution;
pub mod execution_reports;
mod foundation;
mod laws;
mod recipe;
mod run;
mod squash;
mod state;
mod validation;
mod values;

pub use authorization::{
    AuthorizationEvidenceVerifier, AuthorizationLimits, StandardAuthorizationSemantics,
};
pub use domain::*;
pub use execution::*;
pub use foundation::*;
pub use laws::*;
pub use recipe::check_recipe_structure;
pub use run::StandardRunSemantics;
pub use squash::*;
pub use state::*;
pub use validation::{
    FixedDataValidator, FixedProjection, StandardDomainSemantics, ValidationPolicy,
};
pub use values::{ValueSchemaValidator, resolve_typed_value, top_level_readiness};
