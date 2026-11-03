//! Pure migration semantics. No database, serialization, process or filesystem
//! dependency enters this crate. Raw records remain distinct from validated data.
#![forbid(unsafe_code)]

mod domain;
pub mod execution;
mod foundation;
mod laws;
mod recipe;
mod run;
mod squash;
mod state;

pub use domain::*;
pub use execution::*;
pub use foundation::*;
pub use laws::*;
pub use recipe::check_recipe_structure;
pub use run::StandardRunSemantics;
pub use squash::*;
pub use state::*;
