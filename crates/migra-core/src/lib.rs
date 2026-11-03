//! Pure migration semantics. No database, serialization, process or filesystem
//! dependency enters this crate. Raw records remain distinct from validated data.
#![forbid(unsafe_code)]

mod domain;
pub mod execution;
mod foundation;
mod laws;
mod squash;
mod state;

pub use domain::*;
pub use execution::*;
pub use foundation::*;
pub use laws::*;
pub use squash::*;
pub use state::*;
