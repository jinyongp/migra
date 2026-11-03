//! Pure semantic declarations. No constructor, validator, reducer, codec, or I/O
//! provider is implemented. Raw records are inputs; only opaque `Validated<T>`
//! values represent validation by a future semantic provider.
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
