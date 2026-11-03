//! Dev-only contracts. No factory, provider, executor, fault injector or oracle is implemented.
#![forbid(unsafe_code)]

pub mod fixtures;
pub mod harness;

pub use harness::*;
