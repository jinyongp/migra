//! Exact host writer program, compilation message and native reply.
use crate::{
    ArtifactRef, Digest, OpaqueId,
    domain::{CompilationProjection, LoweredOperations},
    execution::TrustedProgram,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeWriter {
    pub version: u32,
    pub program: TrustedProgram,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub attempt: OpaqueId,
    pub request: OpaqueId,
    pub compilation: ArtifactRef,
    pub snapshot: CompilationProjection,
    pub input_ir: crate::domain::RecipeIr,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub attempt: OpaqueId,
    pub snapshot: Digest,
    pub output: LoweredOperations,
}
