//! Fixed offline artifact-byte admission. Authoring/planning retain ownership of
//! semantic proofs; storing a schema-valid document does not authorize execution.
use crate::bridge;
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::codec::CodecFailure;
use migra_contracts::{UInt64Decimal, commands::*, protocol::ProtocolCodec};
use migra_core::ArtifactRef;

pub trait ArtifactAdmission: Send + Sync {
    fn verify(
        &self,
        artifact: &ArtifactRef,
        bytes: &[u8],
        closure: &migra_contracts::storage::StoredClosure,
        call: &CallContext,
    ) -> Result<(), PortError>;
}
pub struct ProtocolArtifactAdmission<'a, F, M> {
    pub codec: &'a ProtocolCodec<'a, F>,
    /// Invocation-owned conversion preserves the original codec diagnostic.
    pub errors: M,
}
impl<F, M> ArtifactAdmission for ProtocolArtifactAdmission<'_, F, M>
where
    F: Fn(CodecFailure) -> CodecError + Send + Sync,
    M: Fn(CodecError) -> PortError + Send + Sync,
{
    fn verify(
        &self,
        artifact: &ArtifactRef,
        bytes: &[u8],
        closure: &migra_contracts::storage::StoredClosure,
        call: &CallContext,
    ) -> Result<(), PortError> {
        let limit = |key: &str| {
            call.budget
                .limits
                .iter()
                .find(|(name, _)| name.as_str() == key)
                .map(|(_, limit)| *limit)
                .unwrap_or(0)
        };
        self.codec
            .verify_artifact_closure(
                &bridge::artifact(artifact),
                bytes,
                closure,
                CodecLimits {
                    max_bytes: UInt64Decimal(limit("store.artifact_bytes").to_string()),
                    max_depth: u32::try_from(limit("store.document_depth")).unwrap_or(0),
                    max_items: UInt64Decimal(limit("store.document_items").to_string()),
                },
            )
            .map(|_| ())
            .map_err(&self.errors)
    }
}
