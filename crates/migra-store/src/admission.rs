//! Fixed offline artifact-byte admission. Authoring/planning retain ownership of
//! semantic proofs; storing a schema-valid document does not authorize execution.
use crate::bridge;
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::codec::CodecFailure;
use migra_contracts::{UInt64Decimal, commands::*, protocol::ProtocolCodec};
use migra_core::ArtifactRef;
use std::cell::RefCell;

/// Owned factory-safe composition. Only fixed schemas/validators are shared;
/// publication receives the actual subject and call of each verification.
pub struct ContextualArtifactAdmission<F, M> {
    pub registry: migra_contracts::registry::BuiltinRegistry<F>,
    pub cache: migra_contracts::protocol::ProtocolCache,
    pub errors: M,
}
impl<F, M> ContextualArtifactAdmission<F, M>
where
    F: Fn(CodecFailure) -> CodecError + Send + Sync,
    M: Fn(CodecFailure, &ArtifactRef, &CallContext) -> PortError + Send + Sync,
{
    fn inspect(
        &self,
        artifact: &ArtifactRef,
        bytes: &[u8],
        call: &CallContext,
        closure: Option<&migra_contracts::storage::StoredClosure>,
    ) -> Result<Vec<migra_contracts::storage::ResourceSubject>, PortError> {
        let failure = RefCell::new(None);
        let registry = self.registry.with_errors(|cause: CodecFailure| {
            let code = cause.code;
            *failure.borrow_mut() = Some(cause);
            // This private transport error never leaves this synchronous scope.
            // Public diagnostics are issued below with the actual subject/call.
            CodecError {
                code,
                diagnostics: vec![],
            }
        });
        let codec = ProtocolCodec::with_cache(&registry, self.cache.clone());
        let result = match closure {
            Some(closure) => codec
                .verify_artifact_closure(&bridge::artifact(artifact), bytes, closure, limits(call))
                .map(|_| vec![]),
            None => codec.artifact_references(&bridge::artifact(artifact), bytes, limits(call)),
        };
        result.map_err(|error| {
            (self.errors)(
                failure
                    .borrow_mut()
                    .take()
                    .unwrap_or_else(|| error.code.into()),
                artifact,
                call,
            )
        })
    }
    pub fn references(
        &self,
        artifact: &ArtifactRef,
        bytes: &[u8],
        call: &CallContext,
    ) -> Result<Vec<migra_contracts::storage::ResourceSubject>, PortError> {
        self.inspect(artifact, bytes, call, None)
    }
}
fn limits(call: &CallContext) -> CodecLimits {
    let limit = |key: &str| {
        call.budget
            .limits
            .iter()
            .find(|(name, _)| name.as_str() == key)
            .map(|(_, value)| *value)
            .unwrap_or(0)
    };
    CodecLimits {
        max_bytes: UInt64Decimal(
            limit("store.artifact_bytes")
                .min(16 * 1024 * 1024)
                .to_string(),
        ),
        max_depth: limit("store.document_depth").min(64) as u32,
        max_items: UInt64Decimal(limit("store.document_items").min(65536).to_string()),
    }
}
impl<F, M> ArtifactAdmission for ContextualArtifactAdmission<F, M>
where
    F: Fn(CodecFailure) -> CodecError + Send + Sync,
    M: Fn(CodecFailure, &ArtifactRef, &CallContext) -> PortError + Send + Sync,
{
    fn verify(
        &self,
        artifact: &ArtifactRef,
        bytes: &[u8],
        closure: &migra_contracts::storage::StoredClosure,
        call: &CallContext,
    ) -> Result<(), PortError> {
        self.inspect(artifact, bytes, call, Some(closure))
            .map(|_| ())
    }
}

pub trait ArtifactAdmission: Send + Sync {
    fn verify(
        &self,
        artifact: &ArtifactRef,
        bytes: &[u8],
        closure: &migra_contracts::storage::StoredClosure,
        call: &CallContext,
    ) -> Result<(), PortError>;
}
impl<A: ArtifactAdmission + ?Sized> ArtifactAdmission for std::sync::Arc<A> {
    fn verify(
        &self,
        artifact: &ArtifactRef,
        bytes: &[u8],
        closure: &migra_contracts::storage::StoredClosure,
        call: &CallContext,
    ) -> Result<(), PortError> {
        self.as_ref().verify(artifact, bytes, closure, call)
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use migra_core::{self as core, ScalarSemantics, StandardScalars};
    use std::sync::Mutex;

    #[test]
    fn owned_admission_preserves_each_subject_call_and_original_codec_cause() {
        let published = Mutex::new(vec![]);
        let admission = ContextualArtifactAdmission {
            registry: migra_contracts::registry::BuiltinRegistry::load(|_| {
                panic!("the construction publisher must never handle a runtime call")
            })
            .unwrap(),
            cache: Default::default(),
            errors: |failure: CodecFailure, artifact: &ArtifactRef, call: &CallContext| {
                published
                    .lock()
                    .unwrap()
                    .push((failure.clone(), artifact.clone(), call.clone()));
                PortError {
                    code: core::ErrorCode::IntegrityFailed,
                    diagnostics: vec![],
                    retry: core::Retry::Never,
                    phase: core::Phase::Observation,
                }
            },
        };
        let bytes = migra_contracts::codec::canonical_json(
            "migra/data/1/jcs-rfc8785-v1",
            &serde_json::json!({"literal":"value"}),
        )
        .unwrap();
        let artifact = migra_contracts::raw_core::artifact(&migra_contracts::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: bytes.digest,
            byte_length: UInt64Decimal(bytes.bytes.len().to_string()),
        })
        .unwrap();
        let call = |id: &str| CallContext {
            correlation_id: StandardScalars.identity(id.into()).unwrap(),
            deadline: None,
            budget: core::Budget {
                limits: [
                    ("store.artifact_bytes", 65536),
                    ("store.document_depth", 64),
                    ("store.document_items", 4096),
                ]
                .into_iter()
                .map(|(k, v)| (StandardScalars.name(k.into()).unwrap(), v))
                .collect(),
            },
        };
        assert!(
            admission
                .references(&artifact, &bytes.bytes, &call("first"))
                .unwrap()
                .is_empty()
        );
        let mut wrong = artifact.clone();
        wrong.byte_length += 1;
        assert_eq!(
            admission
                .references(&wrong, &bytes.bytes, &call("first"))
                .unwrap_err()
                .code,
            core::ErrorCode::IntegrityFailed
        );
        let mut bounded = call("second");
        bounded.budget.limits.clear();
        assert!(
            admission
                .references(&artifact, &bytes.bytes, &bounded)
                .is_err()
        );
        let issued = published.lock().unwrap();
        assert_eq!(issued.len(), 2);
        assert_eq!(issued[0].0.code, CodecErrorCode::InvalidValue);
        assert_eq!(issued[0].1, wrong);
        assert_eq!(issued[0].2.correlation_id.as_str(), "first");
        assert_eq!(issued[1].0.code, CodecErrorCode::ResourceLimit);
        assert_eq!(issued[1].1, artifact);
        assert_eq!(issued[1].2.correlation_id.as_str(), "second");
    }
}
