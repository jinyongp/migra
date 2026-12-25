//! Publication under already journaled original storage operation IDs. No
//! identity allocation, automatic abort, retry, pin release or business CAS.
//! Consumers still establish current retention/authorization before references
//! are committed; original publication receipts are not live-pin observations.
use crate::{
    foundation::{CallContext, MutationOutcome, PortError},
    storage::{
        ArtifactPublishRequest, ArtifactStorePort, StoreOperationObservation, UploadBegin,
        UploadChunk,
    },
};
use migra_contracts::{
    codec::{self, CodecFailure},
    commands::CodecErrorCode,
    environment_records::FrozenEnvironmentRecord,
    management_result::{FrozenManagementCompletion, FrozenManagementResult},
    raw_core,
    storage::{
        ArtifactPublication, BlobPublish, DurableCommitEvidence, StoreOperationResult,
        StoredClosure,
    },
    storage_codec,
};
use migra_core::OperationId;

mod sealed {
    pub trait Frozen {}
    impl Frozen for migra_contracts::environment_records::FrozenEnvironmentRecord {}
    impl Frozen for migra_contracts::management_result::FrozenManagementResult {}
    impl Frozen for migra_contracts::management_result::FrozenManagementCompletion {}
    impl Frozen for migra_contracts::project_creation::FrozenProjectCreation {}
    impl Frozen for migra_contracts::protocol::FrozenProtocolArtifact {}
}
/// Only fixed-schema, codec-frozen management payloads enter this publisher.
/// Exact immutable bytes still require native publication and live retention.
pub trait FrozenRecord: sealed::Frozen + Send + Sync {
    fn artifact(&self) -> &migra_contracts::ArtifactRef;
    fn bytes(&self) -> &[u8];
}
macro_rules! frozen_record {
    ($($ty:ty),+ $(,)?) => { $(impl FrozenRecord for $ty {
        fn artifact(&self) -> &migra_contracts::ArtifactRef { <$ty>::artifact(self) }
        fn bytes(&self) -> &[u8] { <$ty>::bytes(self) }
    })+ };
}
frozen_record!(
    FrozenEnvironmentRecord,
    FrozenManagementResult,
    FrozenManagementCompletion,
    migra_contracts::project_creation::FrozenProjectCreation,
    migra_contracts::protocol::FrozenProtocolArtifact
);

pub struct RecordPublicationPlan<'a> {
    pub upload_operation: OperationId,
    pub publication_operation: OperationId,
    pub record: &'a dyn FrozenRecord,
    /// Complete fixed closure selected by the original workflow, not a claim
    /// that all dependencies are currently present or protected.
    pub closure: StoredClosure,
}
pub enum BlobMaterialization {
    Observed(StoreOperationObservation),
    Finished(MutationOutcome<BlobPublish>),
}
pub enum RecordPublicationOutcome {
    /// Original receipt or unresolved/conflicting original observation, with no
    /// attempt to recreate it. The owner checks the exact subject/closure.
    Original(StoreOperationObservation),
    InvalidInput(CodecFailure),
    Failed {
        stage: PublicationCallStage,
        original: PortError,
    },
    InvalidProgress {
        expected: u64,
        observed: u64,
    },
    BlobStopped(BlobMaterialization),
    ArtifactSubmitted {
        blob: Box<BlobMaterialization>,
        original: MutationOutcome<ArtifactPublication>,
    },
}
pub enum PublicationCallStage {
    ArtifactLookup,
    BlobLookup,
    BeginUpload,
    Append,
}

fn limit(call: &CallContext, key: &str) -> u64 {
    call.budget
        .limits
        .iter()
        .find(|(name, _)| name.as_str() == key)
        .map_or(0, |(_, value)| *value)
}
fn confirmed_blob(value: &BlobPublish, expected: &migra_contracts::BlobRef) -> bool {
    value.blob == *expected
        && matches!(&value.durability, DurableCommitEvidence::Confirmed { evidence_refs, .. } if !evidence_refs.is_empty())
}
/// An interrupted attempt leaves its reservation without an outcome. The store
/// continues it under the same operation, or reports that it cannot tell.
pub fn unfinished(observed: &StoreOperationObservation) -> bool {
    matches!(
        observed,
        StoreOperationObservation::NotRecorded | StoreOperationObservation::Unknown { .. }
    )
}
impl RecordPublicationPlan<'_> {
    pub async fn execute(
        &self,
        artifacts: &dyn ArtifactStorePort,
        call: &CallContext,
    ) -> RecordPublicationOutcome {
        self.execute_expected(artifacts, call, migra_core::ExpectedRevision::Absent)
            .await
    }
    /// Explicit exact resource revision for content-addressed reuse. The
    /// artifact provider journals this choice before materialization.
    pub async fn execute_expected(
        &self,
        artifacts: &dyn ArtifactStorePort,
        call: &CallContext,
        expected_resource: migra_core::ExpectedRevision,
    ) -> RecordPublicationOutcome {
        use PublicationCallStage as Stage;
        use RecordPublicationOutcome as R;
        let observed = match artifacts
            .resolve_operation(self.publication_operation.clone(), call.clone())
            .await
        {
            Ok(value) => value,
            Err(original) => {
                return R::Failed {
                    stage: Stage::ArtifactLookup,
                    original,
                };
            }
        };
        // Replay precedes new upload budgets, source writes and current
        // materialization. Never reinterpret a different original kind.
        if !unfinished(&observed) {
            return R::Original(observed);
        }
        if self.upload_operation == self.publication_operation {
            return R::InvalidInput(CodecErrorCode::InvalidValue.into());
        }
        let expected = migra_contracts::BlobRef {
            digest: codec::sha256(self.record.bytes()),
            byte_length: self.record.artifact().byte_length.clone(),
        };
        let members = self
            .closure
            .artifacts
            .len()
            .saturating_add(self.closure.blobs.len())
            .saturating_add(self.closure.runtimes.len())
            .saturating_add(self.closure.protected_dependencies.len());
        // Fixed plan admission precedes the clone used by pure closure sealing.
        if self.record.bytes().len() as u64 > limit(call, "store.artifact_bytes")
            || members as u64 > limit(call, "store.document_items").min(65_536)
            || !self.closure_budget(call)
        {
            return R::InvalidInput(CodecErrorCode::ResourceLimit.into());
        }
        let closed = match storage_codec::seal_stored_closure(self.closure.clone()) {
            Ok(closed)
                if closed == self.closure
                    && closed.root == *self.record.artifact()
                    && closed.blobs.contains(&expected) =>
            {
                closed
            }
            _ => return R::InvalidInput(CodecErrorCode::InvalidValue.into()),
        };
        let artifact = match raw_core::artifact(self.record.artifact()) {
            Ok(value) => value,
            Err(cause) => return R::InvalidInput(cause),
        };
        let content = match raw_core::blob(&expected) {
            Ok(value) => value,
            Err(cause) => return R::InvalidInput(cause),
        };
        let observed = match artifacts
            .resolve_operation(self.upload_operation.clone(), call.clone())
            .await
        {
            Ok(value) => value,
            Err(original) => {
                return R::Failed {
                    stage: Stage::BlobLookup,
                    original,
                };
            }
        };
        let blob = match observed {
            StoreOperationObservation::Committed { ref result, .. } if matches!(result, StoreOperationResult::BlobPublished { publication } if confirmed_blob(publication, &expected)) => {
                BlobMaterialization::Observed(observed)
            }
            ref observed if unfinished(observed) => {
                let chunks = self.record.bytes().len().div_ceil(65_536) as u64;
                if chunks > limit(call, "store.chunks") {
                    return R::InvalidInput(CodecErrorCode::ResourceLimit.into());
                }
                let mut upload = match artifacts
                    .begin_blob(UploadBegin {
                        operation_id: self.upload_operation.clone(),
                        expected: content.clone(),
                        ctx: call.clone(),
                    })
                    .await
                {
                    Ok(value) => value,
                    Err(original) => {
                        return R::Failed {
                            stage: Stage::BeginUpload,
                            original,
                        };
                    }
                };
                let body = self.record.bytes();
                let mut offset = upload.progress().accepted_length;
                if offset > body.len() as u64 {
                    return R::InvalidProgress {
                        expected: body.len() as u64,
                        observed: offset,
                    };
                }
                while offset < body.len() as u64 {
                    let end = body.len().min(offset as usize + 65_536);
                    let bytes = &body[offset as usize..end];
                    let progress = match upload
                        .append(UploadChunk {
                            offset,
                            bytes: bytes.to_vec(),
                        })
                        .await
                    {
                        Ok(value) => value,
                        Err(original) => {
                            return R::Failed {
                                stage: Stage::Append,
                                original,
                            };
                        }
                    };
                    let expected = offset + bytes.len() as u64;
                    if progress.accepted_length < expected
                        || progress.accepted_length > body.len() as u64
                    {
                        return R::InvalidProgress {
                            expected: if progress.accepted_length < expected {
                                expected
                            } else {
                                body.len() as u64
                            },
                            observed: progress.accepted_length,
                        };
                    }
                    offset = progress.accepted_length;
                }
                let original = upload.finish().await;
                if !matches!(&original, MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } if confirmed_blob(value, &expected))
                {
                    return R::BlobStopped(BlobMaterialization::Finished(original));
                }
                BlobMaterialization::Finished(original)
            }
            other => return R::BlobStopped(BlobMaterialization::Observed(other)),
        };
        let original = artifacts
            .publish(ArtifactPublishRequest {
                operation_id: self.publication_operation.clone(),
                artifact,
                content,
                closure: closed,
                expected: expected_resource,
                ctx: call.clone(),
            })
            .await;
        R::ArtifactSubmitted {
            blob: Box::new(blob),
            original,
        }
    }
    fn closure_budget(&self, call: &CallContext) -> bool {
        let mut left = limit(call, "store.artifact_bytes").min(1_048_576) as usize;
        let mut charge = |size: usize| {
            if size > left {
                false
            } else {
                left -= size;
                true
            }
        };
        let reference_size = |value: &migra_contracts::ArtifactRef| {
            value
                .kind
                .len()
                .saturating_add(value.digest.0.len())
                .saturating_add(value.byte_length.0.len())
        };
        if !charge(reference_size(&self.closure.root)) || !charge(self.closure.digest.0.len()) {
            return false;
        }
        for value in self
            .closure
            .artifacts
            .iter()
            .chain(&self.closure.protected_dependencies)
        {
            if !charge(reference_size(value)) {
                return false;
            }
        }
        for value in &self.closure.blobs {
            if !charge(
                value
                    .digest
                    .0
                    .len()
                    .saturating_add(value.byte_length.0.len()),
            ) {
                return false;
            }
        }
        for value in &self.closure.runtimes {
            if !charge(
                reference_size(&value.release_manifest)
                    .saturating_add(value.executable_digest.0.len())
                    .saturating_add(value.native_target.len()),
            ) {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests;
