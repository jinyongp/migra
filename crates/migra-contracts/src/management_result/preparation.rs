use super::*;
use crate::{
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, CodecErrorCode, CodecLimits},
    environment_records::{EnvironmentRecordCodec, FrozenEnvironmentRecord},
    storage::{ManagementPreparation, ManagementPreparedDocument},
};
use migra_core::{ScalarSemantics, StandardScalars};

/// Identity restored from bytes matching the independently supplied original
/// native reservation snapshot. The host authenticates that snapshot; this
/// codec value is not a native owner or permission to dispatch.
pub struct RecoveredManagementPreparation {
    prepared: FrozenManagementPreparation,
    project_id: migra_core::ProjectId,
    request_id: migra_core::RequestId,
    operation_id: migra_core::OperationId,
    meaning_digest: migra_core::Digest,
    input_closure: migra_core::ArtifactRef,
    command: ManagementResultCommand,
}
impl RecoveredManagementPreparation {
    pub fn prepared(&self) -> &FrozenManagementPreparation {
        &self.prepared
    }
    pub fn expected(&self) -> ExpectedManagementResult<'_> {
        ExpectedManagementResult {
            project_id: &self.project_id,
            request_id: &self.request_id,
            operation_id: &self.operation_id,
            meaning_digest: &self.meaning_digest,
            command: self.command,
            input_closure: &self.input_closure,
        }
    }
}

/// Validated frozen bytes, still requiring current native authority and a
/// confirmed first-selection journal before any publication or business CAS.
pub struct FrozenManagementPreparation {
    data: Box<ManagementPreparationData>,
}
struct ManagementPreparationData {
    value: ManagementPreparation,
    result: FrozenManagementResult,
    documents: Vec<FrozenEnvironmentRecord>,
    completion: FrozenManagementCompletion,
}
impl FrozenManagementPreparation {
    pub fn value(&self) -> &ManagementPreparation {
        &self.data.value
    }
    pub fn result(&self) -> &FrozenManagementResult {
        &self.data.result
    }
    pub fn documents(&self) -> &[FrozenEnvironmentRecord] {
        &self.data.documents
    }
    pub fn completion(&self) -> &FrozenManagementCompletion {
        &self.data.completion
    }
}
impl<E: Fn(CodecFailure) -> CodecError> ManagementResultCodec<'_, E> {
    /// Recover the original operation after the mutable request row completed.
    /// The old reservation payload from the native first-selection snapshot is
    /// an independent anchor: reconstructing and hashing the entire Prepared
    /// request must match it before any expected identity is accepted.
    pub fn recover_preparation(
        &self,
        value: &ManagementPreparation,
        project_id: &migra_core::ProjectId,
        request_id: &migra_core::RequestId,
        reservation: &crate::storage::ProjectRecord,
        limits: CodecLimits,
    ) -> Result<RecoveredManagementPreparation, CodecError> {
        let invalid = || self.registry.rejection(CodecErrorCode::InvalidValue);
        let result = self.read(&value.result, &value.result_bytes, limits.clone())?;
        let record = result.record();
        if record.project_id.0 != project_id.as_str()
            || record.request_id.0 != request_id.as_str()
            || reservation.key
                != (crate::storage::ProjectRecordKey::RequestReceipt {
                    id: record.request_id.clone(),
                })
            || reservation.revision != record.request_revision
        {
            return Err(invalid());
        }
        let original = crate::domain::ProjectRequestRecord {
            kind: crate::domain::ProjectRequestKind::MigraProjectRequest,
            format_version: 1,
            request_id: record.request_id.clone(),
            meaning_digest: record.meaning_digest.clone(),
            workflow: crate::domain::ProjectRequestWorkflow::Management {
                command_id: crate::domain::Name(record.command.id().into()),
            },
            state: crate::domain::ProjectRequestState::Prepared {
                operation_id: record.operation_id.clone(),
                closure: record.input_closure.clone(),
                compile_attempt: None,
            },
        };
        let (artifact, schema, bytes) =
            self.document("migra.project_request", &original, limits.clone())?;
        let references = self
            .codec
            .artifact_references(&artifact, &bytes, limits.clone())?;
        if artifact != reservation.payload
            || !same_schema_revision(&schema, &reservation.schema)
            || references != reservation.references
        {
            return Err(invalid());
        }
        let operation_id = crate::raw_core::identity(&record.operation_id)
            .map_err(|cause| self.registry.rejection_detail(cause))?;
        let meaning_digest =
            crate::raw_core::digest(&record.meaning_digest, self.meaning_domain.as_str())
                .map_err(|cause| self.registry.rejection_detail(cause))?;
        let input_closure = crate::raw_core::artifact(&record.input_closure)
            .map_err(|cause| self.registry.rejection_detail(cause))?;
        let command = record.command;
        let expected = ExpectedManagementResult {
            project_id,
            request_id,
            operation_id: &operation_id,
            meaning_digest: &meaning_digest,
            command,
            input_closure: &input_closure,
        };
        let prepared = self.restore_preparation(value, &expected, limits)?;
        Ok(RecoveredManagementPreparation {
            prepared,
            project_id: project_id.clone(),
            request_id: request_id.clone(),
            operation_id,
            meaning_digest,
            input_closure,
            command,
        })
    }
    pub fn prepare(
        &self,
        result: &FrozenManagementResult,
        documents: &[FrozenEnvironmentRecord],
        expected: &ExpectedManagementResult<'_>,
        observed_at: &migra_core::Timestamp,
        limits: CodecLimits,
    ) -> Result<FrozenManagementPreparation, CodecError> {
        if documents.len() > 3 {
            return Err(self.registry.rejection(CodecErrorCode::ResourceLimit));
        }
        self.validate_original(result, expected)?;
        let value = ManagementPreparation {
            result: result.artifact().clone(),
            result_bytes: result.bytes().to_vec(),
            documents: documents
                .iter()
                .map(|record| ManagementPreparedDocument {
                    key: record.key().clone(),
                    schema: record.schema().clone(),
                    artifact: record.artifact().clone(),
                    bytes: record.bytes().to_vec(),
                })
                .collect(),
            completed_at: crate::foundation::Timestamp(observed_at.as_str().into()),
        };
        self.restore_preparation(&value, expected, limits)
    }
    pub fn restore_preparation(
        &self,
        value: &ManagementPreparation,
        expected: &ExpectedManagementResult<'_>,
        limits: CodecLimits,
    ) -> Result<FrozenManagementPreparation, CodecError> {
        let invalid = || self.registry.rejection(CodecErrorCode::InvalidValue);
        if value.documents.len() > 3 || value.result_bytes.len() > 1_048_576 {
            return Err(self.registry.rejection(CodecErrorCode::ResourceLimit));
        }
        let result = self.read(&value.result, &value.result_bytes, limits.clone())?;
        self.validate_original(&result, expected)?;
        if value.documents.len() != result.record().writes.len() {
            return Err(invalid());
        }
        let records = EnvironmentRecordCodec::new(self.registry);
        let mut documents = Vec::new();
        for (raw, write) in value.documents.iter().zip(&result.record().writes) {
            let document = records.restore(raw, limits.clone())?;
            let references = self.codec.artifact_references(
                document.artifact(),
                document.bytes(),
                limits.clone(),
            )?;
            if document.key() != &write.key.native()
                || document.schema() != &write.schema
                || document.artifact() != &write.payload
                || references != write.references
            {
                return Err(invalid());
            }
            documents.push(document);
        }
        let original = result.record();
        if matches!(
            original.command,
            ManagementResultCommand::EnvBind | ManagementResultCommand::EnvUnbind
        ) {
            let [binding, name, environment] = documents.as_slice() else {
                return Err(invalid());
            };
            let admit = |doc: &FrozenEnvironmentRecord| {
                self.codec
                    .verify_artifact(doc.artifact(), doc.bytes(), limits.clone())
                    .map(|decoded| decoded.value)
            };
            let ArtifactDocument::BindingRecord(binding) = admit(binding)? else {
                return Err(invalid());
            };
            let ArtifactDocument::BindingName(name) = admit(name)? else {
                return Err(invalid());
            };
            let ArtifactDocument::EnvironmentRecord(environment) = admit(environment)? else {
                return Err(invalid());
            };
            let crate::cli::EnvironmentState::Active { binding_ids, .. } = &environment.state
            else {
                return Err(invalid());
            };
            if binding.environment_id != environment.id
                || name.environment_id != environment.id
                || name.binding_id != binding.id
                || name.resource != binding.resource
            {
                return Err(invalid());
            }
            let valid = match (&binding.state, &name.state, &original.resource) {
                (
                    crate::cli::BindingState::Active {
                        binding: persistent,
                    },
                    crate::storage::UniqueIndexState::Bound {},
                    Nullable::Value(ManagementResourceSnapshot::Binding {
                        id,
                        environment_id,
                        resource,
                        binding: view,
                    }),
                ) if original.command == ManagementResultCommand::EnvBind => {
                    binding.id == *id
                        && binding.environment_id == *environment_id
                        && binding.resource == *resource
                        && persistent == view
                        && binding_ids
                            .iter()
                            .filter(|member| **member == binding.id)
                            .count()
                            == 1
                }
                (
                    crate::cli::BindingState::Removed { removal },
                    crate::storage::UniqueIndexState::Released { operation_id },
                    Nullable::Value(ManagementResourceSnapshot::Removed { id }),
                ) if original.command == ManagementResultCommand::EnvUnbind => {
                    binding.id == *id
                        && !binding_ids.contains(id)
                        && operation_id == &original.operation_id
                        && removal.operation_id == original.operation_id
                        && removal.request_id == original.request_id
                        && removal.previous.kind == "migra.binding_record"
                        && removal.evidence_refs.contains(&original.input_closure)
                }
                _ => false,
            };
            if !valid {
                return Err(invalid());
            }
        }
        if let Nullable::Value(ManagementResourceSnapshot::Target {
            id,
            name,
            adapter_id,
            connection_ref,
            connection_revision,
            scope_snapshots,
        }) = &result.record().resource
        {
            if documents.is_empty() {
                return Err(invalid());
            }
            let entity = &documents[0];
            let ArtifactDocument::TargetRecord(target) = self
                .codec
                .verify_artifact(entity.artifact(), entity.bytes(), limits.clone())?
                .value
            else {
                return Err(invalid());
            };
            if &target.id != id
                || !matches!(&target.state, crate::cli::TargetState::Active {
                    name: actual_name, adapter_id: actual_adapter, connection_ref: actual_connection,
                    connection_snapshot, connection_revision: actual_revision, scope_snapshots: actual_scopes,
                    identity_observation: None,
                } if actual_name == name && actual_adapter == adapter_id && actual_connection == connection_ref
                    && connection_snapshot.kind == "migra.source_snapshot" && connection_snapshot.format_revision == 1
                    && actual_revision == connection_revision && actual_scopes == scope_snapshots)
            {
                return Err(invalid());
            }
            for (position, index) in documents.iter().enumerate().skip(1) {
                let ArtifactDocument::TargetName(claim) = self
                    .codec
                    .verify_artifact(index.artifact(), index.bytes(), limits.clone())?
                    .value
                else {
                    return Err(invalid());
                };
                let last = position + 1 == documents.len();
                let valid = if last {
                    &claim.name == name
                        && matches!(claim.state, crate::storage::UniqueIndexState::Bound {})
                } else {
                    &claim.name != name
                        && matches!(claim.state, crate::storage::UniqueIndexState::Released { operation_id }
                        if operation_id == result.record().operation_id)
                };
                if &claim.target_id != id || !valid {
                    return Err(invalid());
                }
            }
        }
        if result.record().command == ManagementResultCommand::TargetRemove {
            let [entity, index] = documents.as_slice() else {
                return Err(invalid());
            };
            let ArtifactDocument::TargetRecord(target) = self
                .codec
                .verify_artifact(entity.artifact(), entity.bytes(), limits.clone())?
                .value
            else {
                return Err(invalid());
            };
            let ArtifactDocument::TargetName(claim) = self
                .codec
                .verify_artifact(index.artifact(), index.bytes(), limits.clone())?
                .value
            else {
                return Err(invalid());
            };
            let original = result.record();
            if target.id != claim.target_id
                || !matches!(&original.resource, Nullable::Value(ManagementResourceSnapshot::Removed { id }) if id == &target.id)
                || !matches!(target.state, crate::cli::TargetState::Removed { removal }
                    if removal.operation_id == original.operation_id && removal.request_id == original.request_id
                        && removal.evidence_refs.contains(&original.input_closure)
                        && removal.previous.kind == "migra.target_record")
                || !matches!(claim.state, crate::storage::UniqueIndexState::Released { operation_id }
                    if operation_id == original.operation_id)
            {
                return Err(invalid());
            }
        }
        if matches!(
            result.record().command,
            ManagementResultCommand::ChangeNew | ManagementResultCommand::ChangeRemove
        ) {
            let [entity] = documents.as_slice() else {
                return Err(invalid());
            };
            let ArtifactDocument::DraftRecord(draft) = self
                .codec
                .verify_artifact(entity.artifact(), entity.bytes(), limits.clone())?
                .value
            else {
                return Err(invalid());
            };
            if draft.project_id != result.record().project_id
                || draft.owning_worktree.is_none()
                || draft.working_source.root_ref.kind != "migra.source_snapshot"
                || draft.working_source.root_ref.format_revision != 1
            {
                return Err(invalid());
            }
            match (&result.record().resource, draft.status) {
                (
                    Nullable::Value(ManagementResourceSnapshot::Draft {
                        id,
                        name,
                        source_path,
                        source_digest,
                        graph_ids,
                    }),
                    crate::domain::DraftStatus::Active,
                ) if &draft.draft_id == id
                    && &draft.name == name
                    && &draft.working_source.entry == source_path
                    && &draft.original_source_digest == source_digest
                    && &draft.graphs == graph_ids => {}
                (
                    Nullable::Value(ManagementResourceSnapshot::Removed { id }),
                    crate::domain::DraftStatus::Removed,
                ) if &draft.draft_id == id => {}
                _ => return Err(invalid()),
            }
        }
        let completed_at = StandardScalars
            .timestamp(value.completed_at.0.clone())
            .map_err(|_| invalid())?;
        let completion = self.completion(&result, expected, &completed_at)?;
        Ok(FrozenManagementPreparation {
            data: Box::new(ManagementPreparationData {
                value: value.clone(),
                result,
                documents,
                completion,
            }),
        })
    }
}
