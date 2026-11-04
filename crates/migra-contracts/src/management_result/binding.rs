use super::*;
use crate::{
    cli::{
        self, AlwaysTrue, CommandData, EnvironmentView, MutationDisposition, MutationResult,
        Removed,
    },
    codec::{self, CodecFailure},
    commands::{CodecError, CodecErrorCode},
    domain::{
        ProjectRequestRecord, ProjectRequestResult, ProjectRequestState, ProjectRequestWorkflow,
    },
    raw_core,
    storage::{ProjectBatchResult, ProjectRecordKey},
};
use std::collections::BTreeSet;

/// Independent trusted original-reservation facts. Do not derive these expected
/// fields from the result template being checked. Native source authentication
/// and scoped commit lookup remain the application/provider's responsibility.
pub struct ExpectedManagementResult<'a> {
    pub project_id: &'a migra_core::ProjectId,
    pub request_id: &'a migra_core::RequestId,
    pub operation_id: &'a migra_core::OperationId,
    pub meaning_digest: &'a migra_core::Digest,
    pub command: ManagementResultCommand,
    pub input_closure: &'a migra_core::ArtifactRef,
}
fn invalid() -> CodecFailure {
    CodecErrorCode::InvalidValue.into()
}
fn key_bytes(key: &ManagementRecordKey) -> Result<Vec<u8>, CodecFailure> {
    let value = serde_json::to_value(key).map_err(|_| invalid())?;
    codec::canonical_json("migra/project-key/1/jcs-rfc8785-v1", &value)
        .map(|value| value.bytes)
        .map_err(|cause| CodecFailure::from(cause.code))
}
pub(super) fn validate_structure(record: &ManagementResultRecord) -> Result<(), CodecFailure> {
    if record.commit_operation_id != commit_operation(&record.operation_id)?
        || record.writes.len() > 3
        || record.read_conditions.len() > 4096
    {
        return Err(invalid());
    }
    let mut keys = BTreeSet::new();
    for write in &record.writes {
        if !matches!(
            write.key,
            ManagementRecordKey::Environment { .. } | ManagementRecordKey::EnvironmentName { .. }
        ) || !keys.insert(key_bytes(&write.key)?)
        {
            return Err(invalid());
        }
    }
    let mut conditions = BTreeSet::new();
    for condition in &record.read_conditions {
        if !conditions.insert(key_bytes(&condition.key)?) {
            return Err(invalid());
        }
        if record
            .writes
            .iter()
            .any(|write| write.key == condition.key && write.expected != condition.expected)
        {
            return Err(invalid());
        }
    }
    let result_key = match &record.revision {
        ManagementRevisionSource::Written { key } => {
            if !record.writes.iter().any(|write| &write.key == key) {
                return Err(invalid());
            }
            key
        }
        ManagementRevisionSource::Observed { key, revision } => {
            if !record.writes.is_empty()
                || !record.read_conditions.iter().any(|condition| {
                    &condition.key == key
                        && condition.expected
                            == (ManagementExpectedRevision::Exact {
                                revision: revision.clone(),
                            })
                })
            {
                return Err(invalid());
            }
            key
        }
    };
    let ManagementRecordKey::Environment { id } = result_key else {
        return Err(invalid());
    };
    match (&record.resource, record.command) {
        (Nullable::Null, _) => {}
        (
            Nullable::Value(ManagementResourceSnapshot::Environment {
                id: resource_id,
                name,
                bindings,
            }),
            ManagementResultCommand::EnvCreate | ManagementResultCommand::EnvUpdate,
        ) => {
            if resource_id != id
                || name.is_empty()
                || name.contains('\0')
                || bindings.len() > 4096
                || (record.command == ManagementResultCommand::EnvCreate && !bindings.is_empty())
            {
                return Err(invalid());
            }
            let mut ids = BTreeSet::new();
            for binding in bindings {
                let (id, revision) = match binding {
                    cli::BindingView::Database { id, revision, .. }
                    | cli::BindingView::Resource { id, revision, .. } => (id, revision),
                };
                if !ids.insert(&id.0)
                    || !record.read_conditions.iter().any(|condition| {
                        condition.key == (ManagementRecordKey::Binding { id: id.clone() })
                            && condition.expected
                                == (ManagementExpectedRevision::Exact {
                                    revision: revision.clone(),
                                })
                    })
                {
                    return Err(invalid());
                }
            }
        }
        (
            Nullable::Value(ManagementResourceSnapshot::Removed { id: resource_id }),
            ManagementResultCommand::EnvRemove,
        ) if resource_id == id => {}
        _ => return Err(invalid()),
    }
    if record.command != ManagementResultCommand::EnvUpdate
        && !matches!(record.revision, ManagementRevisionSource::Written { .. })
    {
        return Err(invalid());
    }
    Ok(())
}
impl<E: Fn(CodecFailure) -> CodecError> ManagementResultCodec<'_, E> {
    /// Check frozen input identity before publication/CAS as well as during
    /// result recovery. This does not revalidate current permissions or pins.
    pub fn validate_original(
        &self,
        frozen: &FrozenManagementResult,
        expected: &ExpectedManagementResult<'_>,
    ) -> Result<(), CodecError> {
        let record = &frozen.record;
        if frozen.meaning_domain != self.meaning_domain
            || expected.meaning_digest.domain() != &self.meaning_domain
            || record.project_id.0 != expected.project_id.as_str()
            || record.request_id.0 != expected.request_id.as_str()
            || record.operation_id.0 != expected.operation_id.as_str()
            || record.command != expected.command
            || raw_core::digest(&record.meaning_digest, self.meaning_domain.as_str())
                .map_err(|cause| self.registry.rejection_detail(cause))?
                != *expected.meaning_digest
            || raw_core::artifact(&record.input_closure)
                .map_err(|cause| self.registry.rejection_detail(cause))?
                != *expected.input_closure
        {
            return Err(self.registry.rejection(CodecErrorCode::InvalidValue));
        }
        Ok(())
    }
    /// Bind the original successful native batch snapshot. A DTO or this output
    /// alone cannot establish that a catalog committed; callers must obtain the
    /// batch from the authenticated original commit operation, never current rows.
    pub fn bind(
        &self,
        frozen: &FrozenManagementResult,
        expected: ExpectedManagementResult<'_>,
        completed: &ProjectRequestRecord,
        batch: &ProjectBatchResult,
        replayed: bool,
    ) -> Result<CommandData, CodecError> {
        let fail = || self.registry.rejection(CodecErrorCode::InvalidValue);
        let record = &frozen.record;
        self.validate_original(frozen, &expected)?;
        if completed.request_id != record.request_id
            || completed.meaning_digest != record.meaning_digest
            || !matches!(&completed.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.0 == record.command.id())
            || !matches!(&completed.state, ProjectRequestState::Completed { result, .. } if matches!(result.as_ref(), ProjectRequestResult::Management { result } if result == frozen.artifact()))
            || batch.records.len() != record.writes.len() + 1
        {
            return Err(fail());
        }
        raw_core::revision(&batch.revision)
            .map_err(|cause| self.registry.rejection_detail(cause))?;
        for (declared, observed) in record.writes.iter().zip(&batch.records) {
            if declared.key.native() != observed.key
                || declared.schema != observed.schema
                || declared.payload != observed.payload
                || declared.references != observed.references
                || observed.revision != batch.revision
            {
                return Err(fail());
            }
        }
        let (request_ref, request_schema, request_bytes) =
            self.document("migra.project_request", completed, frozen.limits.clone())?;
        let row = batch.records.last().ok_or_else(fail)?;
        let references =
            self.codec
                .artifact_references(&request_ref, &request_bytes, frozen.limits.clone())?;
        if row.key
            != (ProjectRecordKey::RequestReceipt {
                id: record.request_id.clone(),
            })
            || row.payload != request_ref
            || row.schema != request_schema
            || row.references != references
            || row.revision != batch.revision
        {
            return Err(fail());
        }
        let (revision, disposition) = match &record.revision {
            ManagementRevisionSource::Written { key } => (
                batch
                    .records
                    .iter()
                    .find(|row| row.key == key.native())
                    .ok_or_else(fail)?
                    .revision
                    .clone(),
                MutationDisposition::Committed,
            ),
            ManagementRevisionSource::Observed { revision, .. } => {
                (revision.clone(), MutationDisposition::Unchanged)
            }
        };
        let resource = match &record.resource {
            Nullable::Null => Nullable::Null,
            Nullable::Value(ManagementResourceSnapshot::Environment { id, name, bindings }) => {
                Nullable::Value(EnvironmentView {
                    id: id.clone(),
                    name: name.clone(),
                    revision: revision.clone(),
                    bindings: bindings.clone(),
                })
            }
            Nullable::Value(ManagementResourceSnapshot::Removed { .. }) => Nullable::Null,
        };
        let value = MutationResult {
            resource,
            revision: Nullable::Value(revision.clone()),
            disposition,
            replayed,
            receipt_ref: Nullable::Value(frozen.reference.clone()),
            recovery: Nullable::Null,
        };
        Ok(match record.command {
            ManagementResultCommand::EnvCreate => CommandData::EnvCreate(Box::new(value)),
            ManagementResultCommand::EnvUpdate => CommandData::EnvUpdate(Box::new(value)),
            ManagementResultCommand::EnvRemove => {
                let resource = match &record.resource {
                    Nullable::Value(ManagementResourceSnapshot::Removed { id }) => {
                        Nullable::Value(Removed {
                            id: id.clone(),
                            removed: AlwaysTrue(true),
                        })
                    }
                    _ => Nullable::Null,
                };
                CommandData::EnvRemove(Box::new(MutationResult {
                    resource,
                    revision: Nullable::Value(revision),
                    disposition,
                    replayed,
                    receipt_ref: Nullable::Value(frozen.reference.clone()),
                    recovery: Nullable::Null,
                }))
            }
        })
    }
}
