//! Assemble the exact absent-only target registration after source capture.
use super::{
    environment_plan::{EnvironmentChangePlan, EnvironmentPlanFailure as F, limit},
    record_read,
};
use crate::{
    foundation::CallContext,
    planning::{ProjectRequestState, ProjectRequestWorkflow},
    storage::ProjectRequestEntry,
};
use migra_contracts::{
    self as w,
    cli::{FormatRevisionOne, ScopeSnapshot, TargetRecord, TargetRecordKind, TargetState},
    codec::CodecFailure,
    commands::CodecError,
    environment_records::EnvironmentRecordCodec,
    management_result::*,
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::{TargetNameIndexRecord, TargetNameKind, UniqueIndexState},
};

/// Validated declaration selection from one retained project config capture.
pub struct TargetRegistration {
    pub id: w::OpaqueId,
    pub name: String,
    pub adapter_id: String,
    pub connection_ref: String,
    pub connection_snapshot: w::ArtifactRef,
    pub connection_revision: w::Revision,
    pub scope_snapshots: Vec<ScopeSnapshot>,
}

pub fn prepare<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &ManagementResultCodec<'_, E>,
    original: &ExpectedManagementResult<'_>,
    entry: &ProjectRequestEntry,
    target: TargetRegistration,
    call: &CallContext,
) -> Result<EnvironmentChangePlan, F> {
    record_read::live(call).map_err(|_| F::Deadline)?;
    let limits = record_read::limits(call).map_err(|_| F::BudgetExceeded)?;
    if limit(call, "store.entries") < 2 {
        return Err(F::BudgetExceeded);
    }
    if original.command != ManagementResultCommand::TargetRegister
        || entry.record.request_id != *original.request_id
        || entry.record.meaning_digest != *original.meaning_digest
        || !matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == original.command.id())
        || !matches!(&entry.record.state, ProjectRequestState::Prepared { operation_id, closure, compile_attempt: None } if operation_id == original.operation_id && closure == original.input_closure)
    {
        return Err(F::InvalidOriginal);
    }
    if target.connection_snapshot.kind != "migra.source_snapshot"
        || target.connection_snapshot.format_revision != 1
    {
        return Err(F::InvalidChange);
    }
    let state = TargetState::Active {
        name: target.name.clone(),
        adapter_id: target.adapter_id.clone(),
        connection_ref: target.connection_ref.clone(),
        connection_snapshot: target.connection_snapshot,
        connection_revision: target.connection_revision.clone(),
        scope_snapshots: target.scope_snapshots.clone(),
        identity_observation: None,
    };
    let records = EnvironmentRecordCodec::new(registry);
    let documents = vec![
        records
            .target(
                &TargetRecord {
                    kind: TargetRecordKind::TargetRecord,
                    format_revision: FormatRevisionOne(1),
                    id: target.id.clone(),
                    state,
                },
                limits.clone(),
            )
            .map_err(F::Codec)?,
        records
            .target_name(
                &TargetNameIndexRecord {
                    kind: TargetNameKind::TargetName,
                    format_version: 1,
                    name: target.name.clone(),
                    target_id: target.id.clone(),
                    state: UniqueIndexState::Bound {},
                },
                limits.clone(),
            )
            .map_err(F::Codec)?,
    ];
    let entity = ManagementRecordKey::Target {
        id: target.id.clone(),
    };
    let index = ManagementRecordKey::TargetName {
        name: target.name.clone(),
    };
    let protocol = ProtocolCodec::new(registry);
    let writes = documents
        .iter()
        .zip([entity.clone(), index])
        .map(|(document, key)| {
            Ok(ManagementWrittenRecord {
                key,
                expected: ManagementExpectedRevision::Absent {},
                schema: document.schema().clone(),
                payload: document.artifact().clone(),
                references: protocol
                    .artifact_references(document.artifact(), document.bytes(), limits.clone())
                    .map_err(F::Codec)?,
            })
        })
        .collect::<Result<Vec<_>, F>>()?;
    let operation_id = w::OpaqueId(original.operation_id.as_str().into());
    let result = codec
        .freeze(
            &ManagementResultRecord {
                kind: ManagementResultKind::ManagementResult,
                format_revision: FormatRevisionOne(1),
                project_id: w::OpaqueId(original.project_id.as_str().into()),
                request_id: w::OpaqueId(original.request_id.as_str().into()),
                commit_operation_id: commit_operation(&operation_id).map_err(F::Scalar)?,
                operation_id,
                meaning_digest: w::semantic_json::digest(
                    original.meaning_digest,
                    original.meaning_digest.domain().as_str(),
                )
                .map_err(|_| F::InvalidOriginal)?,
                command: original.command,
                input_closure: w::semantic_json::artifact_ref(original.input_closure)
                    .map_err(|_| F::InvalidOriginal)?,
                request_revision: w::Revision(entry.revision.as_str().into()),
                writes,
                read_conditions: vec![],
                revision: ManagementRevisionSource::Written { key: entity },
                resource: w::Nullable::Value(ManagementResourceSnapshot::Target {
                    id: target.id,
                    name: target.name,
                    adapter_id: target.adapter_id,
                    connection_ref: target.connection_ref,
                    connection_revision: target.connection_revision,
                    scope_snapshots: target.scope_snapshots,
                }),
            },
            limits,
        )
        .map_err(F::Codec)?;
    let remaining = limit(call, "store.write_bytes")
        .checked_sub(result.bytes().len() as u64)
        .ok_or(F::BudgetExceeded)?;
    documents
        .iter()
        .try_fold(remaining, |remaining, doc| {
            remaining.checked_sub(doc.bytes().len() as u64)
        })
        .ok_or(F::BudgetExceeded)?;
    codec
        .validate_original(&result, original)
        .map_err(F::Codec)?;
    Ok(EnvironmentChangePlan { documents, result })
}
