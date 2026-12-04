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
    environment_records::{EnvironmentRecordCodec, FrozenEnvironmentRecord},
    management_result::*,
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::{ProjectRecordKey, TargetNameIndexRecord, TargetNameKind, UniqueIndexState},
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
    name_expected: ManagementExpectedRevision,
    call: &CallContext,
) -> Result<EnvironmentChangePlan, F> {
    record_read::live(call).map_err(|_| F::Deadline)?;
    let limits = record_read::limits(call).map_err(|_| F::BudgetExceeded)?;
    if limit(call, "store.entries") < 2 {
        return Err(F::BudgetExceeded);
    }
    if original.command != ManagementResultCommand::TargetRegister {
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
    let resource = ManagementResourceSnapshot::Target {
        id: target.id,
        name: target.name,
        adapter_id: target.adapter_id,
        connection_ref: target.connection_ref,
        connection_revision: target.connection_revision,
        scope_snapshots: target.scope_snapshots,
    };
    freeze(
        registry,
        codec,
        original,
        entry,
        ManagementChanges {
            writes: documents
                .into_iter()
                .zip([ManagementExpectedRevision::Absent {}, name_expected])
                .collect(),
            read_conditions: vec![],
            revision: ManagementRevisionSource::Written { key: entity },
            resource,
        },
        call,
    )
}

pub(super) struct ManagementChanges {
    pub(super) writes: Vec<(FrozenEnvironmentRecord, ManagementExpectedRevision)>,
    pub(super) read_conditions: Vec<ManagementReadCondition>,
    pub(super) revision: ManagementRevisionSource,
    pub(super) resource: ManagementResourceSnapshot,
}

pub(super) fn freeze<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &ManagementResultCodec<'_, E>,
    original: &ExpectedManagementResult<'_>,
    entry: &ProjectRequestEntry,
    changes: ManagementChanges,
    call: &CallContext,
) -> Result<EnvironmentChangePlan, F> {
    let ManagementChanges {
        writes,
        read_conditions,
        revision,
        resource,
    } = changes;
    record_read::live(call).map_err(|_| F::Deadline)?;
    let limits = record_read::limits(call).map_err(|_| F::BudgetExceeded)?;
    if writes.len().saturating_add(read_conditions.len()) as u64 > limit(call, "store.entries") {
        return Err(F::BudgetExceeded);
    }
    if entry.record.request_id != *original.request_id
        || entry.record.meaning_digest != *original.meaning_digest
        || !matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == original.command.id())
        || !matches!(&entry.record.state, ProjectRequestState::Prepared { operation_id, closure, compile_attempt: None } if operation_id == original.operation_id && closure == original.input_closure)
    {
        return Err(F::InvalidOriginal);
    }
    let protocol = ProtocolCodec::new(registry);
    let records = writes
        .iter()
        .map(|(document, expected)| {
            let key = match document.key() {
                ProjectRecordKey::Environment { id } => {
                    ManagementRecordKey::Environment { id: id.clone() }
                }
                ProjectRecordKey::Binding { id } => ManagementRecordKey::Binding { id: id.clone() },
                ProjectRecordKey::BindingName {
                    environment_id,
                    resource,
                } => ManagementRecordKey::BindingName {
                    environment_id: environment_id.clone(),
                    resource: resource.clone(),
                },
                ProjectRecordKey::Target { id } => ManagementRecordKey::Target { id: id.clone() },
                ProjectRecordKey::TargetName { name } => {
                    ManagementRecordKey::TargetName { name: name.clone() }
                }
                _ => return Err(F::InvalidChange),
            };
            Ok(ManagementWrittenRecord {
                key,
                expected: expected.clone(),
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
                writes: records,
                read_conditions,
                revision,
                resource: w::Nullable::Value(resource),
            },
            limits,
        )
        .map_err(F::Codec)?;
    let remaining = limit(call, "store.write_bytes")
        .checked_sub(result.bytes().len() as u64)
        .ok_or(F::BudgetExceeded)?;
    writes
        .iter()
        .try_fold(remaining, |remaining, (doc, _)| {
            remaining.checked_sub(doc.bytes().len() as u64)
        })
        .ok_or(F::BudgetExceeded)?;
    codec
        .validate_original(&result, original)
        .map_err(F::Codec)?;
    Ok(EnvironmentChangePlan {
        documents: writes.into_iter().map(|(doc, _)| doc).collect(),
        result,
    })
}
