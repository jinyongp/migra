use super::{
    environment_plan::{EnvironmentChangePlan, EnvironmentPlanFailure as F, limit},
    record_read::{self, RecordReadFailure},
};
use crate::{
    execution::AuthorizationPort,
    foundation::{CallContext, UseCaseContext},
    planning::{ProjectRequestState, ProjectRequestWorkflow},
    storage::{ArtifactStorePort, ProjectRecordRead, ProjectRequestEntry, ProjectStorePort},
};
use migra_contracts::{
    self as w,
    cli::FormatRevisionOne,
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain::{DraftRecord, DraftStatus},
    environment_records::EnvironmentRecordCodec,
    management_result::*,
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::ProjectRecordKey,
};

pub enum DraftLookup {
    Active(Box<DraftRecord>, w::Revision),
    Missing,
    ForeignWorktree,
}

pub async fn lookup<E: Fn(CodecFailure) -> CodecError>(
    project: &dyn ProjectStorePort,
    artifacts: &dyn ArtifactStorePort,
    authorization: &dyn AuthorizationPort,
    registry: &BuiltinRegistry<E>,
    context: &UseCaseContext,
    project_id: &migra_core::ProjectId,
    worktree_id: &migra_core::WorktreeId,
    id: &w::OpaqueId,
) -> Result<DraftLookup, RecordReadFailure> {
    w::raw_core::identity::<migra_core::identity::Draft>(id)
        .map_err(|_| RecordReadFailure::InvalidSelector)?;
    record_read::authorize(authorization, context, project_id).await?;
    let key = ProjectRecordKey::Draft { id: id.clone() };
    let found = project
        .read(ProjectRecordRead {
            project_id: project_id.clone(),
            key: key.clone(),
            ctx: context.call.clone(),
        })
        .await
        .map_err(RecordReadFailure::Port)?;
    let Some(row) = found else {
        return Ok(DraftLookup::Missing);
    };
    if row.key != key {
        return Err(RecordReadFailure::InvalidObservation);
    }
    let mut remaining = record_read::budget(&context.call, "store.read_bytes");
    let ArtifactDocument::DraftRecord(record) =
        record_read::document(artifacts, registry, &context.call, &row, &mut remaining).await?
    else {
        return Err(RecordReadFailure::InvalidObservation);
    };
    classify(record, row.revision, id, project_id, worktree_id)
}

fn classify(
    record: Box<DraftRecord>,
    revision: w::Revision,
    id: &w::OpaqueId,
    project_id: &migra_core::ProjectId,
    worktree_id: &migra_core::WorktreeId,
) -> Result<DraftLookup, RecordReadFailure> {
    if record.draft_id != *id
        || record.project_id.0 != project_id.as_str()
        || record.working_source.root_ref.kind != "migra.source_snapshot"
    {
        return Err(RecordReadFailure::InvalidObservation);
    }
    if record
        .owning_worktree
        .as_ref()
        .map(|owner| owner.0.as_str())
        != Some(worktree_id.as_str())
    {
        return Ok(DraftLookup::ForeignWorktree);
    }
    match record.status {
        DraftStatus::Active => Ok(DraftLookup::Active(record, revision)),
        DraftStatus::Removed => Ok(DraftLookup::Missing),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_core::{ScalarSemantics, StandardScalars};

    #[test]
    fn draft_is_visible_only_to_its_owning_worktree() {
        let digest = w::codec::sha256(b"fixture");
        let record = DraftRecord {
            kind: w::domain::DraftKind::MigraDraft,
            format_version: 1,
            draft_id: w::OpaqueId("draft".into()),
            project_id: w::OpaqueId("project".into()),
            name: "Add label".into(),
            original_source_digest: digest.clone(),
            graphs: vec![],
            working_source: w::domain::WorkingSource {
                root_ref: w::ArtifactRef {
                    kind: "migra.source_snapshot".into(),
                    format_revision: 1,
                    digest,
                    byte_length: w::UInt64Decimal("7".into()),
                },
                entry: w::domain::VirtualPath("change.toml".into()),
            },
            status: DraftStatus::Active,
            owning_worktree: Some(w::OpaqueId("first-worktree".into())),
            base_candidate: None,
        };
        let id = record.draft_id.clone();
        let project = StandardScalars.identity("project".into()).unwrap();
        let first = StandardScalars.identity("first-worktree".into()).unwrap();
        let second = StandardScalars.identity("second-worktree".into()).unwrap();
        let revision = w::Revision("catalog-revision".into());
        assert!(matches!(
            classify(Box::new(record.clone()), revision.clone(), &id, &project, &first),
            Ok(DraftLookup::Active(_, observed)) if observed == revision
        ));
        assert!(matches!(
            classify(Box::new(record), revision, &id, &project, &second),
            Ok(DraftLookup::ForeignWorktree)
        ));
    }
}

pub fn prepare<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &ManagementResultCodec<'_, E>,
    original: &ExpectedManagementResult<'_>,
    entry: &ProjectRequestEntry,
    draft: DraftRecord,
    prior_revision: Option<w::Revision>,
    call: &CallContext,
) -> Result<EnvironmentChangePlan, F> {
    record_read::live(call).map_err(|_| F::Deadline)?;
    let limits = record_read::limits(call).map_err(|_| F::BudgetExceeded)?;
    if limit(call, "store.entries") == 0 {
        return Err(F::BudgetExceeded);
    }
    if entry.record.request_id != *original.request_id
        || entry.record.meaning_digest != *original.meaning_digest
        || !matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == original.command.id())
        || !matches!(&entry.record.state, ProjectRequestState::Prepared { operation_id, closure, compile_attempt: None } if operation_id == original.operation_id && closure == original.input_closure)
        || draft.project_id.0 != original.project_id.as_str()
    {
        return Err(F::InvalidOriginal);
    }
    let (expected, resource) = match (original.command, &draft.status, prior_revision) {
        (ManagementResultCommand::ChangeNew, DraftStatus::Active, None) => (
            ManagementExpectedRevision::Absent {},
            ManagementResourceSnapshot::Draft {
                id: draft.draft_id.clone(),
                name: draft.name.clone(),
                source_path: draft.working_source.entry.clone(),
                source_digest: draft.original_source_digest.clone(),
                graph_ids: draft.graphs.clone(),
            },
        ),
        (ManagementResultCommand::ChangeRemove, DraftStatus::Removed, Some(revision)) => (
            ManagementExpectedRevision::Exact { revision },
            ManagementResourceSnapshot::Removed {
                id: draft.draft_id.clone(),
            },
        ),
        _ => return Err(F::InvalidChange),
    };
    let document = EnvironmentRecordCodec::new(registry)
        .draft(&draft, limits.clone())
        .map_err(F::Codec)?;
    let key = ManagementRecordKey::Draft { id: draft.draft_id };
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
                writes: vec![ManagementWrittenRecord {
                    key: key.clone(),
                    expected,
                    schema: document.schema().clone(),
                    payload: document.artifact().clone(),
                    references: ProtocolCodec::new(registry)
                        .artifact_references(document.artifact(), document.bytes(), limits.clone())
                        .map_err(F::Codec)?,
                }],
                read_conditions: vec![],
                revision: ManagementRevisionSource::Written { key },
                resource: w::Nullable::Value(resource),
            },
            limits,
        )
        .map_err(F::Codec)?;
    if document.bytes().len().saturating_add(result.bytes().len()) as u64
        > limit(call, "store.write_bytes")
    {
        return Err(F::BudgetExceeded);
    }
    codec
        .validate_original(&result, original)
        .map_err(F::Codec)?;
    Ok(EnvironmentChangePlan {
        documents: vec![document],
        result,
    })
}
