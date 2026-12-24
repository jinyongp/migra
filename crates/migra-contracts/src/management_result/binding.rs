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

fn same_reference_inventory(
    expected: &[crate::storage::ResourceSubject],
    observed: &[crate::storage::ResourceSubject],
) -> bool {
    if expected == observed {
        return true;
    }
    if expected.len() != observed.len() {
        return false;
    }
    // Artifact traversal and native catalog ordering are independent.
    let identities = |references: &[crate::storage::ResourceSubject]| {
        references
            .iter()
            .map(|reference| {
                crate::storage_codec::resource_identity(reference).map(|identity| identity.bytes)
            })
            .collect::<Result<BTreeSet<_>, _>>()
    };
    matches!((identities(expected), identities(observed)),
        (Ok(expected_keys), Ok(observed_keys))
            if expected_keys.len() == expected.len() && expected_keys == observed_keys)
}

/// Canonical completion payload to publish before the atomic business batch.
/// Publication and current retention are the caller's responsibility.
pub struct FrozenManagementCompletion {
    record: ProjectRequestRecord,
    artifact: crate::ArtifactRef,
    schema: crate::SchemaRef,
    bytes: Vec<u8>,
    references: Vec<crate::storage::ResourceSubject>,
}
impl FrozenManagementCompletion {
    pub fn record(&self) -> &ProjectRequestRecord {
        &self.record
    }
    pub fn artifact(&self) -> &crate::ArtifactRef {
        &self.artifact
    }
    pub fn schema(&self) -> &crate::SchemaRef {
        &self.schema
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn references(&self) -> &[crate::storage::ResourceSubject] {
        &self.references
    }
}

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
        let allowed = match record.command {
            ManagementResultCommand::EnvBind | ManagementResultCommand::EnvUnbind => matches!(
                write.key,
                ManagementRecordKey::Environment { .. }
                    | ManagementRecordKey::Binding { .. }
                    | ManagementRecordKey::BindingName { .. }
            ),
            ManagementResultCommand::EnvCreate
            | ManagementResultCommand::EnvUpdate
            | ManagementResultCommand::EnvRemove => matches!(
                write.key,
                ManagementRecordKey::Environment { .. }
                    | ManagementRecordKey::EnvironmentName { .. }
            ),
            ManagementResultCommand::ContextSet | ManagementResultCommand::ContextClear => {
                matches!(
                    write.key,
                    ManagementRecordKey::Context { .. }
                        | ManagementRecordKey::ContextForWorktree { .. }
                )
            }
            ManagementResultCommand::TargetRegister
            | ManagementResultCommand::TargetUpdate
            | ManagementResultCommand::TargetRemove => matches!(
                write.key,
                ManagementRecordKey::Target { .. } | ManagementRecordKey::TargetName { .. }
            ),
            ManagementResultCommand::ChangeNew | ManagementResultCommand::ChangeRemove => {
                matches!(write.key, ManagementRecordKey::Draft { .. })
            }
        };
        if !allowed || !keys.insert(key_bytes(&write.key)?) {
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
    if matches!(
        record.command,
        ManagementResultCommand::EnvBind | ManagementResultCommand::EnvUnbind
    ) {
        let (ManagementRecordKey::Binding { id }, [binding, name, environment]) =
            (result_key, record.writes.as_slice())
        else {
            return Err(invalid());
        };
        let ManagementRecordKey::BindingName {
            environment_id,
            resource,
        } = &name.key
        else {
            return Err(invalid());
        };
        if binding.key != *result_key
            || environment.key
                != (ManagementRecordKey::Environment {
                    id: environment_id.clone(),
                })
            || !matches!(
                environment.expected,
                ManagementExpectedRevision::Exact { .. }
            )
            || resource.is_empty()
            || resource.chars().any(char::is_control)
        {
            return Err(invalid());
        }
        return match (&record.resource, record.command) {
            (
                Nullable::Value(ManagementResourceSnapshot::Binding {
                    id: actual,
                    environment_id: env,
                    resource: name,
                    ..
                }),
                ManagementResultCommand::EnvBind,
            ) if id == actual && env == environment_id && name == resource => Ok(()),
            (
                Nullable::Value(ManagementResourceSnapshot::Removed { id: actual }),
                ManagementResultCommand::EnvUnbind,
            ) if id == actual
                && matches!(binding.expected, ManagementExpectedRevision::Exact { .. })
                && matches!(name.expected, ManagementExpectedRevision::Exact { .. }) =>
            {
                Ok(())
            }
            _ => Err(invalid()),
        };
    }
    if matches!(
        record.command,
        ManagementResultCommand::ChangeNew | ManagementResultCommand::ChangeRemove
    ) {
        let (ManagementRecordKey::Draft { id }, [write]) = (result_key, record.writes.as_slice())
        else {
            return Err(invalid());
        };
        if write.key != *result_key || !record.read_conditions.is_empty() {
            return Err(invalid());
        }
        return match (&record.resource, record.command, &write.expected) {
            (
                Nullable::Value(ManagementResourceSnapshot::Draft {
                    id: original,
                    name,
                    source_path,
                    ..
                }),
                ManagementResultCommand::ChangeNew,
                ManagementExpectedRevision::Absent {},
            ) if original == id
                && !name.is_empty()
                && !name.chars().any(char::is_control)
                && !source_path.0.is_empty() =>
            {
                Ok(())
            }
            (
                Nullable::Value(ManagementResourceSnapshot::Removed { id: original }),
                ManagementResultCommand::ChangeRemove,
                ManagementExpectedRevision::Exact { revision },
            ) if original == id => raw_core::revision(revision).map(|_| ()),
            _ => Err(invalid()),
        };
    }
    if record.command == ManagementResultCommand::TargetRemove {
        let (ManagementRecordKey::Target { id }, [entity, index]) =
            (result_key, record.writes.as_slice())
        else {
            return Err(invalid());
        };
        if !matches!(&record.resource, Nullable::Value(ManagementResourceSnapshot::Removed { id: removed }) if removed == id)
            || entity.key != *result_key
            || !matches!(&index.key, ManagementRecordKey::TargetName { .. })
            || !record.read_conditions.is_empty()
        {
            return Err(invalid());
        }
        for write in [entity, index] {
            let ManagementExpectedRevision::Exact { revision } = &write.expected else {
                return Err(invalid());
            };
            raw_core::revision(revision)?;
        }
        return Ok(());
    }
    if matches!(
        record.command,
        ManagementResultCommand::TargetRegister | ManagementResultCommand::TargetUpdate
    ) {
        let ManagementRecordKey::Target { id } = result_key else {
            return Err(invalid());
        };
        let Nullable::Value(ManagementResourceSnapshot::Target {
            id: resource_id,
            name,
            adapter_id,
            connection_ref,
            connection_revision,
            scope_snapshots,
        }) = &record.resource
        else {
            return Err(invalid());
        };
        if id != resource_id
            || [name, adapter_id, connection_ref]
                .iter()
                .any(|text| text.is_empty() || text.contains('\0'))
            || (adapter_id == "postgresql" && scope_snapshots.is_empty())
        {
            return Err(invalid());
        }
        let index_key = ManagementRecordKey::TargetName { name: name.clone() };
        if record.command == ManagementResultCommand::TargetRegister {
            let [entity, index] = record.writes.as_slice() else {
                return Err(invalid());
            };
            if entity.key != *result_key
                || entity.expected != (ManagementExpectedRevision::Absent {})
                || index.key != index_key
            {
                return Err(invalid());
            }
            if let ManagementExpectedRevision::Exact { revision } = &index.expected {
                raw_core::revision(revision)?;
            }
        } else {
            match record.writes.as_slice() {
                [_] => {
                    if !record.read_conditions.iter().any(|condition| {
                        condition.key == index_key
                            && matches!(
                                &condition.expected,
                                ManagementExpectedRevision::Exact { .. }
                            )
                    }) {
                        return Err(invalid());
                    }
                }
                [_, released, claimed]
                    if matches!(&released.key, ManagementRecordKey::TargetName { .. })
                        && matches!(
                            &released.expected,
                            ManagementExpectedRevision::Exact { .. }
                        )
                        && claimed.key == index_key => {}
                _ => return Err(invalid()),
            }
            if let Some(entity) = record.writes.first()
                && (entity.key != *result_key
                    || !matches!(&entity.expected, ManagementExpectedRevision::Exact { .. }))
            {
                return Err(invalid());
            }
        }
        raw_core::revision(connection_revision)?;
        let mut ids = BTreeSet::new();
        for scope in scope_snapshots {
            raw_core::identity::<migra_core::identity::Scope>(&scope.id)?;
            raw_core::revision(&scope.revision)?;
            if !ids.insert(&scope.id)
                || (record.command == ManagementResultCommand::TargetRegister
                    && &scope.revision != connection_revision)
            {
                return Err(invalid());
            }
        }
        return Ok(());
    }
    if matches!(
        record.command,
        ManagementResultCommand::ContextSet | ManagementResultCommand::ContextClear
    ) {
        let ManagementRecordKey::Context { id } = result_key else {
            return Err(invalid());
        };
        match (&record.resource, record.command) {
            (
                Nullable::Value(ManagementResourceSnapshot::Context {
                    id: resource_id,
                    worktree_id,
                    selection,
                }),
                ManagementResultCommand::ContextSet,
            ) if resource_id == id => {
                raw_core::identity::<migra_core::identity::Worktree>(worktree_id)?;
                if selection
                    .env
                    .as_ref()
                    .is_some_and(|name| name.is_empty() || name.contains('\0'))
                {
                    return Err(invalid());
                }
                for value in [
                    &selection.target,
                    &selection.scope,
                    &selection.graph,
                    &selection.binding,
                ]
                .into_iter()
                .flatten()
                {
                    raw_core::identity::<migra_core::identity::RegisteredTarget>(value)?;
                }
                if !record.writes.iter().any(|write| {
                    write.key
                        == (ManagementRecordKey::ContextForWorktree {
                            worktree_id: worktree_id.clone(),
                        })
                }) && !record.read_conditions.iter().any(|condition| {
                    condition.key
                        == (ManagementRecordKey::ContextForWorktree {
                            worktree_id: worktree_id.clone(),
                        })
                }) {
                    return Err(invalid());
                }
            }
            (
                Nullable::Value(ManagementResourceSnapshot::Removed { id: resource_id }),
                ManagementResultCommand::ContextClear,
            ) if resource_id == id => {}
            _ => return Err(invalid()),
        }
        if record.command == ManagementResultCommand::ContextClear
            && !matches!(record.revision, ManagementRevisionSource::Written { .. })
        {
            return Err(invalid());
        }
        return Ok(());
    }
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
    pub fn completion(
        &self,
        frozen: &FrozenManagementResult,
        expected: &ExpectedManagementResult<'_>,
        observed_at: &migra_core::Timestamp,
    ) -> Result<FrozenManagementCompletion, CodecError> {
        self.validate_original(frozen, expected)?;
        let record = ProjectRequestRecord {
            kind: crate::domain::ProjectRequestKind::MigraProjectRequest,
            format_version: 1,
            request_id: frozen.record.request_id.clone(),
            meaning_digest: frozen.record.meaning_digest.clone(),
            workflow: ProjectRequestWorkflow::Management {
                command_id: crate::domain::Name(frozen.record.command.id().into()),
            },
            state: ProjectRequestState::Completed {
                result: Box::new(ProjectRequestResult::Management {
                    result: frozen.artifact().clone(),
                }),
                observed_at: crate::domain::Timestamp(observed_at.as_str().into()),
            },
        };
        let (artifact, schema, bytes) =
            self.document("migra.project_request", &record, frozen.limits.clone())?;
        let references =
            self.codec
                .artifact_references(&artifact, &bytes, frozen.limits.clone())?;
        Ok(FrozenManagementCompletion {
            record,
            artifact,
            schema,
            bytes,
            references,
        })
    }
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
            // Native providers assign a revision to each row independently of
            // the commit generation. Preserve the authenticated original row.
            raw_core::revision(&observed.revision)
                .map_err(|cause| self.registry.rejection_detail(cause))?;
            if declared.key.native() != observed.key
                || declared.schema != observed.schema
                || declared.payload != observed.payload
                || !same_reference_inventory(&declared.references, &observed.references)
            {
                return Err(fail());
            }
        }
        let (request_ref, request_schema, request_bytes) =
            self.document("migra.project_request", completed, frozen.limits.clone())?;
        let row = batch.records.last().ok_or_else(fail)?;
        raw_core::revision(&row.revision).map_err(|cause| self.registry.rejection_detail(cause))?;
        let references =
            self.codec
                .artifact_references(&request_ref, &request_bytes, frozen.limits.clone())?;
        if row.key
            != (ProjectRecordKey::RequestReceipt {
                id: record.request_id.clone(),
            })
            || row.payload != request_ref
            || !same_schema_revision(&row.schema, &request_schema)
            || !same_reference_inventory(&references, &row.references)
        {
            return Err(fail());
        }
        let (revision, disposition, record_ref) = match &record.revision {
            ManagementRevisionSource::Written { key } => {
                let row = batch
                    .records
                    .iter()
                    .find(|row| row.key == key.native())
                    .ok_or_else(fail)?;
                (
                    row.revision.clone(),
                    MutationDisposition::Committed,
                    Some(row.payload.clone()),
                )
            }
            ManagementRevisionSource::Observed { revision, .. } => {
                (revision.clone(), MutationDisposition::Unchanged, None)
            }
        };
        if record.command == ManagementResultCommand::ChangeNew {
            let Nullable::Value(ManagementResourceSnapshot::Draft {
                id,
                name,
                source_path,
                source_digest,
                graph_ids,
            }) = &record.resource
            else {
                return Err(fail());
            };
            let revision = draft_view_revision(&revision, source_digest)
                .map_err(|cause| self.registry.rejection_detail(cause))?;
            return Ok(CommandData::ChangeNew(Box::new(MutationResult {
                resource: Nullable::Value(cli::DraftView {
                    id: id.clone(),
                    name: name.clone(),
                    revision: revision.clone(),
                    source: cli::SourceInput::File {
                        source_file: cli::PathInput(source_path.0.clone()),
                    },
                    source_digest: source_digest.clone(),
                    graph_ids: graph_ids.clone(),
                    candidate_refs: vec![],
                    base_candidate: None,
                }),
                revision: Nullable::Value(revision),
                disposition,
                replayed,
                receipt_ref: Nullable::Value(frozen.reference.clone()),
                recovery: Nullable::Null,
            })));
        }
        if matches!(
            record.command,
            ManagementResultCommand::ChangeRemove
                | ManagementResultCommand::TargetRemove
                | ManagementResultCommand::EnvUnbind
        ) {
            let Nullable::Value(ManagementResourceSnapshot::Removed { id }) = &record.resource
            else {
                return Err(fail());
            };
            let value = Box::new(MutationResult {
                resource: Nullable::Value(Removed {
                    id: id.clone(),
                    removed: AlwaysTrue(true),
                }),
                revision: Nullable::Value(revision),
                disposition,
                replayed,
                receipt_ref: Nullable::Value(frozen.reference.clone()),
                recovery: Nullable::Null,
            });
            return Ok(match record.command {
                ManagementResultCommand::TargetRemove => CommandData::TargetRemove(value),
                ManagementResultCommand::EnvUnbind => CommandData::EnvUnbind(value),
                _ => CommandData::ChangeRemove(value),
            });
        }
        if let Nullable::Value(ManagementResourceSnapshot::Binding {
            id,
            resource,
            binding,
            ..
        }) = &record.resource
        {
            use cli::{BindingView, PersistentBinding};
            let projection = match binding.as_ref() {
                PersistentBinding::Database {
                    target_ref,
                    scope_ref,
                    graph_ref,
                    goal_ref,
                } => BindingView::Database {
                    id: id.clone(),
                    resource: resource.clone(),
                    target_ref: target_ref.clone(),
                    scope_ref: scope_ref.clone(),
                    graph_ref: graph_ref.clone(),
                    revision: revision.clone(),
                    goal_ref: goal_ref
                        .clone()
                        .map(Nullable::Value)
                        .unwrap_or(Nullable::Null),
                },
                PersistentBinding::Resource {
                    binding_ref,
                    binding_revision,
                    profile,
                    goal_ref,
                } => BindingView::Resource {
                    id: id.clone(),
                    resource: resource.clone(),
                    binding_ref: binding_ref.clone(),
                    binding_revision: binding_revision.clone(),
                    profile: profile.clone(),
                    revision: revision.clone(),
                    goal_ref: goal_ref
                        .clone()
                        .map(Nullable::Value)
                        .unwrap_or(Nullable::Null),
                },
            };
            return Ok(CommandData::EnvBind(Box::new(MutationResult {
                resource: Nullable::Value(projection),
                revision: Nullable::Value(revision),
                disposition,
                replayed,
                receipt_ref: Nullable::Value(frozen.reference.clone()),
                recovery: Nullable::Null,
            })));
        }
        if let Nullable::Value(ManagementResourceSnapshot::Target {
            id,
            name,
            adapter_id,
            connection_ref,
            connection_revision,
            scope_snapshots,
        }) = &record.resource
        {
            let value = Box::new(MutationResult {
                resource: Nullable::Value(cli::TargetView {
                    id: id.clone(),
                    name: name.clone(),
                    adapter_id: adapter_id.clone(),
                    connection_ref: connection_ref.clone(),
                    connection_revision: connection_revision.clone(),
                    scope_refs: scope_snapshots
                        .iter()
                        .map(|scope| scope.id.clone())
                        .collect(),
                    revision: revision.clone(),
                    scope_snapshots: scope_snapshots.clone(),
                    observed_identity: Nullable::Null,
                    record_ref,
                }),
                revision: Nullable::Value(revision),
                disposition,
                replayed,
                receipt_ref: Nullable::Value(frozen.reference.clone()),
                recovery: Nullable::Null,
            });
            return Ok(if record.command == ManagementResultCommand::TargetUpdate {
                CommandData::TargetUpdate(value)
            } else {
                CommandData::TargetRegister(value)
            });
        }
        if matches!(
            record.command,
            ManagementResultCommand::ContextSet | ManagementResultCommand::ContextClear
        ) {
            let receipt_ref = Nullable::Value(frozen.reference.clone());
            return Ok(match &record.resource {
                Nullable::Value(ManagementResourceSnapshot::Context {
                    worktree_id,
                    selection,
                    ..
                }) if record.command == ManagementResultCommand::ContextSet => {
                    CommandData::ContextSet(Box::new(MutationResult {
                        resource: Nullable::Value(cli::ContextView {
                            worktree_id: worktree_id.clone(),
                            selection: selection.clone(),
                            revision: Nullable::Value(revision.clone()),
                            origin: cli::ContextOrigin::Worktree,
                        }),
                        revision: Nullable::Value(revision),
                        disposition,
                        replayed,
                        receipt_ref,
                        recovery: Nullable::Null,
                    }))
                }
                Nullable::Value(ManagementResourceSnapshot::Removed { id })
                    if record.command == ManagementResultCommand::ContextClear =>
                {
                    CommandData::ContextClear(Box::new(MutationResult {
                        resource: Nullable::Value(Removed {
                            id: id.clone(),
                            removed: AlwaysTrue(true),
                        }),
                        revision: Nullable::Value(revision),
                        disposition,
                        replayed,
                        receipt_ref,
                        recovery: Nullable::Null,
                    }))
                }
                _ => return Err(fail()),
            });
        }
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
            Nullable::Value(ManagementResourceSnapshot::Context { .. }) => return Err(fail()),
            Nullable::Value(ManagementResourceSnapshot::Target { .. }) => return Err(fail()),
            Nullable::Value(ManagementResourceSnapshot::Draft { .. }) => return Err(fail()),
            Nullable::Value(ManagementResourceSnapshot::Binding { .. }) => return Err(fail()),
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
            ManagementResultCommand::ContextSet
            | ManagementResultCommand::ContextClear
            | ManagementResultCommand::TargetRegister
            | ManagementResultCommand::TargetUpdate
            | ManagementResultCommand::TargetRemove
            | ManagementResultCommand::EnvBind
            | ManagementResultCommand::EnvUnbind
            | ManagementResultCommand::ChangeNew
            | ManagementResultCommand::ChangeRemove => {
                return Err(fail());
            }
        })
    }
}
