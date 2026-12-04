//! Local target changes preserve immutable declarations and original receipts.
use super::{
    environment_plan::{EnvironmentChangePlan, EnvironmentPlanFailure as F},
    record_read::{self, RecordReadFailure},
    target_plan::{self, TargetRegistration},
    target_read::TargetObservation,
};
use crate::{
    foundation::CallContext,
    storage::{ArtifactStorePort, ProjectRecordScan, ProjectStorePort},
};
use migra_contracts::{
    self as w,
    cli::{BindingState, PersistentBinding, RemovalPayload, TargetState},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    environment_records::EnvironmentRecordCodec,
    management_result::*,
    registry::BuiltinRegistry,
    storage::{
        ProjectRecordFilter, ProjectRecordKey, ProjectRecordNamespace, TargetNameIndexRecord,
        UniqueIndexState,
    },
};
use migra_core::{ProjectId, Revision};
use std::collections::BTreeSet;

pub enum TargetChange {
    Update {
        name: String,
        declarations: Option<Box<TargetRegistration>>,
        new_name_expected: Option<ManagementExpectedRevision>,
    },
    Remove,
}

pub fn prepare<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &ManagementResultCodec<'_, E>,
    original: &ExpectedManagementResult<'_>,
    entry: &crate::storage::ProjectRequestEntry,
    target: (TargetObservation, &w::Revision),
    change: TargetChange,
    call: &CallContext,
) -> Result<EnvironmentChangePlan, F> {
    let (observed, expected_revision) = target;
    if &observed.revision != expected_revision {
        return Err(F::InvalidChange);
    }
    let mut record = observed.record;
    let TargetState::Active {
        name: old_name,
        adapter_id,
        connection_ref,
        connection_snapshot,
        connection_revision,
        scope_snapshots,
        identity_observation: None,
    } = &record.state
    else {
        return Err(F::InvalidChange);
    };
    let limits = record_read::limits(call).map_err(|_| F::BudgetExceeded)?;
    let records = EnvironmentRecordCodec::new(registry);
    let exact = |revision: &w::Revision| ManagementExpectedRevision::Exact {
        revision: revision.clone(),
    };
    let key = ManagementRecordKey::Target {
        id: record.id.clone(),
    };
    let index = ManagementRecordKey::TargetName {
        name: old_name.clone(),
    };
    let mut released = observed.name_index;
    released.state = UniqueIndexState::Released {
        operation_id: w::OpaqueId(original.operation_id.as_str().into()),
    };
    let index_revision = observed.name_index_revision;
    let mut writes = vec![];
    let mut reads = vec![];
    let resource = match change {
        TargetChange::Remove if original.command == ManagementResultCommand::TargetRemove => {
            record.state = TargetState::Removed {
                removal: RemovalPayload {
                    previous: observed.payload,
                    request_id: w::OpaqueId(original.request_id.as_str().into()),
                    operation_id: w::OpaqueId(original.operation_id.as_str().into()),
                    evidence_refs: vec![
                        w::semantic_json::artifact_ref(original.input_closure)
                            .map_err(|_| F::InvalidOriginal)?,
                    ],
                },
            };
            writes.push((
                records.target(&record, limits.clone()).map_err(F::Codec)?,
                exact(expected_revision),
            ));
            writes.push((
                records.target_name(&released, limits).map_err(F::Codec)?,
                exact(&index_revision),
            ));
            ManagementResourceSnapshot::Removed { id: record.id }
        }
        TargetChange::Update {
            name,
            declarations,
            new_name_expected,
        } if original.command == ManagementResultCommand::TargetUpdate => {
            let renamed = &name != old_name;
            if name.is_empty()
                || name.chars().any(char::is_control)
                || renamed != new_name_expected.is_some()
            {
                return Err(F::InvalidChange);
            }
            let (connection_ref, connection_snapshot, connection_revision, scope_snapshots) =
                if let Some(changed) = declarations {
                    if &changed.adapter_id != adapter_id {
                        return Err(F::InvalidChange);
                    }
                    (
                        changed.connection_ref,
                        changed.connection_snapshot,
                        changed.connection_revision,
                        changed.scope_snapshots,
                    )
                } else {
                    (
                        connection_ref.clone(),
                        connection_snapshot.clone(),
                        connection_revision.clone(),
                        scope_snapshots.clone(),
                    )
                };
            let resource = ManagementResourceSnapshot::Target {
                id: record.id.clone(),
                name: name.clone(),
                adapter_id: adapter_id.clone(),
                connection_ref: connection_ref.clone(),
                connection_revision: connection_revision.clone(),
                scope_snapshots: scope_snapshots.clone(),
            };
            let next = TargetState::Active {
                name: name.clone(),
                adapter_id: adapter_id.clone(),
                connection_ref,
                connection_snapshot,
                connection_revision,
                scope_snapshots,
                identity_observation: None,
            };
            record.state = next;
            writes.push((
                records.target(&record, limits.clone()).map_err(F::Codec)?,
                exact(expected_revision),
            ));
            if let Some(expectation) = new_name_expected {
                let claimed = TargetNameIndexRecord {
                    name,
                    state: UniqueIndexState::Bound {},
                    ..released.clone()
                };
                writes.push((
                    records
                        .target_name(&released, limits.clone())
                        .map_err(F::Codec)?,
                    exact(&index_revision),
                ));
                writes.push((
                    records.target_name(&claimed, limits).map_err(F::Codec)?,
                    expectation,
                ));
            } else {
                reads.push(ManagementReadCondition {
                    key: index,
                    expected: exact(&index_revision),
                });
            }
            resource
        }
        _ => return Err(F::InvalidChange),
    };
    let revision = ManagementRevisionSource::Written { key };
    target_plan::freeze(
        registry,
        codec,
        original,
        entry,
        target_plan::ManagementChanges {
            writes,
            read_conditions: reads,
            revision,
            resource,
        },
        call,
    )
}

/// The caller holds the current ManageTarget decision. Bind a complete scan to
/// a single catalog generation. The final write CAS fences new bindings that
/// could otherwise appear after checking which scopes must remain available.
pub async fn reference_safe_generation<E: Fn(CodecFailure) -> CodecError>(
    project: &dyn ProjectStorePort,
    artifacts: &dyn ArtifactStorePort,
    registry: &BuiltinRegistry<E>,
    project_id: &ProjectId,
    target: &w::OpaqueId,
    retained_scopes: &[w::OpaqueId],
    call: &CallContext,
) -> Result<Option<Revision>, RecordReadFailure> {
    use RecordReadFailure as F;
    let limit = record_read::budget(call, "store.entries").min(4096);
    if limit == 0 {
        return Err(F::BudgetExceeded);
    }
    let mut remaining = record_read::budget(call, "store.read_bytes").min(16 * 1024 * 1024);
    let mut cursor = None;
    let mut cursors = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut generation = None;
    loop {
        record_read::live(call)?;
        let size = (limit - seen.len() as u64).min(128) as u32;
        if size == 0 {
            return Err(F::BudgetExceeded);
        }
        let page = project
            .scan(ProjectRecordScan {
                project_id: project_id.clone(),
                filter: ProjectRecordFilter {
                    namespace: ProjectRecordNamespace::Binding,
                    ids: vec![],
                    kind: None,
                },
                page_size: size,
                cursor,
                ctx: call.clone(),
            })
            .await
            .map_err(F::Port)?;
        let current = w::raw_core::revision(&page.generation).map_err(F::Scalar)?;
        if generation.as_ref().is_some_and(|before| before != &current) {
            return Err(F::ObservationChanged);
        }
        if page.items.len() > size as usize || (page.items.is_empty() && page.next_cursor.is_some())
        {
            return Err(F::InvalidObservation);
        }
        for row in page.items {
            let ProjectRecordKey::Binding { id } = &row.key else {
                return Err(F::InvalidObservation);
            };
            let ArtifactDocument::BindingRecord(binding) =
                record_read::document(artifacts, registry, call, &row, &mut remaining).await?
            else {
                return Err(F::InvalidObservation);
            };
            if &binding.id != id || !seen.insert(id.clone()) {
                return Err(F::InvalidObservation);
            }
            if let BindingState::Active { binding } = &binding.state
                && matches!(binding.as_ref(), PersistentBinding::Database { target_ref, scope_ref, .. }
                    if target_ref == target && !retained_scopes.contains(scope_ref))
            {
                return Ok(None);
            }
        }
        let Some(next) = page.next_cursor else {
            return Ok(Some(current));
        };
        if !cursors.insert(next.clone()) {
            return Err(F::InvalidObservation);
        }
        cursor = Some(w::raw_core::identity(&next).map_err(F::Scalar)?);
        generation = Some(current);
    }
}
