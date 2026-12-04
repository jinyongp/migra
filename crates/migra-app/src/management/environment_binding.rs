//! Freeze the environment membership, binding and name index as one CAS.
use super::{
    environment_plan::{EnvironmentChangePlan, EnvironmentPlanFailure as F},
    environments::EnvironmentObservation,
    record_read::{self, RecordReadFailure},
    target_plan,
};
use crate::{
    foundation::CallContext,
    storage::{ProjectNameRead, ProjectRequestEntry},
};
use migra_contracts::{
    self as w,
    cli::{
        BindingRecord, BindingRecordKind, BindingState, EnvironmentState, FormatRevisionOne,
        PersistentBinding, RemovalPayload,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    environment_records::EnvironmentRecordCodec,
    management_result::*,
    registry::BuiltinRegistry,
    storage::{
        BindingNameIndexRecord, BindingNameKind, ProjectNameLookup, ProjectRecordKey,
        ProjectUniqueSelector, UniqueIndexState,
    },
};
use migra_core::ProjectId;

pub struct ExistingBinding {
    pub document: BindingRecord,
    pub payload: w::ArtifactRef,
    pub revision: w::Revision,
    pub index_revision: w::Revision,
}
pub enum BindingObservation {
    Available { index_revision: Option<w::Revision> },
    Bound(Box<ExistingBinding>),
}
pub struct BindingChange {
    pub resource: String,
    pub previous: BindingObservation,
    pub expected: Option<w::Revision>,
    pub next: Option<PersistentBinding>,
    pub target_revision: Option<w::Revision>,
}

pub async fn observe<E: Fn(CodecFailure) -> CodecError>(
    reader: &super::environment_read::EnvironmentReader<'_, E>,
    project_id: &ProjectId,
    environment: &EnvironmentObservation,
    generation: &w::Revision,
    resource: &str,
    call: &CallContext,
) -> Result<BindingObservation, RecordReadFailure> {
    use RecordReadFailure as R;
    record_read::live(call)?;
    let EnvironmentState::Active { binding_ids, .. } = &environment.record.state else {
        return Err(R::InvalidObservation);
    };
    if resource.is_empty() || resource.len() > 4096 || resource.chars().any(char::is_control) {
        return Err(R::InvalidSelector);
    }
    let environment_id = &environment.record.id;
    let selected = reader
        .project
        .read_by_name(ProjectNameRead {
            project_id: project_id.clone(),
            selector: ProjectUniqueSelector::BindingName {
                environment_id: environment_id.clone(),
                resource: resource.into(),
            },
            ctx: call.clone(),
        })
        .await
        .map_err(R::Port)?;
    record_read::live(call)?;
    let (index, row, actual) = match selected {
        ProjectNameLookup::Absent { generation: actual } if &actual == generation => {
            return Ok(BindingObservation::Available {
                index_revision: None,
            });
        }
        ProjectNameLookup::Absent { .. } => return Err(R::ObservationChanged),
        ProjectNameLookup::Available { index, generation } => (index, None, generation),
        ProjectNameLookup::Bound {
            index,
            record,
            generation,
        } => (index, Some(record), generation),
    };
    if &actual != generation {
        return Err(R::ObservationChanged);
    }
    let mut remaining = record_read::budget(call, "store.read_bytes").min(16 * 1024 * 1024);
    let ArtifactDocument::BindingName(claim) = record_read::document(
        reader.artifacts,
        reader.registry,
        call,
        &index,
        &mut remaining,
    )
    .await?
    else {
        return Err(R::InvalidObservation);
    };
    if &claim.environment_id != environment_id
        || claim.resource != resource
        || index.key
            != (ProjectRecordKey::BindingName {
                environment_id: environment_id.clone(),
                resource: resource.into(),
            })
    {
        return Err(R::InvalidObservation);
    }
    match (row, claim.state) {
        (None, UniqueIndexState::Released { .. }) if !binding_ids.contains(&claim.binding_id) => {
            Ok(BindingObservation::Available {
                index_revision: Some(index.revision),
            })
        }
        (Some(row), UniqueIndexState::Bound {}) => {
            let ArtifactDocument::BindingRecord(document) = record_read::document(
                reader.artifacts,
                reader.registry,
                call,
                &row,
                &mut remaining,
            )
            .await?
            else {
                return Err(R::InvalidObservation);
            };
            if &document.environment_id != environment_id
                || document.resource != resource
                || document.id != claim.binding_id
                || row.key
                    != (ProjectRecordKey::Binding {
                        id: document.id.clone(),
                    })
                || !binding_ids.contains(&document.id)
                || !matches!(document.state, BindingState::Active { .. })
            {
                return Err(R::InvalidObservation);
            }
            Ok(BindingObservation::Bound(Box::new(ExistingBinding {
                document: *document,
                payload: row.payload,
                revision: row.revision,
                index_revision: index.revision,
            })))
        }
        _ => Err(R::InvalidObservation),
    }
}

pub fn prepare<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &ManagementResultCodec<'_, E>,
    original: &ExpectedManagementResult<'_>,
    entry: &ProjectRequestEntry,
    environment: EnvironmentObservation,
    change: BindingChange,
    call: &CallContext,
) -> Result<EnvironmentChangePlan, F> {
    let mut entity = environment.record;
    let EnvironmentState::Active { binding_ids, .. } = &mut entity.state else {
        return Err(F::InvalidChange);
    };
    let revision = |value| ManagementExpectedRevision::Exact { revision: value };
    let operation_id = w::OpaqueId(original.operation_id.as_str().into());
    let (id, expected_binding, expected_index, prior) = match (change.previous, change.expected) {
        (BindingObservation::Available { index_revision }, None) if change.next.is_some() => {
            let identity = w::codec::domain_digest("migra/binding-id/1", operation_id.0.as_bytes())
                .map_err(|cause| F::Scalar(cause.into()))?;
            (
                w::OpaqueId(format!("binding:{}", &identity.0[7..])),
                ManagementExpectedRevision::Absent {},
                index_revision
                    .map(revision)
                    .unwrap_or(ManagementExpectedRevision::Absent {}),
                None,
            )
        }
        (BindingObservation::Bound(old), Some(expected)) if expected == old.revision => (
            old.document.id,
            revision(old.revision),
            revision(old.index_revision),
            Some(old.payload),
        ),
        _ => return Err(F::InvalidChange),
    };
    let mut reads = vec![ManagementReadCondition {
        key: ManagementRecordKey::EnvironmentName {
            name: environment.name_index.name,
        },
        expected: revision(environment.name_index_revision),
    }];
    let (state, name_state, resource) = match (change.next, original.command) {
        (Some(next), ManagementResultCommand::EnvBind) => {
            if let PersistentBinding::Database { target_ref, .. } = &next {
                let Some(expected) = change.target_revision else {
                    return Err(F::InvalidChange);
                };
                reads.push(ManagementReadCondition {
                    key: ManagementRecordKey::Target {
                        id: target_ref.clone(),
                    },
                    expected: revision(expected),
                });
            }
            if prior.is_none() {
                if binding_ids.len() as u64 >= record_read::budget(call, "store.entries").min(4096)
                {
                    return Err(F::BudgetExceeded);
                }
                binding_ids.push(id.clone());
            }
            let next = Box::new(next);
            (
                BindingState::Active {
                    binding: next.clone(),
                },
                UniqueIndexState::Bound {},
                ManagementResourceSnapshot::Binding {
                    id: id.clone(),
                    environment_id: entity.id.clone(),
                    resource: change.resource.clone(),
                    binding: next,
                },
            )
        }
        (None, ManagementResultCommand::EnvUnbind) => {
            let previous = prior.ok_or(F::InvalidChange)?;
            binding_ids.retain(|member| member != &id);
            (
                BindingState::Removed {
                    removal: RemovalPayload {
                        previous,
                        request_id: w::OpaqueId(original.request_id.as_str().into()),
                        operation_id: operation_id.clone(),
                        evidence_refs: vec![
                            w::semantic_json::artifact_ref(original.input_closure)
                                .map_err(|_| F::InvalidOriginal)?,
                        ],
                    },
                },
                UniqueIndexState::Released { operation_id },
                ManagementResourceSnapshot::Removed { id: id.clone() },
            )
        }
        _ => return Err(F::InvalidChange),
    };
    let limits = record_read::limits(call).map_err(|_| F::BudgetExceeded)?;
    let records = EnvironmentRecordCodec::new(registry);
    let binding = records
        .binding(
            &BindingRecord {
                kind: BindingRecordKind::BindingRecord,
                format_revision: FormatRevisionOne(1),
                id: id.clone(),
                environment_id: entity.id.clone(),
                resource: change.resource.clone(),
                state,
            },
            limits.clone(),
        )
        .map_err(F::Codec)?;
    let name = records
        .binding_name(
            &BindingNameIndexRecord {
                kind: BindingNameKind::BindingName,
                format_version: 1,
                environment_id: entity.id.clone(),
                resource: change.resource,
                binding_id: id.clone(),
                state: name_state,
            },
            limits.clone(),
        )
        .map_err(F::Codec)?;
    let environment_record = records.environment(&entity, limits).map_err(F::Codec)?;
    target_plan::freeze(
        registry,
        codec,
        original,
        entry,
        target_plan::ManagementChanges {
            writes: vec![
                (binding, expected_binding),
                (name, expected_index),
                (environment_record, revision(environment.revision)),
            ],
            read_conditions: reads,
            revision: ManagementRevisionSource::Written {
                key: ManagementRecordKey::Binding { id },
            },
            resource,
        },
        call,
    )
}
