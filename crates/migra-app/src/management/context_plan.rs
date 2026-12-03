//! Original-bound worktree preference changes. No storage or target IO.
use super::{
    context_read::ContextObservation,
    environment_plan::{EnvironmentChangePlan, EnvironmentPlanFailure as F, limit},
};
use crate::{
    foundation::CallContext,
    planning::{ProjectRequestState, ProjectRequestWorkflow},
    storage::ProjectRequestEntry,
};
use migra_contracts::{
    self as w,
    cli::*,
    codec::CodecFailure,
    commands::{CodecError, CodecLimits},
    environment_records::EnvironmentRecordCodec,
    management_result::*,
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::*,
};

pub enum ContextChange {
    Set {
        selection: SelectionInput,
        if_revision: Option<w::Revision>,
    },
    Clear {
        if_revision: w::Revision,
    },
}
pub enum ContextPlanFailure {
    Preparation(F),
    Conflict,
    NotFound,
    InvalidSelection,
}
impl From<F> for ContextPlanFailure {
    fn from(value: F) -> Self {
        Self::Preparation(value)
    }
}
impl EnvironmentChangePlan {
    pub fn prepare_context<E: Fn(CodecFailure) -> CodecError>(
        registry: &BuiltinRegistry<E>,
        codec: &ManagementResultCodec<'_, E>,
        original: &ExpectedManagementResult<'_>,
        entry: &ProjectRequestEntry,
        observed: ContextObservation,
        change: ContextChange,
        call: &CallContext,
    ) -> Result<Self, ContextPlanFailure> {
        use ContextPlanFailure as C;
        if call
            .deadline
            .is_some_and(|deadline| deadline <= std::time::Instant::now())
        {
            return Err(F::Deadline.into());
        }
        if entry.record.request_id != *original.request_id
            || entry.record.meaning_digest != *original.meaning_digest
            || !matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == original.command.id())
            || !matches!(&entry.record.state, ProjectRequestState::Prepared { operation_id, closure, compile_attempt: None } if operation_id == original.operation_id && closure == original.input_closure)
        {
            return Err(F::InvalidOriginal.into());
        }
        let worktree_id = observed.view.worktree_id.clone();
        w::raw_core::identity::<migra_core::identity::Worktree>(&worktree_id).map_err(F::Scalar)?;
        let limits = CodecLimits {
            max_bytes: w::UInt64Decimal(
                limit(call, "store.artifact_bytes")
                    .min(1_048_576)
                    .to_string(),
            ),
            max_depth: limit(call, "store.document_depth").min(64) as u32,
            max_items: w::UInt64Decimal(
                limit(call, "store.document_items").min(65_536).to_string(),
            ),
        };
        let expected_revision = match &change {
            ContextChange::Set { if_revision, .. } => if_revision.as_ref(),
            ContextChange::Clear { if_revision } => Some(if_revision),
        };
        match (&observed.record, expected_revision) {
            (Some(row), Some(expected)) if &row.revision == expected => {}
            (None, None) => {}
            (None, Some(_)) if matches!(change, ContextChange::Clear { .. }) => {
                return Err(C::NotFound);
            }
            _ => return Err(C::Conflict),
        }
        let context_id = if let Some(row) = &observed.record {
            let ProjectRecordKey::Context { id } = &row.key else {
                return Err(F::InvalidChange.into());
            };
            id.clone()
        } else {
            context_identity(
                &w::OpaqueId(original.project_id.as_str().into()),
                &worktree_id,
                &w::OpaqueId(original.operation_id.as_str().into()),
            )
            .map_err(F::Scalar)?
        };
        let key = ManagementRecordKey::Context {
            id: context_id.clone(),
        };
        let index_key = ManagementRecordKey::ContextForWorktree {
            worktree_id: worktree_id.clone(),
        };
        let row_expected =
            observed
                .record
                .as_ref()
                .map_or(ManagementExpectedRevision::Absent {}, |row| {
                    ManagementExpectedRevision::Exact {
                        revision: row.revision.clone(),
                    }
                });
        let index_expected =
            observed
                .index
                .as_ref()
                .map_or(ManagementExpectedRevision::Absent {}, |row| {
                    ManagementExpectedRevision::Exact {
                        revision: row.revision.clone(),
                    }
                });
        let read_conditions = vec![
            ManagementReadCondition {
                key: key.clone(),
                expected: row_expected.clone(),
            },
            ManagementReadCondition {
                key: index_key.clone(),
                expected: index_expected.clone(),
            },
        ];
        let (state, resource, unchanged) = match change {
            ContextChange::Set { selection, .. }
                if original.command == ManagementResultCommand::ContextSet =>
            {
                if selection
                    .env
                    .as_ref()
                    .is_some_and(|name| name.is_empty() || name.contains('\0'))
                {
                    return Err(C::InvalidSelection);
                }
                for id in [
                    &selection.target,
                    &selection.scope,
                    &selection.graph,
                    &selection.binding,
                ]
                .into_iter()
                .flatten()
                {
                    w::raw_core::identity::<migra_core::identity::RegisteredTarget>(id)
                        .map_err(|_| C::InvalidSelection)?;
                }
                let unchanged = observed.record.is_some()
                    && !observed.cleared
                    && observed.view.selection == selection;
                (
                    ContextState::Set {
                        selection: selection.clone(),
                    },
                    ManagementResourceSnapshot::Context {
                        id: context_id.clone(),
                        worktree_id: worktree_id.clone(),
                        selection,
                    },
                    unchanged,
                )
            }
            ContextChange::Clear { .. }
                if original.command == ManagementResultCommand::ContextClear =>
            {
                if observed.cleared {
                    return Err(C::Conflict);
                }
                let row = observed.record.as_ref().ok_or(C::NotFound)?;
                let removal = RemovalPayload {
                    previous: row.payload.clone(),
                    request_id: w::OpaqueId(original.request_id.as_str().into()),
                    operation_id: w::OpaqueId(original.operation_id.as_str().into()),
                    evidence_refs: vec![
                        w::semantic_json::artifact_ref(original.input_closure)
                            .map_err(|_| F::InvalidOriginal)?,
                    ],
                };
                (
                    ContextState::Cleared { removal },
                    ManagementResourceSnapshot::Removed {
                        id: context_id.clone(),
                    },
                    false,
                )
            }
            _ => return Err(F::InvalidChange.into()),
        };
        let mut documents = vec![];
        let mut writes = vec![];
        let records = EnvironmentRecordCodec::new(registry);
        let protocol = ProtocolCodec::new(registry);
        if !unchanged {
            let value = ContextRecord {
                kind: ContextRecordKind::ContextRecord,
                format_revision: FormatRevisionOne(1),
                project_id: w::OpaqueId(original.project_id.as_str().into()),
                worktree_id: worktree_id.clone(),
                state,
            };
            documents.push(
                records
                    .context(&key.native(), &value, limits.clone())
                    .map_err(F::Codec)?,
            );
            let mut changed = vec![(key.clone(), row_expected)];
            if observed.index.is_none() {
                documents.push(
                    records
                        .worktree_context(
                            &ContextForWorktreeIndexRecord {
                                kind: WorktreeContextKind::WorktreeContext,
                                format_version: 1,
                                worktree_id,
                                context_id,
                                state: UniqueIndexState::Bound {},
                            },
                            limits.clone(),
                        )
                        .map_err(F::Codec)?,
                );
                changed.push((index_key, index_expected));
            }
            for (document, (key, expected)) in documents.iter().zip(changed) {
                writes.push(ManagementWrittenRecord {
                    key,
                    expected,
                    schema: document.schema().clone(),
                    payload: document.artifact().clone(),
                    references: protocol
                        .artifact_references(document.artifact(), document.bytes(), limits.clone())
                        .map_err(F::Codec)?,
                });
            }
        }
        let revision = if unchanged {
            ManagementRevisionSource::Observed {
                key,
                revision: observed
                    .record
                    .as_ref()
                    .ok_or(F::InvalidChange)?
                    .revision
                    .clone(),
            }
        } else {
            ManagementRevisionSource::Written { key }
        };
        if (writes.len() + read_conditions.len()) as u64 > limit(call, "store.entries") {
            return Err(F::BudgetExceeded.into());
        }
        let operation_id = w::OpaqueId(original.operation_id.as_str().into());
        let result = codec
            .freeze(
                &ManagementResultRecord {
                    kind: ManagementResultKind::ManagementResult,
                    format_revision: FormatRevisionOne(1),
                    project_id: w::OpaqueId(original.project_id.as_str().into()),
                    request_id: w::OpaqueId(original.request_id.as_str().into()),
                    operation_id: operation_id.clone(),
                    commit_operation_id: commit_operation(&operation_id).map_err(F::Scalar)?,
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
                    read_conditions,
                    revision,
                    resource: w::Nullable::Value(resource),
                },
                limits,
            )
            .map_err(F::Codec)?;
        let total = documents
            .iter()
            .try_fold(result.bytes().len() as u64, |sum, document| {
                sum.checked_add(document.bytes().len() as u64)
            })
            .ok_or(F::BudgetExceeded)?;
        if total > limit(call, "store.write_bytes") {
            return Err(F::BudgetExceeded.into());
        }
        codec
            .validate_original(&result, original)
            .map_err(F::Codec)?;
        Ok(Self { documents, result })
    }
}
