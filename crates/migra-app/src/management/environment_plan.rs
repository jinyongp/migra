//! Freeze business records and their original-result template before publication.
//! This preparation performs no IO and grants no authority or commit proof.
use super::environments::EnvironmentChange;
use crate::{
    foundation::CallContext,
    planning::{ProjectRequestState, ProjectRequestWorkflow},
    storage::ProjectRequestEntry,
};
use migra_contracts::{
    self as w,
    cli::{EnvironmentState, FormatRevisionOne},
    codec::CodecFailure,
    commands::{CodecError, CodecLimits},
    environment_records::{EnvironmentRecordCodec, FrozenEnvironmentRecord},
    management_result::*,
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::{ExpectedRevision, ProjectRecordKey},
};

pub struct EnvironmentChangePlan {
    pub(crate) documents: Vec<FrozenEnvironmentRecord>,
    pub(crate) result: FrozenManagementResult,
}
pub enum EnvironmentPlanFailure {
    Codec(CodecError),
    Scalar(CodecFailure),
    InvalidOriginal,
    InvalidChange,
    BudgetExceeded,
    Deadline,
}
pub(crate) fn limit(call: &CallContext, name: &str) -> u64 {
    call.budget
        .limits
        .iter()
        .find(|(key, _)| key.as_str() == name)
        .map_or(0, |(_, limit)| *limit)
}
fn key(key: &ProjectRecordKey) -> Result<ManagementRecordKey, EnvironmentPlanFailure> {
    Ok(match key {
        ProjectRecordKey::Environment { id } => ManagementRecordKey::Environment { id: id.clone() },
        ProjectRecordKey::EnvironmentName { name } => {
            ManagementRecordKey::EnvironmentName { name: name.clone() }
        }
        _ => return Err(EnvironmentPlanFailure::InvalidChange),
    })
}
fn expected(expected: ExpectedRevision) -> ManagementExpectedRevision {
    match expected {
        ExpectedRevision::Absent {} => ManagementExpectedRevision::Absent {},
        ExpectedRevision::Exact { revision } => ManagementExpectedRevision::Exact { revision },
    }
}
impl EnvironmentChangePlan {
    pub fn documents(&self) -> &[FrozenEnvironmentRecord] {
        &self.documents
    }
    pub fn result(&self) -> &FrozenManagementResult {
        &self.result
    }
    /// `entry` must be the provider-selected original reservation, never the
    /// proposed ID from a racing submission. Its complete identity is checked
    /// against the independently selected command before any freezing.
    pub fn prepare<E: Fn(CodecFailure) -> CodecError>(
        registry: &BuiltinRegistry<E>,
        result_codec: &ManagementResultCodec<'_, E>,
        original: &ExpectedManagementResult<'_>,
        entry: &ProjectRequestEntry,
        change: EnvironmentChange,
        call: &CallContext,
    ) -> Result<Self, EnvironmentPlanFailure> {
        use EnvironmentPlanFailure as F;
        if call
            .deadline
            .is_some_and(|deadline| deadline <= std::time::Instant::now())
        {
            return Err(F::Deadline);
        }
        if entry.record.request_id != *original.request_id
            || entry.record.meaning_digest != *original.meaning_digest
            || !matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == original.command.id())
            || !matches!(&entry.record.state, ProjectRequestState::Prepared { operation_id, closure, compile_attempt: None } if operation_id == original.operation_id && closure == original.input_closure)
        {
            return Err(F::InvalidOriginal);
        }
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
        if limits.max_bytes.0 == "0" || limits.max_depth == 0 || limits.max_items.0 == "0" {
            return Err(F::BudgetExceeded);
        }
        if change.names.len() > 2 || change.reads.len() > 4096 {
            return Err(F::BudgetExceeded);
        }
        if original.command == ManagementResultCommand::EnvCreate
            && (!matches!(change.expected, Some(ExpectedRevision::Absent {}))
                || change.names.len() != 1)
        {
            return Err(F::InvalidChange);
        }
        let result_key = ManagementRecordKey::Environment {
            id: change.result.id.clone(),
        };
        let resource = match (&change.result.state, original.command) {
            (
                EnvironmentState::Active { name, binding_ids },
                ManagementResultCommand::EnvCreate | ManagementResultCommand::EnvUpdate,
            ) => {
                // A populated binding list requires independently observed
                // binding projections; this plan explicitly omits that view.
                if binding_ids.is_empty() {
                    w::Nullable::Value(ManagementResourceSnapshot::Environment {
                        id: change.result.id.clone(),
                        name: name.clone(),
                        bindings: vec![],
                    })
                } else if original.command == ManagementResultCommand::EnvUpdate {
                    w::Nullable::Null
                } else {
                    return Err(F::InvalidChange);
                }
            }
            (EnvironmentState::Removed { .. }, ManagementResultCommand::EnvRemove) => {
                w::Nullable::Value(ManagementResourceSnapshot::Removed {
                    id: change.result.id.clone(),
                })
            }
            _ => return Err(F::InvalidChange),
        };
        let revision = match &change.expected {
            Some(_) => ManagementRevisionSource::Written {
                key: result_key.clone(),
            },
            None if original.command == ManagementResultCommand::EnvUpdate
                && change.names.is_empty() =>
            {
                let condition = change
                    .reads
                    .iter()
                    .find(|condition| condition.key == result_key.native())
                    .ok_or(F::InvalidChange)?;
                let ExpectedRevision::Exact { revision } = &condition.expected else {
                    return Err(F::InvalidChange);
                };
                ManagementRevisionSource::Observed {
                    key: result_key,
                    revision: revision.clone(),
                }
            }
            _ => return Err(F::InvalidChange),
        };
        let records = EnvironmentRecordCodec::new(registry);
        let mut documents = vec![];
        let mut expected_writes = vec![];
        if let Some(expectation) = change.expected {
            documents.push(
                records
                    .environment(&change.result, limits.clone())
                    .map_err(F::Codec)?,
            );
            expected_writes.push(expected(expectation));
        }
        for name in change.names {
            documents.push(
                records
                    .name(&name.record, limits.clone())
                    .map_err(F::Codec)?,
            );
            expected_writes.push(expected(name.expected));
        }
        let protocol = ProtocolCodec::new(registry);
        let mut writes = vec![];
        let mut remaining = limit(call, "store.write_bytes");
        for (document, expectation) in documents.iter().zip(expected_writes) {
            remaining = remaining
                .checked_sub(document.bytes().len() as u64)
                .ok_or(F::BudgetExceeded)?;
            writes.push(ManagementWrittenRecord {
                key: key(document.key())?,
                schema: document.schema().clone(),
                payload: document.artifact().clone(),
                references: protocol
                    .artifact_references(document.artifact(), document.bytes(), limits.clone())
                    .map_err(F::Codec)?,
                expected: expectation,
            });
        }
        let read_conditions = change
            .reads
            .into_iter()
            .map(|condition| {
                Ok(ManagementReadCondition {
                    key: key(&condition.key)?,
                    expected: expected(condition.expected),
                })
            })
            .collect::<Result<Vec<_>, F>>()?;
        if writes.len().saturating_add(read_conditions.len()) as u64 > limit(call, "store.entries")
        {
            return Err(F::BudgetExceeded);
        }
        let operation_id = w::OpaqueId(original.operation_id.as_str().into());
        let result = result_codec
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
                    read_conditions,
                    revision,
                    resource,
                },
                limits,
            )
            .map_err(F::Codec)?;
        remaining
            .checked_sub(result.bytes().len() as u64)
            .ok_or(F::BudgetExceeded)?;
        result_codec
            .validate_original(&result, original)
            .map_err(F::Codec)?;
        Ok(Self { documents, result })
    }
}

#[cfg(test)]
mod tests;
