//! One original catalog batch joins business writes and request completion.
//! Published payloads and live project-owned pins must already exist; the store
//! checks them again in the same native transaction as these CAS conditions.
use crate::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationRecheck, DeniedVerdict,
        PermitVerdict,
    },
    foundation::{CallContext, MutationOutcome, PortError, UseCaseContext},
    planning::{ProjectRequestState, ProjectRequestWorkflow},
    storage::{
        ProjectRecordBatch, ProjectRecordWrite, ProjectRequestEntry, ProjectStorePort,
        StoreOperationObservation,
    },
};
use migra_contracts::{
    codec::CodecFailure,
    commands::CodecError,
    domain,
    management_result::{
        ExpectedManagementResult, FrozenManagementCompletion, FrozenManagementResult,
        ManagementExpectedRevision, ManagementResultCodec,
    },
    raw_core,
    storage::{ProjectBatchResult, ProjectReadCondition, ProjectRecordKey},
};
use migra_core::*;

#[cfg(test)]
mod tests;

pub struct ManagementCommit<'a> {
    pub project: &'a dyn ProjectStorePort,
    pub authorization: &'a dyn AuthorizationPort,
    pub expected_generation: Option<migra_core::Revision>,
}
pub enum ManagementCommitOutcome {
    /// Resolve output only from this original observation, never current rows.
    Original(Box<StoreOperationObservation>),
    Submitted(MutationOutcome<ProjectBatchResult>),
    RequestChanged(Option<Box<ProjectRequestEntry>>),
}
pub enum ManagementCommitFailure {
    Codec(CodecError),
    Scalar(CodecFailure),
    Port(PortError),
    Deadline,
    InvalidInput,
    AuthorizationDenied {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: DeniedVerdict,
    },
    InvalidAuthorization {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: Box<PermitVerdict>,
    },
}
fn live(call: &CallContext) -> Result<(), ManagementCommitFailure> {
    if call
        .deadline
        .is_some_and(|deadline| deadline <= std::time::Instant::now())
    {
        Err(ManagementCommitFailure::Deadline)
    } else {
        Ok(())
    }
}
fn expected(value: &ManagementExpectedRevision) -> Result<ExpectedRevision, CodecFailure> {
    Ok(match value {
        ManagementExpectedRevision::Absent {} => ExpectedRevision::Absent,
        ManagementExpectedRevision::Exact { revision } => ExpectedRevision::Exact {
            revision: raw_core::revision(revision)?,
        },
    })
}
impl ManagementCommit<'_> {
    pub async fn execute<E: Fn(CodecFailure) -> CodecError>(
        &self,
        context: &UseCaseContext,
        codec: &ManagementResultCodec<'_, E>,
        result: &FrozenManagementResult,
        original: ExpectedManagementResult<'_>,
        completion: &FrozenManagementCompletion,
        // Input-order business pin sets followed by the completion pin set.
        pins: Vec<Vec<PinId>>,
    ) -> Result<ManagementCommitOutcome, ManagementCommitFailure> {
        use ManagementCommitFailure as F;
        codec
            .validate_original(result, &original)
            .map_err(F::Codec)?;
        let record = result.record();
        let completed = completion.record();
        if completed.request_id != record.request_id
            || completed.meaning_digest != record.meaning_digest
            || !matches!(&completed.workflow, domain::ProjectRequestWorkflow::Management { command_id } if command_id.0 == record.command.id())
            || !matches!(&completed.state, domain::ProjectRequestState::Completed { result: value, .. } if matches!(value.as_ref(), domain::ProjectRequestResult::Management { result: value } if value == result.artifact()))
            || pins.len() != record.writes.len() + 1
        {
            return Err(F::InvalidInput);
        }
        live(&context.call)?;
        let scope = AuthorizationScope::Project {
            project_id: original.project_id.clone(),
        };
        let actions = vec![
            AuthorizationAction::Read,
            AuthorizationAction::Management {
                operation: original.command.action(),
            },
        ];
        match self
            .authorization
            .revalidate(AuthorizationRecheck {
                ctx: &context.call,
                handle: &context.auth,
                scope: scope.clone(),
                actions: actions.clone(),
            })
            .await
            .map_err(F::Port)?
        {
            AuthorizationDecision::Denied { snapshot, verdict } => {
                return Err(F::AuthorizationDenied { snapshot, verdict });
            }
            AuthorizationDecision::Allowed {
                snapshot, verdict, ..
            } => {
                if snapshot.actor != context.actor
                    || snapshot.scope != scope
                    || snapshot.actions != actions
                    || verdict.scope != scope
                    || verdict.actions != actions
                {
                    return Err(F::InvalidAuthorization { snapshot, verdict });
                }
            }
        }
        live(&context.call)?;
        let operation = raw_core::identity(&record.commit_operation_id).map_err(F::Scalar)?;
        let observation = self
            .project
            .resolve_operation(operation.clone(), context.call.clone())
            .await
            .map_err(F::Port)?;
        if !matches!(observation, StoreOperationObservation::NotRecorded) {
            return Ok(ManagementCommitOutcome::Original(Box::new(observation)));
        }
        live(&context.call)?;
        let current = self
            .project
            .lookup_request(
                original.project_id.clone(),
                original.request_id.clone(),
                context.call.clone(),
            )
            .await
            .map_err(F::Port)?;
        let matches = current.as_ref().is_some_and(|entry| {
            entry.revision.as_str() == record.request_revision.0
                && entry.record.request_id == *original.request_id
                && entry.record.meaning_digest == *original.meaning_digest
                && matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == record.command.id())
                && matches!(&entry.record.state,
                    ProjectRequestState::Prepared { operation_id, closure, compile_attempt }
                    | ProjectRequestState::Running { operation_id, closure, compile_attempt }
                    if operation_id == original.operation_id && closure == original.input_closure && compile_attempt.is_none())
        });
        if !matches {
            return Ok(ManagementCommitOutcome::RequestChanged(
                current.map(Box::new),
            ));
        }
        let mut pin_sets = pins.into_iter();
        let mut writes = Vec::with_capacity(record.writes.len() + 1);
        for write in &record.writes {
            writes.push(ProjectRecordWrite {
                operation_id: operation.clone(),
                project_id: original.project_id.clone(),
                key: write.key.native(),
                schema: raw_core::schema(&write.schema).map_err(F::Scalar)?,
                payload: raw_core::artifact(&write.payload).map_err(F::Scalar)?,
                references: write.references.clone(),
                expected: expected(&write.expected).map_err(F::Scalar)?,
                runtime_pin_ids: pin_sets.next().ok_or(F::InvalidInput)?,
                ctx: context.call.clone(),
            });
        }
        let mut conditions: Vec<_> = record
            .read_conditions
            .iter()
            .map(|condition| ProjectReadCondition {
                key: condition.key.native(),
                expected: condition.expected.native(),
            })
            .collect();
        let request_key = ProjectRecordKey::RequestReceipt {
            id: record.request_id.clone(),
        };
        conditions.push(ProjectReadCondition {
            key: request_key.clone(),
            expected: migra_contracts::storage::ExpectedRevision::Exact {
                revision: record.request_revision.clone(),
            },
        });
        writes.push(ProjectRecordWrite {
            operation_id: operation.clone(),
            project_id: original.project_id.clone(),
            key: request_key,
            schema: raw_core::schema(completion.schema()).map_err(F::Scalar)?,
            payload: raw_core::artifact(completion.artifact()).map_err(F::Scalar)?,
            references: completion.references().to_vec(),
            expected: ExpectedRevision::Exact {
                revision: raw_core::revision(&record.request_revision).map_err(F::Scalar)?,
            },
            runtime_pin_ids: pin_sets.next().ok_or(F::InvalidInput)?,
            ctx: context.call.clone(),
        });
        live(&context.call)?;
        // No error remapping after submission: Unknown retains its exact native
        // operation/reconcile identity and cannot be relabelled as not sent.
        Ok(ManagementCommitOutcome::Submitted(
            self.project
                .compare_batch(ProjectRecordBatch {
                    operation_id: operation,
                    project_id: original.project_id.clone(),
                    expected_generation: self.expected_generation.clone(),
                    writes,
                    read_conditions: conditions,
                    ctx: context.call.clone(),
                })
                .await,
        ))
    }
}
