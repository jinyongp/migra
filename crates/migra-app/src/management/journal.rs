//! Current authorization followed by original-request lookup, before identity
//! allocation or reservation. Submission results keep their original provider
//! outcome; neither a proposed ID nor a successful call grants effect authority.
use super::{AllocatedIdentity, IdentityPurpose, IdentitySourcePort};
use crate::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationRecheck, DeniedVerdict,
        PermitVerdict,
    },
    foundation::{MutationOutcome, PortError, UseCaseContext},
    planning::{ProjectRequestRecord, ProjectRequestState, ProjectRequestWorkflow},
    storage::{ProjectRequestEntry, ProjectRequestReserve, ProjectStorePort},
};
use migra_core::*;

#[cfg(test)]
mod tests;

pub struct ManagementIntentReservation {
    pub project_id: ProjectId,
    pub request_id: RequestId,
    /// Authenticated canonical meaning of the complete original command. The
    /// journal does not compute this from an incomplete display/body subset.
    pub meaning_digest: Digest,
    pub command_id: Name,
    pub action: ManagementAction,
    /// Already published/retained exact input closure, not a mutable pathname.
    pub closure: ArtifactRef,
}

pub enum ManagementReservation {
    Existing(ProjectRequestEntry),
    Submitted {
        /// A race may return an earlier original mapping. Never dispatch using
        /// this proposal; obtain the operation from the returned original entry.
        proposed_operation: OperationId,
        outcome: MutationOutcome<ProjectRequestEntry>,
    },
}
/// All failures here precede reservation submission. After submission the exact
/// MutationOutcome is returned, including uncertainty and its recovery identity.
pub enum ManagementReservationFailure {
    Port(PortError),
    Deadline,
    AuthorizationDenied {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: Box<DeniedVerdict>,
    },
    InvalidAuthorization {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: Box<PermitVerdict>,
    },
    Conflict {
        original: Box<ProjectRequestEntry>,
    },
    InvalidIdentity {
        original: AllocatedIdentity,
    },
}

pub struct ManagementJournal<'a> {
    pub project: &'a dyn ProjectStorePort,
    pub authorization: &'a dyn AuthorizationPort,
    pub identities: &'a dyn IdentitySourcePort,
}

fn same_original(entry: &ProjectRequestEntry, intent: &ManagementIntentReservation) -> bool {
    let record = &entry.record;
    if record.request_id != intent.request_id
        || record.meaning_digest != intent.meaning_digest
        || !matches!(&record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id == &intent.command_id)
    {
        return false;
    }
    match &record.state {
        ProjectRequestState::Prepared {
            closure,
            compile_attempt,
            ..
        }
        | ProjectRequestState::Running {
            closure,
            compile_attempt,
            ..
        } => closure == &intent.closure && compile_attempt.is_none(),
        // Later request states retain their original result/recovery data.
        ProjectRequestState::Completed { .. }
        | ProjectRequestState::Unknown { .. }
        | ProjectRequestState::Rejected { .. } => true,
    }
}
fn live(context: &UseCaseContext) -> Result<(), ManagementReservationFailure> {
    if context
        .call
        .deadline
        .is_some_and(|deadline| deadline <= std::time::Instant::now())
    {
        Err(ManagementReservationFailure::Deadline)
    } else {
        Ok(())
    }
}
impl ManagementJournal<'_> {
    pub async fn reserve(
        &self,
        context: &UseCaseContext,
        intent: ManagementIntentReservation,
    ) -> Result<ManagementReservation, ManagementReservationFailure> {
        use ManagementReservationFailure as F;
        live(context)?;
        let scope = AuthorizationScope::Project {
            project_id: intent.project_id.clone(),
        };
        let actions = vec![
            AuthorizationAction::Read,
            AuthorizationAction::Management {
                operation: intent.action,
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
                return Err(F::AuthorizationDenied {
                    snapshot,
                    verdict: Box::new(verdict),
                });
            }
            AuthorizationDecision::Allowed {
                snapshot, verdict, ..
            } => {
                if verdict.scope != scope
                    || verdict.actions != actions
                    || snapshot.scope != scope
                    || snapshot.actions != actions
                    || snapshot.actor != context.actor
                {
                    return Err(F::InvalidAuthorization { snapshot, verdict });
                }
            }
        }
        live(context)?;
        let original = self
            .project
            .lookup_request(
                intent.project_id.clone(),
                intent.request_id.clone(),
                context.call.clone(),
            )
            .await
            .map_err(F::Port)?;
        live(context)?;
        if let Some(original) = original {
            return if same_original(&original, &intent) {
                Ok(ManagementReservation::Existing(original))
            } else {
                Err(F::Conflict {
                    original: Box::new(original),
                })
            };
        }
        let original = self
            .identities
            .allocate(&context.call, IdentityPurpose::Operation)
            .map_err(F::Port)?;
        let AllocatedIdentity::Operation(operation) = original else {
            return Err(F::InvalidIdentity { original });
        };
        live(context)?;
        let outcome = self
            .project
            .reserve_request(ProjectRequestReserve {
                project_id: intent.project_id,
                record: ProjectRequestRecord {
                    request_id: intent.request_id,
                    meaning_digest: intent.meaning_digest,
                    workflow: ProjectRequestWorkflow::Management {
                        command_id: intent.command_id,
                    },
                    state: ProjectRequestState::Prepared {
                        operation_id: operation.clone(),
                        closure: intent.closure,
                        compile_attempt: None,
                    },
                },
                ctx: context.call.clone(),
            })
            .await;
        Ok(ManagementReservation::Submitted {
            proposed_operation: operation,
            outcome,
        })
    }
}
