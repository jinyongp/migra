//! Immutable first-selected management bytes in the actual project journal.
//! Publication and final business CAS remain separate recoverable operations.
use crate::{
    catalog::{self, CatalogChanges},
    coordinator::StoreCoordinator,
    diagnostics::StoreDiagnostics,
};
use migra_app::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationRecheck, DeniedVerdict,
        PermitVerdict,
    },
    foundation::{CallContext, PortError, UseCaseContext},
};
use migra_catalog::CatalogView;
use migra_contracts::{
    self as w,
    codec::CodecFailure,
    commands::{CodecError, CodecLimits},
    management_result::{
        ExpectedManagementResult, FrozenManagementPreparation, ManagementResultCodec,
        RecoveredManagementPreparation,
    },
    storage::*,
};
use migra_core as c;
use std::sync::Arc;

mod execution;
pub use execution::{
    ManagementExecution, ManagementExecutionReport, ManagementExecutionStop,
    ManagementOutputFailure,
};

pub struct ManagementPreparationJournal<V, E> {
    project: Arc<StoreCoordinator<V, E>>,
    project_id: c::ProjectId,
}
pub enum PreparationFailure {
    Port(PortError),
    Codec(CodecError),
    Scalar(CodecFailure),
    WrongProject,
    WrongAuthority,
    Deadline,
    Denied {
        snapshot: Box<c::AuthorizationSnapshot>,
        verdict: DeniedVerdict,
    },
    InvalidAuthorization {
        snapshot: Box<c::AuthorizationSnapshot>,
        verdict: Box<PermitVerdict>,
    },
}
pub enum PreparationObservation {
    NotRecorded {
        operation_id: c::OperationId,
    },
    Prepared {
        original: FrozenManagementPreparation,
        revision: c::Revision,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        operation_id: c::OperationId,
    },
}
pub enum PreparationRecovery {
    NotRecorded {
        operation_id: c::OperationId,
    },
    Prepared {
        original: Box<RecoveredManagementPreparation>,
        revision: c::Revision,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        operation_id: c::OperationId,
    },
}
pub enum PreparationBinding {
    Original(PreparationObservation),
    Submitted {
        proposed: FrozenManagementPreparation,
        original: Box<CatalogCommitOutcome<CatalogCommit>>,
        observed: Option<Result<PreparationObservation, PreparationFailure>>,
    },
}
fn selected_commit(commit: &CatalogCommit, prepared: &FrozenManagementPreparation) -> bool {
    let result = prepared.result().record();
    commit.changed.is_empty()
        && commit.result_ref.is_none()
        && matches!(&commit.observed[..], [row] if row.key == (CatalogKey::Project { key: ProjectRecordKey::RequestReceipt { id: result.request_id.clone() } })
            && row.revision == result.request_revision
            && matches!(&row.body, CatalogBody::Content { schema, payload, .. } if schema.id == "migra.project_request" && schema.revision == 1 && payload.kind == "migra.project_request" && payload.format_revision == 1))
        && matches!(commit.store_result.as_deref(), Some(StoreOperationResult::RequestReserved { request }) if matches!(request.as_ref(), StorageRequestDocument::ManagementPrepared { preparation } if preparation == prepared.value()))
}
impl PreparationBinding {
    /// Exact confirmed first selection; not a publication, retention or final
    /// business-commit grant. Original submission/observation remain retained.
    pub fn selected(&self) -> Option<&FrozenManagementPreparation> {
        match self {
            Self::Original(PreparationObservation::Prepared { original, .. }) => Some(original),
            Self::Submitted {
                proposed,
                original,
                observed,
            } => match original.as_ref() {
                CatalogCommitOutcome::Committed { value, .. }
                | CatalogCommitOutcome::Unchanged { value, .. }
                    if selected_commit(value, proposed) =>
                {
                    Some(proposed)
                }
                CatalogCommitOutcome::Rejected { .. } | CatalogCommitOutcome::Unknown { .. } => {
                    match observed {
                        Some(Ok(PreparationObservation::Prepared { original, .. })) => {
                            Some(original)
                        }
                        _ => None,
                    }
                }
                _ => None,
            },
            _ => None,
        }
    }
}
impl<V: CatalogView + Send, E: StoreDiagnostics> ManagementPreparationJournal<V, E> {
    fn slot(&self, request_id: &c::RequestId) -> Result<c::OperationId, PreparationFailure> {
        let value = w::codec::canonical_json("migra/management-preparation-slot/1/jcs-rfc8785-v1", &serde_json::json!({"project_id":self.project_id.as_str(), "request_id":request_id.as_str()}))
            .map_err(|cause| PreparationFailure::Scalar(cause.code.into()))?;
        w::raw_core::identity(&w::OpaqueId(format!(
            "management-prepare:{}",
            &value.digest.0[7..]
        )))
        .map_err(PreparationFailure::Scalar)
    }
    pub fn new(
        project: Arc<StoreCoordinator<V, E>>,
        project_id: c::ProjectId,
    ) -> Result<Self, CatalogError> {
        if !matches!(project.catalog.scope(), CatalogViewKind::Project { project_id: actual } if actual.0 == project_id.as_str())
        {
            return Err(catalog::failure(
                CatalogErrorCode::Invalid,
                "Preparation requires the matching opened project owner.",
            ));
        }
        Ok(Self {
            project,
            project_id,
        })
    }
    fn corrupt(&self, operation: &c::OperationId, call: &CallContext) -> PortError {
        self.project.invalid(
            CatalogErrorCode::Corrupt,
            "The original management preparation is inconsistent.",
            Some(operation.clone()),
            call,
        )
    }
    /// Low-level native observation. The application establishes current read
    /// authority before using this owner; no proposed DTO authenticates it.
    pub fn observe<F: Fn(CodecFailure) -> CodecError>(
        &self,
        expected: &ExpectedManagementResult<'_>,
        codec: &ManagementResultCodec<'_, F>,
        limits: CodecLimits,
        call: &CallContext,
    ) -> Result<PreparationObservation, PreparationFailure> {
        use PreparationFailure as F;
        use PreparationObservation as O;
        if expected.project_id != &self.project_id {
            return Err(F::WrongProject);
        }
        if call
            .deadline
            .is_some_and(|deadline| deadline <= std::time::Instant::now())
        {
            return Err(F::Deadline);
        }
        let operation = self.slot(expected.request_id)?;
        Ok(
            match self
                .project
                .lookup(operation.clone(), call)
                .map_err(F::Port)?
            {
                CatalogOperationObservation::NotRecorded {} => O::NotRecorded {
                    operation_id: operation,
                },
                CatalogOperationObservation::Committed { commit, .. } => {
                    let Some(StoreOperationResult::RequestReserved { request }) =
                        commit.store_result.as_deref()
                    else {
                        return Err(F::Port(self.corrupt(&operation, call)));
                    };
                    let StorageRequestDocument::ManagementPrepared { preparation } =
                        request.as_ref()
                    else {
                        return Err(F::Port(self.corrupt(&operation, call)));
                    };
                    let original = codec
                        .restore_preparation(preparation, expected, limits)
                        .map_err(F::Codec)?;
                    if !selected_commit(&commit, &original) {
                        return Err(F::Port(self.corrupt(&operation, call)));
                    }
                    let revision = w::raw_core::revision(&commit.generation).map_err(F::Scalar)?;
                    O::Prepared { original, revision }
                }
                CatalogOperationObservation::Rejected { error, .. } => O::Rejected {
                    error: self.project.error(error, Some(operation), call),
                },
                CatalogOperationObservation::Unknown { operation_id } => {
                    if operation_id.0 != operation.as_str() {
                        return Err(F::Port(self.corrupt(&operation, call)));
                    }
                    O::Unknown {
                        operation_id: operation,
                    }
                }
            },
        )
    }
    /// Restore a completed request's original operation from the actual native
    /// preparation slot and its independent reservation snapshot. This avoids
    /// treating the mutable current row or a candidate result as its own proof.
    pub fn recover<F: Fn(CodecFailure) -> CodecError>(
        &self,
        request_id: &c::RequestId,
        codec: &ManagementResultCodec<'_, F>,
        limits: CodecLimits,
        call: &CallContext,
    ) -> Result<PreparationRecovery, PreparationFailure> {
        use PreparationFailure as F;
        use PreparationRecovery as O;
        if call
            .deadline
            .is_some_and(|deadline| deadline <= std::time::Instant::now())
        {
            return Err(F::Deadline);
        }
        let operation = self.slot(request_id)?;
        Ok(
            match self
                .project
                .lookup(operation.clone(), call)
                .map_err(F::Port)?
            {
                CatalogOperationObservation::NotRecorded {} => O::NotRecorded {
                    operation_id: operation,
                },
                CatalogOperationObservation::Committed { commit, .. } => {
                    let [reserved] = &commit.observed[..] else {
                        return Err(F::Port(self.corrupt(&operation, call)));
                    };
                    let CatalogKey::Project { key } = &reserved.key else {
                        return Err(F::Port(self.corrupt(&operation, call)));
                    };
                    let CatalogBody::Content {
                        schema,
                        payload,
                        references,
                    } = &reserved.body
                    else {
                        return Err(F::Port(self.corrupt(&operation, call)));
                    };
                    let Some(StoreOperationResult::RequestReserved { request }) =
                        commit.store_result.as_deref()
                    else {
                        return Err(F::Port(self.corrupt(&operation, call)));
                    };
                    let StorageRequestDocument::ManagementPrepared { preparation } =
                        request.as_ref()
                    else {
                        return Err(F::Port(self.corrupt(&operation, call)));
                    };
                    let snapshot = ProjectRecord {
                        key: key.clone(),
                        schema: schema.clone(),
                        payload: payload.clone(),
                        references: references.clone(),
                        revision: reserved.revision.clone(),
                    };
                    let original = codec
                        .recover_preparation(
                            preparation,
                            &self.project_id,
                            request_id,
                            &snapshot,
                            limits,
                        )
                        .map_err(F::Codec)?;
                    if !selected_commit(&commit, original.prepared()) {
                        return Err(F::Port(self.corrupt(&operation, call)));
                    }
                    O::Prepared {
                        original: Box::new(original),
                        revision: w::raw_core::revision(&commit.generation).map_err(F::Scalar)?,
                    }
                }
                CatalogOperationObservation::Rejected { error, .. } => O::Rejected {
                    error: self.project.error(error, Some(operation), call),
                },
                CatalogOperationObservation::Unknown { operation_id } => {
                    if operation_id.0 != operation.as_str() {
                        return Err(F::Port(self.corrupt(&operation, call)));
                    }
                    O::Unknown {
                        operation_id: operation,
                    }
                }
            },
        )
    }
    pub(super) async fn authorize(
        &self,
        context: &UseCaseContext,
        authorization: &dyn AuthorizationPort,
        command: w::management_result::ManagementResultCommand,
    ) -> Result<(), PreparationFailure> {
        use PreparationFailure as F;
        if context.actor.policy != self.project.authority {
            return Err(F::WrongAuthority);
        }
        if context
            .call
            .deadline
            .is_some_and(|deadline| deadline <= std::time::Instant::now())
        {
            return Err(F::Deadline);
        }
        let scope = c::AuthorizationScope::Project {
            project_id: self.project_id.clone(),
        };
        let actions = vec![
            c::AuthorizationAction::Read,
            c::AuthorizationAction::Management {
                operation: command.action(),
            },
        ];
        match authorization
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
                Err(F::Denied { snapshot, verdict })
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
                Ok(())
            }
        }
    }
    pub async fn bind<F: Fn(CodecFailure) -> CodecError>(
        &self,
        context: &UseCaseContext,
        authorization: &dyn AuthorizationPort,
        expected: &ExpectedManagementResult<'_>,
        codec: &ManagementResultCodec<'_, F>,
        proposed: FrozenManagementPreparation,
        limits: CodecLimits,
    ) -> Result<PreparationBinding, PreparationFailure> {
        use PreparationFailure as F;
        self.authorize(context, authorization, expected.command)
            .await?;
        if expected.project_id != &self.project_id {
            return Err(F::WrongProject);
        }
        codec
            .validate_original(proposed.result(), expected)
            .map_err(F::Codec)?;
        let observed = self.observe(expected, codec, limits.clone(), &context.call)?;
        let PreparationObservation::NotRecorded { operation_id } = observed else {
            return Ok(PreparationBinding::Original(observed));
        };
        let value = proposed.value().clone();
        let meaning = w::codec::canonical_json(
            "migra/management-preparation/1/jcs-rfc8785-v1",
            &serde_json::to_value(&value)
                .map_err(|_| F::Port(self.corrupt(&operation_id, &context.call)))?,
        )
        .map_err(|cause| F::Scalar(cause.code.into()))?
        .digest;
        self.authorize(context, authorization, expected.command)
            .await?;
        let original = self.project.catalog.execute(
            operation_id,
            CatalogChanges {
                request_digest: Some(meaning),
                checks: vec![CatalogReadCondition {
                    key: CatalogKey::Project {
                        key: ProjectRecordKey::RequestReceipt {
                            id: proposed.result().record().request_id.clone(),
                        },
                    },
                    expected: ExpectedRevision::Exact {
                        revision: proposed.result().record().request_revision.clone(),
                    },
                }],
                store_result: Some(CatalogResultTemplate::Fixed {
                    result: Box::new(StoreOperationResult::RequestReserved {
                        request: Box::new(StorageRequestDocument::ManagementPrepared {
                            preparation: value,
                        }),
                    }),
                }),
                ..Default::default()
            },
            &context.call,
        );
        let observed = if matches!(
            &original,
            CatalogCommitOutcome::Rejected { .. } | CatalogCommitOutcome::Unknown { .. }
        ) {
            Some(self.observe(expected, codec, limits, &context.call))
        } else {
            None
        };
        Ok(PreparationBinding::Submitted {
            proposed,
            original: Box::new(original),
            observed,
        })
    }
}
