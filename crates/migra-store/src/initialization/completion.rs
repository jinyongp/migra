//! Historical initial completion from actual original project/adoption journals.
//! No current source/template/clock replay and no cross-catalog lock inversion.
use super::*;
use super::{
    files::{InitialFilesAdmissionFailure, authorize},
    result::{InitialResultFailure, InitialResultObservation},
};
use migra_app::{execution::AuthorizationPort, foundation::UseCaseContext};
use w::{commands::ArtifactDocument, project_creation::FrozenProjectCreation};

pub enum InitialCompletionFailure {
    Admission(InitialFilesAdmissionFailure),
    Result(InitialResultFailure),
    Port(PortError),
    SelectionMismatch,
    ResultUnconfirmed(Box<InitialResultObservation>),
    ProjectUnconfirmed {
        operation_id: c::OperationId,
        original: Box<CatalogOperationObservation>,
    },
    AdoptionUnconfirmed {
        operation_id: c::OperationId,
        original: Box<CatalogOperationObservation>,
    },
    PinNotLive {
        original: Option<Box<PinRecord>>,
    },
}
pub enum InitialCompletionObservation {
    ResultUnconfirmed(InitialResultObservation),
    NotRecorded {
        operation_id: c::OperationId,
    },
    Completed {
        operation_id: c::OperationId,
        original: ProjectInitializationCompletion,
        receipt: FrozenProjectCreation,
        revision: c::Revision,
    },
    Rejected {
        operation_id: c::OperationId,
        error: PortError,
    },
    Unknown {
        operation_id: c::OperationId,
    },
}
pub enum InitialCompletionOutcome {
    Original(InitialCompletionObservation),
    Submitted {
        expected: ProjectInitializationCompletion,
        original: CatalogCommitOutcome<CatalogCommit>,
        observed: Option<Box<Result<InitialCompletionObservation, InitialCompletionFailure>>>,
    },
}
fn completed(commit: &CatalogCommit) -> Option<&ProjectInitializationCompletion> {
    let StoreOperationResult::RequestReserved { request } = commit.store_result.as_deref()? else {
        return None;
    };
    let StorageRequestDocument::ProjectInitializationCompleted { completion } = request.as_ref()
    else {
        return None;
    };
    Some(completion)
}
fn project_batch_matches(
    batch: &ProjectBatchResult,
    lock: &w::ArtifactRef,
    catalog: &w::ArtifactRef,
    receipt: &w::ArtifactRef,
) -> bool {
    let expected = [
        (rules::LOCK_REFERENCE, lock),
        (rules::CATALOG_REFERENCE, catalog),
        (rules::CREATION_REFERENCE, receipt),
    ];
    batch.records.len() == 3
        && expected.iter().all(|(name, payload)| {
            batch.records.iter().any(|record| {
                record.key
                    == (ProjectRecordKey::ArtifactNamedRef {
                        name: (*name).into(),
                    })
                    && &record.payload == *payload
                    && record.schema.id == payload.kind
                    && record.schema.revision == payload.format_revision
                    && record.revision.0.len() <= 4096
                    && w::raw_core::revision(&record.revision).is_ok()
            })
        })
}
impl InitialCompletionOutcome {
    pub fn is_confirmed(&self) -> bool {
        match self {
            Self::Original(InitialCompletionObservation::Completed { .. }) => true,
            Self::Submitted {
                expected,
                original:
                    CatalogCommitOutcome::Committed { value, .. }
                    | CatalogCommitOutcome::Unchanged { value, .. },
                ..
            } => completed(value) == Some(expected),
            Self::Submitted {
                expected,
                observed: Some(observed),
                ..
            } => matches!(observed.as_ref(),
                Ok(InitialCompletionObservation::Completed { original, .. }) if original == expected
            ),
            _ => false,
        }
    }
}

/// Restore original result data only; it grants no current execution eligibility
/// or live availability beyond what that historical receipt states.
pub fn restore_project(
    receipt: &FrozenProjectCreation,
) -> Result<migra_app::management::InitializedProject, w::codec::CodecFailure> {
    let ArtifactDocument::ProjectCreation(value) = receipt.document() else {
        return Err(w::commands::CodecErrorCode::InvalidValue.into());
    };
    Ok(migra_app::management::InitializedProject {
        project_id: w::raw_core::identity(&value.reservation.project_id)?,
        catalog: w::raw_core::artifact(&value.catalog)?,
        creation_receipt: w::raw_core::artifact(receipt.artifact())?,
        files: value
            .files
            .iter()
            .map(|file| {
                Ok(migra_app::management::InitializedSourceFile {
                    path: file.path.clone(),
                    blob: w::raw_core::blob(&file.blob)?,
                    revision: w::raw_core::revision(&file.source_revision)?,
                })
            })
            .collect::<Result<_, w::codec::CodecFailure>>()?,
        execution_eligible: value.execution_eligible,
        missing_pins: value
            .missing_pins
            .iter()
            .map(|name| w::raw_core::name(&w::domain::Name(name.clone())))
            .collect::<Result<_, _>>()?,
    })
}
impl<V: CatalogView + Send, E: StoreDiagnostics> InitializationJournal<V, E> {
    pub fn observe_completion(
        &self,
        call: &CallContext,
    ) -> Result<InitialCompletionObservation, InitialCompletionFailure> {
        use InitialCompletionFailure as F;
        use InitialCompletionObservation as O;
        let result = self.observe_result(call).map_err(F::Result)?;
        let InitialResultObservation::Bound {
            original: receipt, ..
        } = result
        else {
            return Ok(O::ResultUnconfirmed(result));
        };
        let ArtifactDocument::ProjectCreation(value) = receipt.document() else {
            return Err(F::SelectionMismatch);
        };
        let parent = w::raw_core::identity(&value.reservation.operation_id)
            .map_err(|_| F::SelectionMismatch)?;
        let operation = crate::bridge::child(&parent, "initialization-completed");
        let project = rules::publication_operation(
            &value.reservation.operation_id,
            receipt.artifact(),
            "project-references",
        )
        .map_err(|_| F::SelectionMismatch)?;
        let adopted = crate::bridge::child(&parent, "initial-pins-adopted");
        Ok(
            match self
                .runtime
                .lookup(operation.clone(), call)
                .map_err(F::Port)?
            {
                CatalogOperationObservation::NotRecorded {} => O::NotRecorded {
                    operation_id: operation,
                },
                CatalogOperationObservation::Committed { commit, .. } => {
                    let original = completed(&commit)
                        .ok_or_else(|| F::Port(self.corrupt(call, &operation)))?;
                    if original.receipt != *receipt.artifact()
                        || original.project_operation != project
                        || original.adoption_operation.0 != adopted.as_str()
                        || original.project_revision.0.len() > 4096
                        || w::raw_core::revision(&original.project_revision).is_err()
                    {
                        return Err(F::Port(self.corrupt(call, &operation)));
                    }
                    O::Completed {
                        operation_id: operation.clone(),
                        original: original.clone(),
                        receipt,
                        revision: w::raw_core::revision(&commit.generation)
                            .map_err(|_| F::Port(self.corrupt(call, &operation)))?,
                    }
                }
                CatalogOperationObservation::Rejected { error, .. } => O::Rejected {
                    operation_id: operation.clone(),
                    error: self.runtime.error(error, Some(operation), call),
                },
                CatalogOperationObservation::Unknown { operation_id } => {
                    if operation_id.0 != operation.as_str() {
                        return Err(F::Port(self.corrupt(call, &operation)));
                    }
                    O::Unknown {
                        operation_id: operation,
                    }
                }
            },
        )
    }
    pub async fn complete<P: CatalogView + Send>(
        &self,
        context: &UseCaseContext,
        authorization: &dyn AuthorizationPort,
        project: &StoreCoordinator<P, E>,
    ) -> Result<InitialCompletionOutcome, InitialCompletionFailure> {
        use InitialCompletionFailure as F;
        authorize(context, authorization, self.scope())
            .await
            .map_err(F::Admission)?;
        let observed = self.observe_completion(&context.call)?;
        let operation = match observed {
            InitialCompletionObservation::NotRecorded { operation_id } => operation_id,
            original => return Ok(InitialCompletionOutcome::Original(original)),
        };
        let result = self.observe_result(&context.call).map_err(F::Result)?;
        let InitialResultObservation::Bound {
            original: receipt, ..
        } = result
        else {
            return Err(F::ResultUnconfirmed(Box::new(result)));
        };
        let ArtifactDocument::ProjectCreation(value) = receipt.document() else {
            return Err(F::SelectionMismatch);
        };
        if !matches!(project.catalog.scope(),CatalogViewKind::Project {project_id} if project_id==&value.reservation.project_id)
        {
            return Err(F::SelectionMismatch);
        }
        let parent = w::raw_core::identity(&value.reservation.operation_id)
            .map_err(|_| F::SelectionMismatch)?;
        let adoption_operation = crate::bridge::child(&parent, "initial-pins-adopted");
        let adopted = self
            .runtime
            .lookup(adoption_operation.clone(), &context.call)
            .map_err(F::Port)?;
        let adoption = match &adopted {
            CatalogOperationObservation::Committed { commit, .. } => {
                let Some(StoreOperationResult::RequestReserved { request }) =
                    commit.store_result.as_deref()
                else {
                    return Err(F::SelectionMismatch);
                };
                let StorageRequestDocument::ProjectInitializationAdoption { adoption } =
                    request.as_ref()
                else {
                    return Err(F::SelectionMismatch);
                };
                adoption.clone()
            }
            original => {
                return Err(F::AdoptionUnconfirmed {
                    operation_id: adoption_operation,
                    original: Box::new(original.clone()),
                });
            }
        };
        let worktree = rules::local_worktree_id(&value.reservation.source_root)
            .map_err(|_| F::SelectionMismatch)?;
        let owner = PinOwner::ProjectLock {
            project_id: value.reservation.project_id.clone(),
            worktree_id: worktree,
            lock_digest: value.lock.digest.clone(),
        };
        if adoption.receipt != *receipt.artifact()
            || adoption.owner != owner
            || adoption.lock_pin == adoption.receipt_pin
        {
            return Err(F::SelectionMismatch);
        }
        let raw_project = rules::publication_operation(
            &value.reservation.operation_id,
            receipt.artifact(),
            "project-references",
        )
        .map_err(|_| F::SelectionMismatch)?;
        let project_operation =
            w::raw_core::identity(&raw_project).map_err(|_| F::SelectionMismatch)?;
        let project_observed = project
            .lookup(project_operation.clone(), &context.call)
            .map_err(F::Port)?;
        let (batch, project_revision) = match project_observed {
            CatalogOperationObservation::Committed { commit, .. } => {
                let Some(StoreOperationResult::ProjectBatchWritten { batch }) =
                    commit.store_result.map(|result| *result)
                else {
                    return Err(F::SelectionMismatch);
                };
                if batch.revision != commit.generation {
                    return Err(F::SelectionMismatch);
                }
                (batch, commit.generation)
            }
            original => {
                return Err(F::ProjectUnconfirmed {
                    operation_id: project_operation,
                    original: Box::new(original),
                });
            }
        };
        if !project_batch_matches(&batch, &value.lock, &value.catalog, receipt.artifact()) {
            return Err(F::SelectionMismatch);
        }
        let mut checks = Vec::new();
        for (id, subject) in [
            (
                adoption.lock_pin,
                ResourceSubject::Artifact {
                    artifact: value.lock.clone(),
                },
            ),
            (
                adoption.receipt_pin,
                ResourceSubject::Artifact {
                    artifact: receipt.artifact().clone(),
                },
            ),
        ] {
            let key = CatalogKey::Pin { id: id.clone() };
            let rows = self
                .runtime
                .catalog
                .read(
                    vec![key.clone()],
                    None,
                    catalog::context(operation.clone(), &context.call),
                )
                .map_err(|error| {
                    F::Port(self.runtime.error_at(
                        error,
                        Some(operation.clone()),
                        c::Phase::Observation,
                        &context.call,
                    ))
                })?;
            let mut records = rows.records.into_iter();
            let Some(record) = records.next() else {
                return Err(F::PinNotLive { original: None });
            };
            if records.next().is_some() || record.key != key {
                return Err(F::Port(self.corrupt(&context.call, &operation)));
            }
            let CatalogBody::Pin { value } = record.body else {
                return Err(F::Port(self.corrupt(&context.call, &operation)));
            };
            if value.id != id
                || value.revision != record.revision
                || value.owner != owner
                || value.subject != subject
                || !matches!(value.state, PinState::Active { .. } | PinState::Held { .. })
            {
                return Err(F::PinNotLive {
                    original: Some(Box::new(value)),
                });
            }
            checks.push(CatalogReadCondition {
                key,
                expected: ExpectedRevision::Exact {
                    revision: record.revision,
                },
            });
        }
        let expected = ProjectInitializationCompletion {
            receipt: receipt.artifact().clone(),
            adoption_operation: w::OpaqueId(adoption_operation.as_str().into()),
            project_operation: raw_project,
            project_revision,
        };
        authorize(context, authorization, self.scope())
            .await
            .map_err(F::Admission)?;
        let original = self.runtime.catalog.execute(
            operation,
            CatalogChanges {
                checks,
                request_digest: Some(receipt.artifact().digest.clone()),
                store_result: Some(CatalogResultTemplate::Fixed {
                    result: Box::new(StoreOperationResult::RequestReserved {
                        request: Box::new(StorageRequestDocument::ProjectInitializationCompleted {
                            completion: expected.clone(),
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
            Some(Box::new(self.observe_completion(&context.call)))
        } else {
            None
        };
        Ok(InitialCompletionOutcome::Submitted {
            expected,
            original,
            observed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn reference(kind: &str) -> w::ArtifactRef {
        w::ArtifactRef {
            kind: kind.into(),
            format_revision: 1,
            digest: w::codec::sha256(kind.as_bytes()),
            byte_length: w::UInt64Decimal("16".into()),
        }
    }
    #[test]
    fn project_batch_requires_exact_named_payloads_with_independent_authority_issued_row_revisions()
    {
        let lock = reference("migra.lock");
        let catalog = reference("migra.project_catalog");
        let receipt = reference("migra.project_creation");
        let records = [
            (rules::LOCK_REFERENCE, &lock),
            (rules::CATALOG_REFERENCE, &catalog),
            (rules::CREATION_REFERENCE, &receipt),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (name, payload))| ProjectRecord {
            key: ProjectRecordKey::ArtifactNamedRef { name: name.into() },
            schema: w::SchemaRef {
                id: payload.kind.clone(),
                revision: 1,
                digest: w::codec::sha256(b"fixed schema"),
            },
            payload: payload.clone(),
            references: vec![],
            revision: w::Revision(format!("actual-row-{i}")),
        })
        .collect();
        let original = ProjectBatchResult {
            records,
            revision: w::Revision("actual-catalog-generation".into()),
        };
        assert!(project_batch_matches(&original, &lock, &catalog, &receipt));
        let mut wrong = original.clone();
        wrong.records.pop();
        assert!(!project_batch_matches(&wrong, &lock, &catalog, &receipt));
        let mut wrong = original;
        wrong.records[0].payload.digest = w::codec::sha256(b"another payload");
        assert!(!project_batch_matches(&wrong, &lock, &catalog, &receipt));
    }
    #[test]
    fn unknown_or_mismatching_completion_never_advances_the_workflow() {
        let expected = ProjectInitializationCompletion {
            receipt: reference("migra.project_creation"),
            adoption_operation: w::OpaqueId("original-adoption".into()),
            project_operation: w::OpaqueId("original-project".into()),
            project_revision: w::Revision("original-revision".into()),
        };
        let unknown = InitialCompletionOutcome::Submitted {
            expected: expected.clone(),
            original: CatalogCommitOutcome::Unknown {
                operation_id: w::OpaqueId("original-completion".into()),
                reconcile_key: "original-completion".into(),
            },
            observed: None,
        };
        assert!(!unknown.is_confirmed());
        let mut wrong = expected.clone();
        wrong.project_revision = w::Revision("different".into());
        let wrong = InitialCompletionOutcome::Submitted {
            expected,
            original: CatalogCommitOutcome::Committed {
                revision: w::Revision("runtime-generation".into()),
                value: CatalogCommit {
                    generation: w::Revision("runtime-generation".into()),
                    changed: vec![],
                    observed: vec![],
                    result_ref: None,
                    store_result: Some(Box::new(StoreOperationResult::RequestReserved {
                        request: Box::new(StorageRequestDocument::ProjectInitializationCompleted {
                            completion: wrong,
                        }),
                    })),
                },
            },
            observed: None,
        };
        assert!(!wrong.is_confirmed());
    }
}
