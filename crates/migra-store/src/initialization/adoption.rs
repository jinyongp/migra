//! Activate the exact initial lock/receipt obligations together in the one
//! authoritative runtime transaction. This is not a project-reference commit.
use super::*;
use super::{
    files::{InitialFilesAdmissionFailure, authorize},
    result::{InitialResultFailure, InitialResultObservation},
};
use migra_app::{execution::AuthorizationPort, foundation::UseCaseContext};
use w::commands::ArtifactDocument;

pub enum InitialAdoptionFailure {
    Admission(InitialFilesAdmissionFailure),
    Result(InitialResultFailure),
    Port(PortError),
    SelectionMismatch,
    ResultNotBound,
    ResultUnconfirmed(Box<InitialResultObservation>),
    PinNotLive { original: Option<Box<PinRecord>> },
}

pub enum InitialAdoptionOutcome {
    Original {
        operation_id: c::OperationId,
        expected: ProjectInitializationAdoption,
        observed: CatalogOperationObservation,
    },
    Submitted {
        operation_id: c::OperationId,
        expected: ProjectInitializationAdoption,
        original: CatalogCommitOutcome<CatalogCommit>,
        observed: Option<Result<CatalogOperationObservation, PortError>>,
    },
}
fn adoption(commit: &CatalogCommit) -> Option<&ProjectInitializationAdoption> {
    let StoreOperationResult::RequestReserved { request } = commit.store_result.as_deref()? else {
        return None;
    };
    let StorageRequestDocument::ProjectInitializationAdoption { adoption } = request.as_ref()
    else {
        return None;
    };
    Some(adoption)
}
impl InitialAdoptionOutcome {
    /// Original native binding only; current retention is rechecked by the
    /// project-record writer under its runtime catalog fence.
    pub fn selected(&self) -> Option<&ProjectInitializationAdoption> {
        match self {
            Self::Original {
                expected,
                observed: CatalogOperationObservation::Committed { commit, .. },
                ..
            } => adoption(commit).filter(|value| *value == expected),
            Self::Submitted {
                expected,
                original:
                    CatalogCommitOutcome::Committed { value, .. }
                    | CatalogCommitOutcome::Unchanged { value, .. },
                ..
            } => adoption(value).filter(|value| *value == expected),
            Self::Submitted {
                expected,
                observed: Some(Ok(CatalogOperationObservation::Committed { commit, .. })),
                ..
            } => adoption(commit).filter(|value| *value == expected),
            _ => None,
        }
    }
}
impl<V: CatalogView + Send, E: StoreDiagnostics> InitializationJournal<V, E> {
    pub async fn adopt_result(
        &self,
        context: &UseCaseContext,
        authorization: &dyn AuthorizationPort,
        receipt: &c::ArtifactRef,
        lock_pin: c::PinId,
        receipt_pin: c::PinId,
        worktree: c::WorktreeId,
    ) -> Result<InitialAdoptionOutcome, InitialAdoptionFailure> {
        use InitialAdoptionFailure as F;
        authorize(context, authorization, self.scope())
            .await
            .map_err(F::Admission)?;
        let result = self.observe_result(&context.call).map_err(F::Result)?;
        let InitialResultObservation::Bound { original, .. } = result else {
            return Err(F::ResultUnconfirmed(Box::new(result)));
        };
        if w::raw_core::artifact(original.artifact()).map_err(|_| F::SelectionMismatch)? != *receipt
            || lock_pin == receipt_pin
            || lock_pin.as_str().len() > 4096
            || receipt_pin.as_str().len() > 4096
        {
            return Err(F::SelectionMismatch);
        }
        let ArtifactDocument::ProjectCreation(created) = original.document() else {
            return Err(F::ResultNotBound);
        };
        let expected_worktree =
            w::initialization_journal::local_worktree_id(&created.reservation.source_root)
                .map_err(|_| F::SelectionMismatch)?;
        if expected_worktree.0 != worktree.as_str() {
            return Err(F::SelectionMismatch);
        }
        let parent = w::raw_core::identity(&created.reservation.operation_id)
            .map_err(|_| F::SelectionMismatch)?;
        let operation = crate::bridge::child(&parent, "initial-pins-adopted");
        let expected = ProjectInitializationAdoption {
            receipt: original.artifact().clone(),
            lock_pin: w::OpaqueId(lock_pin.as_str().into()),
            receipt_pin: w::OpaqueId(receipt_pin.as_str().into()),
            owner: PinOwner::ProjectLock {
                project_id: created.reservation.project_id.clone(),
                worktree_id: expected_worktree,
                lock_digest: created.lock.digest.clone(),
            },
        };
        let observed = self
            .runtime
            .lookup(operation.clone(), &context.call)
            .map_err(F::Port)?;
        if !matches!(observed, CatalogOperationObservation::NotRecorded {}) {
            return Ok(InitialAdoptionOutcome::Original {
                operation_id: operation,
                expected,
                observed,
            });
        }
        let mut changes = CatalogChanges::default();
        for (id, subject) in [
            (
                expected.lock_pin.clone(),
                ResourceSubject::Artifact {
                    artifact: created.lock.clone(),
                },
            ),
            (
                expected.receipt_pin.clone(),
                ResourceSubject::Artifact {
                    artifact: expected.receipt.clone(),
                },
            ),
        ] {
            let key = CatalogKey::Pin { id: id.clone() };
            let snapshot = self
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
            let mut rows = snapshot.records.into_iter();
            let Some(row) = rows.next() else {
                return Err(F::PinNotLive { original: None });
            };
            if rows.next().is_some() || row.key != key {
                return Err(F::Port(self.corrupt(&context.call, &operation)));
            }
            let CatalogBody::Pin { value } = row.body else {
                return Err(F::Port(self.corrupt(&context.call, &operation)));
            };
            if value.id != id
                || value.revision != row.revision
                || value.subject != subject
                || value.owner != expected.owner
                || matches!(value.state, PinState::Released { .. })
            {
                return Err(F::PinNotLive {
                    original: Some(Box::new(value)),
                });
            }
            changes.checks.push(CatalogReadCondition {
                key,
                expected: ExpectedRevision::Exact {
                    revision: row.revision.clone(),
                },
            });
            if matches!(value.state, PinState::Pending { .. }) {
                changes.pins.push(PinCommand::Transition {
                    request: PinTransitionRequestBody {
                        operation_id: w::OpaqueId(operation.as_str().into()),
                        pin_id: id,
                        expected: row.revision,
                        next: PinState::Active {
                            binding_evidence: vec![expected.receipt.clone()],
                        },
                        evidence_refs: vec![expected.receipt.clone()],
                    },
                });
            }
        }
        changes.request_digest = Some(original.artifact().digest.clone());
        changes.store_result = Some(CatalogResultTemplate::Fixed {
            result: Box::new(StoreOperationResult::RequestReserved {
                request: Box::new(StorageRequestDocument::ProjectInitializationAdoption {
                    adoption: expected.clone(),
                }),
            }),
        });
        authorize(context, authorization, self.scope())
            .await
            .map_err(F::Admission)?;
        let original = self
            .runtime
            .catalog
            .execute(operation.clone(), changes, &context.call);
        let observed = if matches!(
            &original,
            CatalogCommitOutcome::Rejected { .. } | CatalogCommitOutcome::Unknown { .. }
        ) {
            Some(self.runtime.lookup(operation.clone(), &context.call))
        } else {
            None
        };
        Ok(InitialAdoptionOutcome::Submitted {
            operation_id: operation,
            expected,
            original,
            observed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn expected() -> ProjectInitializationAdoption {
        ProjectInitializationAdoption {
            receipt: w::ArtifactRef {
                kind: "migra.project_creation".into(),
                format_revision: 1,
                digest: w::codec::sha256(b"original receipt"),
                byte_length: w::UInt64Decimal("16".into()),
            },
            lock_pin: w::OpaqueId("original-lock-pin".into()),
            receipt_pin: w::OpaqueId("original-receipt-pin".into()),
            owner: PinOwner::ProjectLock {
                project_id: w::OpaqueId("original-project".into()),
                worktree_id: w::OpaqueId("registered-worktree".into()),
                lock_digest: w::codec::sha256(b"lock"),
            },
        }
    }
    fn commit(adoption: ProjectInitializationAdoption) -> CatalogCommit {
        CatalogCommit {
            generation: w::Revision("native-original".into()),
            changed: vec![],
            observed: vec![],
            result_ref: None,
            store_result: Some(Box::new(StoreOperationResult::RequestReserved {
                request: Box::new(StorageRequestDocument::ProjectInitializationAdoption {
                    adoption,
                }),
            })),
        }
    }
    #[test]
    fn selected_adoption_requires_exact_original_receipt_pins_and_owner() {
        let expected = expected();
        let operation = StandardScalars
            .identity("original-adoption".into())
            .unwrap();
        let original = InitialAdoptionOutcome::Original {
            operation_id: operation.clone(),
            expected: expected.clone(),
            observed: CatalogOperationObservation::Committed {
                commit: Box::new(commit(expected.clone())),
                payload_digest: w::codec::sha256(b"original meaning"),
            },
        };
        assert_eq!(original.selected(), Some(&expected));
        let mut changed = expected.clone();
        changed.receipt_pin = w::OpaqueId("another-pin".into());
        let wrong = InitialAdoptionOutcome::Submitted {
            operation_id: operation,
            expected: expected.clone(),
            original: CatalogCommitOutcome::Unknown {
                operation_id: w::OpaqueId("original-adoption".into()),
                reconcile_key: "original-adoption".into(),
            },
            observed: Some(Ok(CatalogOperationObservation::Committed {
                commit: Box::new(commit(changed)),
                payload_digest: w::codec::sha256(b"other meaning"),
            })),
        };
        assert!(wrong.selected().is_none());
        assert!(matches!(
            &wrong,
            InitialAdoptionOutcome::Submitted {
                observed: Some(Ok(_)),
                ..
            }
        ));
    }
    #[test]
    fn unresolved_adoption_cannot_become_a_selected_binding() {
        let outcome = InitialAdoptionOutcome::Original {
            operation_id: StandardScalars.identity("original".into()).unwrap(),
            expected: expected(),
            observed: CatalogOperationObservation::Unknown {
                operation_id: w::OpaqueId("original".into()),
            },
        };
        assert!(outcome.selected().is_none());
    }
}
