//! Explicit replacement before source binding. Immutable successor journals
//! preserve every original reservation; source binding and replacement race in
//! one runtime transaction domain, never by checking filesystem absence.
use super::*;

const MAX_SUCCESSORS: usize = 64;
/// A historical match does not imply that this reservation is the current head
/// or grant permission to resume it. Absence is limited to this source ancestry.
pub enum InitializationRequestObservation {
    Recorded {
        original: Box<ProjectInitializationReservation>,
        revision: c::Revision,
    },
    NotRecorded,
    Unresolved {
        original: InitializationReservationObservation,
    },
}
fn successor(operation: &c::OperationId) -> c::OperationId {
    crate::bridge::child(operation, "initialization-superseded")
}
fn selected(commit: &CatalogCommit) -> Option<&ProjectInitializationSupersession> {
    match commit.store_result.as_deref()? {
        StoreOperationResult::RequestReserved { request } => match request.as_ref() {
            StorageRequestDocument::ProjectInitializationSuperseded { supersession } => {
                Some(supersession)
            }
            _ => None,
        },
        _ => None,
    }
}
fn valid(
    previous: &ProjectInitializationReservation,
    revision: &c::Revision,
    replacement: &ProjectInitializationReservation,
    value: &ProjectInitializationSupersession,
) -> bool {
    &value.previous == previous
        && value.previous_revision.0 == revision.as_str()
        && &value.replacement == replacement
        && previous.source_root == replacement.source_root
        && previous.request_id != replacement.request_id
        && previous.operation_id != replacement.operation_id
        && rules::validate(previous).is_ok()
        && rules::validate(replacement).is_ok()
}
impl<V: CatalogView + Send, E: StoreDiagnostics> InitializationJournal<V, E> {
    /// Current head is a bounded traversal of actual original native receipts.
    /// No source reads, mutable head pointer or invented absence proof is used.
    pub fn observe(
        &self,
        call: &CallContext,
    ) -> Result<InitializationReservationObservation, PortError> {
        self.walk(call, None, None)
    }
    pub fn find_request(
        &self,
        request: &c::RequestId,
        call: &CallContext,
    ) -> Result<InitializationRequestObservation, PortError> {
        Ok(match self.walk(call, Some(request), None)? {
            InitializationReservationObservation::Reserved { original, revision } => {
                InitializationRequestObservation::Recorded { original, revision }
            }
            InitializationReservationObservation::NotRecorded => {
                InitializationRequestObservation::NotRecorded
            }
            original => InitializationRequestObservation::Unresolved { original },
        })
    }
    fn walk(
        &self,
        call: &CallContext,
        request: Option<&c::RequestId>,
        searched_operation: Option<&c::OperationId>,
    ) -> Result<InitializationReservationObservation, PortError> {
        use InitializationReservationObservation as O;
        let mut current = self.observe_first(call)?;
        for _ in 0..MAX_SUCCESSORS {
            let O::Reserved { original, revision } = &current else {
                return Ok(current);
            };
            if request.is_some_and(|request| request.as_str() == original.request_id.0)
                || searched_operation
                    .is_some_and(|operation| operation.as_str() == original.operation_id.0)
            {
                return Ok(current);
            }
            let root = StandardScalars
                .identity(original.operation_id.0.clone())
                .map_err(|_| self.corrupt(call, &self.slot))?;
            let operation = successor(&root);
            match self.runtime.lookup(operation.clone(), call)? {
                CatalogOperationObservation::NotRecorded {} => {
                    return Ok(if request.is_some() || searched_operation.is_some() {
                        O::NotRecorded
                    } else {
                        current
                    });
                }
                CatalogOperationObservation::Committed { commit, .. } => {
                    let value = selected(&commit).ok_or_else(|| self.corrupt(call, &operation))?;
                    if !valid(original, revision, &value.replacement, value) {
                        return Err(self.corrupt(call, &operation));
                    }
                    current = O::Reserved {
                        original: Box::new(value.replacement.clone()),
                        revision: StandardScalars
                            .revision(commit.generation.0)
                            .map_err(|_| self.corrupt(call, &operation))?,
                    };
                }
                // A confirmed rejected successor did not replace its parent.
                // Keep the previous valid head readable after a refused action.
                CatalogOperationObservation::Rejected { .. } => {
                    return Ok(if request.is_some() || searched_operation.is_some() {
                        O::NotRecorded
                    } else {
                        current
                    });
                }
                CatalogOperationObservation::Unknown { operation_id } => {
                    if operation_id.0 != operation.as_str() {
                        return Err(self.corrupt(call, &operation));
                    }
                    return Ok(O::Unknown {
                        operation_id: operation,
                    });
                }
            }
        }
        Err(self.invalid(call, CatalogErrorCode::BudgetExceeded))
    }

    /// Trusted composition must enforce fresh CreateProject authorization and
    /// validate the complete replacement intent before entering this provider.
    /// `previous` and its revision are an explicit caller CAS precondition.
    pub fn supersede(
        &self,
        previous: ProjectInitializationReservation,
        previous_revision: c::Revision,
        replacement: ProjectInitializationReservation,
        call: &CallContext,
    ) -> Result<InitializationReservationOutcome, PortError> {
        use InitializationReservationOutcome as O;
        let value = ProjectInitializationSupersession {
            previous: previous.clone(),
            previous_revision: w::Revision(previous_revision.as_str().into()),
            replacement: replacement.clone(),
        };
        if replacement.source_root != self.source_root
            || !valid(&previous, &previous_revision, &replacement, &value)
        {
            return Err(self.invalid(call, CatalogErrorCode::Invalid));
        }
        let observed = self.observe(call)?;
        match &observed {
            InitializationReservationObservation::Reserved { original, revision }
                if original.as_ref() == &previous && revision == &previous_revision => {}
            _ => return Ok(self.original(observed, &replacement)),
        }
        let request = w::raw_core::identity(&replacement.request_id)
            .map_err(|_| self.invalid(call, CatalogErrorCode::Invalid))?;
        let operation = w::raw_core::identity(&replacement.operation_id)
            .map_err(|_| self.invalid(call, CatalogErrorCode::Invalid))?;
        match self.walk(call, Some(&request), Some(&operation))? {
            InitializationReservationObservation::Reserved { original, revision } => {
                return Ok(O::Conflict { original, revision });
            }
            InitializationReservationObservation::NotRecorded => {}
            original => {
                return Ok(O::Original(original));
            }
        }
        let root = StandardScalars
            .identity(previous.operation_id.0.clone())
            .map_err(|_| self.corrupt(call, &self.slot))?;
        let operation = successor(&root);
        let bound = crate::bridge::child(&root, "initial-files-bound");
        let submitted =
            self.runtime.run(
                operation,
                CatalogChanges {
                    request_digest: Some(replacement.intent_digest.clone()),
                    checks: vec![CatalogReadCondition {
                        key: CatalogKey::Operation {
                            id: w::OpaqueId(bound.as_str().into()),
                        },
                        expected: ExpectedRevision::Absent {},
                    }],
                    store_result: Some(CatalogResultTemplate::Fixed {
                        result: Box::new(StoreOperationResult::RequestReserved {
                            request: Box::new(
                                StorageRequestDocument::ProjectInitializationSuperseded {
                                    supersession: value.clone(),
                                },
                            ),
                        }),
                    }),
                    ..Default::default()
                },
                call,
                |result| match result {
                    StoreOperationResult::RequestReserved { request } => match *request {
                        StorageRequestDocument::ProjectInitializationSuperseded {
                            supersession,
                        } if supersession == value => Some(supersession.replacement),
                        _ => None,
                    },
                    _ => None,
                },
            );
        // Never resubmit after a competing winner, rejection or uncertainty.
        if matches!(
            submitted,
            MutationOutcome::Rejected { .. } | MutationOutcome::Unknown { .. }
        ) {
            return Ok(match self.observe(call) {
                Ok(InitializationReservationObservation::Reserved { original, revision })
                    if rules::same_intent(&original, &replacement) =>
                {
                    O::Original(InitializationReservationObservation::Reserved {
                        original,
                        revision,
                    })
                }
                Ok(_) => O::Submitted(submitted),
                Err(lookup) => O::SubmissionAndLookupFailed {
                    original: submitted,
                    lookup,
                },
            });
        }
        Ok(O::Submitted(submitted))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replacement_requires_distinct_request_operation_and_same_registered_source() {
        let reference = w::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: w::codec::sha256(b"profile"),
            byte_length: w::UInt64Decimal("7".into()),
        };
        let previous = ProjectInitializationReservation {
            request_id: w::OpaqueId("old-request".into()),
            intent_digest: w::codec::sha256(b"old-intent"),
            operation_id: w::OpaqueId("old-operation".into()),
            project_id: w::OpaqueId("old-project".into()),
            source_root: w::OpaqueId("registered-source".into()),
            host_authority: reference.clone(),
            template_profile: reference,
            requested_project_id: None,
            name: None,
        };
        let revision = StandardScalars
            .revision("actual-original-revision".into())
            .unwrap();
        let mut replacement = previous.clone();
        replacement.request_id = w::OpaqueId("new-request".into());
        replacement.operation_id = w::OpaqueId("new-operation".into());
        replacement.project_id = w::OpaqueId("new-project".into());
        let candidate =
            |replacement: ProjectInitializationReservation| ProjectInitializationSupersession {
                previous: previous.clone(),
                previous_revision: w::Revision(revision.as_str().into()),
                replacement,
            };
        assert!(valid(
            &previous,
            &revision,
            &replacement,
            &candidate(replacement.clone())
        ));
        for altered in [
            ProjectInitializationReservation {
                request_id: previous.request_id.clone(),
                ..replacement.clone()
            },
            ProjectInitializationReservation {
                operation_id: previous.operation_id.clone(),
                ..replacement.clone()
            },
            ProjectInitializationReservation {
                source_root: w::OpaqueId("another-source".into()),
                ..replacement.clone()
            },
        ] {
            assert!(!valid(
                &previous,
                &revision,
                &altered,
                &candidate(altered.clone())
            ));
        }
        let mut stale = candidate(replacement.clone());
        stale.previous_revision = w::Revision("different-revision".into());
        assert!(!valid(&previous, &revision, &replacement, &stale));
    }
}
