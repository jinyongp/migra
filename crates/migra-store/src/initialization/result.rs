//! Durable original creation-receipt preparation before publication. A bound
//! candidate is not full initialization, artifact availability or adoption.
use super::*;
use super::{
    files::{InitialFilesAdmissionFailure, authorize},
    sources::InitialSourcesObservation,
};
use migra_app::{execution::AuthorizationPort, foundation::UseCaseContext};
use w::{
    codec::{CodecFailure, JsonBoundaryError},
    commands::{ArtifactDocument, CodecError, CodecLimits},
    project_creation::{FrozenProjectCreation, ProjectCreationCodec},
    registry::BuiltinRegistry,
};

pub enum InitialResultFailure {
    Port(PortError),
    Codec(CodecError),
    Boundary(JsonBoundaryError),
    Admission(InitialFilesAdmissionFailure),
    NotReceipt,
    SelectionMismatch,
    SourcesUnconfirmed(Box<InitialSourcesObservation>),
}
pub enum InitialResultObservation {
    Unreserved {
        original: InitializationReservationObservation,
    },
    NotRecorded {
        operation_id: c::OperationId,
    },
    Bound {
        operation_id: c::OperationId,
        original: FrozenProjectCreation,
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
pub enum InitialResultBinding {
    Original(InitialResultObservation),
    Conflict {
        original: InitialResultObservation,
    },
    Submitted {
        proposed: FrozenProjectCreation,
        original: CatalogCommitOutcome<CatalogCommit>,
        /// One observation after a rejected/uncertain submission. Neither the
        /// submitted outcome nor a lookup error is discarded or retried.
        observed: Option<Result<InitialResultObservation, InitialResultFailure>>,
    },
}
fn freeze(receipt: &ProjectCreationReceipt) -> Result<FrozenProjectCreation, InitialResultFailure> {
    let registry = BuiltinRegistry::load(|cause: CodecFailure| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .map_err(InitialResultFailure::Boundary)?;
    ProjectCreationCodec::new(&registry)
        .receipt(
            receipt,
            CodecLimits {
                max_bytes: w::UInt64Decimal("1048576".into()),
                max_depth: 64,
                max_items: w::UInt64Decimal("65536".into()),
            },
        )
        .map_err(InitialResultFailure::Codec)
}
fn receipt(value: &FrozenProjectCreation) -> Result<&ProjectCreationReceipt, InitialResultFailure> {
    match value.document() {
        ArtifactDocument::ProjectCreation(value) => Ok(value),
        _ => Err(InitialResultFailure::NotReceipt),
    }
}
fn same_result(original: &ProjectCreationReceipt, proposed: &ProjectCreationReceipt) -> bool {
    let mut proposed = proposed.clone();
    proposed.completed_at = original.completed_at.clone();
    original == &proposed
}
impl InitialResultBinding {
    /// A verified original candidate, including a concurrently selected first
    /// timestamp. This remains preparation, not an initialization completion.
    pub fn selected(&self) -> Option<&FrozenProjectCreation> {
        match self {
            Self::Original(InitialResultObservation::Bound { original, .. }) => Some(original),
            Self::Submitted {
                proposed,
                original,
                observed,
            } => {
                let candidate = receipt(proposed).ok()?;
                match original {
                    CatalogCommitOutcome::Committed { value, .. }
                    | CatalogCommitOutcome::Unchanged { value, .. }
                        if matches!(value.store_result.as_deref(),
                            Some(StoreOperationResult::RequestReserved { request })
                                if matches!(request.as_ref(), StorageRequestDocument::ProjectInitializationResult { receipt }
                                    if receipt == candidate)) =>
                    {
                        Some(proposed)
                    }
                    CatalogCommitOutcome::Rejected { .. }
                    | CatalogCommitOutcome::Unknown { .. } => {
                        if let Some(Ok(InitialResultObservation::Bound { original, .. })) = observed
                        {
                            same_result(receipt(original).ok()?, candidate).then_some(original)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }
}
impl<V: CatalogView + Send, E: StoreDiagnostics> InitializationJournal<V, E> {
    /// Trusted low-level observation; the public initializer establishes
    /// current authority. No current source files or templates are consulted.
    pub fn observe_result(
        &self,
        call: &CallContext,
    ) -> Result<InitialResultObservation, InitialResultFailure> {
        use InitialResultFailure as F;
        use InitialResultObservation as O;
        let (mapping, revision) = match self.observe(call).map_err(F::Port)? {
            InitializationReservationObservation::Reserved { original, revision } => {
                (original, revision)
            }
            original => return Ok(O::Unreserved { original }),
        };
        let parent = w::raw_core::identity(&mapping.operation_id)
            .map_err(|_| F::Port(self.corrupt(call, &self.slot)))?;
        let operation = crate::bridge::child(&parent, "initial-result-bound");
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
                    let Some(StoreOperationResult::RequestReserved { request }) =
                        commit.store_result.map(|result| *result)
                    else {
                        return Err(F::Port(self.corrupt(call, &operation)));
                    };
                    let StorageRequestDocument::ProjectInitializationResult { receipt } = *request
                    else {
                        return Err(F::Port(self.corrupt(call, &operation)));
                    };
                    if receipt.reservation != *mapping
                        || receipt.reservation_revision.0 != revision.as_str()
                    {
                        return Err(F::Port(self.corrupt(call, &operation)));
                    }
                    let original = freeze(&receipt)?;
                    O::Bound {
                        operation_id: operation.clone(),
                        original,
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
    pub async fn bind_result(
        &self,
        context: &UseCaseContext,
        authorization: &dyn AuthorizationPort,
        proposed: FrozenProjectCreation,
    ) -> Result<InitialResultBinding, InitialResultFailure> {
        use InitialResultFailure as F;
        authorize(context, authorization, self.scope())
            .await
            .map_err(F::Admission)?;
        let candidate = receipt(&proposed)?;
        let observed = self.observe_result(&context.call)?;
        let operation = match &observed {
            InitialResultObservation::NotRecorded { operation_id } => operation_id.clone(),
            InitialResultObservation::Bound { original, .. } => {
                return Ok(if same_result(receipt(original)?, candidate) {
                    InitialResultBinding::Original(observed)
                } else {
                    InitialResultBinding::Conflict { original: observed }
                });
            }
            _ => return Ok(InitialResultBinding::Original(observed)),
        };
        let sources = self.observe_sources(&context.call).map_err(F::Port)?;
        let InitialSourcesObservation::Observed(ref original) = sources else {
            return Err(F::SourcesUnconfirmed(Box::new(sources)));
        };
        let Some(files) = original.completed_files() else {
            return Err(F::SourcesUnconfirmed(Box::new(sources)));
        };
        if candidate.reservation != original.recipe().reservation
            || candidate.reservation_revision != original.recipe().reservation_revision
            || candidate.bound_meaning_digest != original.recipe().bound_meaning_digest
            || candidate.files != files
        {
            return Err(F::SelectionMismatch);
        }
        authorize(context, authorization, self.scope())
            .await
            .map_err(F::Admission)?;
        let original = self.runtime.catalog.execute(
            operation,
            CatalogChanges {
                request_digest: Some(proposed.artifact().digest.clone()),
                store_result: Some(CatalogResultTemplate::Fixed {
                    result: Box::new(StoreOperationResult::RequestReserved {
                        request: Box::new(StorageRequestDocument::ProjectInitializationResult {
                            receipt: candidate.clone(),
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
            Some(self.observe_result(&context.call))
        } else {
            None
        };
        Ok(InitialResultBinding::Submitted {
            proposed,
            original,
            observed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn creation_timestamp_is_not_a_new_result_but_every_other_field_is_bound() {
        let value = serde_json::json!({
            "kind":"migra.project_creation", "format_version":1,
            "reservation": {"request_id":"r","intent_digest":w::codec::sha256(b"i"),"operation_id":"o","project_id":"p","source_root":"s",
                "host_authority":{"kind":"migra.data","format_revision":1,"digest":w::codec::sha256(b"h"),"byte_length":"1"},
                "template_profile":{"kind":"migra.data","format_revision":1,"digest":w::codec::sha256(b"t"),"byte_length":"1"}},
            "reservation_revision":"rev", "bound_meaning_digest":w::codec::sha256(b"b"),
            "catalog":{"kind":"migra.project_catalog","format_revision":1,"digest":w::codec::sha256(b"c"),"byte_length":"1"},
            "lock":{"kind":"migra.lock","format_revision":1,"digest":w::codec::sha256(b"l"),"byte_length":"1"},
            "files":[], "execution_eligible":false,"missing_pins":["cli.release"],"completed_at":"2026-11-05T00:00:00Z"
        });
        // This fixture tests the stable-field comparison only, not receipt
        // admission (its empty file list intentionally cannot be frozen).
        let original: ProjectCreationReceipt = serde_json::from_value(value).unwrap();
        let mut next = original.clone();
        next.completed_at = w::foundation::Timestamp("2026-11-05T01:00:00Z".into());
        assert!(same_result(&original, &next));
        next.execution_eligible = true;
        assert!(!same_result(&original, &next));
        let mut next = original.clone();
        next.reservation.request_id = w::OpaqueId("another".into());
        assert!(!same_result(&original, &next));
        assert!(freeze(&original).is_err());
    }
}
