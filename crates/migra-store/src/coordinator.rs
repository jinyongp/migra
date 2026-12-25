//! Catalog/result/reconciliation composition shared by concrete storage ports.
use crate::{
    bridge,
    catalog::{self, CatalogChanges, CatalogSession},
    diagnostics::*,
};
use migra_app::foundation::*;
use migra_app::storage::StoreOperationObservation;
use migra_catalog::CatalogView;
use migra_contracts::{self as wire, storage::*};
use migra_core::{self as core, ScalarSemantics, StandardScalars};
use std::sync::Arc;

pub struct StoreCoordinator<V, E> {
    pub(crate) catalog: Arc<CatalogSession<V>>,
    pub(crate) diagnostics: Arc<E>,
    pub(crate) authority: core::ArtifactRef,
}
/// Single-entity CAS consumers need the entity's own revision. Batch and
/// publication receipts retain the native catalog generation as their revision.
fn outcome_revision(
    result: &StoreOperationResult,
    generation: &wire::Revision,
) -> Option<core::Revision> {
    let generation = StandardScalars.revision(generation.0.clone()).ok()?;
    match result {
        StoreOperationResult::ProjectWritten { record } => {
            StandardScalars.revision(record.revision.0.clone()).ok()
        }
        StoreOperationResult::PinChanged { pin } => {
            StandardScalars.revision(pin.revision.0.clone()).ok()
        }
        _ => Some(generation),
    }
}
impl<V: CatalogView + Send, E: StoreDiagnostics> StoreCoordinator<V, E> {
    pub(crate) fn current_resource(
        &self,
        subject: &ResourceSubject,
        call: &CallContext,
    ) -> Result<Option<ResourceRecord>, PortError> {
        let Some(record) = self.read(
            CatalogKey::Resource {
                subject: subject.clone(),
            },
            call,
        )?
        else {
            return Ok(None);
        };
        match record.body {
            CatalogBody::Resource { value }
                if value.subject == *subject && value.revision == record.revision =>
            {
                Ok(Some(value))
            }
            _ => Err(self.invalid(
                CatalogErrorCode::Corrupt,
                "The resource identity or body is invalid.",
                None,
                call,
            )),
        }
    }

    /// The closure to publish an artifact with when its members do not follow
    /// from its content: the members it was stored with, or else `proposed`.
    pub fn stored_closure_or(
        &self,
        proposed: StoredClosure,
        call: &CallContext,
    ) -> Result<StoredClosure, PortError> {
        let subject = ResourceSubject::Artifact {
            artifact: proposed.root.clone(),
        };
        let Some(current) = self.current_resource(&subject, call)? else {
            return Ok(proposed);
        };
        if !matches!(
            current.state,
            ResourceState::Available {} | ResourceState::Reserved { .. }
        ) {
            return Ok(proposed);
        }
        let mut stored = StoredClosure {
            artifacts: vec![],
            blobs: vec![],
            runtimes: vec![],
            protected_dependencies: vec![],
            ..proposed
        };
        for member in current.closure_members {
            match member {
                ResourceSubject::Artifact { artifact } => stored.artifacts.push(artifact),
                ResourceSubject::Blob { blob } => stored.blobs.push(blob),
                ResourceSubject::RuntimeBytes { requirement } => stored.runtimes.push(requirement),
                _ => {
                    return Err(self.invalid(
                        CatalogErrorCode::Corrupt,
                        "The existing artifact retains an unsupported resource.",
                        None,
                        call,
                    ));
                }
            }
        }
        crate::closure::seal(stored).map_err(|_| {
            self.invalid(
                CatalogErrorCode::Corrupt,
                "The existing artifact has an invalid retained dependency graph.",
                None,
                call,
            )
        })
    }

    /// Bind publication to the observed artifact revision and immutable closure.
    pub fn artifact_publication_expected(
        &self,
        closure: &StoredClosure,
        call: &CallContext,
    ) -> Result<core::ExpectedRevision, PortError> {
        let subject = ResourceSubject::Artifact {
            artifact: closure.root.clone(),
        };
        let Some(current) = self.current_resource(&subject, call)? else {
            return Ok(core::ExpectedRevision::Absent);
        };
        if matches!(current.state, ResourceState::Available {})
            && current.closure_members != crate::closure::members(closure)
        {
            return Err(self.invalid(
                CatalogErrorCode::Conflict,
                "The existing artifact has a different retained dependency graph.",
                None,
                call,
            ));
        }
        wire::raw_core::revision(&current.revision)
            .map(|revision| core::ExpectedRevision::Exact { revision })
            .map_err(|_| {
                self.invalid(
                    CatalogErrorCode::Corrupt,
                    "The existing artifact has an invalid resource revision.",
                    None,
                    call,
                )
            })
    }

    /// Reuse exact diagnostics/authority with another explicitly opened owner.
    /// Construction performs no IO or grant; consumers validate role/scope.
    pub fn for_catalog<P: CatalogView + Send>(
        &self,
        catalog: Arc<CatalogSession<P>>,
    ) -> StoreCoordinator<P, E> {
        StoreCoordinator::new(catalog, self.diagnostics.clone(), self.authority.clone())
    }
    /// Compose the pin owner over these same opened catalog/diagnostic/authority
    /// instances. Construction performs no IO or authorization.
    pub fn pin_port(&self) -> crate::pins::CatalogPins<V, E> {
        crate::pins::CatalogPins::new(
            self.catalog.clone(),
            self.diagnostics.clone(),
            self.authority.clone(),
        )
    }
    pub(crate) fn reserve_document(
        &self,
        operation: &core::OperationId,
        meaning: wire::Digest,
        request: StorageRequestDocument,
        call: &CallContext,
    ) -> Result<(), PortError> {
        let changes = CatalogChanges {
            request_digest: Some(meaning),
            store_result: Some(CatalogResultTemplate::Fixed {
                result: Box::new(StoreOperationResult::RequestReserved {
                    request: Box::new(request),
                }),
            }),
            ..Default::default()
        };
        match self
            .catalog
            .execute(bridge::child(operation, "intent"), changes, call)
        {
            CatalogCommitOutcome::Committed { .. } | CatalogCommitOutcome::Unchanged { .. } => {
                Ok(())
            }
            CatalogCommitOutcome::Rejected { error } => {
                Err(self.error(error, Some(operation.clone()), call))
            }
            CatalogCommitOutcome::Unknown { .. } => {
                let mut error = catalog::failure(
                    CatalogErrorCode::StorageUnavailable,
                    "The original request reservation must be reconciled.",
                );
                error.phase = CatalogPhase::Recovery;
                error.retry = CatalogRetry::ReconcileOriginal;
                Err(self.error(error, Some(operation.clone()), call))
            }
        }
    }
    pub(crate) fn reserve_intent(
        &self,
        operation: &core::OperationId,
        meaning: wire::Digest,
        call: &CallContext,
    ) -> Result<(), PortError> {
        let changes = CatalogChanges {
            request_digest: Some(meaning),
            ..Default::default()
        };
        match self
            .catalog
            .execute(bridge::child(operation, "intent"), changes, call)
        {
            CatalogCommitOutcome::Committed { .. } | CatalogCommitOutcome::Unchanged { .. } => {
                Ok(())
            }
            CatalogCommitOutcome::Rejected { error } => {
                Err(self.error(error, Some(operation.clone()), call))
            }
            CatalogCommitOutcome::Unknown { .. } => {
                let mut error = catalog::failure(
                    CatalogErrorCode::StorageUnavailable,
                    "The original storage request reservation must be reconciled.",
                );
                error.phase = CatalogPhase::Recovery;
                error.retry = CatalogRetry::ReconcileOriginal;
                Err(self.error(error, Some(operation.clone()), call))
            }
        }
    }
    pub fn new(
        catalog: Arc<CatalogSession<V>>,
        diagnostics: Arc<E>,
        authority: core::ArtifactRef,
    ) -> Self {
        Self {
            catalog,
            diagnostics,
            authority,
        }
    }
    pub(crate) fn error(
        &self,
        error: CatalogError,
        operation: Option<core::OperationId>,
        call: &CallContext,
    ) -> PortError {
        let phase = if operation.is_some() {
            core::Phase::Materialization
        } else {
            core::Phase::Observation
        };
        self.error_at(error, operation, phase, call)
    }
    pub(crate) fn error_at(
        &self,
        error: CatalogError,
        operation: Option<core::OperationId>,
        phase: core::Phase,
        call: &CallContext,
    ) -> PortError {
        self.diagnostics.issue(StoreDiagnosticRequest {
            source: StoreFailureSource::Catalog(error),
            scope: StoreDiagnosticScope::Catalog,
            phase,
            operation_id: operation,
            subject: None,
            call: call.clone(),
        })
    }
    pub(crate) fn invalid(
        &self,
        code: CatalogErrorCode,
        message: &str,
        operation: Option<core::OperationId>,
        call: &CallContext,
    ) -> PortError {
        self.error(catalog::failure(code, message), operation, call)
    }
    pub(crate) fn unknown<T>(
        &self,
        operation_id: core::OperationId,
        meaning: &wire::Digest,
    ) -> MutationOutcome<T> {
        self.unknown_with_domain(operation_id, meaning, bridge::MUTATION_DOMAIN)
    }
    pub(crate) fn unknown_with_domain<T>(
        &self,
        operation_id: core::OperationId,
        meaning: &wire::Digest,
        domain: &str,
    ) -> MutationOutcome<T> {
        MutationOutcome::Unknown {
            operation_id: operation_id.clone(),
            evidence_refs: vec![],
            reconcile_key: Box::new(core::ReconcileKey {
                authority: self.authority.clone(),
                request_id: StandardScalars
                    .identity(operation_id.as_str().into())
                    .expect("storage request identity"),
                operation_id,
                meaning_digest: bridge::fixed_digest(meaning, domain),
            }),
        }
    }
    pub(crate) fn run<T>(
        &self,
        operation_id: core::OperationId,
        changes: CatalogChanges,
        call: &CallContext,
        extract: impl FnOnce(StoreOperationResult) -> Option<T>,
    ) -> MutationOutcome<T> {
        let meaning = match self.catalog.meaning(&operation_id, &changes) {
            Ok(meaning) => meaning,
            Err(error) => {
                return MutationOutcome::Rejected {
                    error: self.error(error, Some(operation_id), call),
                };
            }
        };
        let outcome = self.catalog.execute(operation_id.clone(), changes, call);
        let (commit, revision, unchanged) = match outcome {
            CatalogCommitOutcome::Committed { value, revision } => (value, revision, false),
            CatalogCommitOutcome::Unchanged { value, revision } => (value, revision, true),
            CatalogCommitOutcome::Rejected { error } => {
                return MutationOutcome::Rejected {
                    error: self.error(error, Some(operation_id), call),
                };
            }
            CatalogCommitOutcome::Unknown { .. } => return self.unknown(operation_id, &meaning),
        };
        let Some(result) = commit.store_result.map(|result| *result) else {
            return self.unknown(operation_id, &meaning);
        };
        let revision = outcome_revision(&result, &revision);
        let value = extract(result);
        match (value, revision) {
            (Some(value), Some(revision)) if unchanged => {
                MutationOutcome::Unchanged { value, revision }
            }
            (Some(value), Some(revision)) => MutationOutcome::Committed { value, revision },
            _ => self.unknown(operation_id, &meaning),
        }
    }
    pub(crate) fn read(
        &self,
        key: CatalogKey,
        call: &CallContext,
    ) -> Result<Option<CatalogRecord>, PortError> {
        let snapshot = self
            .catalog
            .read(
                vec![key.clone()],
                None,
                catalog::context(catalog::read_identity(call), call),
            )
            .map_err(|error| self.error(error, None, call))?;
        if snapshot.records.is_empty() {
            return Ok(None);
        }
        if snapshot.records.len() == 1 {
            let record = snapshot.records.into_iter().next().expect("one record");
            if record.key == key {
                return Ok(Some(record));
            }
        }
        Err(self.invalid(
            CatalogErrorCode::Corrupt,
            "The catalog lookup returned unrelated or duplicate records.",
            None,
            call,
        ))
    }
    pub(crate) fn lookup(
        &self,
        operation: core::OperationId,
        call: &CallContext,
    ) -> Result<CatalogOperationObservation, PortError> {
        self.catalog
            .lookup(operation.clone(), catalog::context(operation.clone(), call))
            .map_err(|error| self.error_at(error, Some(operation), core::Phase::Observation, call))
    }
    pub(crate) fn resolve(
        &self,
        operation: core::OperationId,
        call: &CallContext,
    ) -> Result<StoreOperationObservation, PortError> {
        let unknown = || StoreOperationObservation::Unknown {
            operation_id: operation.clone(),
            evidence_refs: vec![],
            partial: None,
        };
        Ok(match self.lookup(operation.clone(), call)? {
            CatalogOperationObservation::Committed { commit, .. } => {
                match commit.store_result.map(|result| *result) {
                    Some(result) => match outcome_revision(&result, &commit.generation) {
                        Some(revision) => StoreOperationObservation::Committed { result, revision },
                        None => unknown(),
                    },
                    None => unknown(),
                }
            }
            CatalogOperationObservation::NotRecorded {} => {
                match self.lookup(bridge::child(&operation, "reserve"), call)? {
                    CatalogOperationObservation::NotRecorded {} => {
                        match self.lookup(bridge::child(&operation, "intent"), call)? {
                            CatalogOperationObservation::NotRecorded {} => {
                                StoreOperationObservation::NotRecorded
                            }
                            _ => unknown(),
                        }
                    }
                    _ => unknown(),
                }
            }
            _ => unknown(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn artifact() -> wire::ArtifactRef {
        wire::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: wire::codec::sha256(b"fixture"),
            byte_length: wire::UInt64Decimal("7".into()),
        }
    }
    #[test]
    fn entity_cas_revisions_and_batch_generations_are_distinct() {
        let generation = wire::Revision("catalog:4".into());
        let record = ProjectRecord {
            key: ProjectRecordKey::Environment {
                id: wire::OpaqueId("env".into()),
            },
            schema: wire::SchemaRef {
                id: "migra.environment_record".into(),
                revision: 1,
                digest: wire::codec::sha256(b"controlled-schema-fixture"),
            },
            payload: artifact(),
            references: vec![],
            revision: wire::Revision("catalog:4:r:1".into()),
        };
        let pin = PinRecord {
            id: wire::OpaqueId("pin".into()),
            subject: ResourceSubject::Artifact {
                artifact: artifact(),
            },
            owner: PinOwner::UserHold {
                hold_id: wire::OpaqueId("hold".into()),
            },
            state: PinState::Pending {
                operation_id: wire::OpaqueId("acquire".into()),
            },
            revision: wire::Revision("catalog:4:r:2".into()),
            transition_operation_id: wire::OpaqueId("acquire".into()),
            evidence_refs: vec![],
        };
        assert_eq!(
            outcome_revision(
                &StoreOperationResult::ProjectWritten {
                    record: record.clone()
                },
                &generation
            )
            .unwrap()
            .as_str(),
            "catalog:4:r:1"
        );
        assert_eq!(
            outcome_revision(&StoreOperationResult::PinChanged { pin }, &generation)
                .unwrap()
                .as_str(),
            "catalog:4:r:2"
        );
        assert_eq!(
            outcome_revision(
                &StoreOperationResult::ProjectBatchWritten {
                    batch: ProjectBatchResult {
                        records: vec![record],
                        revision: generation.clone()
                    }
                },
                &generation
            )
            .unwrap()
            .as_str(),
            "catalog:4"
        );
    }
    #[test]
    fn malformed_entity_or_catalog_revisions_never_become_confirmed_outcomes() {
        let generation = wire::Revision("catalog:4".into());
        let mut record = ProjectRecord {
            key: ProjectRecordKey::Environment {
                id: wire::OpaqueId("env".into()),
            },
            schema: wire::SchemaRef {
                id: "migra.environment_record".into(),
                revision: 1,
                digest: wire::codec::sha256(b"controlled-schema-fixture"),
            },
            payload: artifact(),
            references: vec![],
            revision: wire::Revision(String::new()),
        };
        assert!(
            outcome_revision(
                &StoreOperationResult::ProjectWritten {
                    record: record.clone()
                },
                &generation
            )
            .is_none()
        );
        record.revision = wire::Revision("valid-row".into());
        assert!(
            outcome_revision(
                &StoreOperationResult::ProjectWritten { record },
                &wire::Revision(String::new())
            )
            .is_none()
        );
    }
}
