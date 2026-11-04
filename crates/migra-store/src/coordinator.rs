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
impl<V: CatalogView + Send, E: StoreDiagnostics> StoreCoordinator<V, E> {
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
        let value = commit.store_result.and_then(extract);
        match (value, StandardScalars.revision(revision.0)) {
            (Some(value), Ok(revision)) if unchanged => {
                MutationOutcome::Unchanged { value, revision }
            }
            (Some(value), Ok(revision)) => MutationOutcome::Committed { value, revision },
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
            CatalogOperationObservation::Committed { commit, .. } => match commit.store_result {
                Some(result) => match StandardScalars.revision(commit.generation.0) {
                    Ok(revision) => StoreOperationObservation::Committed { result, revision },
                    Err(_) => unknown(),
                },
                None => unknown(),
            },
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
