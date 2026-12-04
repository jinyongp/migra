//! Host-root initialization reservation in the real runtime operation journal.
//! This layer is below ProjectInitPort: trusted composition must register the
//! observed source root and enforce current authorization before using it.
//! No source/catalog initialization is dispatched by this reservation owner.
use crate::{
    catalog::{self, CatalogChanges},
    coordinator::StoreCoordinator,
    diagnostics::{
        StoreDiagnosticRequest, StoreDiagnosticScope, StoreDiagnostics, StoreFailureSource,
    },
};
use migra_app::foundation::{CallContext, MutationOutcome, PortError};
use migra_catalog::CatalogView;
use migra_contracts::{self as w, initialization_journal as rules, storage::*};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use std::sync::Arc;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod adoption;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod completion;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod files;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod project_catalog;
pub mod reservation;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod result;
pub mod sources;
pub mod supersession;

pub enum InitializationReservationObservation {
    NotRecorded,
    Reserved {
        original: Box<ProjectInitializationReservation>,
        revision: c::Revision,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        operation_id: c::OperationId,
    },
}
pub enum InitializationReservationOutcome {
    Original(InitializationReservationObservation),
    Conflict {
        original: Box<ProjectInitializationReservation>,
        revision: c::Revision,
    },
    Submitted(MutationOutcome<ProjectInitializationReservation>),
    SubmissionAndLookupFailed {
        original: MutationOutcome<ProjectInitializationReservation>,
        lookup: PortError,
    },
}
pub enum InitializationFileRecipeObservation {
    Unreserved {
        original: InitializationReservationObservation,
    },
    NotRecorded {
        operation_id: c::OperationId,
    },
    Bound {
        original: Box<ProjectInitializationFileRecipe>,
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
pub struct InitializationJournal<V, E> {
    runtime: Arc<StoreCoordinator<V, E>>,
    source_root: w::OpaqueId,
    slot: c::OperationId,
    scope: c::AuthorizationScope,
}
impl<V: CatalogView + Send, E: StoreDiagnostics> InitializationJournal<V, E> {
    /// `source_root` is the host registration of an actually opened source root,
    /// never an unverified repository/CLI string. Construction creates no state.
    pub fn new(
        runtime: Arc<StoreCoordinator<V, E>>,
        source_root: w::OpaqueId,
    ) -> Result<Self, CatalogError> {
        let slot = rules::source_slot(runtime.catalog.scope(), &source_root).map_err(|_| {
            catalog::failure(
                CatalogErrorCode::Invalid,
                "Initialization needs an opened runtime and registered source root.",
            )
        })?;
        let slot = StandardScalars.identity(slot.0).map_err(|_| {
            catalog::failure(
                CatalogErrorCode::Invalid,
                "The initialization journal slot is invalid.",
            )
        })?;
        let CatalogViewKind::Runtime { owner } = runtime.catalog.scope() else {
            unreachable!("source slot admitted runtime scope")
        };
        let scope = c::AuthorizationScope::ProjectInitialization {
            host_id: StandardScalars.identity(owner.0.clone()).map_err(|_| {
                catalog::failure(
                    CatalogErrorCode::Invalid,
                    "Invalid registered host identity.",
                )
            })?,
            source_root: StandardScalars
                .identity(source_root.0.clone())
                .map_err(|_| {
                    catalog::failure(
                        CatalogErrorCode::Invalid,
                        "Invalid registered source identity.",
                    )
                })?,
        };
        Ok(Self {
            runtime,
            source_root,
            slot,
            scope,
        })
    }
    pub fn scope(&self) -> &c::AuthorizationScope {
        &self.scope
    }
    pub fn slot(&self) -> &c::OperationId {
        &self.slot
    }
    /// Restore the complete original recipe from native metadata without
    /// rerunning a template/compiler or reading current source files.
    pub fn observe_files(
        &self,
        call: &CallContext,
    ) -> Result<InitializationFileRecipeObservation, PortError> {
        use InitializationFileRecipeObservation as O;
        let (mapping, revision) = match self.observe(call)? {
            InitializationReservationObservation::Reserved { original, revision } => {
                (original, revision)
            }
            original => return Ok(O::Unreserved { original }),
        };
        let root = StandardScalars
            .identity(mapping.operation_id.0.clone())
            .map_err(|_| self.corrupt(call, &self.slot))?;
        let operation = crate::bridge::child(&root, "initial-files-bound");
        Ok(match self.runtime.lookup(operation.clone(), call)? {
            CatalogOperationObservation::NotRecorded {} => O::NotRecorded {
                operation_id: operation,
            },
            CatalogOperationObservation::Committed { commit, .. } => {
                let Some(StoreOperationResult::RequestReserved { request }) =
                    commit.store_result.map(|result| *result)
                else {
                    return Err(self.corrupt(call, &operation));
                };
                let StorageRequestDocument::ProjectInitializationFiles { recipe } = *request else {
                    return Err(self.corrupt(call, &operation));
                };
                if recipe.reservation != *mapping
                    || recipe.reservation_revision.0 != revision.as_str()
                    || rules::files_meaning(
                        &recipe.reservation,
                        &recipe.reservation_revision,
                        &recipe.files,
                    )
                    .map(|meaning| meaning.digest != recipe.bound_meaning_digest)
                    .unwrap_or(true)
                {
                    return Err(self.corrupt(call, &operation));
                }
                O::Bound {
                    original: Box::new(recipe),
                    revision: StandardScalars
                        .revision(commit.generation.0)
                        .map_err(|_| self.corrupt(call, &operation))?,
                }
            }
            CatalogOperationObservation::Rejected { error, .. } => O::Rejected {
                operation_id: operation.clone(),
                error: self.runtime.error(error, Some(operation), call),
            },
            CatalogOperationObservation::Unknown { operation_id } => {
                if operation_id.0 != operation.as_str() {
                    return Err(self.corrupt(call, &operation));
                }
                O::Unknown {
                    operation_id: operation,
                }
            }
        })
    }
    fn invalid(&self, call: &CallContext, code: CatalogErrorCode) -> PortError {
        self.runtime.diagnostics.issue(StoreDiagnosticRequest {
            source: StoreFailureSource::Catalog(catalog::failure(
                code,
                "The initialization reservation does not match this registered journal.",
            )),
            scope: StoreDiagnosticScope::Catalog,
            phase: c::Phase::BeforeDispatch,
            operation_id: Some(self.slot.clone()),
            subject: None,
            call: call.clone(),
        })
    }
    fn corrupt(&self, call: &CallContext, operation: &c::OperationId) -> PortError {
        self.runtime.error_at(
            catalog::failure(
                CatalogErrorCode::Corrupt,
                "The original initialization journal record is inconsistent.",
            ),
            Some(operation.clone()),
            c::Phase::Observation,
            call,
        )
    }
    fn observe_first(
        &self,
        call: &CallContext,
    ) -> Result<InitializationReservationObservation, PortError> {
        use InitializationReservationObservation as O;
        Ok(match self.runtime.lookup(self.slot.clone(), call)? {
            CatalogOperationObservation::NotRecorded {} => O::NotRecorded,
            CatalogOperationObservation::Committed { commit, .. } => {
                let Some(StoreOperationResult::RequestReserved { request }) =
                    commit.store_result.map(|result| *result)
                else {
                    return Err(self.corrupt(call, &self.slot));
                };
                let StorageRequestDocument::ProjectInitialization { reservation } = *request else {
                    return Err(self.corrupt(call, &self.slot));
                };
                if reservation.source_root != self.source_root
                    || rules::validate(&reservation).is_err()
                {
                    return Err(self.corrupt(call, &self.slot));
                }
                let revision = StandardScalars
                    .revision(commit.generation.0)
                    .map_err(|_| self.corrupt(call, &self.slot))?;
                O::Reserved {
                    original: Box::new(reservation),
                    revision,
                }
            }
            CatalogOperationObservation::Rejected { error, .. } => O::Rejected {
                error: self.runtime.error(error, Some(self.slot.clone()), call),
            },
            CatalogOperationObservation::Unknown { operation_id } => {
                if operation_id.0 != self.slot.as_str() {
                    return Err(self.corrupt(call, &self.slot));
                }
                O::Unknown {
                    operation_id: self.slot.clone(),
                }
            }
        })
    }
    fn original(
        &self,
        observation: InitializationReservationObservation,
        proposed: &ProjectInitializationReservation,
    ) -> InitializationReservationOutcome {
        match observation {
            InitializationReservationObservation::Reserved { original, revision }
                if !rules::same_intent(&original, proposed) =>
            {
                InitializationReservationOutcome::Conflict { original, revision }
            }
            original => InitializationReservationOutcome::Original(original),
        }
    }
    /// Observe before submitting. A concurrent winner is returned with its real
    /// IDs/revision; uncertainty is never treated as absence or retried.
    pub fn reserve(
        &self,
        proposed: ProjectInitializationReservation,
        call: &CallContext,
    ) -> Result<InitializationReservationOutcome, PortError> {
        use InitializationReservationOutcome as O;
        if proposed.source_root != self.source_root || rules::validate(&proposed).is_err() {
            return Err(self.invalid(call, CatalogErrorCode::Invalid));
        }
        let observation = self.observe(call)?;
        if !matches!(
            observation,
            InitializationReservationObservation::NotRecorded
        ) {
            return Ok(self.original(observation, &proposed));
        }
        let outcome = self.runtime.run(
            self.slot.clone(),
            CatalogChanges {
                request_digest: Some(proposed.intent_digest.clone()),
                store_result: Some(CatalogResultTemplate::Fixed {
                    result: Box::new(StoreOperationResult::RequestReserved {
                        request: Box::new(StorageRequestDocument::ProjectInitialization {
                            reservation: proposed.clone(),
                        }),
                    }),
                }),
                ..Default::default()
            },
            call,
            |result| match result {
                StoreOperationResult::RequestReserved { request } => match *request {
                    StorageRequestDocument::ProjectInitialization { reservation }
                        if reservation == proposed =>
                    {
                        Some(reservation)
                    }
                    _ => None,
                },
                _ => None,
            },
        );
        // A rejected competing proposal can race a successfully committed
        // original. This is one observation, never another submission.
        if matches!(outcome, MutationOutcome::Rejected { .. }) {
            return Ok(match self.observe(call) {
                Ok(InitializationReservationObservation::NotRecorded) => O::Submitted(outcome),
                Ok(original) => self.original(original, &proposed),
                Err(lookup) => O::SubmissionAndLookupFailed {
                    original: outcome,
                    lookup,
                },
            });
        }
        Ok(O::Submitted(outcome))
    }
}
