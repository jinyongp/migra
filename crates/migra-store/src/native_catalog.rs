//! Open actual host-registered local catalog owners without constructing fake
//! storage ports or falling back from failed open to create/upgrade.
use crate::{
    catalog::{self, CatalogSession},
    coordinator::StoreCoordinator,
    diagnostics::StoreDiagnostics,
    initialization::{
        InitializationJournal,
        files::InitialFilesAdmissionFailure,
        project_catalog::{InitialCatalog, InitialCatalogPublication, InitialCatalogRegistration},
    },
    management::preparation::ManagementPreparationJournal,
};
use migra_app::{
    execution::AuthorizationPort,
    foundation::{CallContext, UseCaseContext},
    management::InitMapping,
};
use migra_catalog::{
    Absent, CatalogCreateRequest, CatalogOpen, CatalogOpenRequest,
    sqlite::{SqliteView, native::SqliteCatalog},
};
use migra_contracts::{
    OpaqueId, Revision,
    initialization_journal::CREATION_REFERENCE,
    storage::{
        CatalogBody, CatalogCommitOutcome, CatalogError, CatalogErrorCode, CatalogKey,
        CatalogLocation, CatalogProfile, CatalogViewKind, ProjectRecordKey,
    },
};
use migra_core::{OperationId, ScalarSemantics, StandardScalars};
use migra_platform::local::catalog::ManagedDirectory;
use std::sync::Arc;

pub use migra_catalog::{profile::BuiltinCatalogProfile, sqlite::native::RecordedCreation};

pub type NativeStoreCoordinator<E> = StoreCoordinator<SqliteView, E>;
pub type NativeInitializationJournal<E> = InitializationJournal<SqliteView, E>;
pub type NativeManagementJournal<E> = ManagementPreparationJournal<SqliteView, E>;
pub type NativeInitialCatalogPublication = InitialCatalogPublication<SqliteView>;

pub struct NativeInitialCatalog {
    catalog: SqliteCatalog,
}
impl NativeInitialCatalog {
    pub fn register(locator: OpaqueId, root: Arc<ManagedDirectory>) -> Result<Self, CatalogError> {
        SqliteCatalog::from_shared_roots([(locator, root)]).map(|catalog| Self { catalog })
    }

    pub async fn create<E: StoreDiagnostics>(
        &self,
        journal: &NativeInitializationJournal<E>,
        authorization: &dyn AuthorizationPort,
        registration: &InitialCatalogRegistration,
        context: &UseCaseContext,
        mapping: &InitMapping,
    ) -> Result<NativeInitialCatalogPublication, InitialFilesAdmissionFailure> {
        // An initialization that never finished leaves a catalog with nothing
        // in it. The next one for the same project continues with it.
        let project = OpaqueId(mapping.project_id.as_str().into());
        let recorded = (self.catalog)
            .recorded_creation(
                &registration.location,
                &catalog::context(catalog::read_identity(&context.call), &context.call),
            )
            .ok()
            .flatten()
            .filter(|recorded| {
                recorded.unused
                    && recorded.view
                        == CatalogViewKind::Project {
                            project_id: project,
                        }
            });
        InitialCatalog {
            journal,
            catalog: &self.catalog,
            authorization,
            registration,
            creation: recorded
                .and_then(|recorded| StandardScalars.identity(recorded.operation.0).ok()),
        }
        .create(context, mapping)
        .await
    }
}

/// What the catalog at `location` recorded when it was created, if there is one.
pub fn recorded_creation(
    root: Arc<ManagedDirectory>,
    location: &CatalogLocation,
    call: &CallContext,
) -> Result<Option<RecordedCreation>, CatalogError> {
    SqliteCatalog::from_shared_roots([(location.root_locator.clone(), root)])?.recorded_creation(
        location,
        &catalog::context(catalog::read_identity(call), call),
    )
}

pub enum NativeCatalogMode {
    ExistingReadOnly,
    ExistingReadWrite,
    Initialize { original_operation: OperationId },
}
pub struct NativeCatalogRegistration {
    pub root: Arc<ManagedDirectory>,
    pub location: CatalogLocation,
    pub scope: CatalogViewKind,
    /// Host-selected profile for creation or admission. The opened view reports
    /// the original profile retained by a compatible catalog.
    pub profile: CatalogProfile,
}
pub enum NativeCatalogCreation {
    Committed {
        operation_id: OperationId,
        revision: Revision,
    },
    Unchanged {
        operation_id: OperationId,
        revision: Revision,
    },
}
pub struct OpenedNativeCatalog {
    session: Arc<CatalogSession<SqliteView>>,
    location: CatalogLocation,
    profile: CatalogProfile,
    creation: Option<NativeCatalogCreation>,
}
pub enum NativeCatalogOutcome {
    Opened(Box<OpenedNativeCatalog>),
    Rejected {
        error: CatalogError,
    },
    Unknown {
        operation_id: OpaqueId,
        reconcile_key: String,
    },
}
impl OpenedNativeCatalog {
    /// Read an original operation in this already opened native view. This
    /// neither creates an operation nor asserts the caller's business authority.
    pub fn observe_operation(
        &self,
        operation: OperationId,
        call: &CallContext,
    ) -> Result<migra_contracts::storage::CatalogOperationObservation, CatalogError> {
        self.session
            .lookup(operation.clone(), catalog::context(operation, call))
    }
    /// The receipt of the project that this catalog belongs to, once the
    /// initialization has written it.
    pub fn creation_receipt(
        &self,
        call: &CallContext,
    ) -> Result<Option<migra_contracts::ArtifactRef>, CatalogError> {
        let key = CatalogKey::Project {
            key: ProjectRecordKey::ArtifactNamedRef {
                name: CREATION_REFERENCE.into(),
            },
        };
        let context = catalog::context(catalog::read_identity(call), call);
        let found = self.session.read(vec![key], None, context)?;
        Ok(found.records.into_iter().find_map(|row| match row.body {
            CatalogBody::Content { payload, .. } => Some(payload),
            _ => None,
        }))
    }
    pub fn session(&self) -> &Arc<CatalogSession<SqliteView>> {
        &self.session
    }
    pub fn location(&self) -> &CatalogLocation {
        &self.location
    }
    pub fn profile(&self) -> &CatalogProfile {
        &self.profile
    }
    pub fn creation(&self) -> Option<&NativeCatalogCreation> {
        self.creation.as_ref()
    }
}
impl NativeCatalogRegistration {
    pub fn open(self, mode: NativeCatalogMode, call: &CallContext) -> NativeCatalogOutcome {
        use NativeCatalogOutcome as O;
        // Bound routing/identity fields before cloning or invoking native IO.
        let valid = |value: &str| {
            !value.is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control)
        };
        let owner = match &self.scope {
            CatalogViewKind::Runtime { owner } => owner,
            CatalogViewKind::Project { project_id } => project_id,
        };
        if !valid(&owner.0)
            || !valid(&self.location.root_locator.0)
            || self.profile.fs_profile.0 != self.root.profile_id()
        {
            return O::Rejected {
                error: catalog::failure(
                    CatalogErrorCode::Invalid,
                    "The selected native catalog registration is inconsistent.",
                ),
            };
        }
        let opener = match SqliteCatalog::from_shared_roots([(
            self.location.root_locator.clone(),
            self.root,
        )]) {
            Ok(opener) => opener,
            Err(error) => return O::Rejected { error },
        };
        let operation = match &mode {
            NativeCatalogMode::Initialize { original_operation } => original_operation.clone(),
            _ => catalog::read_identity(call),
        };
        if StandardScalars
            .identity::<migra_core::identity::Operation>(operation.as_str().into())
            .is_err()
            || operation.as_str().len() > 4096
        {
            return O::Rejected {
                error: catalog::failure(
                    CatalogErrorCode::Invalid,
                    "The native catalog operation identity is invalid.",
                ),
            };
        }
        let request = CatalogOpenRequest {
            location: self.location.clone(),
            view: self.scope.clone(),
            profile: self.profile.clone(),
            ctx: catalog::context(operation.clone(), call),
        };
        let (view, creation) = match mode {
            NativeCatalogMode::ExistingReadOnly => match opener.open_existing_read_only(request) {
                Ok(view) => (view, None),
                Err(error) => return O::Rejected { error },
            },
            NativeCatalogMode::ExistingReadWrite => {
                match opener.open_existing_read_write(request) {
                    Ok(view) => (view, None),
                    Err(error) => return O::Rejected { error },
                }
            }
            NativeCatalogMode::Initialize { original_operation } => {
                match opener.create_new(CatalogCreateRequest {
                    open: request,
                    operation_id: original_operation.clone(),
                    expected: Absent,
                }) {
                    CatalogCommitOutcome::Committed { value, revision } => (
                        value,
                        Some(NativeCatalogCreation::Committed {
                            operation_id: original_operation,
                            revision,
                        }),
                    ),
                    CatalogCommitOutcome::Unchanged { value, revision } => (
                        value,
                        Some(NativeCatalogCreation::Unchanged {
                            operation_id: original_operation,
                            revision,
                        }),
                    ),
                    CatalogCommitOutcome::Rejected { error } => return O::Rejected { error },
                    CatalogCommitOutcome::Unknown {
                        operation_id,
                        reconcile_key,
                    } => {
                        return O::Unknown {
                            operation_id,
                            reconcile_key,
                        };
                    }
                }
            }
        };
        let profile = view.profile().clone();
        O::Opened(Box::new(OpenedNativeCatalog {
            session: Arc::new(CatalogSession::new(view, self.scope)),
            location: self.location,
            profile,
            creation,
        }))
    }
}
