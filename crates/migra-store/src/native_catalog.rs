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
    storage::{
        CatalogCommitOutcome, CatalogError, CatalogErrorCode, CatalogLocation, CatalogProfile,
        CatalogViewKind,
    },
};
use migra_core::{OperationId, ScalarSemantics, StandardScalars};
use migra_platform::local::catalog::ManagedDirectory;
use std::sync::Arc;

pub use migra_catalog::profile::BuiltinCatalogProfile;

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
        InitialCatalog {
            journal,
            catalog: &self.catalog,
            authorization,
            registration,
        }
        .create(context, mapping)
        .await
    }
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
