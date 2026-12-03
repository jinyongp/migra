//! Local management ports share the same opened catalog sessions, byte owner,
//! fixed admission profile and diagnostic archive. Opening/creating roots and
//! granting current authorization remain responsibilities of trusted host setup.
pub mod preparation;
use crate::{
    admission::ContextualArtifactAdmission,
    artifacts::LocalArtifacts,
    blobs::LocalBlobs,
    catalog::CatalogSession,
    coordinator::StoreCoordinator,
    diagnostics::StoreDiagnostics,
    objects::ObjectBytes,
    pins::CatalogPins,
    projects::{LocalProjects, ProjectRecords},
};
use migra_app::{
    foundation::{CallContext, PortError},
    project_requests::ProjectRequestCodec,
    storage::{ArtifactStorePort, ProjectStorePort, PrunePort, RuntimePinPort, SourceSnapshotPort},
};
use migra_catalog::CatalogView;
use migra_contracts::{
    codec::CodecFailure,
    commands::CodecError,
    diagnostic_archive::DiagnosticArchive,
    storage::{CatalogError, PinOwner},
};
use migra_core::{ArtifactRef, ProjectId};
use std::sync::Arc;

pub enum ManagementStoreFailure {
    Catalog(CatalogError),
    Port(PortError),
}
/// This attenuates the project port. Artifact/pin capabilities additionally
/// depend on the actual opened native owners and use-case authorization.
pub enum ProjectPortAccess {
    ReadOnly,
    Write { owner: PinOwner },
}

/// Registration contains opened owners, never repository-selected paths. The
/// supplied authority and lock owner must already have been authenticated by
/// host setup. References alone are neither authentication nor retention proof.
pub struct ManagementStoreRegistration<P, R, E: StoreDiagnostics, F, M> {
    pub project: Arc<CatalogSession<P>>,
    pub runtime: Arc<CatalogSession<R>>,
    pub project_id: ProjectId,
    pub objects: Arc<ObjectBytes<E>>,
    pub diagnostics: Arc<E>,
    pub authority: ArtifactRef,
    pub admission: Arc<ContextualArtifactAdmission<F, M>>,
    pub request_codec: ProjectRequestCodec,
    pub archive: Arc<DiagnosticArchive>,
    pub project_access: ProjectPortAccess,
}

/// Only the implemented management capabilities are exposed. This does not
/// assert ArchivePort, full StorePorts, authorization or native conformance.
pub struct LocalManagementStore {
    project_id: ProjectId,
    authority: ArtifactRef,
    owner: Option<PinOwner>,
    publication_revision: Arc<PublicationRevision>,
    resource_observation: Arc<ResourceObservation>,
    runtime_revision: Arc<RuntimeRevision>,
    pub artifacts: Arc<dyn ArtifactStorePort>,
    pub projects: Arc<dyn ProjectStorePort>,
    pub pins: Arc<dyn RuntimePinPort>,
    pub prune: Arc<dyn PrunePort>,
    pub sources: Option<Arc<dyn SourceSnapshotPort>>,
    pub source_writes: Option<Arc<dyn migra_app::storage::SourceWritePort>>,
}
type PublicationRevision = dyn Fn(
        &migra_contracts::storage::StoredClosure,
        &CallContext,
    ) -> Result<migra_core::ExpectedRevision, PortError>
    + Send
    + Sync;
type ResourceObservation = dyn Fn(
        &migra_contracts::storage::ResourceSubject,
        &CallContext,
    ) -> Result<Option<migra_contracts::storage::ResourceRecord>, PortError>
    + Send
    + Sync;
type RuntimeRevision =
    dyn Fn(&CallContext) -> Result<migra_contracts::Revision, PortError> + Send + Sync;

impl LocalManagementStore {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn authority(&self) -> &ArtifactRef {
        &self.authority
    }
    pub fn project_owner(&self) -> Option<&PinOwner> {
        self.owner.as_ref()
    }
    pub fn runtime_revision(
        &self,
        call: &CallContext,
    ) -> Result<migra_contracts::Revision, PortError> {
        (self.runtime_revision)(call)
    }
    /// Current materialization, not retention or authority proof. Reuse binds
    /// an exact revision and the same immutable dependency graph.
    pub fn publication_expected(
        &self,
        closure: &migra_contracts::storage::StoredClosure,
        call: &CallContext,
    ) -> Result<migra_core::ExpectedRevision, PortError> {
        (self.publication_revision)(closure, call)
    }
    pub fn observe_resource(
        &self,
        subject: &migra_contracts::storage::ResourceSubject,
        call: &CallContext,
    ) -> Result<Option<migra_contracts::storage::ResourceRecord>, PortError> {
        (self.resource_observation)(subject, call)
    }
    /// Composition performs no IO and creates no catalog or source file. Every
    /// operation subsequently follows the existing durable provider path.
    pub fn compose<P, R, E, F, M>(
        registration: ManagementStoreRegistration<P, R, E, F, M>,
        call: &CallContext,
    ) -> Result<Self, ManagementStoreFailure>
    where
        P: CatalogView + Send + 'static,
        R: CatalogView + Send + 'static,
        E: StoreDiagnostics + 'static,
        F: Fn(CodecFailure) -> CodecError + Send + Sync + 'static,
        M: Fn(CodecFailure, &ArtifactRef, &CallContext) -> PortError + Send + Sync + 'static,
    {
        Self::compose_with_sources(registration, vec![], call)
    }
    pub fn compose_with_sources<P, R, E, F, M>(
        registration: ManagementStoreRegistration<P, R, E, F, M>,
        roots: Vec<(
            migra_core::SourceRootId,
            crate::snapshots::SourceRootBinding,
        )>,
        call: &CallContext,
    ) -> Result<Self, ManagementStoreFailure>
    where
        P: CatalogView + Send + 'static,
        R: CatalogView + Send + 'static,
        E: StoreDiagnostics + 'static,
        F: Fn(CodecFailure) -> CodecError + Send + Sync + 'static,
        M: Fn(CodecFailure, &ArtifactRef, &CallContext) -> PortError + Send + Sync + 'static,
    {
        Self::compose_with_source_access(registration, roots, false, call)
    }
    pub fn compose_with_source_access<P, R, E, F, M>(
        registration: ManagementStoreRegistration<P, R, E, F, M>,
        roots: Vec<(
            migra_core::SourceRootId,
            crate::snapshots::SourceRootBinding,
        )>,
        source_writable: bool,
        call: &CallContext,
    ) -> Result<Self, ManagementStoreFailure>
    where
        P: CatalogView + Send + 'static,
        R: CatalogView + Send + 'static,
        E: StoreDiagnostics + 'static,
        F: Fn(CodecFailure) -> CodecError + Send + Sync + 'static,
        M: Fn(CodecFailure, &ArtifactRef, &CallContext) -> PortError + Send + Sync + 'static,
    {
        let ManagementStoreRegistration {
            project,
            runtime,
            project_id,
            objects,
            diagnostics,
            authority,
            admission,
            request_codec,
            archive,
            project_access,
        } = registration;
        let project_session = Arc::clone(&project);
        let project = Arc::new(StoreCoordinator::new(
            project,
            Arc::clone(&diagnostics),
            authority.clone(),
        ));
        let runtime_coordinator = Arc::new(StoreCoordinator::new(
            Arc::clone(&runtime),
            Arc::clone(&diagnostics),
            authority.clone(),
        ));
        // Reject foreign project/runtime scopes before exposing any port.
        let records = ProjectRecords::new(
            project,
            Arc::clone(&runtime_coordinator),
            project_id.clone(),
        )
        .map_err(ManagementStoreFailure::Catalog)?;
        let blobs = Arc::new(
            LocalBlobs::new(runtime_coordinator.clone(), objects)
                .map_err(ManagementStoreFailure::Catalog)?,
        );
        let resource_owner = blobs.clone();
        let observation_owner = blobs.clone();
        let revision_owner = runtime_coordinator.clone();
        let runtime_revision = Arc::new(move |call: &CallContext| {
            let catalog = &revision_owner.catalog;
            catalog
                .read(
                    vec![],
                    None,
                    crate::catalog::context(crate::catalog::read_identity(call), call),
                )
                .map(|snapshot| snapshot.generation)
                .map_err(|error| revision_owner.error(error, None, call))
        });
        let resource_observation: Arc<ResourceObservation> =
            Arc::new(move |subject, call| observation_owner.current(subject, call));
        let publication_revision: Arc<PublicationRevision> = Arc::new(move |closure, call| {
            use migra_contracts::storage::{CatalogErrorCode, ResourceState, ResourceSubject};
            let subject = ResourceSubject::Artifact {
                artifact: closure.root.clone(),
            };
            let Some(current) = resource_owner.current(&subject, call)? else {
                return Ok(migra_core::ExpectedRevision::Absent);
            };
            if matches!(current.state, ResourceState::Available {})
                && current.closure_members != crate::closure::members(closure)
            {
                return Err(runtime_coordinator.invalid(
                    CatalogErrorCode::Conflict,
                    "The existing artifact has a different retained dependency graph.",
                    None,
                    call,
                ));
            }
            migra_contracts::raw_core::revision(&current.revision)
                .map(|revision| migra_core::ExpectedRevision::Exact { revision })
                .map_err(|_| {
                    runtime_coordinator.invalid(
                        CatalogErrorCode::Corrupt,
                        "The existing artifact has an invalid resource revision.",
                        None,
                        call,
                    )
                })
        });
        if roots.iter().any(|(_, root)| root.project_id != project_id) {
            return Err(ManagementStoreFailure::Catalog(crate::catalog::failure(
                migra_contracts::storage::CatalogErrorCode::Invalid,
                "Source roots must belong to the registered project.",
            )));
        }
        let artifacts = Arc::new(LocalArtifacts::new(blobs.clone(), Arc::clone(&admission)));
        let prune = Arc::new(crate::prune::LocalPrune::new(
            artifacts.clone(),
            crate::retention::RetentionLimits {
                page_size: 128,
                max_pages: 64,
                max_records: 8192,
                max_bytes: 16 * 1024 * 1024,
                max_edges: 65536,
            },
        ));
        let (sources, source_writes): (
            Option<Arc<dyn SourceSnapshotPort>>,
            Option<Arc<dyn migra_app::storage::SourceWritePort>>,
        ) = if roots.is_empty() {
            (None, None)
        } else {
            let snapshots = Arc::new(
                crate::snapshots::SourceSnapshots::new(
                    blobs.clone(),
                    artifacts.clone(),
                    roots.clone(),
                )
                .map_err(ManagementStoreFailure::Catalog)?,
            );
            let writes =
                if source_writable && matches!(project_access, ProjectPortAccess::Write { .. }) {
                    Some(Arc::new(
                        crate::source_writes::SourceWrites::new(
                            blobs,
                            project_session,
                            snapshots.clone(),
                            roots,
                        )
                        .map_err(ManagementStoreFailure::Catalog)?,
                    )
                        as Arc<dyn migra_app::storage::SourceWritePort>)
                } else {
                    None
                };
            (Some(snapshots), writes)
        };
        let pins = Arc::new(CatalogPins::new(runtime, diagnostics, authority.clone()));
        let owner = match &project_access {
            ProjectPortAccess::ReadOnly => None,
            ProjectPortAccess::Write { owner } => Some(owner.clone()),
        };
        let projects = Arc::new(
            match project_access {
                ProjectPortAccess::ReadOnly => LocalProjects::read_only(
                    records,
                    Arc::clone(&artifacts),
                    Arc::clone(&pins),
                    admission,
                    request_codec,
                    archive,
                    call,
                ),
                ProjectPortAccess::Write { owner } => LocalProjects::new(
                    records,
                    Arc::clone(&artifacts),
                    Arc::clone(&pins),
                    admission,
                    request_codec,
                    archive,
                    owner,
                    call,
                ),
            }
            .map_err(ManagementStoreFailure::Port)?,
        );
        Ok(Self {
            project_id,
            authority,
            owner,
            publication_revision,
            resource_observation,
            runtime_revision,
            artifacts,
            projects,
            pins,
            prune,
            sources,
            source_writes,
        })
    }
}
