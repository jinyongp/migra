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
    storage::{ArtifactStorePort, ProjectStorePort, RuntimePinPort},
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
    pub artifacts: Arc<dyn ArtifactStorePort>,
    pub projects: Arc<dyn ProjectStorePort>,
    pub pins: Arc<dyn RuntimePinPort>,
}

impl LocalManagementStore {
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
        let records = ProjectRecords::new(project, Arc::clone(&runtime_coordinator), project_id)
            .map_err(ManagementStoreFailure::Catalog)?;
        let blobs = Arc::new(
            LocalBlobs::new(runtime_coordinator, objects)
                .map_err(ManagementStoreFailure::Catalog)?,
        );
        let artifacts = Arc::new(LocalArtifacts::new(blobs, Arc::clone(&admission)));
        let pins = Arc::new(CatalogPins::new(runtime, diagnostics, authority));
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
            artifacts,
            projects,
            pins,
        })
    }
}
