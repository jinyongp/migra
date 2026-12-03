//! Project composition from the source's actual completed native
//! initialization. A repository project ID or serialized receipt is not a grant.
use crate::local_initialization::{InitializationHostFailure, LocalInitializationHost};
use migra_app::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationQuery, DeniedVerdict, IdentityHandle,
    },
    foundation::{CallContext, PortError, UseCaseContext},
};
use migra_contracts::{
    self as w, commands::ArtifactDocument, project_creation::FrozenProjectCreation,
    storage::CatalogViewKind,
};
use migra_core::{
    AuthorizationAction, AuthorizationLimits, AuthorizationScope, AuthorizationSnapshot,
    ManagementAction, ProjectId,
};
use migra_host::{
    authorization::{AuthorizationFault, PolicyAuthorization},
    local_authorization::{
        LocalAuthorizationFault, LocalAuthorizationRegistration, LocalAuthorizationSource,
    },
};
use migra_platform::{NativePath, PlatformError, RootMode};
use migra_store::{
    diagnostics::StoreDiagnostics,
    initialization::completion::{InitialCompletionFailure, InitialCompletionObservation},
    native_catalog::{
        NativeCatalogMode, NativeCatalogOutcome, NativeCatalogRegistration,
        NativeManagementJournal, OpenedNativeCatalog,
    },
    objects::ObjectBytes,
};
use std::sync::Arc;

pub enum LocalProjectReadFailure {
    Host(InitializationHostFailure),
    Completion(InitialCompletionFailure),
    Incomplete(Box<InitialCompletionObservation>),
    WrongScope,
    Scalar(w::codec::CodecFailure),
    Source(LocalAuthorizationFault),
    Port(PortError),
    Denied {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: DeniedVerdict,
    },
    Catalog(Box<NativeCatalogOutcome>),
    Objects(PlatformError),
    Store(migra_store::management::ManagementStoreFailure),
}
pub struct LocalProjectOwner<S, P> {
    bootstrap: LocalInitializationHost<S, P>,
    project_id: ProjectId,
    original: FrozenProjectCreation,
    project: OpenedNativeCatalog,
    source: Arc<LocalAuthorizationSource<S>>,
    authorization: PolicyAuthorization<LocalAuthorizationSource<S>, P>,
    identity: IdentityHandle,
    call: CallContext,
    access: ProjectAccess,
}
/// Existing read frontend name; `open` always selects physical read-only owners.
pub type LocalProjectReader<S, P> = LocalProjectOwner<S, P>;
#[derive(Clone, Copy)]
pub(crate) enum ProjectAccess {
    Read,
    Manage(ManagementAction),
}
impl ProjectAccess {
    fn actions(self) -> Vec<AuthorizationAction> {
        let mut actions = vec![AuthorizationAction::Read];
        if let Self::Manage(operation) = self {
            actions.push(AuthorizationAction::Management { operation });
        }
        actions
    }
}
impl<S, P> LocalProjectOwner<S, P>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    /// The diagnostic factory binds the real observed authority. It must issue
    /// actual contextual diagnostics; it receives no repository-selected grant.
    pub async fn open<E, D>(
        source_path: NativePath,
        state_path: NativePath,
        call: CallContext,
        source_errors: S,
        policy_errors: P,
        diagnostics: D,
    ) -> Result<Self, LocalProjectReadFailure>
    where
        E: StoreDiagnostics,
        D: Fn(&migra_core::ArtifactRef, &CallContext) -> Result<Arc<E>, PortError>,
    {
        Self::open_access(
            source_path,
            state_path,
            call,
            source_errors,
            policy_errors,
            diagnostics,
            ProjectAccess::Read,
        )
        .await
    }
    /// Explicit management composition; missing native owners are never
    /// initialized. Current local ownership authorizes this exact action.
    pub async fn open_management<E, D>(
        source_path: NativePath,
        state_path: NativePath,
        call: CallContext,
        source_errors: S,
        policy_errors: P,
        diagnostics: D,
    ) -> Result<Self, LocalProjectReadFailure>
    where
        E: StoreDiagnostics,
        D: Fn(&migra_core::ArtifactRef, &CallContext) -> Result<Arc<E>, PortError>,
    {
        Self::open_access(
            source_path,
            state_path,
            call,
            source_errors,
            policy_errors,
            diagnostics,
            ProjectAccess::Manage(ManagementAction::ManageEnvironment),
        )
        .await
    }
    pub async fn open_context_management<E, D>(
        source_path: NativePath,
        state_path: NativePath,
        call: CallContext,
        source_errors: S,
        policy_errors: P,
        diagnostics: D,
    ) -> Result<Self, LocalProjectReadFailure>
    where
        E: StoreDiagnostics,
        D: Fn(&migra_core::ArtifactRef, &CallContext) -> Result<Arc<E>, PortError>,
    {
        Self::open_access(
            source_path,
            state_path,
            call,
            source_errors,
            policy_errors,
            diagnostics,
            ProjectAccess::Manage(ManagementAction::ManageContext),
        )
        .await
    }
    pub(crate) async fn open_target_management<E, D>(
        source_path: NativePath,
        state_path: NativePath,
        call: CallContext,
        source_errors: S,
        policy_errors: P,
        diagnostics: D,
    ) -> Result<Self, LocalProjectReadFailure>
    where
        E: StoreDiagnostics,
        D: Fn(&migra_core::ArtifactRef, &CallContext) -> Result<Arc<E>, PortError>,
    {
        Self::open_access(
            source_path,
            state_path,
            call,
            source_errors,
            policy_errors,
            diagnostics,
            ProjectAccess::Manage(ManagementAction::ManageTarget),
        )
        .await
    }
    pub(crate) async fn open_binding_management<E, D>(
        source_path: NativePath,
        state_path: NativePath,
        call: CallContext,
        source_errors: S,
        policy_errors: P,
        diagnostics: D,
    ) -> Result<Self, LocalProjectReadFailure>
    where
        E: StoreDiagnostics,
        D: Fn(&migra_core::ArtifactRef, &CallContext) -> Result<Arc<E>, PortError>,
    {
        Self::open_access(
            source_path,
            state_path,
            call,
            source_errors,
            policy_errors,
            diagnostics,
            ProjectAccess::Manage(ManagementAction::ManageBinding),
        )
        .await
    }
    pub(crate) async fn open_draft_management<E, D>(
        source_path: NativePath,
        state_path: NativePath,
        call: CallContext,
        source_errors: S,
        policy_errors: P,
        diagnostics: D,
    ) -> Result<Self, LocalProjectReadFailure>
    where
        E: StoreDiagnostics,
        D: Fn(&migra_core::ArtifactRef, &CallContext) -> Result<Arc<E>, PortError>,
    {
        Self::open_access(
            source_path,
            state_path,
            call,
            source_errors,
            policy_errors,
            diagnostics,
            ProjectAccess::Manage(ManagementAction::EditSource),
        )
        .await
    }
    pub(crate) async fn open_access<E, D>(
        source_path: NativePath,
        state_path: NativePath,
        call: CallContext,
        source_errors: S,
        policy_errors: P,
        diagnostics: D,
        access: ProjectAccess,
    ) -> Result<Self, LocalProjectReadFailure>
    where
        E: StoreDiagnostics,
        D: Fn(&migra_core::ArtifactRef, &CallContext) -> Result<Arc<E>, PortError>,
    {
        use LocalProjectReadFailure as F;
        let bootstrap = match access {
            ProjectAccess::Read => {
                LocalInitializationHost::open_history(
                    source_path,
                    state_path,
                    call.clone(),
                    None,
                    source_errors.clone(),
                    policy_errors.clone(),
                )
                .await
            }
            ProjectAccess::Manage(_) => {
                LocalInitializationHost::open_existing(
                    source_path,
                    state_path,
                    call.clone(),
                    None,
                    source_errors.clone(),
                    policy_errors.clone(),
                )
                .await
            }
        }
        .map_err(F::Host)?;
        let context = bootstrap.authorize().await.map_err(F::Host)?;
        let errors = diagnostics(&context.actor.policy, &call).map_err(F::Port)?;
        let journal = bootstrap.history(errors).await.map_err(F::Host)?;
        let observed = journal.observe_completion(&call).map_err(F::Completion)?;
        let InitialCompletionObservation::Completed {
            receipt: original, ..
        } = observed
        else {
            return Err(F::Incomplete(Box::new(observed)));
        };
        let ArtifactDocument::ProjectCreation(receipt) = original.document() else {
            return Err(F::WrongScope);
        };
        let expected_catalog = receipt.catalog.clone();
        let project_id: ProjectId =
            w::raw_core::identity(&receipt.reservation.project_id).map_err(F::Scalar)?;
        if receipt.reservation.source_root.0 != bootstrap.roots().source_id().as_str() {
            return Err(F::WrongScope);
        }
        let location =
            w::initialization_journal::project_catalog_location(&receipt.reservation.project_id)
                .map_err(|cause| F::Scalar(cause.code.into()))?;
        let root_operation =
            w::raw_core::identity(&receipt.reservation.operation_id).map_err(F::Scalar)?;
        let creation_operation =
            migra_store::initialization::project_catalog::creation_operation(&root_operation);
        let scope = AuthorizationScope::Project {
            project_id: project_id.clone(),
        };
        let source = Arc::new(
            LocalAuthorizationSource::new(
                LocalAuthorizationRegistration {
                    scope: scope.clone(),
                    root: bootstrap.roots().state().clone(),
                    management: match access {
                        ProjectAccess::Read => vec![],
                        ProjectAccess::Manage(operation) => {
                            vec![operation]
                        }
                    },
                    max_observations: 256,
                    max_path_segments: 4096,
                },
                call.clone(),
                source_errors,
            )
            .map_err(F::Source)?,
        );
        let authorization = PolicyAuthorization::new(
            source.clone(),
            AuthorizationLimits {
                max_rules: 8,
                max_actions: 2,
                max_evidence: 8,
            },
            policy_errors,
        );
        let identity = authorization
            .authenticate_current(&call)
            .await
            .map_err(F::Port)?;
        match authorization
            .authorize(AuthorizationQuery {
                ctx: &call,
                identity: &identity,
                scope,
                actions: access.actions(),
            })
            .await
            .map_err(F::Port)?
        {
            AuthorizationDecision::Allowed { .. } => {}
            AuthorizationDecision::Denied { snapshot, verdict } => {
                return Err(F::Denied { snapshot, verdict });
            }
        };
        let project = match (NativeCatalogRegistration {
            root: bootstrap.roots().state().clone(),
            location: location.clone(),
            scope: CatalogViewKind::Project {
                project_id: receipt.reservation.project_id.clone(),
            },
            profile: bootstrap.runtime().profile().clone(),
        })
        .open(
            match access {
                ProjectAccess::Read => NativeCatalogMode::ExistingReadOnly,
                ProjectAccess::Manage(_) => NativeCatalogMode::ExistingReadWrite,
            },
            &call,
        ) {
            NativeCatalogOutcome::Opened(project) => project,
            original => return Err(F::Catalog(Box::new(original))),
        };
        let w::storage::CatalogOperationObservation::Committed { commit, .. } = project
            .observe_operation(creation_operation.clone(), &call)
            .map_err(|error| F::Catalog(Box::new(NativeCatalogOutcome::Rejected { error })))?
        else {
            return Err(F::WrongScope);
        };
        if !commit.changed.is_empty()
            || !commit.observed.is_empty()
            || commit.store_result.is_some()
            || commit.result_ref.is_some()
        {
            return Err(F::WrongScope);
        }
        // Reconstruct only actual native creator facts and fixed catalog assets.
        // Matching the recorded digest proves descriptor identity, not blob
        // availability, live retention or permission to execute a migration.
        let registry = w::registry::BuiltinRegistry::load(|cause: w::codec::CodecFailure| {
            w::commands::CodecError {
                code: cause.code,
                diagnostics: vec![],
            }
        })
        .map_err(|cause| F::Scalar(cause.code.into()))?;
        let descriptor = w::project_creation::ProjectCreationCodec::new(&registry)
            .catalog(
                &w::storage::ProjectCatalogDescriptor {
                    kind: w::storage::ProjectCatalogDescriptorKind::ProjectCatalog,
                    format_version: 1,
                    project_id: receipt.reservation.project_id.clone(),
                    host_id: w::OpaqueId(bootstrap.roots().host_id().as_str().into()),
                    host_authority: receipt.reservation.host_authority.clone(),
                    location,
                    profile: project.profile().clone(),
                    schemas: bootstrap.builtin_catalog_assets().schemas().clone(),
                    creation_operation_id: w::OpaqueId(creation_operation.as_str().into()),
                    creation_revision: commit.generation,
                },
                w::commands::CodecLimits {
                    max_bytes: w::UInt64Decimal("1048576".into()),
                    max_depth: 64,
                    max_items: w::UInt64Decimal("65536".into()),
                },
            )
            .map_err(|cause| F::Scalar(cause.code.into()))?;
        if descriptor.artifact() != &expected_catalog {
            return Err(F::WrongScope);
        }
        Ok(Self {
            bootstrap,
            project_id,
            original,
            project,
            source,
            authorization,
            identity,
            call,
            access,
        })
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn project(&self) -> &OpenedNativeCatalog {
        &self.project
    }
    pub fn runtime(&self) -> &OpenedNativeCatalog {
        self.bootstrap.runtime()
    }
    pub fn roots(&self) -> &migra_host::local_roots::RegisteredLocalRoots {
        self.bootstrap.roots()
    }
    /// Historical metadata, without a live-retention or execution grant.
    pub fn creation(&self) -> &FrozenProjectCreation {
        &self.original
    }
    pub fn authorization(&self) -> &PolicyAuthorization<LocalAuthorizationSource<S>, P> {
        &self.authorization
    }
    pub fn policy_source(&self) -> &LocalAuthorizationSource<S> {
        &self.source
    }
    pub(crate) fn shared_policy_source(&self) -> Arc<LocalAuthorizationSource<S>> {
        Arc::clone(&self.source)
    }
    /// Scoped native ancestry over the same runtime session; never global
    /// absence proof or permission to submit another initialization.
    pub async fn initialization_request<E, D>(
        &self,
        request_id: &migra_core::RequestId,
        diagnostics: D,
    ) -> Result<
        migra_store::initialization::supersession::InitializationRequestObservation,
        LocalProjectReadFailure,
    >
    where
        E: StoreDiagnostics,
        D: Fn(&migra_core::ArtifactRef, &CallContext) -> Result<Arc<E>, PortError>,
    {
        let context = self
            .bootstrap
            .authorize()
            .await
            .map_err(LocalProjectReadFailure::Host)?;
        let errors = diagnostics(&context.actor.policy, &context.call)
            .map_err(LocalProjectReadFailure::Port)?;
        let journal = self
            .bootstrap
            .history(errors)
            .await
            .map_err(LocalProjectReadFailure::Host)?;
        journal
            .find_request(request_id, &context.call)
            .map_err(LocalProjectReadFailure::Port)
    }
    pub async fn authorize(&self) -> Result<UseCaseContext, LocalProjectReadFailure> {
        use LocalProjectReadFailure as F;
        match self
            .authorization
            .authorize(AuthorizationQuery {
                ctx: &self.call,
                identity: &self.identity,
                scope: AuthorizationScope::Project {
                    project_id: self.project_id.clone(),
                },
                actions: self.access.actions(),
            })
            .await
            .map_err(F::Port)?
        {
            AuthorizationDecision::Allowed {
                handle, snapshot, ..
            } => Ok(UseCaseContext {
                call: self.call.clone(),
                auth: handle,
                actor: snapshot.actor,
            }),
            AuthorizationDecision::Denied { snapshot, verdict } => {
                Err(F::Denied { snapshot, verdict })
            }
        }
    }
    pub async fn objects<E: StoreDiagnostics + 'static>(
        &self,
        diagnostics: Arc<E>,
    ) -> Result<Arc<ObjectBytes<E>>, LocalProjectReadFailure> {
        let context = self.authorize().await?;
        let root = self
            .roots()
            .state()
            .open_private_child(
                "objects",
                match self.access {
                    ProjectAccess::Read => RootMode::ExistingReadOnly,
                    ProjectAccess::Manage(_) => RootMode::ExistingReadWrite,
                },
                &crate::local_initialization::native(&context.call),
            )
            .map_err(LocalProjectReadFailure::Objects)?;
        Ok(Arc::new(ObjectBytes::new(root, diagnostics)))
    }

    pub(crate) async fn explicit_outputs<E: StoreDiagnostics + 'static>(
        &self,
        diagnostics: Arc<E>,
        locator: migra_core::OutputRootId,
        directory: Arc<migra_platform::unix::source::SourceDirectory>,
    ) -> Result<impl migra_app::storage::ExplicitOutputPort, LocalProjectReadFailure> {
        use LocalProjectReadFailure as F;
        if !matches!(
            self.access,
            ProjectAccess::Manage(ManagementAction::WriteOutput)
        ) {
            return Err(F::WrongScope);
        }
        let context = self.authorize().await?;
        let objects = self.objects(diagnostics.clone()).await?;
        let catalog = Arc::new(migra_store::coordinator::StoreCoordinator::new(
            self.runtime().session().clone(),
            diagnostics,
            context.actor.policy,
        ));
        let blobs = migra_store::blobs::LocalBlobs::new(catalog, objects).map_err(|error| {
            F::Store(migra_store::management::ManagementStoreFailure::Catalog(
                error,
            ))
        })?;
        migra_store::outputs::LocalOutputs::new(Arc::new(blobs), [(locator, directory)]).map_err(
            |error| {
                F::Store(migra_store::management::ManagementStoreFailure::Catalog(
                    error,
                ))
            },
        )
    }
    pub async fn stores<E, F, M>(
        &self,
        diagnostics: Arc<E>,
        admission: Arc<migra_store::admission::ContextualArtifactAdmission<F, M>>,
        request_codec: migra_app::project_requests::ProjectRequestCodec,
        archive: Arc<w::diagnostic_archive::DiagnosticArchive>,
    ) -> Result<migra_store::management::LocalManagementStore, LocalProjectReadFailure>
    where
        E: StoreDiagnostics + 'static,
        F: Fn(w::codec::CodecFailure) -> w::commands::CodecError + Send + Sync + 'static,
        M: Fn(w::codec::CodecFailure, &migra_core::ArtifactRef, &CallContext) -> PortError
            + Send
            + Sync
            + 'static,
    {
        let context = self.authorize().await?;
        let objects = self.objects(diagnostics.clone()).await?;
        migra_store::management::LocalManagementStore::compose_with_source_access(
            migra_store::management::ManagementStoreRegistration {
                project: self.project.session().clone(),
                runtime: self.runtime().session().clone(),
                project_id: self.project_id.clone(),
                objects,
                diagnostics,
                authority: context.actor.policy,
                admission,
                request_codec,
                archive,
                project_access: match self.access {
                    ProjectAccess::Read => migra_store::management::ProjectPortAccess::ReadOnly,
                    ProjectAccess::Manage(_) => {
                        let ArtifactDocument::ProjectCreation(receipt) = self.original.document()
                        else {
                            return Err(LocalProjectReadFailure::WrongScope);
                        };
                        migra_store::management::ProjectPortAccess::Write {
                            owner: w::storage::PinOwner::ProjectLock {
                                project_id: receipt.reservation.project_id.clone(),
                                worktree_id: w::OpaqueId(
                                    self.roots().worktree_id().as_str().into(),
                                ),
                                lock_digest: receipt.lock.digest.clone(),
                            },
                        }
                    }
                },
            },
            vec![(
                self.roots().source_id().clone(),
                migra_store::snapshots::SourceRootBinding {
                    project_id: self.project_id.clone(),
                    worktree_id: self.roots().worktree_id(),
                    directory: self.roots().source().clone(),
                },
            )],
            matches!(
                self.access,
                ProjectAccess::Manage(ManagementAction::EditSource | ManagementAction::UpdateLock)
            ),
            &context.call,
        )
        .map_err(LocalProjectReadFailure::Store)
    }
    /// Share the exact project session with the first-result journal. Read
    /// frontends cannot obtain this management writer by calling this method.
    pub async fn preparations<E: StoreDiagnostics>(
        &self,
        diagnostics: Arc<E>,
    ) -> Result<NativeManagementJournal<E>, LocalProjectReadFailure> {
        if !matches!(self.access, ProjectAccess::Manage(_)) {
            return Err(LocalProjectReadFailure::WrongScope);
        }
        self.preparation_history(diagnostics).await
    }
    /// Existing native history only. A read owner remains physically read-only;
    /// journal writers still require a fresh exact management authorization.
    pub async fn preparation_history<E: StoreDiagnostics>(
        &self,
        diagnostics: Arc<E>,
    ) -> Result<NativeManagementJournal<E>, LocalProjectReadFailure> {
        let context = self.authorize().await?;
        migra_store::management::preparation::ManagementPreparationJournal::new(
            Arc::new(migra_store::coordinator::StoreCoordinator::new(
                self.project.session().clone(),
                diagnostics,
                context.actor.policy,
            )),
            self.project_id.clone(),
        )
        .map_err(|error| {
            LocalProjectReadFailure::Catalog(Box::new(NativeCatalogOutcome::Rejected { error }))
        })
    }
}
