//! Invocation composition shared by project metadata commands. No roots,
//! catalogs or object directories are initialized by this existing-owner path.
use crate::{
    initialization_command::Publications,
    local_project::{LocalProjectOwner, LocalProjectReadFailure},
    lock_file,
};
use migra_app::{
    foundation::{CallContext, PortError, UseCaseContext},
    project_requests::ProjectRequestCodec,
};
use migra_contracts::{codec::CodecFailure, commands::CodecError, registry::BuiltinRegistry};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_platform::NativePath;
use migra_store::{
    admission::ContextualArtifactAdmission,
    initialization::{
        InitializationReservationObservation, completion::InitialCompletionObservation,
        result::InitialResultObservation,
    },
    management::LocalManagementStore,
};
use std::sync::Arc;

#[derive(Clone, Copy)]
pub(crate) enum Access {
    Read,
    ManageEnvironment,
    ManageContext,
    ManageTarget,
    ManageBinding,
    EditSource,
    PublishArtifact,
    PruneStorage,
    UpdateLock,
    RequestWaiver,
    WriteOutput,
}
pub(crate) struct Session<S, P> {
    pub owner: LocalProjectOwner<S, P>,
    pub context: UseCaseContext,
    pub stores: LocalManagementStore,
}
/// The admitted providers and use-case authority for one project's command.
pub(crate) struct ProjectCommand<'a, E, S, P> {
    pub registry: &'a BuiltinRegistry<E>,
    pub stores: &'a LocalManagementStore,
    pub context: &'a UseCaseContext,
    pub host: &'a LocalProjectOwner<S, P>,
}
pub(crate) fn failure(publications: &Publications, failure: LocalProjectReadFailure) -> PortError {
    match failure {
        LocalProjectReadFailure::Port(error)
        | LocalProjectReadFailure::Store(migra_store::management::ManagementStoreFailure::Port(
            error,
        )) => error,
        LocalProjectReadFailure::Completion(
            migra_store::initialization::completion::InitialCompletionFailure::Port(error),
        ) => error,
        LocalProjectReadFailure::Host(crate::local_initialization::InitializationHostFailure {
            original: crate::local_initialization::InitializationHostCause::Port(error),
            ..
        }) => error,
        failure if unknown_folder(&failure) => {
            publications.error(c::ErrorCode::NotFound, crate::pipeline::UNKNOWN_FOLDER)
        }
        failure => publications.error(code(&failure), "local.existing-project"),
    }
}

/// Whether this Migra home has no finished project for the folder.
fn unknown_folder(failure: &LocalProjectReadFailure) -> bool {
    use crate::local_initialization::InitializationHostCause as C;
    use migra_host::local_roots::LocalRootStage;
    match failure {
        LocalProjectReadFailure::Incomplete(observed) => matches!(
            observed.as_ref(),
            InitialCompletionObservation::NotRecorded { .. }
                | InitialCompletionObservation::ResultUnconfirmed(
                    InitialResultObservation::NotRecorded { .. }
                        | InitialResultObservation::Unreserved {
                            original: InitializationReservationObservation::NotRecorded,
                        },
                )
        ),
        LocalProjectReadFailure::Host(host) => {
            let nothing_here = match &host.original {
                C::Roots(roots) => matches!(roots.stage, LocalRootStage::StateOpen),
                C::Catalog(_) => true,
                _ => false,
            };
            nothing_here && crate::local_errors::host(host) == c::ErrorCode::NotFound
        }
        _ => false,
    }
}
pub(crate) fn code(failure: &LocalProjectReadFailure) -> c::ErrorCode {
    use LocalProjectReadFailure as F;
    match failure {
        F::Host(failure) => crate::local_errors::host(failure),
        F::Source(failure) => crate::local_errors::policy(failure),
        F::Port(error) | F::Store(migra_store::management::ManagementStoreFailure::Port(error)) => {
            error.code
        }
        F::Store(migra_store::management::ManagementStoreFailure::Catalog(error)) => {
            crate::local_errors::catalog(&error.code)
        }
        F::Catalog(outcome) => match outcome.as_ref() {
            migra_store::native_catalog::NativeCatalogOutcome::Rejected { error } => {
                crate::local_errors::catalog(&error.code)
            }
            migra_store::native_catalog::NativeCatalogOutcome::Unknown { .. } => {
                c::ErrorCode::Unavailable
            }
            migra_store::native_catalog::NativeCatalogOutcome::Opened(_) => c::ErrorCode::Internal,
        },
        F::Denied { .. } => c::ErrorCode::Denied,
        F::Incomplete(_) => c::ErrorCode::Unavailable,
        F::Objects(error) => crate::local_errors::native(&error.code),
        F::Worktree(code) => *code,
        _ => c::ErrorCode::IntegrityFailed,
    }
}
/// Opens the project of the folder `source`, with the lock that this folder
/// has now.
pub(crate) async fn open(
    source: NativePath,
    state: NativePath,
    call: CallContext,
    publications: &Publications,
    access: Access,
) -> Result<
    Session<
        impl Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + use<>,
        impl Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + use<>,
    >,
    PortError,
> {
    let open = |access| {
        open_registered(
            source.clone(),
            state.clone(),
            call.clone(),
            publications,
            access,
        )
    };
    let session = open(access).await?;
    let (roots, stores) = (session.owner.roots(), &session.stores);
    let Some(lock) = lock_file::changed(roots, stores, &call, publications).await else {
        return Ok(session);
    };
    drop(session);
    if let Ok(Session { owner, stores, .. }) = open(Access::UpdateLock).await {
        // Only a command that needs the lock stops, and says why.
        let _ = lock
            .register(owner.roots(), &stores, &call, publications)
            .await;
    }
    open(access).await
}

async fn open_registered(
    source: NativePath,
    state: NativePath,
    call: CallContext,
    publications: &Publications,
    access: Access,
) -> Result<
    Session<
        impl Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + use<>,
        impl Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + use<>,
    >,
    PortError,
> {
    let source_errors = publications.clone();
    let policy_errors = publications.clone();
    let store_errors = publications.clone();
    let source_callback = move |fault: LocalAuthorizationFault, _: &CallContext| {
        source_errors.error(crate::local_errors::policy(&fault), "local.project-owner")
    };
    let policy_callback = move |fault: AuthorizationFault, _: &CallContext| {
        policy_errors.error(fault.code, "local.project-policy")
    };
    let diagnostic_callback =
        move |authority: &c::ArtifactRef, call: &CallContext| store_errors.store(authority, call);
    let owner = match access {
        Access::Read => {
            LocalProjectOwner::open(
                source,
                state,
                call,
                source_callback,
                policy_callback,
                diagnostic_callback,
            )
            .await
        }
        Access::RequestWaiver | Access::WriteOutput => {
            let action = if matches!(access, Access::RequestWaiver) {
                c::ManagementAction::RequestWaiver
            } else {
                c::ManagementAction::WriteOutput
            };
            LocalProjectOwner::open_access(
                source,
                state,
                call,
                source_callback,
                policy_callback,
                diagnostic_callback,
                crate::local_project::ProjectAccess::Manage(action),
            )
            .await
        }
        Access::ManageEnvironment => {
            LocalProjectOwner::open_management(
                source,
                state,
                call,
                source_callback,
                policy_callback,
                diagnostic_callback,
            )
            .await
        }
        Access::ManageTarget => {
            LocalProjectOwner::open_target_management(
                source,
                state,
                call,
                source_callback,
                policy_callback,
                diagnostic_callback,
            )
            .await
        }
        Access::ManageContext => {
            LocalProjectOwner::open_context_management(
                source,
                state,
                call,
                source_callback,
                policy_callback,
                diagnostic_callback,
            )
            .await
        }
        Access::ManageBinding => {
            LocalProjectOwner::open_binding_management(
                source,
                state,
                call,
                source_callback,
                policy_callback,
                diagnostic_callback,
            )
            .await
        }
        Access::EditSource => {
            LocalProjectOwner::open_draft_management(
                source,
                state,
                call,
                source_callback,
                policy_callback,
                diagnostic_callback,
            )
            .await
        }
        Access::PublishArtifact | Access::PruneStorage => {
            let action = match access {
                Access::PruneStorage => c::ManagementAction::PruneStorage,
                _ => c::ManagementAction::PublishArtifact,
            };
            LocalProjectOwner::open_access(
                source,
                state,
                call,
                source_callback,
                policy_callback,
                diagnostic_callback,
                crate::local_project::ProjectAccess::Manage(action),
            )
            .await
        }
        Access::UpdateLock => {
            LocalProjectOwner::open_access(
                source,
                state,
                call,
                source_callback,
                policy_callback,
                diagnostic_callback,
                crate::local_project::ProjectAccess::Manage(c::ManagementAction::UpdateLock),
            )
            .await
        }
    }
    .map_err(|cause| failure(publications, cause))?;
    let context = owner
        .authorize()
        .await
        .map_err(|cause| failure(publications, cause))?;
    let diagnostics = publications.store(&context.actor.policy, &context.call)?;
    let registry_errors = publications.clone();
    let artifact_errors = publications.clone();
    let admission = Arc::new(ContextualArtifactAdmission {
        registry: BuiltinRegistry::load(move |cause: CodecFailure| {
            let error =
                registry_errors.error(c::ErrorCode::IntegrityFailed, "fixed.project-schema");
            CodecError {
                code: cause.code,
                diagnostics: registry_errors.wire(&error),
            }
        })
        .map_err(|_| publications.error(c::ErrorCode::Internal, "fixed.project-registry"))?,
        cache: Default::default(),
        errors: move |_: CodecFailure, _: &c::ArtifactRef, _: &CallContext| {
            artifact_errors.error(c::ErrorCode::IntegrityFailed, "fixed.project-artifact")
        },
    });
    let request_codec = ProjectRequestCodec::new(
        StandardScalars
            .name("migra/project_request_meaning/1/jcs-rfc8785-v1".into())
            .expect("fixed domain"),
        StandardScalars
            .name("migra/coverage/1/jcs-rfc8785-v1".into())
            .expect("fixed domain"),
    );
    let stores = owner
        .stores(
            diagnostics,
            admission,
            request_codec,
            publications.archive.clone(),
        )
        .await
        .map_err(|cause| failure(publications, cause))?;
    Ok(Session {
        owner,
        context,
        stores,
    })
}
