//! Explicit local initialization composition. Nothing here is called by static
//! command discovery, and these owners do not constitute a completed project.
use migra_app::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationQuery, DeniedVerdict, IdentityHandle,
    },
    foundation::{CallContext, PortError, UseCaseContext},
};
use migra_contracts::{
    OpaqueId, codec, raw_core,
    storage::{CatalogLocation, CatalogProfile, CatalogViewKind},
};
use migra_core::{
    AuthorizationAction, AuthorizationLimits, AuthorizationScope, AuthorizationSnapshot,
    ManagementAction, OperationId,
};
use migra_host::{
    authorization::{AuthorizationFault, PolicyAuthorization},
    local_authorization::{
        LocalAuthorizationFault, LocalAuthorizationRegistration, LocalAuthorizationSource,
    },
    local_roots::{LocalRootFailure, LocalRootMode, RegisteredLocalRoots},
};
use migra_platform::{NativeOperationId, NativePath, PlatformContext};
use migra_store::native_catalog::{
    BuiltinCatalogProfile, NativeCatalogMode, NativeCatalogOutcome, NativeCatalogRegistration,
    OpenedNativeCatalog, recorded_creation,
};
use std::sync::Arc;

pub mod adoption;
pub mod assets;
pub mod completion;
pub mod project;
pub mod protection;
pub mod receipt;
pub mod references;
pub mod reservation;
pub mod workflow;

pub enum InitializationHostCause {
    Roots(LocalRootFailure),
    LocalPolicy(LocalAuthorizationFault),
    Port(PortError),
    Denied {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: DeniedVerdict,
    },
    Profile(codec::JsonBoundaryError),
    Scalar(codec::CodecFailure),
    Catalog(Box<NativeCatalogOutcome>),
    Objects(migra_platform::PlatformError),
    Worktree(migra_core::ErrorCode),
}
pub struct InitializationHostFailure {
    pub original: InitializationHostCause,
    /// Root registration precedes the runtime journal. Preserve this fact when
    /// a later step fails; it must never be reported as confirmed no-effect.
    pub state_creation_attempted: bool,
}
pub struct LocalInitializationHost<S, P> {
    roots: RegisteredLocalRoots,
    source: Arc<LocalAuthorizationSource<S>>,
    authorization: PolicyAuthorization<LocalAuthorizationSource<S>, P>,
    identity: IdentityHandle,
    runtime: OpenedNativeCatalog,
    builtin_profile: BuiltinCatalogProfile,
    call: CallContext,
    read_only: bool,
    _worktree_fence: Option<migra_platform::local::source::SourceReaderGuard>,
}
enum HostOpenMode {
    Initialize,
    History,
    Existing,
}
pub(crate) fn native(call: &CallContext) -> PlatformContext {
    let limit = |name: &str| {
        call.budget
            .limits
            .iter()
            .find(|(key, _)| key.as_str() == name)
            .map_or(0, |(_, limit)| *limit)
    };
    PlatformContext {
        operation_id: NativeOperationId(call.correlation_id.as_str().as_bytes().to_vec()),
        deadline_monotonic_ns: call.deadline.map(|deadline| {
            migra_platform::startup::monotonic_ns().saturating_add(
                deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64,
            )
        }),
        max_read_bytes: limit("catalog.bytes"),
        max_write_bytes: limit("catalog.bytes"),
        max_entries: limit("source.path_segments").min(4096),
        max_processes: 0,
    }
}
fn runtime_location() -> CatalogLocation {
    CatalogLocation {
        root_locator: OpaqueId("local-state".into()),
        relative_name: "runtime.sqlite".into(),
    }
}
/// Opens the folders of a command. A Migra home keeps the identity that it got
/// when it was created, so a moved or restored home is still the same one.
pub(crate) fn open_roots(
    source_path: NativePath,
    state_path: NativePath,
    mode: LocalRootMode,
    call: &CallContext,
) -> Result<RegisteredLocalRoots, InitializationHostFailure> {
    use InitializationHostCause as C;
    let initializing = matches!(mode, LocalRootMode::Initialize);
    let failed = |original| InitializationHostFailure {
        original,
        state_creation_attempted: initializing,
    };
    let roots = RegisteredLocalRoots::open(source_path, state_path, mode, &native(call)).map_err(
        |original| InitializationHostFailure {
            state_creation_attempted: original.state_creation_attempted,
            original: C::Roots(original),
        },
    )?;
    let recorded =
        recorded_creation(roots.state().clone(), &runtime_location(), call).map_err(|error| {
            failed(C::Catalog(Box::new(NativeCatalogOutcome::Rejected {
                error,
            })))
        })?;
    match recorded.map(|recorded| recorded.view) {
        Some(CatalogViewKind::Runtime { owner }) => {
            let host = raw_core::identity(&owner).map_err(|cause| failed(C::Scalar(cause)))?;
            Ok(roots.with_host_id(host))
        }
        _ => Ok(roots),
    }
}
fn scope(roots: &RegisteredLocalRoots) -> AuthorizationScope {
    AuthorizationScope::ProjectInitialization {
        host_id: roots.host_id().clone(),
        source_root: roots.source_id().clone(),
    }
}
fn actions(read_only: bool) -> Vec<AuthorizationAction> {
    if read_only {
        return vec![AuthorizationAction::Read];
    }
    vec![
        AuthorizationAction::Read,
        AuthorizationAction::Management {
            operation: ManagementAction::CreateProject,
        },
    ]
}
fn runtime_creation(host: &migra_core::HostId) -> Result<OperationId, codec::CodecFailure> {
    let identity = migra_contracts::initialization_journal::local_runtime_creation(host.as_str())
        .map_err(|cause| codec::CodecFailure::from(cause.code))?;
    raw_core::identity(&identity)
}
impl<S, P> LocalInitializationHost<S, P>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
{
    /// Call only for explicit project initialization after command admission.
    /// Error callbacks are the invocation's real contextual publishers.
    /// An optional retained profile is selected by trusted host registration,
    /// never by a repository declaration or an unchecked CLI profile ID.
    pub async fn open(
        source_path: NativePath,
        state_path: NativePath,
        call: CallContext,
        retained_profile: Option<CatalogProfile>,
        source_errors: S,
        policy_errors: P,
    ) -> Result<Self, InitializationHostFailure> {
        Self::open_mode(
            source_path,
            state_path,
            call,
            retained_profile,
            source_errors,
            policy_errors,
            HostOpenMode::Initialize,
        )
        .await
    }
    /// History observation opens existing native owners read-only. Missing
    /// roots/catalogs never trigger initialization, repair or a write fallback.
    pub async fn open_history(
        source_path: NativePath,
        state_path: NativePath,
        call: CallContext,
        retained_profile: Option<CatalogProfile>,
        source_errors: S,
        policy_errors: P,
    ) -> Result<Self, InitializationHostFailure> {
        Self::open_mode(
            source_path,
            state_path,
            call,
            retained_profile,
            source_errors,
            policy_errors,
            HostOpenMode::History,
        )
        .await
    }
    /// Existing writable native owners for a separately authorized project
    /// workflow. This bootstrap has Read authority only and creates no roots
    /// or catalog. The caller must establish current project write authority.
    pub async fn open_existing(
        source_path: NativePath,
        state_path: NativePath,
        call: CallContext,
        retained_profile: Option<CatalogProfile>,
        source_errors: S,
        policy_errors: P,
    ) -> Result<Self, InitializationHostFailure> {
        Self::open_mode(
            source_path,
            state_path,
            call,
            retained_profile,
            source_errors,
            policy_errors,
            HostOpenMode::Existing,
        )
        .await
    }
    async fn open_mode(
        source_path: NativePath,
        state_path: NativePath,
        call: CallContext,
        retained_profile: Option<CatalogProfile>,
        source_errors: S,
        policy_errors: P,
        mode: HostOpenMode,
    ) -> Result<Self, InitializationHostFailure> {
        use InitializationHostCause as C;
        let read_only = !matches!(mode, HostOpenMode::Initialize);
        let failed = |original| InitializationHostFailure {
            original,
            state_creation_attempted: !read_only,
        };
        let roots = open_roots(
            source_path,
            state_path,
            match mode {
                HostOpenMode::History => LocalRootMode::ReadOnly,
                HostOpenMode::Existing => LocalRootMode::Existing,
                HostOpenMode::Initialize => LocalRootMode::Initialize,
            },
            &call,
        )?;
        let requested_scope = scope(&roots);
        let source = Arc::new(
            LocalAuthorizationSource::new(
                LocalAuthorizationRegistration {
                    scope: requested_scope.clone(),
                    root: roots.state().clone(),
                    management: if read_only {
                        vec![]
                    } else {
                        vec![ManagementAction::CreateProject]
                    },
                    max_observations: 256,
                    max_path_segments: 4096,
                },
                call.clone(),
                source_errors,
            )
            .map_err(|cause| failed(C::LocalPolicy(cause)))?,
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
            .map_err(|cause| failed(C::Port(cause)))?;
        // Current authenticated owner authorization precedes catalog creation.
        match authorization
            .authorize(AuthorizationQuery {
                ctx: &call,
                identity: &identity,
                scope: requested_scope,
                actions: actions(read_only),
            })
            .await
            .map_err(|cause| failed(C::Port(cause)))?
        {
            AuthorizationDecision::Allowed { .. } => {}
            AuthorizationDecision::Denied { snapshot, verdict } => {
                return Err(failed(C::Denied { snapshot, verdict }));
            }
        }
        let worktree_fence = if matches!(mode, HostOpenMode::Initialize) {
            Some(
                crate::worktree_links::initialization_fence(&roots, &call)
                    .map_err(|error| failed(C::Worktree(error)))?,
            )
        } else {
            None
        };
        let builtin_profile = BuiltinCatalogProfile::new(roots.state().profile_id())
            .map_err(|cause| failed(C::Profile(cause)))?;
        let profile = retained_profile.unwrap_or_else(|| builtin_profile.profile().clone());
        let original_operation =
            runtime_creation(roots.host_id()).map_err(|cause| failed(C::Scalar(cause)))?;
        let runtime = match (NativeCatalogRegistration {
            root: roots.state().clone(),
            location: runtime_location(),
            scope: CatalogViewKind::Runtime {
                owner: OpaqueId(roots.host_id().as_str().into()),
            },
            profile,
        })
        .open(
            match mode {
                HostOpenMode::History => NativeCatalogMode::ExistingReadOnly,
                HostOpenMode::Existing => NativeCatalogMode::ExistingReadWrite,
                HostOpenMode::Initialize => NativeCatalogMode::Initialize { original_operation },
            },
            &call,
        ) {
            NativeCatalogOutcome::Opened(runtime) => *runtime,
            original => return Err(failed(C::Catalog(Box::new(original)))),
        };
        Ok(Self {
            roots,
            source,
            authorization,
            identity,
            runtime,
            builtin_profile,
            call,
            read_only,
            _worktree_fence: worktree_fence,
        })
    }
    /// A fresh current permit is obtained for each consumer that takes ownership
    /// of an AuthHandle; handles are neither cloned nor manufactured here.
    pub async fn authorize(&self) -> Result<UseCaseContext, InitializationHostFailure> {
        let failed = |original| InitializationHostFailure {
            original,
            state_creation_attempted: !self.read_only,
        };
        match self
            .authorization
            .authorize(AuthorizationQuery {
                ctx: &self.call,
                identity: &self.identity,
                scope: scope(&self.roots),
                actions: actions(self.read_only),
            })
            .await
            .map_err(|cause| failed(InitializationHostCause::Port(cause)))?
        {
            AuthorizationDecision::Allowed {
                handle, snapshot, ..
            } => Ok(UseCaseContext {
                call: self.call.clone(),
                auth: handle,
                actor: snapshot.actor,
            }),
            AuthorizationDecision::Denied { snapshot, verdict } => {
                Err(failed(InitializationHostCause::Denied {
                    snapshot,
                    verdict,
                }))
            }
        }
    }
    pub fn roots(&self) -> &RegisteredLocalRoots {
        &self.roots
    }
    pub fn authorization(&self) -> &PolicyAuthorization<LocalAuthorizationSource<S>, P> {
        &self.authorization
    }
    pub fn policy_source(&self) -> &LocalAuthorizationSource<S> {
        &self.source
    }
    pub fn runtime(&self) -> &OpenedNativeCatalog {
        &self.runtime
    }
    /// These are current builtin assets, not a substitute for a selected older
    /// retained profile returned by runtime().profile().
    pub fn builtin_catalog_assets(&self) -> &BuiltinCatalogProfile {
        &self.builtin_profile
    }
    /// Explicit init-only object owner registration after current authorization.
    /// Returns the actual native owner; it does not publish or adopt any bytes.
    pub async fn object_bytes<E: migra_store::diagnostics::StoreDiagnostics + 'static>(
        &self,
        diagnostics: Arc<E>,
    ) -> Result<Arc<migra_store::objects::ObjectBytes<E>>, InitializationHostFailure> {
        let context = self.authorize().await?;
        let root = self
            .roots
            .state()
            .open_private_child(
                "objects",
                if self.read_only {
                    migra_platform::RootMode::ExistingReadOnly
                } else {
                    migra_platform::RootMode::CreatePrivateIfAbsent
                },
                &native(&context.call),
            )
            .map_err(|original| InitializationHostFailure {
                original: InitializationHostCause::Objects(original),
                state_creation_attempted: !self.read_only,
            })?;
        Ok(Arc::new(migra_store::objects::ObjectBytes::new(
            root,
            diagnostics,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_creation_identity_is_stable_across_invocations_and_source_roots() {
        let host = raw_core::identity(&OpaqueId("native-host-a".into())).unwrap();
        assert_eq!(
            runtime_creation(&host).unwrap(),
            runtime_creation(&host).unwrap()
        );
        let other = raw_core::identity(&OpaqueId("native-host-b".into())).unwrap();
        assert_ne!(
            runtime_creation(&host).unwrap(),
            runtime_creation(&other).unwrap()
        );
    }
}
