//! Actual local composition fixtures. Typecheck now; native/SQLite execution is
//! reserved for final grouped integration validation.
#![cfg(all(target_os = "linux", feature = "native-local"))]
use migra_app::{
    execution::{AuthorizationDecision, AuthorizationPort, AuthorizationRecheck},
    foundation::*,
};
use migra_cli::local_initialization::*;
use migra_core::*;
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_platform::{NativePath, unix};
use migra_store::native_catalog::NativeCatalogCreation;
use std::{
    fs,
    future::Future,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    task::{Context, Poll, Waker},
};

fn ready<T>(future: impl Future<Output = T>) -> T {
    match std::pin::pin!(future)
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("local initialization unexpectedly suspended"),
    }
}
fn native(path: &Path) -> NativePath {
    NativePath::Unix {
        bytes: path.as_os_str().as_bytes().to_vec(),
    }
}
fn source_error(_: LocalAuthorizationFault, _: &CallContext) -> PortError {
    PortError {
        code: ErrorCode::Denied,
        diagnostics: vec![],
        retry: Retry::Never,
        phase: Phase::BeforeDispatch,
    }
}
fn policy_error(error: AuthorizationFault, _: &CallContext) -> PortError {
    PortError {
        code: error.code,
        diagnostics: error.diagnostics,
        retry: Retry::Never,
        phase: Phase::BeforeDispatch,
    }
}
fn call(invocation: &str) -> CallContext {
    CallContext {
        correlation_id: StandardScalars.identity(invocation.into()).unwrap(),
        deadline: Some(std::time::Instant::now() + std::time::Duration::from_secs(10)),
        budget: Budget {
            limits: [
                ("catalog.bytes", 16 * 1024 * 1024),
                ("catalog.records", 1024),
                ("catalog.operations", 1024),
                ("source.path_segments", 128),
            ]
            .into_iter()
            .map(|(key, value)| (StandardScalars.name(key.into()).unwrap(), value))
            .collect(),
        },
    }
}
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "migra-cli-local-init-{}-{}",
            std::process::id(),
            unix::monotonic_ns()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        fs::create_dir(path.join("tree-a")).unwrap();
        fs::create_dir(path.join("tree-b")).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn native_cli_initialization_host_shares_original_runtime_and_rechecks_real_owner_authority() {
    let fixture = Fixture::new();
    let host = ready(LocalInitializationHost::open(
        native(&fixture.0.join("tree-a")),
        native(&fixture.0.join("state")),
        call("invocation-a"),
        None,
        source_error,
        policy_error,
    ))
    .unwrap_or_else(|_| panic!("actual native initializer host"));
    assert!(matches!(
        host.runtime().creation(),
        Some(NativeCatalogCreation::Committed { .. })
    ));
    let context = ready(host.authorize()).unwrap_or_else(|_| panic!("current permit"));
    assert!(matches!(
        ready(host.authorization().revalidate(AuthorizationRecheck {
            ctx: &context.call,
            handle: &context.auth,
            scope: AuthorizationScope::ProjectInitialization {
                host_id: host.roots().host_id().clone(),
                source_root: host.roots().source_id().clone()
            },
            actions: vec![
                AuthorizationAction::Read,
                AuthorizationAction::Management {
                    operation: ManagementAction::CreateProject
                }
            ],
        }))
        .unwrap(),
        AuthorizationDecision::Allowed { .. }
    ));
    let original_host = host.roots().host_id().clone();
    let first_source = host.roots().source_id().clone();
    drop(context);
    drop(host);
    // Drop the original SQLite owner before reopening that same file in-process.
    let host = ready(LocalInitializationHost::open(
        native(&fixture.0.join("tree-b")),
        native(&fixture.0.join("state")),
        call("invocation-b"),
        None,
        source_error,
        policy_error,
    ))
    .unwrap_or_else(|_| panic!("second worktree"));
    assert_eq!(host.roots().host_id(), &original_host);
    assert_ne!(host.roots().source_id(), &first_source);
    assert!(matches!(
        host.runtime().creation(),
        Some(NativeCatalogCreation::Unchanged { .. })
    ));
    fs::set_permissions(fixture.0.join("state"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(ready(host.authorize()).is_err());
    drop(host);
}
