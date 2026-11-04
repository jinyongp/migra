//! Real kernel-owner/policy integration, reserved for final validation.
#![cfg(target_os = "linux")]
use migra_app::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationQuery, AuthorizationRecheck,
    },
    foundation::*,
};
use migra_core::*;
use migra_host::{
    authorization::{AuthorizationFault, PolicyAuthorization},
    local_authorization::*,
};
use migra_platform::{
    unix::{Directory, catalog::ManagedDirectory},
    *,
};
use std::{
    fs,
    future::Future,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, PermissionsExt},
    },
    path::PathBuf,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::{SystemTime, UNIX_EPOCH},
};
fn ready<T>(future: impl Future<Output = T>) -> T {
    match std::pin::pin!(future)
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("local native provider suspended"),
    }
}
fn id<T>(value: &str) -> Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn native() -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(b"native-local-authority".to_vec()),
        deadline_monotonic_ns: Some(migra_platform::unix::monotonic_ns() + 5_000_000_000),
        max_read_bytes: 64,
        max_write_bytes: 0,
        max_entries: 64,
        max_processes: 0,
    }
}
struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "migra-native-auth-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn open(&self) -> Arc<ManagedDirectory> {
        let root = Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: self.0.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::ExistingReadWrite,
            ctx: native(),
        })
        .unwrap_or_else(|_| panic!("native root open failed"));
        Arc::new(
            ManagedDirectory::admit(root, &native())
                .unwrap_or_else(|_| panic!("private root admission failed")),
        )
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn call() -> CallContext {
    CallContext {
        correlation_id: id("native-auth-invocation"),
        deadline: None,
        budget: Budget {
            limits: Default::default(),
        },
    }
}
fn error(fault: LocalAuthorizationFault, _: &CallContext) -> PortError {
    let code = match fault {
        LocalAuthorizationFault::UnsupportedScope
        | LocalAuthorizationFault::ForeignInvocation
        | LocalAuthorizationFault::UnissuedSnapshot => ErrorCode::Denied,
        LocalAuthorizationFault::Native(_) => ErrorCode::Conflict,
        _ => ErrorCode::Internal,
    };
    PortError {
        code,
        diagnostics: vec![],
        retry: Retry::Never,
        phase: Phase::BeforeDispatch,
    }
}
fn policy_error(fault: AuthorizationFault, _: &CallContext) -> PortError {
    PortError {
        code: fault.code,
        diagnostics: fault.diagnostics,
        retry: Retry::Never,
        phase: Phase::BeforeDispatch,
    }
}
#[test]
fn actual_owner_permits_only_registered_project_actions_and_revokes_on_permission_change() {
    let root = Root::new();
    let call = call();
    let source = LocalAuthorizationSource::new(
        LocalAuthorizationRegistration {
            scope: AuthorizationScope::Project {
                project_id: id("project-A"),
            },
            root: root.open(),
            management: vec![ManagementAction::ManageEnvironment],
            max_observations: 8,
            max_path_segments: 64,
        },
        call.clone(),
        error,
    )
    .unwrap_or_else(|_| panic!("native registration failed"));
    assert!(!source.policy_bytes().is_empty());
    assert!(!source.identity_bytes().is_empty());
    let source = Arc::new(source);
    let engine = PolicyAuthorization::new(
        source.clone(),
        AuthorizationLimits {
            max_rules: 8,
            max_actions: 16,
            max_evidence: 8,
        },
        policy_error,
    );
    let identity = ready(engine.authenticate_current(&call)).unwrap();
    let scope = AuthorizationScope::Project {
        project_id: id("project-A"),
    };
    let actions = vec![
        AuthorizationAction::Read,
        AuthorizationAction::Management {
            operation: ManagementAction::ManageEnvironment,
        },
    ];
    let permitted = ready(engine.authorize(AuthorizationQuery {
        ctx: &call,
        identity: &identity,
        scope: scope.clone(),
        actions: actions.clone(),
    }))
    .unwrap();
    let AuthorizationDecision::Allowed { handle, .. } = permitted else {
        panic!("registered native owner was denied")
    };
    for (scope, actions) in [
        (
            AuthorizationScope::Project {
                project_id: id("project-B"),
            },
            vec![AuthorizationAction::Read],
        ),
        (scope.clone(), vec![AuthorizationAction::Dispatch]),
        (scope.clone(), vec![AuthorizationAction::ResolveSecret]),
        (
            scope.clone(),
            vec![AuthorizationAction::Management {
                operation: ManagementAction::IssueWaiver,
            }],
        ),
    ] {
        assert!(matches!(
            ready(engine.authorize(AuthorizationQuery {
                ctx: &call,
                identity: &identity,
                scope,
                actions
            })),
            Ok(AuthorizationDecision::Denied { .. })
        ));
    }
    fs::set_permissions(&root.0, fs::Permissions::from_mode(0o500)).unwrap();
    assert!(
        ready(engine.revalidate(AuthorizationRecheck {
            ctx: &call,
            handle: &handle,
            scope,
            actions
        }))
        .is_err()
    );
}

#[test]
fn native_initialization_scope_requires_the_registered_host_and_source_without_a_project() {
    let root = Root::new();
    let call = call();
    let directory = Directory::open(RootOpen {
        path: NativePath::Unix {
            bytes: root.0.as_os_str().as_bytes().to_vec(),
        },
        mode: RootMode::ExistingReadWrite,
        ctx: native(),
    })
    .unwrap_or_else(|_| panic!("open source"));
    let source = migra_platform::unix::source::SourceDirectory::admit(directory, &native())
        .unwrap_or_else(|_| panic!("observe source"));
    let observed = source
        .root_identity()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let scope = AuthorizationScope::ProjectInitialization {
        host_id: id(&format!("fixture-host-root:{observed}")),
        source_root: id(&observed),
    };
    let source = Arc::new(
        LocalAuthorizationSource::new(
            LocalAuthorizationRegistration {
                scope: scope.clone(),
                root: root.open(),
                management: vec![ManagementAction::CreateProject],
                max_observations: 16,
                max_path_segments: 64,
            },
            call.clone(),
            error,
        )
        .unwrap_or_else(|_| panic!("register initialization authority")),
    );
    let profile: serde_json::Value = serde_json::from_slice(source.policy_bytes()).unwrap();
    assert_eq!(profile["scope"]["kind"], "project_initialization");
    assert!(profile["scope"].get("project_id").is_none());
    let engine = PolicyAuthorization::new(
        source,
        AuthorizationLimits {
            max_rules: 8,
            max_actions: 16,
            max_evidence: 8,
        },
        policy_error,
    );
    let identity = ready(engine.authenticate_current(&call)).unwrap();
    let actions = vec![
        AuthorizationAction::Read,
        AuthorizationAction::Management {
            operation: ManagementAction::CreateProject,
        },
    ];
    let permitted = ready(engine.authorize(AuthorizationQuery {
        ctx: &call,
        identity: &identity,
        scope: scope.clone(),
        actions: actions.clone(),
    }))
    .unwrap();
    let AuthorizationDecision::Allowed { handle, .. } = permitted else {
        panic!("actual registered initialization denied")
    };
    let AuthorizationScope::ProjectInitialization {
        host_id,
        source_root,
    } = &scope
    else {
        unreachable!()
    };
    for (scope, actions) in [
        (
            AuthorizationScope::ProjectInitialization {
                host_id: id("another-host"),
                source_root: source_root.clone(),
            },
            actions.clone(),
        ),
        (
            AuthorizationScope::ProjectInitialization {
                host_id: host_id.clone(),
                source_root: id("another-root"),
            },
            actions.clone(),
        ),
        (
            AuthorizationScope::Project {
                project_id: id("a-proposed-project"),
            },
            actions.clone(),
        ),
        (
            scope.clone(),
            vec![AuthorizationAction::Management {
                operation: ManagementAction::EditSource,
            }],
        ),
        (scope.clone(), vec![AuthorizationAction::Dispatch]),
    ] {
        assert!(matches!(
            ready(engine.authorize(AuthorizationQuery {
                ctx: &call,
                identity: &identity,
                scope,
                actions
            })),
            Ok(AuthorizationDecision::Denied { .. })
        ));
    }
    fs::set_permissions(&root.0, fs::Permissions::from_mode(0o500)).unwrap();
    assert!(
        ready(engine.revalidate(AuthorizationRecheck {
            ctx: &call,
            handle: &handle,
            scope,
            actions
        }))
        .is_err()
    );
}
