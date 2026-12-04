//! Actual local composition fixtures. Typecheck now; native/SQLite execution is
//! reserved for final grouped integration validation.
#![cfg(all(target_os = "linux", feature = "native-local"))]
use migra_app::management::{AllocatedIdentity, IdentityPurpose, IdentitySourcePort};
use migra_app::storage::RuntimePinPort;
use migra_app::{
    execution::{AuthorizationDecision, AuthorizationPort, AuthorizationRecheck},
    foundation::*,
};
use migra_cli::local_initialization::reservation::LocalProjectIntent;
use migra_cli::local_initialization::*;
use migra_core::*;
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_platform::{NativePath, unix};
use migra_store::native_catalog::NativeCatalogCreation;
use migra_store::{
    diagnostics::{StoreDiagnosticRequest, StoreDiagnostics, StoreFailureSource},
    initialization::{InitializationReservationObservation, InitializationReservationOutcome},
};
use std::sync::Arc;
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

struct UnexpectedDiagnostics;
impl StoreDiagnostics for UnexpectedDiagnostics {
    fn issue(&self, request: StoreDiagnosticRequest) -> PortError {
        match request.source {
            StoreFailureSource::Native(error) => panic!(
                "unexpected native storage failure: {:?} at {:?}",
                error.code, error.phase
            ),
            StoreFailureSource::Catalog(error) => panic!("unexpected catalog failure: {error:?}"),
            StoreFailureSource::Validation(error) => {
                panic!("unexpected object validation failure: {error:?}")
            }
            StoreFailureSource::SourceValidation(error) => {
                panic!("unexpected source validation failure: {error:?}")
            }
        }
    }
    fn export(
        &self,
        _: &PortError,
        _: &CallContext,
    ) -> Result<migra_contracts::foundation::PortErrorDto, PortError> {
        panic!("no diagnostic serialization expected")
    }
}
struct NoAllocation;
impl IdentitySourcePort for NoAllocation {
    fn allocate(
        &self,
        _: &CallContext,
        _: IdentityPurpose,
    ) -> Result<AllocatedIdentity, PortError> {
        panic!("original lookup must precede any new identity")
    }
}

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
        deadline: Some(std::time::Instant::now() + std::time::Duration::from_secs(30)),
        budget: Budget {
            limits: [
                ("catalog.bytes", 16 * 1024 * 1024),
                ("catalog.records", 1024),
                ("catalog.operations", 1024),
                ("source.path_segments", 128),
                ("host.identity_bytes", 32),
                ("store.read_bytes", 16 * 1024 * 1024),
                ("store.write_bytes", 16 * 1024 * 1024),
                ("store.entries", 4096),
                ("store.chunks", 128),
                ("store.artifact_bytes", 1024 * 1024),
                ("store.document_items", 10000),
                ("store.document_depth", 64),
                ("source.entries", 128),
                ("source.read_bytes", 16 * 1024 * 1024),
                ("source.write_bytes", 16 * 1024 * 1024),
                ("output.read_bytes", 16 * 1024 * 1024),
                ("output.write_bytes", 16 * 1024 * 1024),
                ("output.path_segments", 32),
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
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "migra-cli-local-init-{}-{}-{}",
            std::process::id(),
            unix::monotonic_ns(),
            NEXT.fetch_add(1, Ordering::Relaxed)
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
fn history_factory_reads_original_without_creation_authority_or_new_state() {
    let fixture = Fixture::new();
    let missing = ready(LocalInitializationHost::open_history(
        native(&fixture.0.join("tree-a")),
        native(&fixture.0.join("state")),
        call("history-missing"),
        None,
        source_error,
        policy_error,
    ));
    let failure = match missing {
        Ok(_) => panic!("history created a missing root"),
        Err(failure) => failure,
    };
    assert!(!failure.state_creation_attempted);
    assert!(!fixture.0.join("state").exists());
    let host = ready(LocalInitializationHost::open(
        native(&fixture.0.join("tree-a")),
        native(&fixture.0.join("state")),
        call("history-initialize"),
        None,
        source_error,
        policy_error,
    ))
    .unwrap_or_else(|_| panic!("host"));
    let template = migra_authoring::initialization::BuiltinProjectTemplate::new()
        .unwrap_or_else(|_| panic!("template"));
    let identities = migra_host::identities::RandomIdentities {
        diagnostics: |_: migra_platform::PlatformError, _: &CallContext| -> PortError {
            panic!("entropy")
        },
    };
    let intent = || LocalProjectIntent {
        request_id: StandardScalars
            .identity("history-original-request".into())
            .unwrap(),
        requested_project_id: None,
        name: None,
    };
    let reserved = ready(host.reserve(
        intent(),
        &template,
        Arc::new(UnexpectedDiagnostics),
        &identities,
    ))
    .unwrap_or_else(|_| panic!("reservation"));
    let original = match reserved.original() {
        InitializationReservationOutcome::Submitted(
            MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. },
        ) => value.clone(),
        _ => panic!("committed reservation"),
    };
    let retained = host.runtime().profile().clone();
    drop(reserved);
    drop(host);
    let history = ready(LocalInitializationHost::open_history(
        native(&fixture.0.join("tree-a")),
        native(&fixture.0.join("state")),
        call("history-read"),
        Some(retained),
        source_error,
        policy_error,
    ))
    .unwrap_or_else(|_| panic!("readonly history owner"));
    assert!(history.runtime().creation().is_none());
    let journal = ready(history.history(Arc::new(UnexpectedDiagnostics)))
        .unwrap_or_else(|_| panic!("authorized readonly journal"));
    assert!(
        matches!(journal.observe(&call("history-read")).unwrap(),InitializationReservationObservation::Reserved {original:observed,..} if *observed==original)
    );
    let refused = ready(history.reserve(
        intent(),
        &template,
        Arc::new(UnexpectedDiagnostics),
        &NoAllocation,
    ));
    assert!(matches!(
        refused,
        Err(reservation::LocalReservationFailure::Reservation(
            migra_store::initialization::reservation::InitializationReservationFailure::Port(
                PortError {
                    code: ErrorCode::Denied,
                    ..
                }
            )
        ))
    ));
    assert!(!fixture.0.join("tree-a/migra.toml").exists());
    assert!(!fixture.0.join("state/objects").exists());
    drop(journal);
    drop(history);
    let incomplete = ready(migra_cli::local_project::LocalProjectReader::open(
        native(&fixture.0.join("tree-a")),
        native(&fixture.0.join("state")),
        call("incomplete-project-reader"),
        source_error,
        policy_error,
        |_: &ArtifactRef, _: &CallContext| Ok(Arc::new(UnexpectedDiagnostics)),
    ));
    assert!(matches!(
        incomplete,
        Err(migra_cli::local_project::LocalProjectReadFailure::Incomplete(_))
    ));
    assert!(!fixture.0.join("state/objects").exists());
}

#[test]
fn complete_workflow_restores_original_without_rewriting_edited_sources() {
    let fixture = Fixture::new();
    let host = ready(LocalInitializationHost::open(
        native(&fixture.0.join("tree-a")),
        native(&fixture.0.join("state")),
        call("workflow-invocation"),
        None,
        source_error,
        policy_error,
    ))
    .unwrap_or_else(|_| panic!("native workflow host"));
    let intent = || LocalProjectIntent {
        request_id: StandardScalars.identity("workflow-request".into()).unwrap(),
        requested_project_id: None,
        name: None,
    };
    let admission = || migra_store::admission::ContextualArtifactAdmission {
        registry: migra_contracts::registry::BuiltinRegistry::load(
            |_: migra_contracts::codec::CodecFailure| -> migra_contracts::commands::CodecError {
                panic!("unexpected registry failure")
            },
        )
        .unwrap(),
        cache: Default::default(),
        errors: |_: migra_contracts::codec::CodecFailure,
                 _: &ArtifactRef,
                 _: &CallContext|
         -> PortError { panic!("unexpected artifact admission failure") },
    };
    let identities = migra_host::identities::RandomIdentities {
        diagnostics: |_: migra_platform::PlatformError, _: &CallContext| -> PortError {
            panic!("unexpected identity failure")
        },
    };
    let completed = ready(host.initialize(
        intent(),
        "local",
        Arc::new(UnexpectedDiagnostics),
        &identities,
        admission(),
    ))
    .unwrap_or_else(|_| panic!("completed native workflow"));
    assert!(
        completed
            .progress
            .completion
            .as_ref()
            .unwrap()
            .is_confirmed()
    );
    let original = completed.project.creation_receipt.clone();
    // Drop the actual project SQLite owner before a subsequent invocation.
    drop(completed);
    fs::write(fixture.0.join("tree-a/migra.toml"), "# later user edit\n").unwrap();
    let replay = ready(host.initialize(
        intent(),
        "local",
        Arc::new(UnexpectedDiagnostics),
        &NoAllocation,
        admission(),
    ))
    .unwrap_or_else(|_| panic!("cold workflow result"));
    assert_eq!(replay.project.creation_receipt, original);
    assert!(replay.progress.prepared.is_none());
    assert!(replay.progress.publication.is_none());
    assert_eq!(
        fs::read_to_string(fixture.0.join("tree-a/migra.toml")).unwrap(),
        "# later user edit\n"
    );
    drop(replay);
    let different = LocalProjectIntent {
        request_id: StandardScalars
            .identity("conflicting-workflow-request".into())
            .unwrap(),
        requested_project_id: None,
        name: None,
    };
    let stopped = match ready(host.initialize(
        different,
        "local",
        Arc::new(UnexpectedDiagnostics),
        &NoAllocation,
        admission(),
    )) {
        Ok(_) => panic!("different intent must not restore the original result"),
        Err(stopped) => stopped,
    };
    assert!(matches!(
        stopped.cause,
        workflow::InitializationStop::ReservationUnconfirmed
    ));
    assert!(stopped.progress.prepared.is_none());
    drop(stopped);
    drop(host);
    let project = ready(migra_cli::local_project::LocalProjectReader::open(
        native(&fixture.0.join("tree-a")),
        native(&fixture.0.join("state")),
        call("project-reader"),
        source_error,
        policy_error,
        |_: &ArtifactRef, _: &CallContext| Ok(Arc::new(UnexpectedDiagnostics)),
    ))
    .unwrap_or_else(|_| panic!("real read-only project owner"));
    assert!(project.project().creation().is_none());
    assert_eq!(
        project.creation().artifact().digest.0,
        migra_contracts::semantic_json::artifact_ref(&original)
            .unwrap()
            .digest
            .0
    );
    let context =
        ready(project.authorize()).unwrap_or_else(|_| panic!("actual project read authority"));
    assert!(matches!(
        ready(project.authorization().revalidate(AuthorizationRecheck {
            ctx: &context.call,
            handle: &context.auth,
            scope: AuthorizationScope::Project {
                project_id: project.project_id().clone()
            },
            actions: vec![
                AuthorizationAction::Read,
                AuthorizationAction::Management {
                    operation: ManagementAction::ManageEnvironment
                }
            ],
        })),
        Err(PortError {
            code: migra_core::ErrorCode::Denied,
            ..
        })
    ));
    let objects = ready(project.objects(Arc::new(UnexpectedDiagnostics)))
        .unwrap_or_else(|_| panic!("existing object owner"));
    drop(objects);
    drop(context);
    drop(project);
    // The read owner's SQLite sessions must be gone before the writable reopen.
    let project = ready(
        migra_cli::local_project::LocalProjectOwner::open_management(
            native(&fixture.0.join("tree-a")),
            native(&fixture.0.join("state")),
            call("environment-writer"),
            source_error,
            policy_error,
            |_: &ArtifactRef, _: &CallContext| Ok(Arc::new(UnexpectedDiagnostics)),
        ),
    )
    .unwrap_or_else(|_| panic!("existing project management owner"));
    assert!(project.project().creation().is_none());
    assert!(project.runtime().creation().is_none());
    let context = ready(project.authorize())
        .unwrap_or_else(|_| panic!("current project management authority"));
    assert!(matches!(
        ready(project.authorization().revalidate(AuthorizationRecheck {
            ctx: &context.call,
            handle: &context.auth,
            scope: AuthorizationScope::Project {
                project_id: project.project_id().clone()
            },
            actions: vec![
                AuthorizationAction::Read,
                AuthorizationAction::Management {
                    operation: ManagementAction::ManageEnvironment
                }
            ],
        }))
        .unwrap(),
        AuthorizationDecision::Allowed { .. }
    ));
    assert!(matches!(
        ready(project.authorization().revalidate(AuthorizationRecheck {
            ctx: &context.call,
            handle: &context.auth,
            scope: AuthorizationScope::Project {
                project_id: project.project_id().clone()
            },
            actions: vec![
                AuthorizationAction::Read,
                AuthorizationAction::Management {
                    operation: ManagementAction::CreateProject
                }
            ],
        })),
        Err(PortError {
            code: ErrorCode::Denied,
            ..
        })
    ));
    drop(context);
    drop(project);
    let project = ready(
        migra_cli::local_project::LocalProjectOwner::open_context_management(
            native(&fixture.0.join("tree-a")),
            native(&fixture.0.join("state")),
            call("context-writer"),
            source_error,
            policy_error,
            |_: &ArtifactRef, _: &CallContext| Ok(Arc::new(UnexpectedDiagnostics)),
        ),
    )
    .unwrap_or_else(|_| panic!("existing context management owner"));
    let context =
        ready(project.authorize()).unwrap_or_else(|_| panic!("current context authority"));
    for action in [
        ManagementAction::ManageContext,
        ManagementAction::ManageEnvironment,
        ManagementAction::CreateProject,
    ] {
        let result = ready(project.authorization().revalidate(AuthorizationRecheck {
            ctx: &context.call,
            handle: &context.auth,
            scope: AuthorizationScope::Project {
                project_id: project.project_id().clone(),
            },
            actions: vec![
                AuthorizationAction::Read,
                AuthorizationAction::Management { operation: action },
            ],
        }));
        match action {
            ManagementAction::ManageContext => {
                assert!(matches!(result, Ok(AuthorizationDecision::Allowed { .. })));
            }
            _ => assert!(matches!(
                result,
                Err(PortError {
                    code: ErrorCode::Denied,
                    ..
                })
            )),
        }
    }
}

#[test]
fn management_owner_refuses_missing_state_without_bootstrapping_it() {
    let fixture = Fixture::new();
    let absent = fixture.0.join("not-initialized");
    let result = ready(
        migra_cli::local_project::LocalProjectOwner::open_management(
            native(&fixture.0.join("tree-a")),
            native(&absent),
            call("missing-management-owner"),
            source_error,
            policy_error,
            |_: &ArtifactRef, _: &CallContext| Ok(Arc::new(UnexpectedDiagnostics)),
        ),
    );
    assert!(matches!(
        result,
        Err(migra_cli::local_project::LocalProjectReadFailure::Host(
            InitializationHostFailure {
                state_creation_attempted: false,
                ..
            }
        ))
    ));
    assert!(!absent.exists());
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
    let template = migra_authoring::initialization::BuiltinProjectTemplate::new()
        .unwrap_or_else(|_| panic!("actual builtin template"));
    let intent = |request: &str| LocalProjectIntent {
        request_id: StandardScalars.identity(request.into()).unwrap(),
        requested_project_id: None,
        name: Some(StandardScalars.name("arbitrary/고객 A".into()).unwrap()),
    };
    let identities = migra_host::identities::RandomIdentities {
        diagnostics: |_: migra_platform::PlatformError, _: &CallContext| -> PortError {
            panic!("native entropy unavailable")
        },
    };
    let reservation = ready(host.reserve(
        intent("original-request"),
        &template,
        Arc::new(UnexpectedDiagnostics),
        &identities,
    ))
    .unwrap_or_else(|_| panic!("reserve native original"));
    let InitializationReservationOutcome::Submitted(
        MutationOutcome::Committed { value, revision }
        | MutationOutcome::Unchanged { value, revision },
    ) = reservation.original()
    else {
        panic!("original native reservation commit")
    };
    let original = value.clone();
    let original_revision = revision.clone();
    let replayed = ready(host.reserve(
        intent("original-request"),
        &template,
        Arc::new(UnexpectedDiagnostics),
        &NoAllocation,
    ))
    .unwrap_or_else(|_| panic!("original replay"));
    assert!(
        matches!(replayed.original(), InitializationReservationOutcome::Original(
        InitializationReservationObservation::Reserved { original: value, revision })
        if value.as_ref() == &original && revision == &original_revision)
    );
    let conflict = ready(host.reserve(
        intent("different-request"),
        &template,
        Arc::new(UnexpectedDiagnostics),
        &NoAllocation,
    ))
    .unwrap_or_else(|_| panic!("original conflict preserved"));
    assert!(
        matches!(conflict.original(), InitializationReservationOutcome::Conflict { original: value, revision }
        if value.as_ref() == &original && revision == &original_revision)
    );
    assert!(matches!(
        ready(host.prepare_project(&conflict, &template, "local")),
        Err(migra_cli::local_initialization::project::LocalProjectFailure::ReservationNotConfirmed)
    ));
    let prepared = ready(host.prepare_project(&reservation, &template, "local"))
        .unwrap_or_else(|_| panic!("native project catalog"));
    assert!(matches!(
        &prepared.catalog().original,
        migra_contracts::storage::CatalogCommitOutcome::Committed { .. }
    ));
    assert!(!fixture.0.join("tree-b/migra.toml").exists());
    let objects = ready(host.object_bytes(Arc::new(UnexpectedDiagnostics)))
        .unwrap_or_else(|_| panic!("actual host object owner registration"));
    let batch = ready(host.prepare_assets(&reservation, &prepared, &template))
        .unwrap_or_else(|_| panic!("prepare actual fixed metadata"));
    assert_eq!(batch.files().len(), 2);
    assert_eq!(batch.catalog().kind, "migra.project_catalog");
    assert_eq!(batch.lock().kind, "migra.lock");
    let admission = migra_store::admission::ContextualArtifactAdmission {
        registry: migra_contracts::registry::BuiltinRegistry::load(|failure: migra_contracts::codec::CodecFailure| -> migra_contracts::commands::CodecError {
            panic!("unexpected construction publication: {failure:?}")
        }).unwrap(), cache: Default::default(),
        errors: |failure: migra_contracts::codec::CodecFailure, _: &ArtifactRef, _: &CallContext| -> PortError {
            panic!("fixed metadata admission failed: {failure:?}")
        },
    };
    let artifacts = host
        .artifact_store(&reservation, objects.clone(), admission)
        .unwrap_or_else(|_| panic!("compose actual fixed-asset storage"));
    let metadata = ready(host.publish_assets(&batch, artifacts.as_ref()));
    assert!(metadata.stop.is_none());
    assert_eq!(metadata.steps.len(), batch.artifacts().count());
    let replay_metadata = ready(host.publish_assets(&batch, artifacts.as_ref()));
    assert!(replay_metadata.stop.is_none());
    assert!(replay_metadata.steps.iter().all(|step| matches!(
        &step.original,
        migra_app::management::publication::RecordPublicationOutcome::Original(
            migra_app::storage::StoreOperationObservation::Committed { .. }
        )
    )));
    assert!(!fixture.0.join("tree-b/migra.toml").exists());
    let protection_report =
        ready(host.protect_initial_lock(&reservation, &prepared, &batch, artifacts.as_ref()))
            .unwrap_or_else(|_| panic!("protect actual fixed lock before sources"));
    assert!(protection_report.failure.is_none());
    let protection = protection_report
        .protection
        .as_ref()
        .expect("actual pending lock protection");
    assert!(
        matches!(&protection_report.original, MutationOutcome::Committed {value,..}
        | MutationOutcome::Unchanged {value,..} if matches!(value.state,migra_contracts::storage::PinState::Pending{..}))
    );
    assert!(!fixture.0.join("tree-b/migra.lock.json").exists());
    let materialized =
        ready(host.materialize_sources(&reservation, prepared, protection, objects.clone()))
            .unwrap_or_else(|_| panic!("original source publication"));
    assert!(materialized.original.stop.is_none());
    assert_eq!(materialized.original.files.len(), 2);
    let config = fs::read_to_string(fixture.0.join("tree-b/migra.toml")).unwrap();
    assert!(config.contains(original.project_id.0.as_str()));
    assert!(!config.lines().any(|line| line.starts_with("version")));
    assert!(fixture.0.join("tree-b/migra.lock.json").is_file());
    let migra_store::initialization::sources::InitialSourcesObservation::Observed(source_receipts) =
        reservation
            .journal()
            .observe_sources(&call("invocation-b"))
            .unwrap()
    else {
        panic!("original source receipts")
    };
    let receipt = migra_contracts::storage::ProjectCreationReceipt {
        kind: migra_contracts::storage::ProjectCreationReceiptKind::ProjectCreation,
        format_version: 1,
        reservation: original.clone(),
        reservation_revision: migra_contracts::Revision(original_revision.as_str().into()),
        bound_meaning_digest: source_receipts.recipe().bound_meaning_digest.clone(),
        catalog: batch.catalog().clone(),
        lock: batch.lock().clone(),
        files: source_receipts.completed_files().unwrap(),
        execution_eligible: false,
        missing_pins: vec!["cli.release".into()],
        completed_at: migra_contracts::foundation::Timestamp(
            migra_host::clock::observe().unwrap().utc.as_str().into(),
        ),
    };
    let registry = migra_contracts::registry::BuiltinRegistry::load(
        |cause: migra_contracts::codec::CodecFailure| migra_contracts::commands::CodecError {
            code: cause.code,
            diagnostics: vec![],
        },
    )
    .unwrap();
    let codec = migra_contracts::project_creation::ProjectCreationCodec::new(&registry);
    let limits = || migra_contracts::commands::CodecLimits {
        max_bytes: migra_contracts::UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: migra_contracts::UInt64Decimal("65536".into()),
    };
    let context = ready(host.authorize()).unwrap_or_else(|_| panic!("current result authority"));
    let first = ready(reservation.journal().bind_result(
        &context,
        host.authorization(),
        codec.receipt(&receipt, limits()).unwrap(),
    ))
    .unwrap_or_else(|_| panic!("bind original result"));
    let selected = first.selected().expect("native result preparation");
    let original_receipt = selected.artifact().clone();
    let original_bytes = selected.bytes().to_vec();
    let mut next = receipt.clone();
    next.completed_at = migra_contracts::foundation::Timestamp("2026-11-05T01:02:03Z".into());
    let again = ready(reservation.journal().bind_result(
        &context,
        host.authorization(),
        codec.receipt(&next, limits()).unwrap(),
    ))
    .unwrap_or_else(|_| panic!("original timestamp replay"));
    assert_eq!(again.selected().unwrap().artifact(), &original_receipt);
    assert_eq!(again.selected().unwrap().bytes(), original_bytes);
    next.lock.digest = migra_contracts::codec::sha256(b"different locked result");
    let conflicting = ready(reservation.journal().bind_result(
        &context,
        host.authorization(),
        codec.receipt(&next, limits()).unwrap(),
    ))
    .unwrap_or_else(|_| panic!("original result conflict"));
    assert!(matches!(
        conflicting,
        migra_store::initialization::result::InitialResultBinding::Conflict { .. }
    ));
    assert!(conflicting.selected().is_none());
    let migra_store::initialization::result::InitialResultObservation::Bound {
        original: cold, ..
    } = reservation
        .journal()
        .observe_result(&context.call)
        .unwrap_or_else(|_| panic!("cold native result"))
    else {
        panic!("bound original native result")
    };
    assert_eq!(cold.artifact(), &original_receipt);
    assert_eq!(cold.bytes(), original_bytes);
    let prepared_receipt = ready(host.prepare_receipt(&reservation, &materialized, &batch))
        .unwrap_or_else(|_| panic!("actual original receipt preparation"));
    assert_eq!(
        prepared_receipt.selected().unwrap().artifact(),
        &original_receipt
    );
    let lock_record = match &protection_report.original {
        MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } => {
            value
        }
        _ => panic!("original pending lock pin"),
    };
    let lock_pin = migra_contracts::raw_core::identity(&lock_record.id).unwrap();
    let receipt_operation = migra_contracts::codec::canonical_json(
        "migra/init-receipt-protection/1/jcs-rfc8785-v1",
        &serde_json::json!({"operation_id":original.operation_id,"receipt":original_receipt}),
    )
    .unwrap();
    let receipt_pin: PinId = StandardScalars
        .identity(format!(
            "init-receipt-pin:{}",
            &receipt_operation.digest.0[7..]
        ))
        .unwrap();
    let receipt_ref = migra_contracts::raw_core::artifact(&original_receipt).unwrap();
    let pins = reservation.coordinator().pin_port();
    assert!(
        ready(pins.read(receipt_pin.clone(), context.call.clone()))
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        ready(reservation.journal().adopt_result(
            &context,
            host.authorization(),
            &receipt_ref,
            lock_pin.clone(),
            receipt_pin.clone(),
            host.roots().worktree_id(),
        )),
        Err(
            migra_store::initialization::adoption::InitialAdoptionFailure::PinNotLive {
                original: None
            }
        )
    ));
    assert!(matches!(
        ready(pins.read(lock_pin.clone(), context.call.clone()))
            .unwrap()
            .unwrap()
            .state,
        migra_contracts::storage::PinState::Pending { .. }
    ));
    let published_receipt =
        ready(host.publish_receipt(&prepared_receipt, &batch, artifacts.as_ref()))
            .unwrap_or_else(|_| panic!("publish actual original creation receipt"));
    assert!(published_receipt.is_confirmed());
    assert_eq!(published_receipt.artifact, original_receipt);
    let receipt_protection_report = ready(host.protect_initial_receipt(
        &reservation,
        protection,
        &prepared_receipt,
        &published_receipt,
        artifacts.as_ref(),
    ))
    .unwrap_or_else(|_| panic!("actual current receipt-byte protection"));
    assert!(receipt_protection_report.failure.is_none());
    let receipt_protection = receipt_protection_report
        .protection
        .as_ref()
        .expect("actual pending receipt owner");
    let adopted = ready(host.adopt_initial(&reservation, protection, receipt_protection))
        .unwrap_or_else(|_| panic!("atomic actual pin adoption"));
    assert_eq!(adopted.selected().unwrap().receipt, original_receipt);
    for pin in [lock_pin.clone(), receipt_pin.clone()] {
        assert!(matches!(
            ready(pins.read(pin, context.call.clone()))
                .unwrap()
                .unwrap()
                .state,
            migra_contracts::storage::PinState::Active { .. }
        ));
    }
    let original_adoption = ready(host.adopt_initial(&reservation, protection, receipt_protection))
        .unwrap_or_else(|_| panic!("original adoption replay"));
    assert_eq!(original_adoption.selected(), adopted.selected());
    let replayed_receipt =
        ready(host.publish_receipt(&prepared_receipt, &batch, artifacts.as_ref()))
            .unwrap_or_else(|_| panic!("original creation receipt publication"));
    assert!(replayed_receipt.is_confirmed());
    assert!(matches!(
        replayed_receipt.original,
        migra_app::management::publication::RecordPublicationOutcome::Original(
            migra_app::storage::StoreOperationObservation::Committed { .. }
        )
    ));
    let referenced = ready(host.commit_initial_references(
        &reservation,
        materialized,
        &batch,
        &prepared_receipt,
        &adopted,
        protection,
        receipt_protection,
    ))
    .unwrap_or_else(|_| panic!("actual protected initial project references"));
    assert!(referenced.failure.is_none());
    assert!(
        matches!(&referenced.original,Some(MutationOutcome::Committed {value,..}|MutationOutcome::Unchanged {value,..}) if value.records.len()==3)
    );
    let records = migra_store::projects::ProjectRecords::new(
        referenced.project.clone(),
        reservation.coordinator().clone(),
        referenced.mapping.project_id.clone(),
    )
    .unwrap();
    for (name, payload) in [
        (
            migra_contracts::initialization_journal::LOCK_REFERENCE,
            batch.lock(),
        ),
        (
            migra_contracts::initialization_journal::CATALOG_REFERENCE,
            batch.catalog(),
        ),
        (
            migra_contracts::initialization_journal::CREATION_REFERENCE,
            &original_receipt,
        ),
    ] {
        let row = records
            .read(migra_app::storage::ProjectRecordRead {
                project_id: referenced.mapping.project_id.clone(),
                key: migra_contracts::storage::ProjectRecordKey::ArtifactNamedRef {
                    name: name.into(),
                },
                ctx: context.call.clone(),
            })
            .unwrap()
            .expect("actual initial named reference");
        assert_eq!(&row.payload, payload);
    }
    drop(records);
    let completed = ready(host.complete_initial(&reservation, &referenced))
        .unwrap_or_else(|_| panic!("authoritative original initialization completion"));
    assert!(completed.is_confirmed());
    let completed_again = ready(host.complete_initial(&reservation, &referenced))
        .unwrap_or_else(|_| panic!("original completion replay"));
    assert!(completed_again.is_confirmed());
    let migra_store::initialization::completion::InitialCompletionObservation::Completed {
        receipt: completed_receipt,
        ..
    } = ready(host.lookup_initial(&reservation))
        .unwrap_or_else(|_| panic!("cold completed lookup"))
    else {
        panic!("actual historical completed receipt")
    };
    assert_eq!(completed_receipt.artifact(), &original_receipt);
    let restored =
        migra_store::initialization::completion::restore_project(&completed_receipt).unwrap();
    assert_eq!(restored.project_id.as_str(), original.project_id.0);
    assert_eq!(restored.files.len(), 2);
    assert!(!restored.execution_eligible);
    drop(artifacts);
    drop(referenced); // Close project SQLite before original creation replay.
    fs::write(
        fixture.0.join("tree-b/migra.toml"),
        b"# user's later edit\n",
    )
    .unwrap();
    let migra_store::initialization::completion::InitialCompletionObservation::Completed {
        receipt: after_edit,
        ..
    } = ready(host.lookup_initial(&replayed))
        .unwrap_or_else(|_| panic!("completed history after user edit"))
    else {
        panic!("original completion survives changed source")
    };
    assert_eq!(after_edit.artifact(), &original_receipt);
    assert_eq!(after_edit.bytes(), original_bytes);
    let prepared = ready(host.prepare_project(&replayed, &template, "local"))
        .unwrap_or_else(|_| panic!("original project replay"));
    assert!(matches!(
        &prepared.catalog().original,
        migra_contracts::storage::CatalogCommitOutcome::Unchanged { .. }
    ));
    let replayed_sources =
        ready(host.materialize_sources(&replayed, prepared, protection, objects))
            .unwrap_or_else(|_| panic!("original source replay"));
    assert!(replayed_sources.original.stop.is_none());
    assert_eq!(
        fs::read(fixture.0.join("tree-b/migra.toml")).unwrap(),
        b"# user's later edit\n"
    );
    drop(replayed_sources);
    drop(conflict);
    drop(replayed);
    drop(reservation);
    fs::set_permissions(fixture.0.join("state"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(ready(host.authorize()).is_err());
    drop(host);
}
