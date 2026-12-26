//! Real native/SQLite/process integration; compiled now, executed only in the
//! final group. The child test is invoked explicitly by the parent fixture.
use super::*;
use migra_core::{ScalarSemantics, StandardScalars};
use migra_platform::{NativePath, RootMode, RootOpen, read_only::Directory};
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt, fs::DirBuilderExt};
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct Fixture {
    path: PathBuf,
    catalog: SqliteCatalog,
    profile: CatalogProfile,
}
fn admit(path: &std::path::Path) -> CatalogDirectory {
    let ctx = native_context(&context("admit")).unwrap();
    let directory = Directory::open(RootOpen {
        path: {
            #[cfg(unix)]
            {
                NativePath::Unix {
                    bytes: path.as_os_str().as_bytes().to_vec(),
                }
            }
            #[cfg(windows)]
            {
                NativePath::Windows {
                    utf16: path.as_os_str().encode_wide().collect(),
                }
            }
        },
        mode: if cfg!(windows) {
            RootMode::CreatePrivateIfAbsent
        } else {
            RootMode::ExistingReadWrite
        },
        ctx: native_context(&context("open-root")).unwrap(),
    })
    .unwrap_or_else(|_| panic!("open native fixture root"));
    CatalogDirectory::admit(directory, &ctx).unwrap_or_else(|_| {
        panic!("the final native runner requires a supported private local filesystem")
    })
}
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let parent = std::env::temp_dir();
        // macOS reaches its temporary directory through a symbolic link, which
        // the catalog's SQLite connection does not follow.
        #[cfg(target_os = "macos")]
        let parent = parent.canonicalize().unwrap();
        let path = parent.join(format!(
            "migra-native-catalog-{}-{}-{}",
            std::process::id(),
            monotonic_ns(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg(unix)]
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let root = admit(&path);
        let profile = crate::profile::BuiltinCatalogProfile::new(root.profile_id())
            .unwrap()
            .profile()
            .clone();
        let catalog = SqliteCatalog::new([(OpaqueId("fixture-root".into()), root)]).unwrap();
        Self {
            path,
            catalog,
            profile,
        }
    }
    fn request(&self, id: &str) -> CatalogOpenRequest {
        CatalogOpenRequest {
            location: CatalogLocation {
                root_locator: OpaqueId("fixture-root".into()),
                relative_name: "state.sqlite".into(),
            },
            view: CatalogViewKind::Project {
                project_id: OpaqueId("fixture-project".into()),
            },
            profile: self.profile.clone(),
            ctx: context(id),
        }
    }
    fn create(&self, id: &str) -> SqliteView {
        match self.catalog.create_new(CatalogCreateRequest {
            open: self.request(id),
            operation_id: operation(id),
            expected: Absent,
        }) {
            CatalogCommitOutcome::Committed { value, .. } => value,
            _ => panic!("native fixture creation did not reach a confirmed commit"),
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
fn operation(id: &str) -> OperationId {
    StandardScalars.identity(id.into()).unwrap()
}
fn context(id: &str) -> CatalogContext {
    CatalogContext {
        operation_id: operation(id),
        deadline: None,
        budget: CatalogBudget {
            limits: [
                ("catalog.records".into(), 1000),
                ("catalog.bytes".into(), 8 * 1024 * 1024),
                ("catalog.operations".into(), 1000),
            ]
            .into(),
        },
    }
}
fn names(path: &std::path::Path) -> Vec<std::ffi::OsString> {
    let mut names = std::fs::read_dir(path)
        .unwrap()
        .map(|item| item.unwrap().file_name())
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn native_creation_replay_and_readonly_namespace_are_preserved() {
    let fixture = Fixture::new();
    fixture.create("create-original").close().unwrap();
    assert!(matches!(
        fixture.catalog.create_new(CatalogCreateRequest {
            open: fixture.request("create-original"),
            operation_id: operation("create-original"),
            expected: Absent
        }),
        CatalogCommitOutcome::Unchanged { .. }
    ));
    assert!(matches!(
        fixture.catalog.create_new(CatalogCreateRequest {
            open: fixture.request("different-create"),
            operation_id: operation("different-create"),
            expected: Absent
        }),
        CatalogCommitOutcome::Rejected {
            error: CatalogError {
                code: CatalogErrorCode::Conflict,
                ..
            }
        }
    ));
    let before = names(&fixture.path);
    let mut reader = fixture
        .catalog
        .open_existing_read_only(fixture.request("read"))
        .unwrap();
    assert!(matches!(
        reader
            .lookup_operation(operation("create-original"), context("observe"))
            .unwrap(),
        CatalogOperationObservation::Committed { .. }
    ));
    assert!(matches!(
        reader.begin(None, context("must-deny")),
        Err(CatalogError {
            code: CatalogErrorCode::Inaccessible,
            ..
        })
    ));
    reader.close().unwrap();
    assert_eq!(names(&fixture.path), before);
}

#[test]
fn native_creation_registers_the_runtime_catalog() {
    let fixture = Fixture::new();
    let owner = OpaqueId(format!("local-host:{}", "a".repeat(64)));
    let original = format!("runtime-create:{}", "b".repeat(64));
    let request = |id: &str| {
        let mut open = fixture.request(id);
        open.location.relative_name = "runtime.sqlite".into();
        open.view = CatalogViewKind::Runtime {
            owner: owner.clone(),
        };
        open.ctx.budget.limits = [
            ("catalog.records".into(), 8192),
            ("catalog.bytes".into(), 16 * 1024 * 1024),
            ("catalog.operations".into(), 16_384),
        ]
        .into();
        open
    };
    assert!(matches!(
        fixture
            .catalog
            .resume_published_creation(request(&original)),
        CatalogCommitOutcome::Rejected {
            error: CatalogError {
                code: CatalogErrorCode::Missing,
                ..
            }
        }
    ));
    assert!(names(&fixture.path).is_empty());
    let view = match fixture.catalog.create_new(CatalogCreateRequest {
        open: request(&original),
        operation_id: operation(&original),
        expected: Absent,
    }) {
        CatalogCommitOutcome::Committed { value, .. } => value,
        CatalogCommitOutcome::Rejected { error } => panic!(
            "runtime creation rejected: {:?} {:?}",
            error.code, error.phase
        ),
        CatalogCommitOutcome::Unknown { .. } => panic!(
            "runtime creation outcome unknown at {:?}",
            names(&fixture.path)
        ),
        CatalogCommitOutcome::Unchanged { .. } => panic!("fresh runtime catalog was reused"),
    };
    view.close().unwrap();
    match fixture
        .catalog
        .resume_published_creation(request(&original))
    {
        CatalogCommitOutcome::Unchanged { value, .. } => value.close().unwrap(),
        _ => panic!("the current runtime catalog did not retain its creation outcome"),
    }
    fixture
        .catalog
        .open_existing_read_only(request("read-runtime"))
        .unwrap()
        .close()
        .unwrap();
}

#[test]
fn catalog_reopen_recovers_an_original_commit_after_acknowledgement_loss() {
    struct InterruptAcknowledgement {
        access: Option<Box<dyn super::super::AccessGuard>>,
        observer: SqliteView,
        operation_id: OperationId,
    }
    impl super::super::AccessGuard for InterruptAcknowledgement {
        fn recheck(&self, ctx: &CatalogContext) -> Result<(), CatalogError> {
            self.access
                .as_ref()
                .expect("fixture installed")
                .recheck(ctx)?;
            if matches!(
                self.observer
                    .lookup_operation(self.operation_id.clone(), context("probe-commit"))?,
                CatalogOperationObservation::Committed { .. }
            ) {
                return Err(failure(
                    CatalogErrorCode::StorageUnavailable,
                    CatalogPhase::Recovery,
                    "The fixture interrupted delivery of the commit acknowledgement.",
                ));
            }
            Ok(())
        }
    }
    let fixture = Fixture::new();
    let mut writer = fixture.create("create-original");
    let original = operation("original-write");
    let mut interruption = Box::new(InterruptAcknowledgement {
        access: None,
        observer: fixture
            .catalog
            .open_existing_read_only(fixture.request("ack-observation"))
            .unwrap(),
        operation_id: original.clone(),
    });
    // Keep the native guard's ordinary checks. The independent reader makes the
    // fault contingent on a visible committed receipt, even if call counts change.
    std::mem::swap(
        &mut writer.access,
        interruption
            .access
            .insert(Box::new(FixtureUnexpectedRecheck)),
    );
    writer.access = interruption;
    let read = fixture
        .catalog
        .open_existing_read_only(fixture.request("concurrent-reader"))
        .unwrap();
    let key = CatalogKey::Project {
        key: ProjectRecordKey::EnvironmentName {
            name: "retained".into(),
        },
    };
    let row = CatalogPut {
        key: key.clone(),
        expected: ExpectedRevision::Absent {},
        body: CatalogBody::Content {
            schema: fixture.profile.reader_schema.clone(),
            payload: fixture.profile.build_provenance.clone(),
            references: vec![],
        },
    };
    let digest = codec::sha256(b"original catalog write");
    let mut transaction = writer.begin(None, context("original-write")).unwrap();
    transaction.put(row.clone()).unwrap();
    assert!(matches!(
        read.lookup_operation(original.clone(), context("before-commit"))
            .unwrap(),
        CatalogOperationObservation::NotRecorded { .. }
    ));
    let outcome = transaction.commit(original.clone(), digest.clone(), None);
    assert!(matches!(outcome,
        CatalogCommitOutcome::Unknown { operation_id, .. } if operation_id.0 == original.as_str()
    ));
    assert!(matches!(
        writer.begin(None, context("fenced-after-unknown")),
        Err(CatalogError {
            code: CatalogErrorCode::StorageUnavailable,
            ..
        })
    ));
    read.close().unwrap();
    writer.close().unwrap();

    let mut reopened = fixture
        .catalog
        .open_existing_read_write(fixture.request("recovery"))
        .unwrap();
    let observation = reopened
        .lookup_operation(original.clone(), context("recovered-original"))
        .unwrap();
    let CatalogOperationObservation::Committed {
        commit,
        payload_digest,
    } = observation
    else {
        panic!("the original receipt must survive reopening");
    };
    assert_eq!(payload_digest, digest);
    assert!(matches!(commit.changed.as_slice(), [record] if record.key == key));
    let transaction = reopened.begin(None, context("original-write")).unwrap();
    assert!(matches!(
        transaction.commit(original, digest, None),
        CatalogCommitOutcome::Unchanged { value, .. } if value == *commit
    ));
}

struct FixtureUnexpectedRecheck;
impl super::super::AccessGuard for FixtureUnexpectedRecheck {
    fn recheck(&self, _: &CatalogContext) -> Result<(), CatalogError> {
        panic!("the fixture must restore the real native guard")
    }
}

#[test]
fn closing_one_native_view_preserves_another_writers_posix_locks() {
    let fixture = Fixture::new();
    let mut writer = fixture.create("create-original");
    let tx = writer.begin(None, context("held-writer")).unwrap();
    let observer = fixture
        .catalog
        .open_existing_read_write(fixture.request("second-view"))
        .unwrap();
    observer.close().unwrap();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sqlite::native::tests::child_competing_writer",
            "--ignored",
            "--nocapture",
        ])
        .env_clear()
        .env("MIGRA_FIXTURE_DATABASE", fixture.path.join("state.sqlite"))
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "competing writer did not observe the retained lock: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
    assert!(matches!(tx.rollback(), CatalogRollback::Confirmed {}));
    writer.close().unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn extended_acl_on_a_catalog_file_is_refused() {
    let fixture = Fixture::new();
    fixture.create("create-original").close().unwrap();
    for name in ["state.sqlite", "state.sqlite-wal", "state.sqlite-shm"] {
        let chmod = |change: &[&str]| {
            assert!(
                std::process::Command::new("/bin/chmod")
                    .args(change)
                    .arg(fixture.path.join(name))
                    .status()
                    .unwrap()
                    .success()
            );
        };
        chmod(&["+a", "everyone allow read"]);
        assert!(
            matches!(
                fixture
                    .catalog
                    .open_existing_read_write(fixture.request("shared")),
                Err(CatalogError {
                    code: CatalogErrorCode::Inaccessible,
                    ..
                })
            ),
            "{name}"
        );
        chmod(&["-N"]);
        let private = fixture
            .catalog
            .open_existing_read_write(fixture.request("private"))
            .unwrap();
        private.close().unwrap();
    }
}

#[test]
#[ignore = "child fixture; invoked explicitly by the native lock parent test"]
fn child_competing_writer() {
    let path = std::env::var_os("MIGRA_FIXTURE_DATABASE").expect("parent fixture path");
    let connection = Connection::open_with_flags(
        PathBuf::from(path),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    connection.busy_timeout(std::time::Duration::ZERO).unwrap();
    let error = connection.execute_batch("BEGIN IMMEDIATE").unwrap_err();
    assert!(matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    ));
}

#[test]
#[ignore = "child fixture; invoked explicitly by the stopped creation test"]
fn child_stopped_creation() {
    let path = std::env::var_os("MIGRA_FIXTURE_ROOT").expect("parent fixture path");
    let ctx = native_context(&context("create-original")).unwrap();
    let root = Arc::new(admit(std::path::Path::new(&path)));
    assert!(root.stage("state.sqlite", &ctx).is_ok());
}

#[test]
fn a_creation_continues_after_processes_that_stopped_before_publishing_it() {
    let fixture = Fixture::new();
    for _ in 0..2 {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sqlite::native::tests::child_stopped_creation",
                "--ignored",
                "--nocapture",
            ])
            .env("MIGRA_FIXTURE_ROOT", &fixture.path)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
    }
    fixture.create("create-original").close().unwrap();
}

#[test]
fn readonly_missing_sidecars_are_rejected_without_creating_them() {
    let fixture = Fixture::new();
    fixture.create("create-original").close().unwrap();
    std::fs::remove_file(fixture.path.join("state.sqlite-shm")).unwrap();
    let before = names(&fixture.path);
    assert!(matches!(
        fixture
            .catalog
            .open_existing_read_only(fixture.request("read")),
        Err(CatalogError {
            code: CatalogErrorCode::UnsupportedProfile,
            ..
        })
    ));
    assert_eq!(names(&fixture.path), before);
}

#[test]
fn original_creation_resumes_a_published_but_not_ready_database() {
    let fixture = Fixture::new();
    let request = fixture.request("interrupted-original");
    let meaning = codec::domain_digest(
        "migra/catalog-create/v1",
        &encode(&(&request.location, &request.view, &request.profile)).unwrap(),
    )
    .unwrap();
    let native = native_context(&request.ctx).unwrap();
    let root = fixture
        .catalog
        .roots
        .get(&request.location.root_locator)
        .unwrap();
    let stage = root
        .stage("state.sqlite", &native)
        .unwrap_or_else(|_| panic!("stage"));
    let mut connection = Connection::open_with_flags(
        stage.sqlite_path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    SqliteView::initialize(
        &mut connection,
        &request.view,
        &request.profile,
        "interrupted-original",
        &meaning,
    )
    .unwrap();
    let mut persistent_wal = 0;
    connection
        .file_control(
            rusqlite::DEFAULT_NAME,
            rusqlite::FileControl::PersistWal(&mut persistent_wal),
        )
        .unwrap();
    let settled: String = connection
        .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
        .unwrap();
    assert_eq!(settled, "delete");
    connection.close().unwrap();
    let FsMutation::Applied { value, .. } = stage.publish("state.sqlite", &native) else {
        panic!("publish pending creation");
    };
    // Nobody opens it before the command that creates it is done or stops.
    let recorded = |id| {
        let request = fixture.request(id);
        (fixture.catalog).recorded_creation(&request.location, &request.ctx)
    };
    assert!(matches!(
        recorded("while it is created"),
        Err(CatalogError {
            code: CatalogErrorCode::Busy,
            ..
        })
    ));
    drop(value);
    let unfinished = recorded("after it stopped").unwrap().unwrap();
    assert_eq!(unfinished.operation.0, "interrupted-original");
    assert!(unfinished.unused);
    assert!(matches!(
        fixture
            .catalog
            .open_existing_read_write(fixture.request("ordinary-open")),
        Err(CatalogError {
            code: CatalogErrorCode::StorageUnavailable,
            ..
        })
    ));
    let resumed = fixture.catalog.create_new(CatalogCreateRequest {
        open: request,
        operation_id: operation("interrupted-original"),
        expected: Absent,
    });
    let CatalogCommitOutcome::Committed { value, .. } = resumed else {
        panic!("original creation must resume its own publication");
    };
    assert!(matches!(
        value
            .lookup_operation(
                operation("interrupted-original"),
                context("recovered-lookup")
            )
            .unwrap(),
        CatalogOperationObservation::Committed { .. }
    ));
    value.close().unwrap();
}

#[test]
fn a_writer_waits_for_another_one_until_the_deadline_of_its_call() {
    let fixture = Fixture::new();
    fixture.create("create-original").close().unwrap();
    let open = |id| {
        let request = fixture.request(id);
        fixture.catalog.open_existing_read_write(request).unwrap()
    };
    let (mut first, mut second) = (open("first"), open("second"));
    let held = first.begin(None, context("first")).unwrap();
    let Err(refused) = second.begin(None, context("no time to wait")) else {
        panic!("two writers at once");
    };
    assert_eq!(refused.code, CatalogErrorCode::Busy);
    std::thread::scope(|scope| {
        let waiting = scope.spawn(move || {
            let mut call = context("second");
            call.deadline = Some(CatalogDeadline(Instant::now() + Duration::from_secs(60)));
            second.begin(None, call).map(|tx| tx.rollback())
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(!waiting.is_finished());
        assert!(matches!(held.rollback(), CatalogRollback::Confirmed {}));
        let released = waiting.join().unwrap();
        assert!(matches!(released, Ok(CatalogRollback::Confirmed {})));
    });
}

#[test]
fn an_active_creation_guard_never_proves_original_nonpublication() {
    let fixture = Fixture::new();
    let request = fixture.request("active-original");
    let root = fixture
        .catalog
        .roots
        .get(&request.location.root_locator)
        .unwrap();
    let stage = root
        .stage(
            &request.location.relative_name,
            &native_context(&request.ctx).unwrap(),
        )
        .unwrap_or_else(|_| panic!("held creation"));
    assert!(
        matches!(fixture.catalog.create_new(CatalogCreateRequest { open: request, operation_id: operation("active-original"), expected: Absent }),
        CatalogCommitOutcome::Unknown { operation_id, .. } if operation_id.0 == "active-original")
    );
    drop(stage);
}
