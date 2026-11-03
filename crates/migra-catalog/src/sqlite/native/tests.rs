//! Real native/SQLite/process integration; compiled now, executed only in the
//! final group. The child test is invoked explicitly by the parent fixture.
use super::*;
use migra_contracts::{SchemaRef, UInt64Decimal};
use migra_core::{ScalarSemantics, StandardScalars};
use migra_platform::{NativePath, RootMode, RootOpen, unix::Directory};
use std::{
    os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct Fixture {
    path: PathBuf,
    catalog: SqliteCatalog,
    profile: CatalogProfile,
}
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "migra-native-catalog-{}-{}-{}",
            std::process::id(),
            unix::monotonic_ns(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let ctx = native_context(&context("admit")).unwrap();
        let directory = Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: path.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::ExistingReadWrite,
            ctx: native_context(&context("open-root")).unwrap(),
        })
        .unwrap_or_else(|_| panic!("open native fixture root"));
        let root = CatalogDirectory::admit(directory, &ctx).unwrap_or_else(|_| {
            panic!("the final native runner requires a supported private local filesystem")
        });
        let schema = SchemaRef {
            id: "fixture.catalog".into(),
            revision: 1,
            digest: codec::sha256(b"schema"),
        };
        let profile = CatalogProfile {
            id: OpaqueId("fixture.native.sqlite".into()),
            format_revision: 1,
            reader_schema: schema.clone(),
            writer_schema: Some(schema),
            engine_version: ENGINE_VERSION.into(),
            engine_source_id: ENGINE_SOURCE_ID.into(),
            build_provenance: ArtifactRef {
                kind: "fixture.build".into(),
                format_revision: 1,
                digest: codec::sha256(b"build"),
                byte_length: UInt64Decimal("5".into()),
            },
            fs_profile: OpaqueId(root.profile_id().into()),
        };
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
    let stage = root.stage(&native).unwrap_or_else(|_| panic!("stage"));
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
    match stage.publish("state.sqlite", &native) {
        FsMutation::Applied { value, .. } => drop(value),
        _ => panic!("publish pending creation"),
    }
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
fn an_active_creation_guard_never_proves_original_nonpublication() {
    let fixture = Fixture::new();
    let request = fixture.request("active-original");
    let root = fixture
        .catalog
        .roots
        .get(&request.location.root_locator)
        .unwrap();
    let stage = root
        .stage(&native_context(&request.ctx).unwrap())
        .unwrap_or_else(|_| panic!("held creation"));
    assert!(
        matches!(fixture.catalog.create_new(CatalogCreateRequest { open: request, operation_id: operation("active-original"), expected: Absent }),
        CatalogCommitOutcome::Unknown { operation_id, .. } if operation_id.0 == "active-original")
    );
    drop(stage);
}
