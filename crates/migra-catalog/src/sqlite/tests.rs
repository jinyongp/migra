//! Engine integration only. These fixtures do not attest native root admission,
//! file durability, native publication, cross-platform support, or crash safety.
//! They are compiled during work and executed in the final heavy group.
use super::*;
use migra_contracts::{SchemaRef, UInt64Decimal};
use migra_core::{ScalarSemantics, StandardScalars};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct Fixture {
    directory: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "migra-sqlite-{}-{nonce}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        Self { directory }
    }
    fn engine(&self) -> SqliteView {
        let mut connection = Connection::open(self.directory.join("fixture.db")).unwrap();
        SqliteView::initialize(
            &mut connection,
            &view(),
            &profile(),
            "fixture-create-original",
            &digest("fixture-create"),
        )
        .unwrap();
        write_meta(&connection, "ready", &true).unwrap();
        SqliteView::attach(connection, view(), profile(), true, Box::new(FixtureGuard)).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
struct FixtureGuard;
impl AccessGuard for FixtureGuard {
    fn recheck(&self, _: &CatalogContext) -> Result<(), CatalogError> {
        Ok(())
    }
}

fn view() -> CatalogViewKind {
    CatalogViewKind::Project {
        project_id: OpaqueId("fixture-project".into()),
    }
}
fn digest(label: &str) -> Digest {
    codec::sha256(label.as_bytes())
}
fn artifact() -> ArtifactRef {
    ArtifactRef {
        kind: "fixture.payload".into(),
        format_revision: 1,
        digest: digest("payload"),
        byte_length: UInt64Decimal("7".into()),
    }
}
fn profile() -> CatalogProfile {
    let schema = SchemaRef {
        id: "fixture.catalog".into(),
        revision: 1,
        digest: digest("schema"),
    };
    CatalogProfile {
        id: OpaqueId("fixture.sqlite".into()),
        format_revision: 1,
        reader_schema: schema.clone(),
        writer_schema: Some(schema),
        engine_version: ENGINE_VERSION.into(),
        engine_source_id: ENGINE_SOURCE_ID.into(),
        build_provenance: artifact(),
        fs_profile: OpaqueId("fixture.unverified-fs".into()),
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
                ("catalog.bytes".into(), 1024 * 1024),
                ("catalog.operations".into(), 1000),
            ]
            .into(),
        },
    }
}
fn key(name: &str) -> CatalogKey {
    CatalogKey::Project {
        key: ProjectRecordKey::EnvironmentName { name: name.into() },
    }
}
fn put(name: &str) -> CatalogPut {
    CatalogPut {
        key: key(name),
        expected: ExpectedRevision::Absent {},
        body: CatalogBody::Content {
            schema: profile().reader_schema,
            payload: artifact(),
            references: vec![],
        },
    }
}
fn commit_rows(engine: &mut SqliteView, id: &str, names: &[&str]) -> CatalogCommit {
    let mut tx = engine.begin(None, context(id)).unwrap();
    for name in names {
        tx.put(put(name)).unwrap();
    }
    match tx.commit(operation(id), digest(id), None) {
        CatalogCommitOutcome::Committed { value, .. } => value,
        result => panic!("unexpected commit: {result:?}"),
    }
}

#[test]
fn unchanged_receipt_keeps_original_row_after_a_later_write() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let created = commit_rows(&mut engine, "create", &["record"]);
    let original = created.changed[0].clone();
    let mut unchanged = put("record");
    unchanged.expected = ExpectedRevision::Exact {
        revision: original.revision.clone(),
    };
    let mut tx = engine.begin(None, context("unchanged-original")).unwrap();
    tx.put(unchanged).unwrap();
    let CatalogKey::Project { key: result_key } = key("record") else {
        unreachable!()
    };
    tx.set_store_result(
        migra_contracts::storage::CatalogResultTemplate::ProjectWritten { key: result_key },
    )
    .unwrap();
    let receipt = match tx.commit(operation("unchanged-original"), digest("unchanged"), None) {
        CatalogCommitOutcome::Unchanged { value, .. } => value,
        other => panic!("expected unchanged: {other:?}"),
    };
    assert!(receipt.changed.is_empty());
    assert_eq!(receipt.observed, vec![original.clone()]);
    assert!(matches!(&receipt.store_result,
        Some(migra_contracts::storage::StoreOperationResult::ProjectWritten { record })
            if record.revision == original.revision));
    let mut replacement = put("record");
    replacement.expected = ExpectedRevision::Exact {
        revision: original.revision,
    };
    if let CatalogBody::Content { payload, .. } = &mut replacement.body {
        payload.digest = digest("replacement");
    }
    let mut tx = engine.begin(None, context("later-write")).unwrap();
    tx.put(replacement).unwrap();
    assert!(matches!(
        tx.commit(operation("later-write"), digest("later-write"), None),
        CatalogCommitOutcome::Committed { .. }
    ));
    match engine
        .lookup_operation(operation("unchanged-original"), context("observe"))
        .unwrap()
    {
        CatalogOperationObservation::Committed { commit, .. } => assert_eq!(commit, receipt),
        other => panic!("original receipt was lost: {other:?}"),
    }
}

#[test]
fn intermediate_error_poisoning_rolls_back_every_earlier_write() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let mut tx = engine.begin(None, context("failed-original")).unwrap();
    tx.put(put("kept-out")).unwrap();
    let mut conflicting = put("kept-out");
    conflicting.body = CatalogBody::Content {
        schema: profile().reader_schema,
        payload: ArtifactRef {
            digest: digest("different"),
            ..artifact()
        },
        references: vec![],
    };
    assert_eq!(
        tx.put(conflicting).unwrap_err().code,
        CatalogErrorCode::Invalid
    );
    assert!(matches!(
        tx.commit(operation("failed-original"), digest("failed"), None),
        CatalogCommitOutcome::Rejected { .. }
    ));
    assert!(
        engine
            .read(CatalogReadRequest {
                keys: vec![key("kept-out")],
                at_generation: None,
                ctx: context("read")
            })
            .unwrap()
            .records
            .is_empty()
    );
    assert!(matches!(
        engine
            .lookup_operation(operation("failed-original"), context("lookup"))
            .unwrap(),
        CatalogOperationObservation::NotRecorded {}
    ));
}

#[test]
fn original_replay_discards_provisional_writes_and_rejects_different_meaning() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let original = commit_rows(&mut engine, "original", &["one"]);
    let mut replay = engine.begin(None, context("original")).unwrap();
    replay.put(put("must-not-commit")).unwrap();
    match replay.commit(operation("original"), digest("original"), None) {
        CatalogCommitOutcome::Unchanged { value, .. } => assert_eq!(value, original),
        result => panic!("unexpected replay: {result:?}"),
    }
    assert!(
        engine
            .read(CatalogReadRequest {
                keys: vec![key("must-not-commit")],
                at_generation: None,
                ctx: context("read")
            })
            .unwrap()
            .records
            .is_empty()
    );
    let replay = engine.begin(None, context("original")).unwrap();
    assert!(matches!(
        replay.commit(operation("original"), digest("different"), None),
        CatalogCommitOutcome::Rejected {
            error: CatalogError {
                code: CatalogErrorCode::Conflict,
                ..
            }
        }
    ));
    let journal = engine
        .read(CatalogReadRequest {
            keys: vec![CatalogKey::Operation {
                id: OpaqueId("original".into()),
            }],
            at_generation: None,
            ctx: context("journal-read"),
        })
        .unwrap();
    assert!(
        matches!(&journal.records[0].body, CatalogBody::Operation { value } if matches!(value.as_ref(), CatalogOperationObservation::Committed { commit, .. } if *commit == original))
    );
}

#[test]
fn pages_bind_the_catalog_generation_and_namespace() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    commit_rows(&mut engine, "first", &["z", "a"]);
    let page = engine
        .scan(CatalogScanRequest {
            namespace: CatalogNamespace::EnvironmentName,
            limit: 1,
            cursor: None,
            ctx: context("page"),
        })
        .unwrap();
    assert_eq!(page.records[0].key, key("a"));
    let cursor = page.next_cursor.unwrap();
    assert_eq!(
        engine
            .scan(CatalogScanRequest {
                namespace: CatalogNamespace::TargetName,
                limit: 1,
                cursor: Some(cursor.clone()),
                ctx: context("foreign-page")
            })
            .unwrap_err()
            .code,
        CatalogErrorCode::Invalid
    );
    commit_rows(&mut engine, "second", &["b"]);
    assert_eq!(
        engine
            .scan(CatalogScanRequest {
                namespace: CatalogNamespace::EnvironmentName,
                limit: 1,
                cursor: Some(cursor),
                ctx: context("stale-page")
            })
            .unwrap_err()
            .code,
        CatalogErrorCode::Conflict
    );
}

#[test]
fn readonly_engine_reads_live_wal_and_cannot_begin_writes() {
    let fixture = Fixture::new();
    let mut writer = fixture.engine();
    commit_rows(&mut writer, "writer", &["wal-row"]);
    let connection = Connection::open_with_flags(
        fixture.directory.join("fixture.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    let mut reader =
        SqliteView::attach(connection, view(), profile(), false, Box::new(FixtureGuard)).unwrap();
    let snapshot = reader
        .read(CatalogReadRequest {
            keys: vec![key("wal-row")],
            at_generation: None,
            ctx: context("read"),
        })
        .unwrap();
    assert_eq!(snapshot.records.len(), 1);
    assert!(matches!(
        reader.begin(None, context("denied")),
        Err(CatalogError {
            code: CatalogErrorCode::Inaccessible,
            ..
        })
    ));
}
