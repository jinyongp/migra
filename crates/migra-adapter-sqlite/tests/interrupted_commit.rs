#![cfg(target_os = "linux")]
//! A writer that stopped inside its commit leaves its rollback journal beside
//! the database. A read must still see the last committed state.
use migra_adapter_sqlite::Sqlite;
use migra_platform::{
    NativeOperationId, NativePath, PlatformContext, RootMode, RootOpen,
    local::catalog::ManagedDirectory, unix::Directory,
};
use migra_sqlite_schema::{Failure, Statement, Transport};
use rusqlite::Connection;
use std::{
    fs::{DirBuilder, Permissions, copy, set_permissions},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, PermissionsExt},
    },
    path::PathBuf,
    time::Duration,
};

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_read_returns_the_last_committed_state() {
    let root = Root(std::env::temp_dir().join(format!("migra-hot-journal-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&root.0);
    DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let writer = Connection::open(root.0.join("live.sqlite")).unwrap();
    writer
        .execute_batch(
            "PRAGMA cache_size = 1;
             CREATE TABLE kept(value TEXT);
             INSERT INTO kept VALUES ('before');
             BEGIN IMMEDIATE;
             UPDATE kept SET value = 'after';
             CREATE TABLE filler(value BLOB);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400)
             INSERT INTO filler SELECT zeroblob(3000) FROM n;",
        )
        .unwrap();
    // What a killed process leaves: written pages, the journal and no locks.
    for suffix in ["", "-journal"] {
        let left = root.0.join(format!("target.sqlite{suffix}"));
        copy(root.0.join(format!("live.sqlite{suffix}")), &left).unwrap();
        set_permissions(&left, Permissions::from_mode(0o600)).unwrap();
    }
    drop(writer);

    let context = || PlatformContext {
        operation_id: NativeOperationId(b"fixture".to_vec()),
        deadline_monotonic_ns: None,
        max_read_bytes: 0,
        max_write_bytes: 0,
        max_entries: 16,
        max_processes: 0,
    };
    let directory = Directory::open(RootOpen {
        path: NativePath::Unix {
            bytes: root.0.as_os_str().as_bytes().to_vec(),
        },
        mode: RootMode::ExistingReadWrite,
        ctx: context(),
    })
    .unwrap_or_else(|_| panic!("open fixture"));
    let target = ManagedDirectory::admit(directory, &context())
        .and_then(|root| root.sqlite_target("target.sqlite", &context()))
        .unwrap_or_else(|_| panic!("admit the target"));
    let target = Sqlite(target);
    let read = || {
        target.query(
            &[Statement::sql("SELECT value FROM kept")],
            false,
            Duration::from_secs(5),
        )
    };
    // Without the right to write, nothing can restore the file.
    let database = root.0.join("target.sqlite");
    set_permissions(&database, Permissions::from_mode(0o400)).unwrap();
    assert!(matches!(read(), Err(Failure::BeforeDispatch)));
    set_permissions(&database, Permissions::from_mode(0o600)).unwrap();
    for _ in 0..2 {
        assert_eq!(read().unwrap()[0][0]["value"], "before");
    }
    assert!(!root.0.join("target.sqlite-journal").exists());
}
