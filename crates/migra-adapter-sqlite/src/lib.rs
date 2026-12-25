#![forbid(unsafe_code)]
#![cfg(any(target_os = "linux", target_os = "macos", windows))]
//! SQLite writes use one native connection from admission through commit.

use migra_platform::{NativeOperationId, PlatformContext, local::catalog::SqliteTargetFile};
use migra_sqlite_schema::{BatchResult, Failure, Row, Statement, Transport};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params_from_iter, types::ValueRef};
use serde_json::Value;
use std::time::Duration;

pub mod shadow;

pub struct Sqlite(pub SqliteTargetFile);

impl Transport for Sqlite {
    fn query(
        &self,
        batch: &[Statement],
        write: bool,
        timeout: Duration,
    ) -> Result<BatchResult, Failure> {
        if timeout.is_zero() || batch.is_empty() || !batch.iter().all(Statement::within_limits) {
            return Err(Failure::Limit);
        }
        let ctx = PlatformContext {
            operation_id: NativeOperationId(b"sqlite-target".to_vec()),
            deadline_monotonic_ns: Some(
                migra_platform::startup::monotonic_ns()
                    .saturating_add(timeout.as_nanos().try_into().unwrap_or(u64::MAX)),
            ),
            max_read_bytes: 0,
            max_write_bytes: 0,
            max_entries: 16,
            max_processes: 0,
        };
        let recheck = || self.0.recheck(&ctx).map_err(|_| Failure::Denied);
        recheck()?;
        let mode = if write {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        };
        let open = |mode| {
            let connection = Connection::open_with_flags(
                self.0.sqlite_path(),
                mode | OpenFlags::SQLITE_OPEN_NOFOLLOW
                    | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
                    | OpenFlags::SQLITE_OPEN_EXRESCODE
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(before_dispatch)?;
            // Bound time spent waiting for other writers. The engine owns sidecars.
            connection
                .busy_timeout(timeout.min(Duration::from_secs(3)))
                .map_err(before_dispatch)?;
            #[cfg(unix)]
            {
                let mut moved = 0;
                connection
                    .file_control(
                        rusqlite::DEFAULT_NAME,
                        rusqlite::FileControl::HasMoved(&mut moved),
                    )
                    .map_err(before_dispatch)?;
                if moved != 0 {
                    return Err(Failure::Denied);
                }
            }
            recheck()?;
            Ok(connection)
        };
        let mut connection = open(mode)?;
        if connection
            .is_readonly(rusqlite::MAIN_DB)
            .map_err(before_dispatch)?
            == write
        {
            return Err(Failure::Denied);
        }
        connection
            .pragma_update(None, "trusted_schema", false)
            .map_err(before_dispatch)?;
        connection
            .pragma_update(None, "foreign_keys", true)
            .map_err(before_dispatch)?;
        if write {
            connection
                .pragma_update(None, "synchronous", "FULL")
                .map_err(before_dispatch)?;
            #[cfg(target_os = "macos")]
            connection
                .pragma_update(None, "fullfsync", true)
                .map_err(before_dispatch)?;
        }
        // The first statement that reads the file.
        let journal_mode = |connection: &Connection| {
            connection.pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
        };
        let mode = match journal_mode(&connection) {
            // A writer stopped inside its commit. Only a connection that may
            // write can return the file to its last committed state.
            Err(rusqlite::Error::SqliteFailure(error, _))
                if !write && error.extended_code == rusqlite::ffi::SQLITE_READONLY_ROLLBACK =>
            {
                journal_mode(&open(OpenFlags::SQLITE_OPEN_READ_WRITE)?)
                    .and_then(|_| journal_mode(&connection))
            }
            mode => mode,
        }
        .map_err(before_dispatch)?;
        if !matches!(mode.as_str(), "delete" | "wal") {
            return Err(Failure::Denied);
        }
        let txn = connection
            .transaction_with_behavior(if write {
                TransactionBehavior::Immediate
            } else {
                TransactionBehavior::Deferred
            })
            .map_err(before_dispatch)?;
        let result = execute(&txn, batch).and_then(|result| {
            recheck()?;
            #[cfg(unix)]
            {
                let mut moved = 0;
                txn.file_control(
                    rusqlite::DEFAULT_NAME,
                    rusqlite::FileControl::HasMoved(&mut moved),
                )
                .map_err(|_| Failure::Denied)?;
                if moved != 0 {
                    return Err(Failure::Denied);
                }
            }
            Ok(result)
        });
        match result {
            Ok(rows) => {
                // A failed commit can leave the transaction active. A fresh
                // read of the original receipt is the authoritative outcome.
                txn.commit().map_err(|_| Failure::Indeterminate)?;
                recheck().map_err(|_| {
                    if write {
                        Failure::Indeterminate
                    } else {
                        Failure::Denied
                    }
                })?;
                Ok(rows)
            }
            Err(_) if write => {
                txn.rollback().map_err(|_| Failure::Indeterminate)?;
                Err(Failure::RolledBack)
            }
            Err(error) => Err(error),
        }
    }
}

fn before_dispatch(error: rusqlite::Error) -> Failure {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            Failure::Busy
        }
        _ => Failure::BeforeDispatch,
    }
}

pub(crate) fn execute(
    connection: &Connection,
    batch: &[Statement],
) -> Result<BatchResult, Failure> {
    let mut output = Vec::with_capacity(batch.len());
    let mut bytes = 0usize;
    for statement in batch {
        let mut prepared = connection
            .prepare(&statement.sql)
            .map_err(|_| Failure::RolledBack)?;
        let names: Vec<_> = prepared.column_names().map(str::to_owned).collect();
        let mut query = prepared
            .query(params_from_iter(&statement.params))
            .map_err(|_| Failure::RolledBack)?;
        let mut result = Vec::new();
        while let Some(row) = query.next().map_err(|_| Failure::RolledBack)? {
            let mut record = Row::new();
            for (i, name) in names.iter().enumerate() {
                let value = match row.get_ref(i).map_err(|_| Failure::InvalidResult)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(value) => Value::from(value),
                    ValueRef::Real(value) => Value::from(value),
                    ValueRef::Text(value) => {
                        bytes = bytes.saturating_add(value.len());
                        if bytes > 4 * 1024 * 1024 {
                            return Err(Failure::Limit);
                        }
                        Value::from(std::str::from_utf8(value).map_err(|_| Failure::InvalidResult)?)
                    }
                    ValueRef::Blob(_) => return Err(Failure::InvalidResult),
                };
                record.insert(name.clone(), value);
            }
            if result.len() >= 10_001 {
                return Err(Failure::Limit);
            }
            result.push(record);
        }
        output.push(result);
    }
    Ok(output)
}
