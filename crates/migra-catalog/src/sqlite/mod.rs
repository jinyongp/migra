//! SQLite engine behind the native catalog opener. Connections never escape.
//! Filesystem scope, publication and WAL sidecar admission belong to that opener;
//! constructing an engine is not evidence of native filesystem conformance.

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod native;
mod rows;
#[cfg(test)]
mod tests;
mod transaction;

use crate::*;
use migra_contracts::{OpaqueId, codec, commands::CodecLimits, storage::ProjectRecordKey};
use rusqlite::{Connection, OptionalExtension, config::DbConfig, limits::Limit, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{cell::Cell, time::Duration};

pub use transaction::SqliteTransaction;

pub use crate::profile::{ENGINE_SOURCE_ID, ENGINE_VERSION};
const APPLICATION_ID: i64 = 0x4d475241;
const FORMAT: i64 = 1;
const MAX_DOCUMENT: usize = 16 * 1024 * 1024;
const MAX_KEY: usize = 64 * 1024;

const DDL: &str = crate::profile::DDL;

pub struct SqliteView {
    connection: Connection,
    view: CatalogViewKind,
    profile: CatalogProfile,
    incarnation: String,
    writable: bool,
    healthy: Cell<bool>,
    access: Box<dyn AccessGuard>,
}

pub(crate) trait AccessGuard: Send {
    fn recheck(&self, context: &CatalogContext) -> Result<(), CatalogError>;
}

fn failure(code: CatalogErrorCode, phase: CatalogPhase, message: &'static str) -> CatalogError {
    CatalogError {
        code,
        message: message.into(),
        record_key: None,
        observed_revision: None,
        phase,
        retry: CatalogRetry::Never,
    }
}

fn sql_error(source: rusqlite::Error, phase: CatalogPhase) -> CatalogError {
    use rusqlite::ErrorCode as E;
    let code = match source.sqlite_error_code() {
        Some(E::DatabaseBusy | E::DatabaseLocked) => CatalogErrorCode::Busy,
        Some(E::DatabaseCorrupt | E::NotADatabase | E::SchemaChanged) => CatalogErrorCode::Corrupt,
        Some(E::PermissionDenied | E::ReadOnly | E::AuthorizationForStatementDenied) => {
            CatalogErrorCode::Inaccessible
        }
        Some(E::TooBig | E::OutOfMemory) => CatalogErrorCode::BudgetExceeded,
        Some(E::DiskFull | E::SystemIoFailure | E::CannotOpen) => {
            CatalogErrorCode::StorageUnavailable
        }
        _ => CatalogErrorCode::Internal,
    };
    // SQLite error strings may include database content or filesystem paths.
    failure(code, phase, "The catalog operation could not be completed.")
}

fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CatalogError> {
    let json = serde_json::to_value(value).map_err(|_| {
        failure(
            CatalogErrorCode::Invalid,
            CatalogPhase::BeforeTransaction,
            "The catalog value cannot be encoded.",
        )
    })?;
    let document = codec::canonical_json("migra/catalog-storage/v1", &json).map_err(|_| {
        failure(
            CatalogErrorCode::Invalid,
            CatalogPhase::BeforeTransaction,
            "The catalog value is outside the fixed JSON domain.",
        )
    })?;
    if document.bytes.len() > MAX_DOCUMENT {
        return Err(failure(
            CatalogErrorCode::BudgetExceeded,
            CatalogPhase::BeforeTransaction,
            "The catalog document exceeds its fixed byte limit.",
        ));
    }
    Ok(document.bytes)
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CatalogError> {
    let value = codec::parse_json(
        bytes,
        &CodecLimits {
            max_bytes: migra_contracts::UInt64Decimal((MAX_DOCUMENT as u64).to_string()),
            max_depth: 128,
            max_items: migra_contracts::UInt64Decimal("262144".into()),
        },
    )
    .map_err(|_| {
        failure(
            CatalogErrorCode::Corrupt,
            CatalogPhase::Recovery,
            "The stored catalog document is invalid.",
        )
    })?;
    serde_json::from_value(value).map_err(|_| {
        failure(
            CatalogErrorCode::Corrupt,
            CatalogPhase::Recovery,
            "The stored catalog record has an incompatible shape.",
        )
    })
}

struct Budget {
    deadline: Option<Instant>,
    rows: Cell<u64>,
    bytes: Cell<u64>,
    operations: Cell<u64>,
}
impl Budget {
    fn new(ctx: &CatalogContext) -> Result<Self, CatalogError> {
        if ctx.budget.limits.keys().any(|k| {
            !["catalog.records", "catalog.bytes", "catalog.operations"].contains(&k.as_str())
        }) {
            return Err(failure(
                CatalogErrorCode::Invalid,
                CatalogPhase::BeforeTransaction,
                "The catalog budget contains an unsupported limit.",
            ));
        }
        let required = |key: &str| {
            ctx.budget
                .limits
                .get(key)
                .copied()
                .filter(|v| *v > 0)
                .ok_or_else(|| {
                    failure(
                        CatalogErrorCode::BudgetExceeded,
                        CatalogPhase::BeforeTransaction,
                        "The catalog operation requires positive explicit budgets.",
                    )
                })
        };
        let budget = Self {
            deadline: ctx.deadline.as_ref().map(|d| d.0),
            rows: Cell::new(required("catalog.records")?),
            bytes: Cell::new(required("catalog.bytes")?),
            operations: Cell::new(required("catalog.operations")?),
        };
        budget.live()?;
        Ok(budget)
    }
    fn live(&self) -> Result<(), CatalogError> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(failure(
                CatalogErrorCode::BudgetExceeded,
                CatalogPhase::TransactionOpen,
                "The catalog operation deadline elapsed.",
            ));
        }
        Ok(())
    }
    fn charge(&self, rows: u64, bytes: u64) -> Result<(), CatalogError> {
        self.live()?;
        let remaining_rows = self.rows.get().checked_sub(rows);
        let remaining_bytes = self.bytes.get().checked_sub(bytes);
        let remaining_operations = self.operations.get().checked_sub(1);
        match (remaining_rows, remaining_bytes, remaining_operations) {
            (Some(r), Some(b), Some(o)) => {
                self.rows.set(r);
                self.bytes.set(b);
                self.operations.set(o);
                Ok(())
            }
            _ => Err(failure(
                CatalogErrorCode::BudgetExceeded,
                CatalogPhase::TransactionOpen,
                "The catalog operation exhausted its budget.",
            )),
        }
    }
}

fn meta<T: DeserializeOwned>(connection: &Connection, key: &str) -> Result<T, CatalogError> {
    let bytes: Vec<u8> = connection
        .query_row(
            "SELECT value FROM catalog_meta WHERE name=?1",
            [key],
            |row| row.get(0),
        )
        .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
    decode(&bytes)
}
fn write_meta<T: Serialize + ?Sized>(
    connection: &Connection,
    key: &str,
    value: &T,
) -> Result<(), CatalogError> {
    connection.execute("INSERT INTO catalog_meta(name,value) VALUES (?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value", params![key, encode(value)?])
        .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
    Ok(())
}

fn open_profile(
    connection: &Connection,
    requested: &CatalogProfile,
    stored: &CatalogProfile,
    writable: bool,
) -> Result<bool, CatalogError> {
    let mut reader_match = stored.clone();
    reader_match
        .writer_schema
        .clone_from(&requested.writer_schema);
    if writable
        && (requested.writer_schema.is_none() || requested.writer_schema != stored.writer_schema)
    {
        return Ok(false);
    }
    if &reader_match == requested {
        return Ok(true);
    }
    reader_match
        .build_provenance
        .clone_from(&requested.build_provenance);
    if &reader_match != requested
        || !crate::profile::BuiltinCatalogProfile::new(&requested.fs_profile.0)
            .is_ok_and(|builtin| builtin.profile() == requested)
    {
        return Ok(false);
    }
    let contract: Option<Vec<u8>> = connection
        .query_row(
            "SELECT value FROM catalog_meta WHERE name='storage_contract'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| sql_error(error, CatalogPhase::Recovery))?;
    let supported = match contract {
        Some(bytes) => decode::<String>(&bytes)? == crate::profile::STORAGE_CONTRACT,
        None => crate::profile::legacy_provenance(&stored.build_provenance),
    };
    if !supported {
        return Ok(false);
    }

    let mut statement = connection
        .prepare(
            "SELECT sql FROM main.sqlite_schema WHERE substr(name,1,7) != 'sqlite_' ORDER BY sql",
        )
        .map_err(|error| sql_error(error, CatalogPhase::Recovery))?;
    let actual = statement
        .query_map([], |row| row.get::<_, String>(0))
        .and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
        .map_err(|error| sql_error(error, CatalogPhase::Recovery))?;
    let mut expected = DDL
        .split(';')
        .map(str::trim)
        .filter(|sql| !sql.is_empty())
        .collect::<Vec<_>>();
    expected.sort_unstable();
    Ok(actual.iter().map(String::as_str).eq(expected))
}

fn generation(connection: &Connection, incarnation: &str) -> Result<Revision, CatalogError> {
    let counter: u64 = meta(connection, "generation")?;
    Ok(Revision(format!("catalog:{incarnation}:{counter}")))
}

/// The last writer to close would remove the WAL files, and a command that only
/// reads cannot make them again.
fn keep_wal_files(connection: &Connection) -> Result<(), CatalogError> {
    let mut persistent_wal = 1;
    connection
        .file_control(
            rusqlite::DEFAULT_NAME,
            rusqlite::FileControl::PersistWal(&mut persistent_wal),
        )
        .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))
}

/// Another command can write to the same catalog. SQLite then waits for it, no
/// longer than the call may take.
fn wait_for_writers(connection: &Connection, ctx: &CatalogContext) -> Result<(), CatalogError> {
    const LONGEST: Duration = Duration::from_secs(3600);
    let left = (ctx.deadline.as_ref()).map_or(Duration::ZERO, |deadline| {
        deadline.0.saturating_duration_since(Instant::now())
    });
    connection
        .busy_timeout(left.min(LONGEST))
        .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))
}

fn configure(connection: &Connection, profile: &CatalogProfile) -> Result<(), CatalogError> {
    if profile.format_revision != FORMAT as u32
        || profile.engine_version != ENGINE_VERSION
        || profile.engine_source_id != ENGINE_SOURCE_ID
    {
        return Err(failure(
            CatalogErrorCode::UnsupportedProfile,
            CatalogPhase::BeforeTransaction,
            "The requested catalog profile is unsupported.",
        ));
    }
    let (version, source): (String, String) = connection
        .query_row("SELECT sqlite_version(),sqlite_source_id()", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
    if version != ENGINE_VERSION || source != ENGINE_SOURCE_ID {
        return Err(failure(
            CatalogErrorCode::UnsupportedProfile,
            CatalogPhase::BeforeTransaction,
            "The actual SQLite engine does not match the pinned profile.",
        ));
    }
    for (setting, enabled) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DML, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DDL, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_CREATE, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_WRITE, false),
    ] {
        connection
            .set_db_config(setting, enabled)
            .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
    }
    for (setting, limit) in [
        (Limit::SQLITE_LIMIT_LENGTH, MAX_DOCUMENT as i32),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 16384),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
        (Limit::SQLITE_LIMIT_COLUMN, 64),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 64),
    ] {
        connection
            .set_limit(setting, limit)
            .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
    }
    keep_wal_files(connection)?;
    connection
        .execute_batch("PRAGMA synchronous=FULL; PRAGMA temp_store=MEMORY;")
        .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
    Ok(())
}

impl SqliteView {
    /// Only the native opener may call this after root/view/profile and WAL
    /// admission. No public raw connection constructor or accessor exists.
    pub(crate) fn attach(
        connection: Connection,
        view: CatalogViewKind,
        profile: CatalogProfile,
        writable: bool,
        access: Box<dyn AccessGuard>,
    ) -> Result<Self, CatalogError> {
        configure(&connection, &profile)?;
        let application: i64 = connection
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
        let format: i64 = connection
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
        let wal: String = connection
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
        if application != APPLICATION_ID || format != FORMAT {
            return Err(failure(
                CatalogErrorCode::UnsupportedProfile,
                CatalogPhase::Recovery,
                "The existing catalog format or WAL profile does not match.",
            ));
        }
        let stored_view: CatalogViewKind = meta(&connection, "view")?;
        let stored: CatalogProfile = meta(&connection, "profile")?;
        if stored_view != view || !open_profile(&connection, &profile, &stored, writable)? {
            return Err(failure(
                CatalogErrorCode::UnsupportedProfile,
                CatalogPhase::Recovery,
                "The catalog authority view or schema profile does not match.",
            ));
        }
        let incarnation: String = meta(&connection, "incarnation")?;
        if incarnation.len() != 64
            || !incarnation
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(failure(
                CatalogErrorCode::Corrupt,
                CatalogPhase::Recovery,
                "The catalog incarnation is invalid.",
            ));
        }
        generation(&connection, &incarnation)?;
        if !meta::<bool>(&connection, "ready")? {
            return Err(failure(
                CatalogErrorCode::StorageUnavailable,
                CatalogPhase::Recovery,
                "The original catalog creation requires reconciliation.",
            ));
        }
        if wal != "wal" {
            return Err(failure(
                CatalogErrorCode::UnsupportedProfile,
                CatalogPhase::Recovery,
                "The existing catalog is outside its required WAL profile.",
            ));
        }
        Ok(Self {
            connection,
            view,
            profile: stored,
            incarnation,
            writable,
            healthy: Cell::new(true),
            access,
        })
    }

    pub fn profile(&self) -> &CatalogProfile {
        &self.profile
    }

    pub(crate) fn initialize(
        connection: &mut Connection,
        view: &CatalogViewKind,
        profile: &CatalogProfile,
        create_id: &str,
        creation_digest: &Digest,
    ) -> Result<(), CatalogError> {
        configure(connection, profile)?;
        if profile.writer_schema.is_none() || create_id.is_empty() {
            return Err(failure(
                CatalogErrorCode::Invalid,
                CatalogPhase::BeforeTransaction,
                "Catalog creation requires a writer schema and original operation identity.",
            ));
        }
        let tables: i64 = connection
            .query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))
            .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
        if tables != 0 {
            return Err(failure(
                CatalogErrorCode::Conflict,
                CatalogPhase::BeforeTransaction,
                "The catalog creation stage is not empty.",
            ));
        }
        let tx = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
        tx.execute_batch(DDL)
            .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)
            .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
        tx.pragma_update(None, "user_version", FORMAT)
            .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
        let identity = codec::domain_digest("migra/catalog-incarnation/v1", create_id.as_bytes())
            .map_err(|_| {
            failure(
                CatalogErrorCode::Invalid,
                CatalogPhase::BeforeTransaction,
                "The catalog creation identity is invalid.",
            )
        })?;
        write_meta(&tx, "view", view)?;
        write_meta(&tx, "profile", profile)?;
        if crate::profile::BuiltinCatalogProfile::new(&profile.fs_profile.0)
            .is_ok_and(|builtin| builtin.profile() == profile)
        {
            write_meta(&tx, "storage_contract", crate::profile::STORAGE_CONTRACT)?;
        }
        write_meta(&tx, "incarnation", &identity.0[7..])?;
        write_meta(&tx, "generation", &0u64)?;
        write_meta(&tx, "creation_id", create_id)?;
        write_meta(&tx, "creation_digest", creation_digest)?;
        write_meta(&tx, "ready", &false)?;
        tx.commit()
            .map_err(|e| sql_error(e, CatalogPhase::CommitRequested))?;
        let wal: String = connection
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .map_err(|e| sql_error(e, CatalogPhase::CommitRequested))?;
        if wal != "wal" {
            return Err(failure(
                CatalogErrorCode::UnsupportedProfile,
                CatalogPhase::CommitRequested,
                "The catalog could not enter WAL mode.",
            ));
        }
        Ok(())
    }

    fn usable(&self, ctx: &CatalogContext) -> Result<(), CatalogError> {
        if !self.healthy.get() || !self.connection.is_autocommit() {
            return Err(failure(
                CatalogErrorCode::StorageUnavailable,
                CatalogPhase::Recovery,
                "The catalog requires reopening and original-operation reconciliation.",
            ));
        }
        self.access.recheck(ctx)?;
        wait_for_writers(&self.connection, ctx)?;
        #[cfg(unix)]
        {
            let mut moved = 0;
            self.connection
                .file_control(
                    rusqlite::DEFAULT_NAME,
                    rusqlite::FileControl::HasMoved(&mut moved),
                )
                .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
            if moved != 0 {
                self.healthy.set(false);
                return Err(failure(
                    CatalogErrorCode::IdentityChanged,
                    CatalogPhase::Recovery,
                    "The catalog file identity changed.",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    incarnation: String,
    view: String,
    profile: String,
    generation: Revision,
    namespace: CatalogNamespace,
    after: Vec<u8>,
}

impl CatalogView for SqliteView {
    type Transaction<'view> = SqliteTransaction<'view>;

    fn read(&self, request: CatalogReadRequest) -> Result<CatalogSnapshot, CatalogError> {
        self.usable(&request.ctx)?;
        let budget = Budget::new(&request.ctx)?;
        if request.keys.len() as u64 > budget.rows.get() {
            return Err(failure(
                CatalogErrorCode::BudgetExceeded,
                CatalogPhase::BeforeTransaction,
                "The catalog lookup exceeds its record budget.",
            ));
        }
        budget.charge(0, 0)?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
        let current = generation(&tx, &self.incarnation)?;
        if request
            .at_generation
            .as_ref()
            .is_some_and(|expected| *expected != current)
        {
            return Err(rows::stale(current));
        }
        let records = request
            .keys
            .iter()
            .map(|key| rows::get(&tx, key, &self.view, &budget))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect();
        tx.rollback()
            .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
        self.usable(&request.ctx)?;
        Ok(CatalogSnapshot {
            generation: current,
            records,
            next_cursor: None,
        })
    }

    fn scan(&self, request: CatalogScanRequest) -> Result<CatalogSnapshot, CatalogError> {
        self.usable(&request.ctx)?;
        let budget = Budget::new(&request.ctx)?;
        if request.limit == 0 {
            return Err(failure(
                CatalogErrorCode::Invalid,
                CatalogPhase::BeforeTransaction,
                "The catalog page limit must be positive.",
            ));
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
        let current = generation(&tx, &self.incarnation)?;
        let view_digest = codec::sha256(&encode(&self.view)?).0;
        let profile_digest = codec::sha256(&encode(&self.profile)?).0;
        let after = if let Some(raw) = request.cursor {
            if raw.len() > MAX_KEY * 2 {
                return Err(failure(
                    CatalogErrorCode::Invalid,
                    CatalogPhase::BeforeTransaction,
                    "The catalog cursor is invalid.",
                ));
            }
            let bytes = rows::unhex(&raw).ok_or_else(|| {
                failure(
                    CatalogErrorCode::Invalid,
                    CatalogPhase::BeforeTransaction,
                    "The catalog cursor is invalid.",
                )
            })?;
            let cursor: Cursor = decode(&bytes).map_err(|_| {
                failure(
                    CatalogErrorCode::Invalid,
                    CatalogPhase::BeforeTransaction,
                    "The catalog cursor is invalid.",
                )
            })?;
            if cursor.incarnation != self.incarnation
                || cursor.view != view_digest
                || cursor.profile != profile_digest
                || cursor.namespace != request.namespace
            {
                return Err(failure(
                    CatalogErrorCode::Invalid,
                    CatalogPhase::BeforeTransaction,
                    "The catalog cursor belongs to a different view.",
                ));
            }
            if cursor.generation != current {
                return Err(rows::stale(current));
            }
            cursor.after
        } else {
            Vec::new()
        };
        let mut records = rows::page(
            &tx,
            request.namespace,
            &after,
            request.limit as u64 + 1,
            &self.view,
            &budget,
        )?;
        let more = records.len() > request.limit as usize;
        if more {
            records.pop();
        }
        let next_cursor = if more {
            let after =
                rows::key_bytes(&records.last().expect("positive page with lookahead").key)?;
            Some(rows::hex(&encode(&Cursor {
                incarnation: self.incarnation.clone(),
                view: view_digest,
                profile: profile_digest,
                generation: current.clone(),
                namespace: request.namespace,
                after,
            })?))
        } else {
            None
        };
        tx.rollback()
            .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
        self.usable(&request.ctx)?;
        Ok(CatalogSnapshot {
            generation: current,
            records,
            next_cursor,
        })
    }

    fn begin(
        &mut self,
        expected_generation: Option<Revision>,
        ctx: CatalogContext,
    ) -> Result<Self::Transaction<'_>, CatalogError> {
        self.usable(&ctx)?;
        if !self.writable {
            return Err(failure(
                CatalogErrorCode::Inaccessible,
                CatalogPhase::BeforeTransaction,
                "The catalog view is read-only.",
            ));
        }
        transaction::begin(self, expected_generation, ctx)
    }

    fn lookup_operation(
        &self,
        operation_id: OperationId,
        ctx: CatalogContext,
    ) -> Result<CatalogOperationObservation, CatalogError> {
        self.usable(&ctx)?;
        let budget = Budget::new(&ctx)?;
        let record = rows::get(
            &self.connection,
            &CatalogKey::Operation {
                id: OpaqueId(operation_id.as_str().into()),
            },
            &self.view,
            &budget,
        )?;
        self.usable(&ctx)?;
        match record {
            None => Ok(CatalogOperationObservation::NotRecorded {}),
            Some(CatalogRecord {
                body: CatalogBody::Operation { value },
                ..
            }) => Ok(value),
            _ => Err(failure(
                CatalogErrorCode::Corrupt,
                CatalogPhase::Recovery,
                "The catalog operation journal has an incompatible record.",
            )),
        }
    }

    fn close(self) -> Result<(), CatalogError> {
        self.connection
            .close()
            .map_err(|(_, error)| sql_error(error, CatalogPhase::Recovery))
    }
}
