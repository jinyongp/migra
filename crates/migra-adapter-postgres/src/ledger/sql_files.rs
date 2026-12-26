//! Run reviewed SQL files and record each in the history table of the tool that
//! wrote it, in the transaction that keeps Migra's own receipt.
//!
//! The statements run one at a time with the settings the role starts with,
//! like the earlier tool runs them. After each file the transaction must have
//! left everything outside the registered schemas alone, and the history must
//! have gained exactly the new record.
use super::*;
use crate::{
    catalog, check,
    history::{self, AdoptionExpectation, LedgerReadFailure, quoted},
    ledger::outside::{self, Histories, Written},
};
use migra_app::execution::{CheckAnswer, CheckQuery, LedgerObservationSpec, LedgerValue};
use migra_contracts::{
    cli::HistorySourceState,
    sql_source::{CheckPhase, VersionTable},
};
use serde::{Deserialize, Serialize};

/// Marks the schema a file left, under the authority revision of its receipt.
const STATE: &str = "migra.file-state/1";

/// What must still hold when the first file starts.
#[derive(Clone)]
pub struct SqlFileBefore {
    /// The schema, and the one history the files are recorded in. A baseline
    /// finds no history yet.
    pub adopted: AdoptionExpectation,
    pub baseline: Option<NewHistory>,
    /// Advisory lock the earlier tool takes while it runs.
    pub lock: Option<i64>,
    pub version_tables: Vec<VersionTable>,
    /// What the version tables hold. A baseline makes them itself, with its
    /// version or without a row.
    pub version: Option<String>,
    /// The operator lets the files change roles, which no schema contains.
    pub roles: bool,
}

/// `true` for a table whose rows this connection can change.
pub fn version_table_usable(table: &VersionTable) -> CheckQuery {
    CheckQuery {
        sql: format!(
            "SELECT c.relkind = 'r' AND pg_catalog.has_column_privilege(c.oid, {}, 'UPDATE') \
               AND pg_catalog.has_table_privilege(c.oid, 'UPDATE') \
             FROM pg_catalog.pg_class c WHERE c.oid = {}::pg_catalog.regclass",
            literal(&table.column),
            literal(&relation_of(table))
        ),
        functions: vec![],
    }
}

/// `true` when the only row of `table` holds the number `version`.
pub fn version_table_holds(table: &VersionTable, version: &str) -> CheckQuery {
    CheckQuery {
        sql: format!(
            "SELECT pg_catalog.count(*) = 1 AND pg_catalog.bool_and(\
               pg_catalog.ltrim({}::pg_catalog.text, '0') = {}) FROM ONLY {}",
            quoted(&table.column),
            literal(version.trim_start_matches('0')),
            relation_of(table)
        ),
        functions: vec![],
    }
}

fn relation_of(table: &VersionTable) -> String {
    format!("{}.{}", quoted(&table.schema), quoted(&table.table))
}

/// Moves the only row of `table` or, after a `baseline` that left none, adds
/// it.
fn version_table_change(table: &VersionTable, version: &str, baseline: bool) -> String {
    let (name, column) = (relation_of(table), quoted(&table.column));
    let version = literal(version);
    if baseline {
        format!(
            "INSERT INTO {name} ({column}) SELECT {version} \
             WHERE NOT EXISTS (SELECT FROM ONLY {name})"
        )
    } else {
        format!("UPDATE ONLY {name} SET {column} = {version}")
    }
}

/// The history table a baseline leaves in a registered schema, without rows or
/// with the one that records the baseline.
#[derive(Clone)]
pub struct NewHistory {
    pub spec: LedgerObservationSpec,
    /// Make the table tern would make when the file has none.
    pub tern: bool,
}

pub struct SqlFile<'a> {
    /// One statement each.
    pub statements: &'a [&'a str],
    pub search_path: &'a [String],
    pub record: &'a FileRecord,
    /// What the version tables say after the file.
    pub version: &'a str,
    /// Queries that have to return `true`, with the same search path.
    pub checks: &'a [(CheckPhase, CheckQuery)],
}

impl SqlFile<'_> {
    async fn check(
        &self,
        transaction: &mut PgTransaction<'_>,
        phase: CheckPhase,
        deadline: Instant,
    ) -> Result<(), SqlFileFailure> {
        for (index, (_, query)) in
            (self.checks.iter().enumerate()).filter(|(_, (when, _))| *when == phase)
        {
            match check::within(transaction, query, self.search_path, deadline).await? {
                CheckAnswer::True => {}
                answer => return Err(SqlFileFailure::Check { index, answer }),
            }
        }
        Ok(())
    }
}

/// How the earlier tool records an applied file, or that one was undone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileRecord {
    /// The only row moves to `version`.
    Advance { column: String, version: String },
    /// A row is added.
    Insert {
        columns: Vec<(String, RecordedValue)>,
    },
    /// The row that names the file with `columns` is deleted.
    Remove {
        columns: Vec<(String, RecordedValue)>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordedValue {
    /// Text the server reads as a value of the column's type.
    Text(String),
    Bytes(Vec<u8>),
    AppliedAt,
}

/// The schema right after the last file, for the next plan to compare.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileState {
    /// Revision of the catalog reading behind `catalog`.
    pub catalog_format: u32,
    pub catalog: migra_contracts::Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileStep {
    /// Position among the statements, from 0.
    Statement(usize),
    /// Constraints and triggers the file left for the end.
    Deferred,
    /// The row in the earlier tool's history.
    Record,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileRefusal {
    /// A definition outside the registered schemas changed, in this catalog.
    OutsideDefinition(String),
    /// A relation outside the registered schemas was written.
    OutsideRelation(String),
    /// The file wrote an adopted history table or a version table itself.
    History(String),
    /// A baseline left no history table with the planned columns.
    NoHistory(String),
    /// A version table does not hold one row with the version of the file.
    VersionTable(String),
    /// A baseline left no such version table.
    NoVersionTable(String),
    /// A registered schema is gone.
    Schema,
    /// The file left an object the next plan could not compare.
    UnsupportedObject(String),
    /// The history holds something else than the new record.
    Record,
    /// The file released the lock that keeps other Migra writers out.
    Lock,
}

/// The transaction must be rolled back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FailedSqlFile {
    /// Position among the files, from 0.
    pub file: usize,
    pub failure: SqlFileFailure,
}

/// Why a file did not run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SqlFileFailure {
    /// The server refused a step.
    Rejected {
        step: FileStep,
        failure: DriverFailure,
    },
    /// The check at `index`, from 0, did not return `true`.
    Check {
        index: usize,
        answer: CheckAnswer,
    },
    Refused(FileRefusal),
    Driver(DriverFailure),
}

impl From<DriverFailure> for SqlFileFailure {
    fn from(failure: DriverFailure) -> Self {
        Self::Driver(failure)
    }
}

fn at(step: FileStep) -> impl Fn(DriverFailure) -> SqlFileFailure {
    move |failure| {
        if failure.code == DriverFailureCode::ServerRejected {
            SqlFileFailure::Rejected { step, failure }
        } else {
            SqlFileFailure::Driver(failure)
        }
    }
}

/// Reads the same with every string setting.
fn literal(text: &str) -> String {
    format!("E'{}'", text.replace('\\', "\\\\").replace('\'', "''"))
}

impl RecordedValue {
    fn sql(&self) -> String {
        match self {
            Self::Text(text) => literal(text),
            Self::Bytes(bytes) => {
                let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                literal(&format!("\\x{hex}"))
            }
            Self::AppliedAt => "pg_catalog.now()".into(),
        }
    }

    /// Whether `cell` can be this value after the server converted it.
    fn stored(&self, cell: &LedgerValue) -> bool {
        match (self, cell) {
            (_, LedgerValue::Null) => false,
            (Self::Text(text), LedgerValue::Text(stored)) => text == stored,
            (Self::Text(text), LedgerValue::Integer(stored)) => {
                let number = |text: &str| text.trim().parse::<i64>().ok();
                number(text).is_some() && number(text) == number(stored)
            }
            // The server took this text as a boolean, so its start is enough.
            (Self::Text(text), LedgerValue::Boolean(stored)) => {
                let text = text.trim().to_ascii_lowercase();
                (text.starts_with(['t', 'y', '1']) || text == "on") == *stored
            }
            (Self::Bytes(bytes), LedgerValue::Blob(stored)) => {
                stored.len() == bytes.len() * 2
                    && bytes
                        .iter()
                        .zip(stored.as_bytes().chunks(2))
                        .all(|(byte, pair)| format!("{byte:02x}").as_bytes() == pair)
            }
            (Self::Bytes(_), _) => false,
            _ => true,
        }
    }
}

impl FileRecord {
    fn sql(&self, spec: &LedgerObservationSpec) -> String {
        let table = format!(
            "{}.{}",
            quoted(spec.schema.as_deref().unwrap_or_default()),
            quoted(&spec.table)
        );
        match self {
            Self::Advance { column, version } => format!(
                "UPDATE ONLY {table} SET {} = {}",
                quoted(column),
                literal(version)
            ),
            Self::Insert { columns } => {
                let names: Vec<_> = columns.iter().map(|(name, _)| quoted(name)).collect();
                let values: Vec<_> = columns.iter().map(|(_, value)| value.sql()).collect();
                format!(
                    "INSERT INTO {table} ({}) VALUES ({})",
                    names.join(", "),
                    values.join(", ")
                )
            }
            Self::Remove { columns } => {
                let named: Vec<_> = (columns.iter())
                    .map(|(name, value)| format!("{} = {}", quoted(name), value.sql()))
                    .collect();
                format!("DELETE FROM ONLY {table} WHERE {}", named.join(" AND "))
            }
        }
    }

    /// Whether `row` can be the one this record adds or deletes.
    fn matches(&self, spec: &LedgerObservationSpec, row: &[LedgerValue]) -> bool {
        let (Self::Insert { columns } | Self::Remove { columns }) = self else {
            return false;
        };
        columns.iter().all(|(name, value)| {
            let at = spec.columns.iter().position(|column| &column.name == name);
            at.is_none_or(|at| value.stored(&row[at]))
        })
    }

    /// What `after` is to `before` with `records` on top, one for each file in
    /// order: `Current` when nothing else happened, `ExternalAdvance` when the
    /// earlier tool only added later files, else `LedgerDrift`. Both are read
    /// in the same order. Columns the history was not read with are not
    /// compared.
    pub fn compare(
        records: &[Self],
        spec: &LedgerObservationSpec,
        before: &[Vec<LedgerValue>],
        after: &[Vec<LedgerValue>],
    ) -> HistorySourceState {
        use HistorySourceState::{Current, ExternalAdvance, LedgerDrift};
        // Of a single row only the last record is left.
        if let Some(Self::Advance { column, version }) = records.last() {
            let at = spec.columns.iter().position(|known| &known.name == column);
            let ([before], [after], Some(at)) = (before, after, at) else {
                return LedgerDrift;
            };
            let kept = before.len() == after.len()
                && (before.iter().zip(after).enumerate())
                    .all(|(column, (was, now))| column == at || was == now);
            let number = |text: &str| text.trim().parse::<i64>().ok();
            return match &after[at] {
                _ if !kept => LedgerDrift,
                cell if RecordedValue::Text(version.clone()).stored(cell) => Current,
                LedgerValue::Integer(now) | LedgerValue::Text(now)
                    if number(now) > number(version) =>
                {
                    ExternalAdvance
                }
                _ => LedgerDrift,
            };
        }
        let mut before: Vec<_> = before.iter().collect();
        let (removed, records): (Vec<_>, Vec<_>) =
            (records.iter()).partition(|record| matches!(record, Self::Remove { .. }));
        for record in removed {
            let Some(at) = before.iter().position(|row| record.matches(spec, row)) else {
                return LedgerDrift;
            };
            before.remove(at);
        }
        let mut kept = before.into_iter().peekable();
        let added: Vec<_> = after
            .iter()
            .filter(|row| kept.next_if_eq(row).is_none())
            .collect();
        let recorded = |record: &&Self| added.iter().any(|row| record.matches(spec, row));
        if kept.peek().is_some() || !records.iter().all(recorded) {
            LedgerDrift
        } else if added.len() > records.len() {
            ExternalAdvance
        } else if added.len() == records.len() {
            Current
        } else {
            LedgerDrift
        }
    }
}

const RELATION: &str = "SELECT c.oid::pg_catalog.int8 FROM pg_catalog.pg_class c \
     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
     WHERE n.nspname = $1 AND c.relname = $2";
/// Sequences behind the columns of a table.
const SEQUENCES: &str = "SELECT s.oid::pg_catalog.int8 FROM pg_catalog.pg_depend d \
     JOIN pg_catalog.pg_class s ON s.oid = d.objid AND s.relkind = 'S' \
     WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.refclassid = d.classid \
       AND d.refobjid = $1 AND d.deptype IN ('a', 'i')";
/// Rows this transaction wrote to each of the tables so far, kept or not.
const WRITES: &str = "SELECT pg_catalog.string_agg(pg_catalog.concat_ws(' ', \
     pg_catalog.pg_stat_get_xact_tuples_inserted(t.o), \
     pg_catalog.pg_stat_get_xact_tuples_updated(t.o), \
     pg_catalog.pg_stat_get_xact_tuples_deleted(t.o)), ',' ORDER BY t.n) \
     FROM pg_catalog.unnest($1) WITH ORDINALITY AS t(o, n)";
/// Constraints a transaction checks at once although they can wait, in every
/// schema whose constraints this role can name.
const IMMEDIATE: &str = "SELECT 'SET CONSTRAINTS ' || pg_catalog.string_agg(DISTINCT \
     pg_catalog.format('%I.%I', n.nspname, c.conname), ', ') || ' IMMEDIATE' \
     FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_namespace n ON n.oid = c.connamespace \
     WHERE c.condeferrable AND NOT c.condeferred \
       AND (n.nspname = ANY($1) OR pg_catalog.has_schema_privilege(n.oid, 'USAGE')) \
       AND NOT pg_catalog.pg_is_other_temp_schema(n.oid)";
const TOOL_LOCK: &str = "SELECT pg_catalog.pg_try_advisory_xact_lock($1)";
const STRINGS: &str = "SELECT pg_catalog.current_setting('standard_conforming_strings') = 'on'";
const READ_STATE: &str = r#"SELECT record FROM "_migra"."records"
 WHERE namespace = 'admission' AND id_left = $1 AND id_right = $2"#;

async fn holds(
    transaction: &mut PgTransaction<'_>,
    sql: &str,
    parameter: Option<i64>,
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    let parameter = parameter.as_ref();
    let types: &[Type] = if parameter.is_some() {
        &[Type::INT8]
    } else {
        &[]
    };
    let statement = transaction.prepare(sql, types, deadline).await?;
    let values: Vec<&(dyn ToSql + Sync)> = parameter
        .iter()
        .map(|value| *value as &(dyn ToSql + Sync))
        .collect();
    let reply = transaction
        .query(&statement, &values, READ_LIMITS, deadline)
        .await?;
    match reply.rows() {
        [row] if let [QueryValue::Boolean(value)] = row.as_slice() => Ok(*value),
        _ => Err(invalid()),
    }
}

async fn oids(
    transaction: &mut PgTransaction<'_>,
    sql: &str,
    types: &[Type],
    values: &[&(dyn ToSql + Sync)],
    deadline: Instant,
) -> Result<Vec<u32>, DriverFailure> {
    let statement = transaction.prepare(sql, types, deadline).await?;
    let limits = QueryLimits {
        rows: 1600,
        cell_bytes: 8,
        total_bytes: 1024 * 1024,
    };
    transaction
        .query(&statement, values, limits, deadline)
        .await?
        .rows()
        .iter()
        .map(|row| match row.as_slice() {
            [QueryValue::Int64(oid)] => u32::try_from(*oid).map_err(|_| invalid()),
            _ => Err(invalid()),
        })
        .collect()
}

async fn relation(
    transaction: &mut PgTransaction<'_>,
    schema: &str,
    table: &str,
    deadline: Instant,
) -> Result<Option<u32>, DriverFailure> {
    let types = [Type::TEXT, Type::TEXT];
    let found = oids(transaction, RELATION, &types, &[&schema, &table], deadline).await?;
    Ok(found.first().copied())
}

/// The one text or null a query returns.
async fn text(
    transaction: &mut PgTransaction<'_>,
    sql: &str,
    parameter: (Type, &(dyn ToSql + Sync)),
    deadline: Instant,
) -> Result<Option<String>, DriverFailure> {
    let statement = transaction.prepare(sql, &[parameter.0], deadline).await?;
    let reply = transaction
        .query(&statement, &[parameter.1], READ_LIMITS, deadline)
        .await?;
    match reply.into_rows().pop().as_deref() {
        Some([QueryValue::Text(value)]) => Ok(Some(value.clone())),
        Some([QueryValue::Null]) => Ok(None),
        _ => Err(invalid()),
    }
}

/// The [`FileState`] kept under authority revision `revision`, if files were
/// committed there.
pub(crate) async fn file_state(
    transaction: &mut PgTransaction<'_>,
    revision: i64,
    deadline: Instant,
) -> Result<Option<Vec<u8>>, DriverFailure> {
    let statement = transaction
        .prepare(READ_STATE, &[Type::TEXT, Type::TEXT], deadline)
        .await?;
    let reply = transaction
        .query(
            &statement,
            &[&revision.to_string(), &STATE],
            READ_LIMITS,
            deadline,
        )
        .await?;
    match reply.rows() {
        [] => Ok(None),
        [row] if let [QueryValue::Bytes(bytes)] = row.as_slice() => Ok(Some(bytes.clone())),
        _ => Err(invalid()),
    }
}

enum Taken {
    /// The database is not what the plan fixed.
    Changed,
    /// The earlier tool is at work, or another session writes its history.
    Busy,
    Ready(Box<FileGuard>),
}

/// What the transaction found before the files, compared again after each.
pub(super) struct FileGuard {
    schemas: Vec<String>,
    /// A file may change roles.
    roles: bool,
    /// With the rows of the history as the last record left them.
    adopted: AdoptionExpectation,
    /// What the only file still has to make.
    baseline: Option<NewHistory>,
    version_tables: Vec<VersionTable>,
    /// The history, the version tables and the other adopted histories with
    /// their names, which a file can take away.
    tables: Vec<(u32, String)>,
    /// How many of them, from the first, a record goes to.
    recorded: usize,
    /// What a record may write: its tables and the sequences of their columns.
    writable: Vec<u32>,
    outside: String,
    /// [`WRITES`] of the recorded tables after the last record. Its locks stay,
    /// so they no longer tell whether a later file wrote there as well.
    writes: Option<String>,
    state: Option<Vec<u8>>,
}

/// Keep other writers out of a table until the transaction ends. Otherwise
/// says what is wrong.
async fn hold(
    transaction: &mut PgTransaction<'_>,
    schema: &str,
    table: &str,
    deadline: Instant,
) -> Result<Option<Taken>, DriverFailure> {
    let lock = format!(
        "LOCK TABLE ONLY {}.{} IN SHARE ROW EXCLUSIVE MODE",
        quoted(schema),
        quoted(table)
    );
    match transaction.run(&lock, deadline).await {
        Ok(_) => Ok(None),
        Err(failure) => match failure.sqlstate.as_deref() {
            Some("55P03") => Ok(Some(Taken::Busy)),
            // The table or its schema is gone, or is no table any more.
            Some("42P01" | "3F000" | "42809") => Ok(Some(Taken::Changed)),
            _ => Err(failure),
        },
    }
}

impl FileGuard {
    pub(super) fn finished(&self) -> bool {
        self.state.is_some()
    }

    async fn take(
        transaction: &mut PgTransaction<'_>,
        schemas: &[String],
        before: SqlFileBefore,
        deadline: Instant,
    ) -> Result<Taken, DriverFailure> {
        let SqlFileBefore {
            adopted,
            baseline,
            lock,
            version_tables,
            version,
            roles,
        } = before;
        let locations = adopted.locations();
        // A baseline finds none of these tables yet.
        let known = version.iter().flat_map(|_| &version_tables);
        if let Some(lock) = lock
            && !holds(transaction, TOOL_LOCK, Some(lock), deadline).await?
        {
            return Ok(Taken::Busy);
        }
        // Without a limit on the server a client that gave up would keep
        // waiting there, in front of every later writer.
        transaction
            .run("SET LOCAL lock_timeout = '5s'", deadline)
            .await?;
        let mut locations = locations.iter().map(|(schema, table)| (schema, table));
        let recorded: Vec<_> = (locations.next().into_iter())
            .chain(known.clone().map(|known| (&known.schema, &known.table)))
            .collect();
        for (schema, table) in &recorded {
            if let Some(refused) = hold(transaction, schema, table, deadline).await? {
                return Ok(refused);
            }
        }
        if !history::unchanged(transaction, schemas, &adopted, deadline).await? {
            return Ok(Taken::Changed);
        }
        for table in known {
            let query = version_table_holds(table, version.as_deref().unwrap_or_default());
            if check::within(transaction, &query, &[], deadline).await? != CheckAnswer::True {
                return Ok(Taken::Changed);
            }
        }
        // Reading the history changed settings the file must not see.
        transaction.run("RESET ALL", deadline).await?;
        if !holds(transaction, STRINGS, None, deadline).await? {
            return Ok(Taken::Changed);
        }
        let mut tables = vec![];
        let count = recorded.len();
        for (schema, table) in recorded.into_iter().chain(locations) {
            let Some(oid) = relation(transaction, schema, table, deadline).await? else {
                return Ok(Taken::Changed);
            };
            tables.push((oid, format!("{schema}.{table}")));
        }
        let mut writable = vec![];
        for (oid, _) in &tables[..count] {
            writable.push(*oid);
            writable.extend(oids(transaction, SEQUENCES, &[Type::OID], &[oid], deadline).await?);
        }
        Ok(Taken::Ready(Box::new(Self {
            schemas: schemas.to_vec(),
            roles,
            outside: outside::fingerprint(transaction, schemas, deadline).await?,
            adopted,
            baseline,
            version_tables,
            tables,
            recorded: count,
            writable,
            writes: None,
            state: None,
        })))
    }

    /// The tables a record goes to.
    fn held(&self) -> Vec<u32> {
        let recorded = &self.tables[..self.recorded];
        recorded.iter().map(|(oid, _)| *oid).collect()
    }

    /// Nothing outside the registered schemas changed, except for the records
    /// of earlier files and, once `recorded`, of this one.
    async fn contained(
        &self,
        transaction: &mut PgTransaction<'_>,
        recorded: bool,
        deadline: Instant,
    ) -> Result<(), SqlFileFailure> {
        let when = |allowed: bool| if allowed { &self.writable[..] } else { &[] };
        let histories = Histories {
            writable: when(recorded),
            inserted: when(self.writes.is_some()),
            tables: &self.tables,
            locked: &self.held(),
        };
        let refusal =
            match outside::written(transaction, &self.schemas, self.roles, histories, deadline)
                .await?
            {
                Some(Written::History(name)) => FileRefusal::History(name),
                Some(Written::Outside(name)) => FileRefusal::OutsideRelation(name),
                None if !recorded
                    && let Some(name) = self.written_again(transaction, deadline).await? =>
                {
                    FileRefusal::History(name)
                }
                None => {
                    let now = outside::fingerprint(transaction, &self.schemas, deadline).await?;
                    match outside::changed(&self.outside, &now) {
                        Some(catalog) => {
                            FileRefusal::OutsideDefinition(format!("pg_catalog.{catalog}"))
                        }
                        None => return Ok(()),
                    }
                }
            };
        Err(SqlFileFailure::Refused(refusal))
    }

    async fn writes(
        &self,
        transaction: &mut PgTransaction<'_>,
        deadline: Instant,
    ) -> Result<Option<String>, DriverFailure> {
        text(
            transaction,
            WRITES,
            (Type::OID_ARRAY, &self.held()),
            deadline,
        )
        .await
    }

    /// The first recorded table written since the last record.
    async fn written_again(
        &self,
        transaction: &mut PgTransaction<'_>,
        deadline: Instant,
    ) -> Result<Option<String>, DriverFailure> {
        let Some(before) = &self.writes else {
            return Ok(None);
        };
        let now = self
            .writes(transaction, deadline)
            .await?
            .unwrap_or_default();
        let changed = (before.split(',').zip(now.split(','))).position(|(was, is)| was != is);
        Ok(changed.map(|at| self.tables[at].1.clone()))
    }

    /// Take over the history table the baseline left, or tern's own. Returns
    /// whether the baseline has recorded itself in it.
    async fn found(
        &mut self,
        transaction: &mut PgTransaction<'_>,
        NewHistory { spec, tern }: NewHistory,
        record: &FileRecord,
        deadline: Instant,
    ) -> Result<bool, SqlFileFailure> {
        let schema = spec.schema.clone().unwrap_or_default();
        let name = format!("{schema}.{}", spec.table);
        let refuse = |refusal: fn(String) -> FileRefusal| {
            Err(SqlFileFailure::Refused(refusal(name.clone())))
        };
        if tern {
            let table = format!("{}.{}", quoted(&schema), quoted(&spec.table));
            let sql = format!("CREATE TABLE IF NOT EXISTS {table} (version int4 NOT NULL)");
            transaction
                .run(&sql, deadline)
                .await
                .map_err(at(FileStep::Record))?;
        }
        let read = history::read(
            transaction,
            std::slice::from_ref(&spec),
            &self.schemas,
            &self.adopted.allowed,
            deadline,
        )
        .await;
        let left = match read.map(|mut read| read.pop()) {
            Ok(Some(left)) => left,
            Ok(None) | Err(LedgerReadFailure::Refused(_)) => {
                return refuse(FileRefusal::NoHistory);
            }
            Err(LedgerReadFailure::Driver(failure)) => return Err(failure.into()),
        };
        let recorded = match left.rows.as_slice() {
            [] => false,
            [row] if record.matches(&spec, row) => true,
            _ => return refuse(FileRefusal::History),
        };
        let Some(oid) = relation(transaction, &schema, &spec.table, deadline).await? else {
            return refuse(FileRefusal::NoHistory);
        };
        self.tables = vec![(oid, name.clone())];
        for VersionTable { schema, table, .. } in &self.version_tables {
            let name = format!("{schema}.{table}");
            match relation(transaction, schema, table, deadline).await? {
                Some(oid) => self.tables.push((oid, name)),
                None => return Err(SqlFileFailure::Refused(FileRefusal::NoVersionTable(name))),
            }
        }
        self.recorded = self.tables.len();
        self.writable = self.held();
        self.adopted.ledgers.push((spec, left));
        // The record must not see the settings the rows were read with.
        transaction.run("RESET ALL", deadline).await?;
        Ok(recorded)
    }

    async fn record(
        &mut self,
        transaction: &mut PgTransaction<'_>,
        record: &FileRecord,
        deadline: Instant,
    ) -> Result<(), SqlFileFailure> {
        let refused = SqlFileFailure::Refused(FileRefusal::Record);
        let (spec, before) = &mut self.adopted.ledgers[0];
        let statement = transaction
            .prepare(&record.sql(spec), &[], deadline)
            .await
            .map_err(at(FileStep::Record))?;
        let reply = transaction
            .execute(&statement, &[], deadline)
            .await
            .map_err(at(FileStep::Record))?;
        if reply.affected_rows != 1 {
            return Err(refused);
        }
        let read = history::read(
            transaction,
            std::slice::from_ref(spec),
            &self.schemas,
            &self.adopted.allowed,
            deadline,
        )
        .await;
        let after = match read {
            Ok(ledgers) => ledgers,
            Err(LedgerReadFailure::Refused(_)) => return Err(refused),
            Err(LedgerReadFailure::Driver(failure)) => return Err(failure.into()),
        };
        let records = std::slice::from_ref(record);
        match <[_; 1]>::try_from(after) {
            Ok([after])
                if after.definition == before.definition
                    && FileRecord::compare(records, spec, &before.rows, &after.rows)
                        == HistorySourceState::Current =>
            {
                *before = after;
            }
            _ => return Err(refused),
        }
        // What follows must not see the settings the rows were read with.
        transaction.run("RESET ALL", deadline).await?;
        Ok(())
    }

    /// Let every version table say `version`.
    async fn repeat(
        &self,
        transaction: &mut PgTransaction<'_>,
        version: &str,
        baseline: bool,
        deadline: Instant,
    ) -> Result<(), SqlFileFailure> {
        for table in &self.version_tables {
            let sql = version_table_change(table, version, baseline);
            (transaction.run(&sql, deadline).await).map_err(at(FileStep::Record))?;
            let query = version_table_holds(table, version);
            if check::within(transaction, &query, &[], deadline).await? != CheckAnswer::True {
                let name = format!("{}.{}", table.schema, table.table);
                return Err(SqlFileFailure::Refused(FileRefusal::VersionTable(name)));
            }
        }
        Ok(())
    }

    /// Let constraints wait again the way they do when a transaction starts.
    /// One that a later file creates itself waits for the end of that file
    /// even if it is `INITIALLY IMMEDIATE`.
    async fn defer(
        &self,
        transaction: &mut PgTransaction<'_>,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        transaction
            .run("SET CONSTRAINTS ALL DEFERRED", deadline)
            .await?;
        let schemas = (Type::TEXT_ARRAY, &self.schemas as &(dyn ToSql + Sync));
        if let Some(sql) = text(transaction, IMMEDIATE, schemas, deadline).await? {
            transaction.run(&sql, deadline).await?;
        }
        Ok(())
    }

    async fn apply(
        &mut self,
        guarded: &mut GuardedTransaction<'_>,
        file: &SqlFile<'_>,
        deadline: Instant,
    ) -> Result<(), SqlFileFailure> {
        let refuse = |refusal| Err(SqlFileFailure::Refused(refusal));
        let transaction = &mut guarded.transaction;
        if self.writes.is_some() {
            self.defer(transaction, deadline).await?;
        }
        file.check(transaction, CheckPhase::Before, deadline)
            .await?;
        check::look_in(transaction, file.search_path, deadline).await?;
        for (index, statement) in file.statements.iter().enumerate() {
            transaction
                .run(statement, deadline)
                .await
                .map_err(at(FileStep::Statement(index)))?;
        }
        // Everything a commit would still run runs now, so that the checks
        // below see it: deferred constraints and triggers, and the query of a
        // cursor that outlives the transaction.
        transaction
            .run("SET CONSTRAINTS ALL IMMEDIATE", deadline)
            .await
            .map_err(at(FileStep::Deferred))?;
        for sql in [
            "CLOSE ALL",
            "RESET SESSION AUTHORIZATION",
            "RESET ROLE",
            "RESET ALL",
            "DISCARD TEMP",
        ] {
            transaction.run(sql, deadline).await?;
        }
        file.check(transaction, CheckPhase::After, deadline).await?;
        if !guarded.holds(deadline).await? {
            return refuse(FileRefusal::Lock);
        }
        let transaction = &mut guarded.transaction;
        if !scope_matches(transaction, &self.schemas, deadline).await? {
            return refuse(FileRefusal::Schema);
        }
        self.contained(transaction, false, deadline).await?;
        let baseline = self.baseline.is_some();
        let recorded = match self.baseline.take() {
            Some(history) => {
                self.found(transaction, history, file.record, deadline)
                    .await?
            }
            None => false,
        };
        if !recorded {
            self.record(transaction, file.record, deadline).await?;
        }
        self.repeat(transaction, file.version, baseline, deadline)
            .await?;
        self.writes = self.writes(transaction, deadline).await?;
        // A trigger on the history can write elsewhere too.
        self.contained(transaction, true, deadline).await
    }

    /// Keep the schema the files left.
    async fn finish(
        &mut self,
        transaction: &mut PgTransaction<'_>,
        deadline: Instant,
    ) -> Result<(), SqlFileFailure> {
        let refuse = |refusal| Err(SqlFileFailure::Refused(refusal));
        let snapshot = catalog::snapshot(transaction, &self.schemas, deadline).await?;
        let snapshot = catalog::exclude(&snapshot, &self.adopted.locations());
        if let Some(object) = snapshot["unsupported"]
            .as_array()
            .and_then(|list| list.first())
        {
            let part = |key: &str| object[key].as_str().unwrap_or_default().to_owned();
            return refuse(FileRefusal::UnsupportedObject(format!(
                "{}.{}",
                part("schema"),
                part("name")
            )));
        }
        let state = FileState {
            catalog_format: catalog::CATALOG_FORMAT,
            catalog: catalog::digest(&snapshot).map_err(|_| invalid())?,
        };
        self.state = Some(serde_json::to_vec(&state).map_err(|_| invalid())?);
        Ok(())
    }

    pub(super) async fn write(
        &self,
        transaction: &mut PgTransaction<'_>,
        revision: i64,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        let state = self.state.as_ref().ok_or_else(invalid)?;
        crate::ledger::scope_history::mark(transaction, revision, STATE, state, deadline).await
    }
}

impl DatabaseGuard {
    /// Lock the history and compare it and the schema with the plan. The
    /// transaction reads committed rows, like the earlier tools do.
    pub async fn prepare_scoped_sql_file(
        &mut self,
        original: LedgerMutation,
        expected: ScopedLedgerTarget<'_>,
        before: SqlFileBefore,
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        if expected.schemas.is_empty()
            || expected.schemas.len() > 128
            || !expected.absent_relations.is_empty()
            || before.adopted.ledgers.len() + usize::from(before.baseline.is_some()) != 1
            || !matches!(original.key, LedgerRecordKey::Effect { .. })
        {
            return Err(failure(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        let schemas = expected.schemas;
        match self
            .prepare_mutation(original, Some(expected), None, true, false, deadline)
            .await?
        {
            LedgerPreparation::Ready(mut pending) => {
                let transaction = &mut pending.transaction.transaction;
                match FileGuard::take(transaction, schemas, before, deadline).await? {
                    Taken::Ready(guard) => {
                        pending.sql_file = Some(*guard);
                        Ok(LedgerPreparation::Ready(pending))
                    }
                    Taken::Changed => rollback_conflict(pending.transaction, deadline).await,
                    Taken::Busy => {
                        let rolled_back = pending.transaction.rollback(deadline).await;
                        rolled_back.map_err(end_error)?;
                        Ok(LedgerPreparation::Busy)
                    }
                }
            }
            prior => Ok(prior),
        }
    }
}

impl PreparedLedgerMutation<'_> {
    /// Run the files in order and record each. After a failure this mutation
    /// cannot be committed any more.
    pub async fn apply_sql_files(
        &mut self,
        files: &[SqlFile<'_>],
        deadline: Instant,
    ) -> Result<(), FailedSqlFile> {
        let in_file = |file| move |failure| FailedSqlFile { file, failure };
        let (Some(guard), Some(last)) = (
            self.sql_file.as_mut().filter(|guard| !guard.finished()),
            files.len().checked_sub(1),
        ) else {
            let unusable = failure(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            );
            return Err(in_file(0)(unusable.into()));
        };
        for (index, file) in files.iter().enumerate() {
            guard
                .apply(&mut self.transaction, file, deadline)
                .await
                .map_err(in_file(index))?;
        }
        guard
            .finish(&mut self.transaction.transaction, deadline)
            .await
            .map_err(in_file(last))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_app::execution::{LedgerColumn, LedgerScalar};

    fn spec(columns: &[&str]) -> LedgerObservationSpec {
        LedgerObservationSpec {
            source_id: StandardScalars.name("source".into()).unwrap(),
            schema: Some("ops".into()),
            table: "hi\"story".into(),
            columns: columns
                .iter()
                .map(|name| LedgerColumn {
                    name: (*name).into(),
                    scalar: LedgerScalar::IntegerOrText,
                })
                .collect(),
            key: vec![],
        }
    }

    fn integer(value: &str) -> LedgerValue {
        LedgerValue::Integer(value.into())
    }

    #[test]
    fn records_are_written_as_plain_values_of_the_column() {
        let advance = FileRecord::Advance {
            column: "ver\"sion".into(),
            version: "003".into(),
        };
        assert_eq!(
            advance.sql(&spec(&["version"])),
            r#"UPDATE ONLY "ops"."hi""story" SET "ver""sion" = E'003'"#
        );
        let insert = FileRecord::Insert {
            columns: vec![
                ("name".into(), RecordedValue::Text(r"it's \x".into())),
                ("sum".into(), RecordedValue::Bytes(vec![0, 171])),
                ("at".into(), RecordedValue::AppliedAt),
            ],
        };
        assert_eq!(
            insert.sql(&spec(&["name"])),
            r#"INSERT INTO "ops"."hi""story" ("name", "sum", "at") VALUES (E'it''s \\x', E'\\x00ab', pg_catalog.now())"#
        );
        let remove = FileRecord::Remove {
            columns: vec![
                ("id".into(), RecordedValue::Text("003".into())),
                ("na\"me".into(), RecordedValue::Text("it's.sql".into())),
            ],
        };
        assert_eq!(
            remove.sql(&spec(&["id"])),
            r#"DELETE FROM ONLY "ops"."hi""story" WHERE "id" = E'003' AND "na""me" = E'it''s.sql'"#
        );
    }

    #[test]
    fn only_the_new_record_may_change_a_history() {
        let advance = FileRecord::Advance {
            column: "version".into(),
            version: "004".into(),
        };
        let at = spec(&["version", "dirty"]);
        let row = |version: &str, dirty| vec![integer(version), LedgerValue::Boolean(dirty)];
        let before = [row("3", false)];
        let explained = |record: &FileRecord, at, before: &[_], after: &[_]| {
            FileRecord::compare(std::slice::from_ref(record), at, before, after)
                == HistorySourceState::Current
        };
        assert!(explained(&advance, &at, &before, &[row("4", false)]));
        for after in [
            vec![row("3", false)],
            vec![row("4", true)],
            vec![],
            vec![row("4", false), row("4", false)],
        ] {
            assert!(!explained(&advance, &at, &before, &after), "{after:?}");
        }
        for (text, applied) in [("t", true), ("TRUE", true), ("on", true), ("0", false)] {
            let record = FileRecord::Insert {
                columns: vec![
                    ("version".into(), RecordedValue::Text("4".into())),
                    ("dirty".into(), RecordedValue::Text(text.into())),
                ],
            };
            assert!(explained(&record, &at, &[], &[row("4", applied)]), "{text}");
            assert!(
                !explained(&record, &at, &[], &[row("4", !applied)]),
                "{text}"
            );
        }

        let insert = FileRecord::Insert {
            columns: vec![
                ("version".into(), RecordedValue::Text("002".into())),
                ("sum".into(), RecordedValue::Bytes(vec![171])),
                ("unread".into(), RecordedValue::AppliedAt),
            ],
        };
        let at = spec(&["version", "sum"]);
        let row = |version: &str, sum: &str| vec![integer(version), LedgerValue::Blob(sum.into())];
        let before = [row("1", "00"), row("3", "00")];
        assert!(explained(
            &insert,
            &at,
            &before,
            &[row("1", "00"), row("2", "ab"), row("3", "00")]
        ));
        assert!(explained(&insert, &at, &[], &[row("2", "ab")]));
        for after in [
            // Nothing, another value, a changed row, a second new row.
            vec![row("1", "00"), row("3", "00")],
            vec![row("1", "00"), row("2", "ac"), row("3", "00")],
            vec![row("1", "01"), row("2", "ab"), row("3", "00")],
            vec![
                row("1", "00"),
                row("2", "ab"),
                row("2", "ab"),
                row("3", "00"),
            ],
        ] {
            assert!(!explained(&insert, &at, &before, &after), "{after:?}");
        }
        // Text columns keep the digits of the file name.
        let text = |value: &str| {
            vec![
                LedgerValue::Text(value.into()),
                LedgerValue::Blob("ab".into()),
            ]
        };
        assert!(explained(&insert, &at, &[], &[text("002")]));
        assert!(!explained(&insert, &at, &[], &[text("2")]));
        assert!(!RecordedValue::AppliedAt.stored(&LedgerValue::Null));
    }

    #[test]
    fn a_history_is_compared_with_every_record_of_a_plan() {
        use HistorySourceState::{Current, ExternalAdvance, LedgerDrift};
        let advance = |version: &str| FileRecord::Advance {
            column: "version".into(),
            version: version.into(),
        };
        let records = [advance("006"), advance("007")];
        let at = spec(&["version", "dirty"]);
        let row = |version: &str, dirty| vec![integer(version), LedgerValue::Boolean(dirty)];
        let before = [row("3", false)];
        for (after, state) in [
            (vec![row("7", false)], Current),
            (vec![row("8", false)], ExternalAdvance),
            // Not the last version, an older one, another change.
            (vec![row("6", false)], LedgerDrift),
            (vec![row("3", false)], LedgerDrift),
            (vec![row("8", true)], LedgerDrift),
            (vec![row("7", false), row("8", false)], LedgerDrift),
            (vec![], LedgerDrift),
        ] {
            let found = FileRecord::compare(&records, &at, &before, &after);
            assert_eq!(found, state, "{after:?}");
        }

        let insert = |version: &str, sum| FileRecord::Insert {
            columns: vec![
                ("version".into(), RecordedValue::Text(version.into())),
                ("sum".into(), RecordedValue::Bytes(vec![sum])),
            ],
        };
        let records = [insert("2", 0xab), insert("10", 0xcd)];
        let at = spec(&["version", "sum"]);
        let row = |version: &str, sum: &str| vec![integer(version), LedgerValue::Blob(sum.into())];
        // Rows come in the order of a text key.
        let before = [row("1", "00"), row("9", "00")];
        let (first, second) = (row("2", "ab"), row("10", "cd"));
        let of = |added: &[&Vec<LedgerValue>]| {
            let mut rows = before.to_vec();
            rows.splice(1..1, added.iter().map(|row| (*row).clone()));
            rows
        };
        for (after, state) in [
            (of(&[&second, &first]), Current),
            (of(&[&second, &row("11", "ef"), &first]), ExternalAdvance),
            // A record is missing or changed.
            (of(&[]), LedgerDrift),
            (of(&[&first]), LedgerDrift),
            (of(&[&second, &row("2", "ac")]), LedgerDrift),
            (of(&[&row("11", "ef"), &first]), LedgerDrift),
            // An earlier row is gone.
            (
                vec![row("1", "00"), second.clone(), first.clone()],
                LedgerDrift,
            ),
        ] {
            let found = FileRecord::compare(&records, &at, &before, &after);
            assert_eq!(found, state, "{after:?}");
        }

        // Both rows go again, the last one first.
        let remove = |version: &str| FileRecord::Remove {
            columns: vec![("version".into(), RecordedValue::Text(version.into()))],
        };
        let undone = [remove("10"), remove("2")];
        let applied = of(&[&second, &first]);
        for (after, state) in [
            (before.to_vec(), Current),
            (of(&[&row("11", "ef")]), ExternalAdvance),
            // The earlier tool applied one of them again.
            (of(&[&first]), ExternalAdvance),
            (vec![row("1", "00")], LedgerDrift),
            (vec![row("1", "01"), row("9", "00")], LedgerDrift),
        ] {
            let found = FileRecord::compare(&undone, &at, &applied, &after);
            assert_eq!(found, state, "{after:?}");
        }
        // There was no such row.
        let found = FileRecord::compare(&undone, &at, &before, &before);
        assert_eq!(found, LedgerDrift);
    }
}
