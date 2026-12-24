//! Run a reviewed SQL file and record it in the history table of the tool that
//! wrote it, in the transaction that keeps Migra's own receipt.
//!
//! The statements run one at a time with the settings the role starts with,
//! like the earlier tool runs them. Before the commit the transaction must
//! have left everything outside the registered schemas alone, and the history
//! must have gained exactly the new record.
use super::*;
use crate::{
    catalog,
    history::{self, AdoptionExpectation, LedgerReadFailure, quoted},
    ledger::outside::{self, Histories},
};
use migra_app::execution::{LedgerObservationSpec, LedgerValue};
use serde::{Deserialize, Serialize};

/// Marks the schema a file left, under the authority revision of its receipt.
const STATE: &str = "migra.file-state/1";

/// What must still hold when the file starts.
#[derive(Clone)]
pub struct SqlFileBefore {
    /// The schema, and the one history the file is recorded in.
    pub adopted: AdoptionExpectation,
    /// Advisory lock the earlier tool takes while it runs.
    pub lock: Option<i64>,
}

pub struct SqlFile<'a> {
    /// One statement each.
    pub statements: &'a [&'a str],
    pub search_path: &'a [String],
    pub record: &'a FileRecord,
}

/// How the earlier tool records an applied file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileRecord {
    /// The only row moves to `version`.
    Advance { column: String, version: String },
    /// A row is added.
    Insert {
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

/// The schema right after a file, for the next plan to compare.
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
    /// A definition outside the registered schemas changed.
    OutsideDefinition,
    /// A relation outside the registered schemas was written.
    OutsideRelation(String),
    /// The file wrote an adopted history table itself.
    History(String),
    /// A registered schema is gone.
    Schema,
    /// The file left an object the next plan could not compare.
    UnsupportedObject(String),
    /// The history holds something else than the new record.
    Record,
    /// The file released the lock that keeps other Migra writers out.
    Lock,
}

/// Why a file did not run. The transaction must be rolled back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SqlFileFailure {
    /// The server refused a step.
    Rejected {
        step: FileStep,
        failure: DriverFailure,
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
        }
    }

    /// Whether this record alone turns `before` into `after`. Both are read in
    /// the same order. Columns the history was not read with are not compared.
    pub fn explains(
        &self,
        spec: &LedgerObservationSpec,
        before: &[Vec<LedgerValue>],
        after: &[Vec<LedgerValue>],
    ) -> bool {
        let position = |name: &str| spec.columns.iter().position(|column| column.name == name);
        match self {
            Self::Advance { column, version } => match (before, after, position(column)) {
                ([before], [after], Some(moved)) => {
                    before.len() == after.len()
                        && after.iter().enumerate().all(|(at, cell)| {
                            if at == moved {
                                RecordedValue::Text(version.clone()).stored(cell)
                            } else {
                                *cell == before[at]
                            }
                        })
                }
                _ => false,
            },
            Self::Insert { columns } => {
                let new = before
                    .iter()
                    .zip(after)
                    .take_while(|(before, after)| before == after)
                    .count();
                after.len() == before.len() + 1
                    && after[new + 1..] == before[new..]
                    && columns.iter().all(|(name, value)| {
                        position(name).is_none_or(|at| value.stored(&after[new][at]))
                    })
            }
        }
    }

    /// Whether `after` still has what this record made of `before`, and only
    /// later files of the earlier tool on top of it.
    pub fn precedes(
        &self,
        spec: &LedgerObservationSpec,
        before: &[Vec<LedgerValue>],
        after: &[Vec<LedgerValue>],
    ) -> bool {
        let position = |name: &str| spec.columns.iter().position(|column| column.name == name);
        match self {
            Self::Advance { column, version } => {
                let number = |text: &str| text.trim().parse::<i64>().ok();
                match (before, after, position(column)) {
                    ([before], [after], Some(moved)) => {
                        before.len() == after.len()
                            && after.iter().enumerate().all(|(at, cell)| match cell {
                                LedgerValue::Integer(now) | LedgerValue::Text(now)
                                    if at == moved =>
                                {
                                    number(now) > number(version)
                                }
                                _ => at != moved && *cell == before[at],
                            })
                    }
                    _ => false,
                }
            }
            Self::Insert { columns } => {
                let mut kept = before.iter().peekable();
                let added: Vec<_> = after
                    .iter()
                    .filter(|row| kept.next_if_eq(row).is_none())
                    .collect();
                kept.peek().is_none()
                    && added.len() > 1
                    && added.iter().any(|row| {
                        columns.iter().all(|(name, value)| {
                            position(name).is_none_or(|at| value.stored(&row[at]))
                        })
                    })
            }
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
const TOOL_LOCK: &str = "SELECT pg_catalog.pg_try_advisory_xact_lock($1)";
const STRINGS: &str = "SELECT pg_catalog.current_setting('standard_conforming_strings') = 'on'";
const READ_STATE: &str = r#"SELECT record FROM "_migra"."records"
 WHERE namespace = 'admission' AND id_left = $1 AND id_right = $2"#;
const SEARCH_PATH: &str = "SELECT pg_catalog.set_config('search_path', $1, true)";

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

/// The [`FileState`] kept under authority revision `revision`, if a file was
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

/// What the transaction found before the file, compared again after it.
pub(super) struct FileGuard {
    schemas: Vec<String>,
    adopted: AdoptionExpectation,
    /// The history the file is recorded in, then the other adopted ones.
    tables: Vec<u32>,
    /// That history and the sequences of its columns.
    writable: Vec<u32>,
    outside: String,
    state: Option<Vec<u8>>,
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
        let SqlFileBefore { adopted, lock } = before;
        let locations = adopted.locations();
        let Some((schema, table)) = locations.first() else {
            return Err(invalid());
        };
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
        let lock = format!(
            "LOCK TABLE ONLY {}.{} IN SHARE ROW EXCLUSIVE MODE",
            quoted(schema),
            quoted(table)
        );
        match transaction.run(&lock, deadline).await {
            Err(failure) if failure.sqlstate.as_deref() == Some("55P03") => {
                return Ok(Taken::Busy);
            }
            result => result?,
        }
        if !history::unchanged(transaction, schemas, &adopted, deadline).await? {
            return Ok(Taken::Changed);
        }
        // Reading the history changed settings the file must not see.
        transaction.run("RESET ALL", deadline).await?;
        if !holds(transaction, STRINGS, None, deadline).await? {
            return Ok(Taken::Changed);
        }
        let mut tables = vec![];
        for (schema, table) in &locations {
            let found = oids(
                transaction,
                RELATION,
                &[Type::TEXT, Type::TEXT],
                &[schema, table],
                deadline,
            )
            .await?;
            let [oid] = found.as_slice() else {
                return Ok(Taken::Changed);
            };
            tables.push(*oid);
        }
        let mut writable = vec![tables[0]];
        writable.extend(
            oids(
                transaction,
                SEQUENCES,
                &[Type::OID],
                &[&tables[0]],
                deadline,
            )
            .await?,
        );
        Ok(Taken::Ready(Box::new(Self {
            schemas: schemas.to_vec(),
            outside: outside::fingerprint(transaction, schemas, deadline).await?,
            adopted,
            tables,
            writable,
            state: None,
        })))
    }

    /// Nothing outside the registered schemas changed, except that
    /// `writable` may have been written.
    async fn contained(
        &self,
        transaction: &mut PgTransaction<'_>,
        writable: &[u32],
        deadline: Instant,
    ) -> Result<(), SqlFileFailure> {
        let histories = Histories {
            writable,
            tables: &self.tables,
            locked: self.tables[0],
        };
        let refusal =
            match outside::written(transaction, &self.schemas, histories, deadline).await? {
                Some((true, name)) => FileRefusal::History(name),
                Some((false, name)) => FileRefusal::OutsideRelation(name),
                None if outside::fingerprint(transaction, &self.schemas, deadline).await?
                    != self.outside =>
                {
                    FileRefusal::OutsideDefinition
                }
                None => return Ok(()),
            };
        Err(SqlFileFailure::Refused(refusal))
    }

    async fn record(
        &self,
        transaction: &mut PgTransaction<'_>,
        record: &FileRecord,
        deadline: Instant,
    ) -> Result<(), SqlFileFailure> {
        let refused = SqlFileFailure::Refused(FileRefusal::Record);
        let (spec, before) = &self.adopted.ledgers[0];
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
        match after.as_slice() {
            [after]
                if after.definition == before.definition
                    && record.explains(spec, &before.rows, &after.rows) =>
            {
                Ok(())
            }
            _ => Err(refused),
        }
    }

    async fn apply(
        &mut self,
        guarded: &mut GuardedTransaction<'_>,
        file: &SqlFile<'_>,
        deadline: Instant,
    ) -> Result<(), SqlFileFailure> {
        let refuse = |refusal| Err(SqlFileFailure::Refused(refusal));
        let transaction = &mut guarded.transaction;
        let path: Vec<_> = file.search_path.iter().map(|name| quoted(name)).collect();
        let statement = transaction
            .prepare(SEARCH_PATH, &[Type::TEXT], deadline)
            .await?;
        transaction
            .query(&statement, &[&path.join(", ")], READ_LIMITS, deadline)
            .await?;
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
        ] {
            transaction.run(sql, deadline).await?;
        }
        if !guarded.holds(deadline).await? {
            return refuse(FileRefusal::Lock);
        }
        let transaction = &mut guarded.transaction;
        if !scope_matches(transaction, &self.schemas, deadline).await? {
            return refuse(FileRefusal::Schema);
        }
        self.contained(transaction, &[], deadline).await?;
        self.record(transaction, file.record, deadline).await?;
        transaction.run("RESET ALL", deadline).await?;
        // A trigger on the history can write elsewhere too.
        self.contained(transaction, &self.writable, deadline)
            .await?;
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
            || before.adopted.ledgers.len() != 1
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
    /// Run the file and record it. After a failure this mutation cannot be
    /// committed any more.
    pub async fn apply_sql_file(
        &mut self,
        file: &SqlFile<'_>,
        deadline: Instant,
    ) -> Result<(), SqlFileFailure> {
        match &mut self.sql_file {
            Some(guard) if !guard.finished() => {
                guard.apply(&mut self.transaction, file, deadline).await
            }
            _ => Err(failure(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            )
            .into()),
        }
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
        assert!(advance.explains(&at, &before, &[row("4", false)]));
        for after in [
            vec![row("3", false)],
            vec![row("4", true)],
            vec![],
            vec![row("4", false), row("4", false)],
        ] {
            assert!(!advance.explains(&at, &before, &after), "{after:?}");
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
        assert!(insert.explains(
            &at,
            &before,
            &[row("1", "00"), row("2", "ab"), row("3", "00")]
        ));
        assert!(insert.explains(&at, &[], &[row("2", "ab")]));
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
            assert!(!insert.explains(&at, &before, &after), "{after:?}");
        }
        // Text columns keep the digits of the file name.
        let text = |value: &str| {
            vec![
                LedgerValue::Text(value.into()),
                LedgerValue::Blob("ab".into()),
            ]
        };
        assert!(insert.explains(&at, &[], &[text("002")]));
        assert!(!insert.explains(&at, &[], &[text("2")]));
        assert!(!RecordedValue::AppliedAt.stored(&LedgerValue::Null));
    }

    #[test]
    fn the_earlier_tool_goes_on_after_a_record() {
        let advance = FileRecord::Advance {
            column: "version".into(),
            version: "007".into(),
        };
        let at = spec(&["version", "dirty"]);
        let row = |version: &str, dirty| vec![integer(version), LedgerValue::Boolean(dirty)];
        let before = [row("3", false)];
        assert!(advance.precedes(&at, &before, &[row("8", false)]));
        for after in [
            // What the record itself left, an older version, another change.
            vec![row("7", false)],
            vec![row("3", false)],
            vec![row("8", true)],
            vec![row("7", false), row("8", false)],
            vec![],
        ] {
            assert!(!advance.precedes(&at, &before, &after), "{after:?}");
        }

        let insert = FileRecord::Insert {
            columns: vec![
                ("version".into(), RecordedValue::Text("2".into())),
                ("sum".into(), RecordedValue::Bytes(vec![171])),
            ],
        };
        let at = spec(&["version", "sum"]);
        let row = |version: &str, sum: &str| vec![integer(version), LedgerValue::Blob(sum.into())];
        let before = [row("1", "00")];
        assert!(insert.precedes(
            &at,
            &before,
            &[row("1", "00"), row("2", "ab"), row("3", "cd")]
        ));
        for after in [
            vec![row("1", "00"), row("2", "ab")],
            // The record or an earlier row is gone or changed.
            vec![row("1", "00"), row("3", "cd"), row("4", "ef")],
            vec![row("1", "01"), row("2", "ab"), row("3", "cd")],
            vec![row("2", "ab"), row("3", "cd")],
        ] {
            assert!(!insert.precedes(&at, &before, &after), "{after:?}");
        }
    }
}
