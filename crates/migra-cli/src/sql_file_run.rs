//! Run the SQL files a plan fixed and record each in the history of the tool
//! that wrote them.
//!
//! Everything the run needs comes from the plan. The operator's policy must
//! still allow the history table, and the database must still be what the plan
//! was made from.
use crate::{
    atomic_target::plan::Lowered, history_input, history_table,
    initialization_command::Publications, sql_file_plan,
};
use migra_adapter_postgres::{
    catalog,
    driver::{DriverFailure, DriverFailureCode, DriverLimits, PgControl},
    history::{AdoptionExpectation, AllowedLedger},
    ledger::{
        FailedSqlFile, FileRecord, FileRefusal, FileState, FileStep, NewHistory,
        PreparedLedgerMutation, RecordedValue, SqlFile, SqlFileBefore, SqlFileFailure,
    },
    script,
};
use migra_app::{
    execution::{CheckAnswer, CheckQuery, LedgerValue, ObservedLedger},
    foundation::{CallContext, PortError},
};
use migra_contracts::{
    self as w, OpaqueId,
    cli::{HistorySchemaState, HistorySourceState},
    codec::CodecFailure,
    commands::CodecError,
    domain as d, execution as x,
    postgres::{
        CheckOutcome, DeferredReason, Direction, MigrationFiles, MigrationSql, VersionTables,
    },
    registry::BuiltinRegistry,
    sql_source::{CheckPhase, ChecksumEncoding, FileFormat, Record, RecordValue},
};
use migra_core::ErrorCode;
use migra_host::connection_policy::RegisteredConnectionPolicy;
use migra_store::management::LocalManagementStore;
use std::{
    ops::Range,
    time::{Duration, Instant},
};

/// Time a commit gets when the files used up their own. Once it is sent, giving
/// up early only turns a known result into an unknown one.
const COMMIT: Duration = Duration::from_secs(30);
/// Time to tell the server to stop a statement nobody waits for any more.
const CANCEL: Duration = Duration::from_secs(5);

/// What the plan and the project say about the run.
pub(crate) struct Fixed<'a> {
    pub plan_id: &'a OpaqueId,
    pub core: &'a d::BoundPlanCore,
    pub units: &'a [x::PlannedUnit],
    pub target: &'a x::TargetBinding,
    pub lock: &'a w::commands::LockDocument,
    pub adapter: &'a x::AdapterDescriptor,
    pub resource: &'a str,
}

pub(crate) struct FileRun {
    /// The files are undone.
    pub(crate) down: bool,
    before: SqlFileBefore,
    /// A statement needs the permission to change roles.
    roles: bool,
    files: Vec<RunFile>,
    search_path: Vec<String>,
    timeout: Duration,
}

struct RunFile {
    name: String,
    record: FileRecord,
    /// The version the file leaves.
    version: String,
    sql: String,
    statements: Vec<Range<usize>>,
    /// Line of the original file where `sql` starts.
    line: u64,
    checks: Vec<(CheckPhase, CheckQuery)>,
    check_names: Vec<String>,
}

/// How a plan reports what a check found.
pub(crate) fn outcome(answer: CheckAnswer) -> CheckOutcome {
    let error = |reason: &str| CheckOutcome::Error {
        reason: reason.into(),
    };
    match answer {
        CheckAnswer::True => CheckOutcome::Passed {},
        CheckAnswer::False => CheckOutcome::Failed {},
        CheckAnswer::Null => error("null_result"),
        CheckAnswer::Shape => error("result_shape"),
        CheckAnswer::VolatileFunction => error("volatile_function"),
        CheckAnswer::Rejected(code) if code.is_empty() => error("unknown"),
        CheckAnswer::Rejected(code) => error(&code),
        CheckAnswer::TimeLimit => CheckOutcome::Deferred {
            reason: DeferredReason::TimeLimit,
        },
    }
}

/// The version of `file` as a history gets it: the digits of its name, since a
/// text column keeps leading zeros.
fn numbered(direction: Direction, file: &MigrationSql) -> Option<&str> {
    match direction {
        Direction::Baseline => Some(&file.version),
        Direction::Up | Direction::Down => Some(file.name.split_once('_')?.0),
    }
}

/// How the history records `file` of `payload`.
fn record(payload: &MigrationFiles, key: &[String], file: &MigrationSql) -> Option<FileRecord> {
    let baseline = payload.direction == Direction::Baseline;
    let version = numbered(payload.direction, file)?;
    Some(match &payload.source.record {
        Record::Advance {} => {
            let [column] = key else {
                return None;
            };
            let column = column.clone();
            if baseline {
                // The table has no row yet.
                FileRecord::Insert {
                    columns: vec![(column, RecordedValue::Text(version.into()))],
                }
            } else {
                let back = file.reverts.as_ref().map(|file| file.version.as_str());
                FileRecord::Advance {
                    column,
                    version: back.unwrap_or(version).into(),
                }
            }
        }
        // Its version and its name are what a history tells files apart by.
        Record::Insert { columns } if file.reverts.is_some() => FileRecord::Remove {
            columns: (columns.iter())
                .filter_map(|(name, value)| {
                    let value = match value {
                        RecordValue::Version {} => version,
                        RecordValue::FileName {} => &file.name,
                        _ => return None,
                    };
                    Some((name.clone(), RecordedValue::Text(value.into())))
                })
                .collect(),
        },
        Record::Insert { columns } => FileRecord::Insert {
            columns: columns
                .iter()
                .map(|(name, value)| {
                    let value = match value {
                        RecordValue::Version {} => RecordedValue::Text(version.into()),
                        RecordValue::FileName {} => RecordedValue::Text(file.name.clone()),
                        RecordValue::Constant { value } => RecordedValue::Text(value.clone()),
                        RecordValue::AppliedAt {} => RecordedValue::AppliedAt,
                        RecordValue::Checksum { encoding, .. } => {
                            let hex = file.checksum.as_ref()?;
                            match encoding {
                                ChecksumEncoding::Hex => RecordedValue::Text(hex.clone()),
                                ChecksumEncoding::Bytes => RecordedValue::Bytes(
                                    (0..hex.len())
                                        .step_by(2)
                                        .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
                                        .collect::<Option<_>>()?,
                                ),
                            }
                        }
                    };
                    Some((name.clone(), value))
                })
                .collect::<Option<_>>()?,
        },
    })
}

/// What `rows` of the table `definition` are to the history the files of
/// `payload` left: `current`, with later files of the earlier tool
/// `external_advance`, else drift.
pub(crate) fn history_state(
    payload: &MigrationFiles,
    definition: &serde_json::Value,
    rows: &[Vec<LedgerValue>],
) -> Option<HistorySourceState> {
    // Nothing fixed the table a baseline left. The first plan after it does.
    if (payload.history.definition.as_ref()).is_some_and(|fixed| fixed != definition) {
        return Some(HistorySourceState::LedgerDrift);
    }
    let spec = history_input::spec(&payload.source.source_id, &payload.history.spec)?;
    let mut before = history_input::cells(&payload.history.rows)?;
    let mut records: Vec<_> = payload
        .files
        .iter()
        .map(|file| record(payload, &spec.key, file))
        .collect::<Option<_>>()?;
    if payload.direction == Direction::Baseline
        && matches!(payload.source.record, Record::Advance {})
    {
        let [column] = spec.key.as_slice() else {
            return None;
        };
        // Later files change the row of the baseline. Its other columns are
        // not known, except that none may say the version is unfinished.
        if rows
            .iter()
            .flatten()
            .any(|cell| cell == &LedgerValue::Boolean(true))
        {
            return Some(HistorySourceState::LedgerDrift);
        }
        before = rows.to_vec();
        records = vec![FileRecord::Advance {
            column: column.clone(),
            version: payload.files.first()?.version.clone(),
        }];
    }
    Some(FileRecord::compare(&records, &spec, &before, rows))
}

/// What `business`, a catalog without the adopted histories, is to the schema
/// the files left. `unknown` when another Migra version described that one.
pub(crate) fn schema_state(
    state: &[u8],
    business: &serde_json::Value,
) -> Option<HistorySchemaState> {
    let left: FileState = serde_json::from_slice(state).ok()?;
    Some(if left.catalog_format != catalog::CATALOG_FORMAT {
        HistorySchemaState::Unknown
    } else if left.catalog == catalog::digest(business).ok()? {
        HistorySchemaState::Current
    } else {
        HistorySchemaState::Drift
    })
}

/// The run `payload` fixes, with the other adopted histories in `ledgers`.
fn fixed(payload: MigrationFiles, ledgers: Vec<x::LedgerLocation>) -> Option<FileRun> {
    let spec = history_input::spec(&payload.source.source_id, &payload.history.spec)?;
    let mut roles = false;
    let files = payload
        .files
        .iter()
        .map(|file| {
            let sql = file.sql.concat();
            let found = script::statements(&sql).ok()?;
            roles |= found.roles.is_some();
            let statements = found.ranges;
            (statements.len() as u64 == file.statement_count).then_some(RunFile {
                name: file.name.clone(),
                record: record(&payload, &spec.key, file)?,
                version: match &file.reverts {
                    Some(back) => back.version.clone(),
                    None => numbered(payload.direction, file)?.to_owned(),
                },
                sql,
                statements,
                line: file.line,
                checks: (file.checks.iter())
                    .map(|check| Some((check.when, script::check(&check.sql)?)))
                    .collect::<Option<_>>()?,
                check_names: file.checks.iter().map(|check| check.name.clone()).collect(),
            })
        })
        .collect::<Option<_>>()?;
    let schema = spec.schema.clone()?;
    let ledger = match &payload.history.definition {
        Some(definition) => Some(ObservedLedger {
            source_id: spec.source_id.clone(),
            definition: history_table::from_postgres_definition(definition)?,
            rows: history_input::cells(&payload.history.rows)?,
        }),
        None => None,
    };
    let mut others: Vec<_> = ledgers
        .into_iter()
        .map(|location| Some((location.schema?, location.table)))
        .collect::<Option<_>>()?;
    let adopted = others.len();
    others.retain(|(other, table)| (other, table) != (&schema, &spec.table));
    if others.len() + 1 != adopted {
        return None;
    }
    let lock = match payload.source.advisory_lock() {
        Some(lock) => Some(lock.parse().ok()?),
        None => None,
    };
    let allowed = AllowedLedger {
        schema,
        table: spec.table.clone(),
        columns: spec
            .columns
            .iter()
            .map(|column| column.name.clone())
            .collect(),
    };
    let (ledgers, baseline) = match ledger {
        Some(ledger) => (vec![(spec, ledger)], None),
        None => {
            // Only tern itself keeps one row for all its files.
            let tern = payload.source.format == FileFormat::Tern
                && matches!(payload.source.record, Record::Advance {});
            (vec![], Some(NewHistory { spec, tern }))
        }
    };
    let VersionTables {
        tables: version_tables,
        version,
    } = payload.history.version_tables()?;
    if version.is_some() != (baseline.is_none() && !version_tables.is_empty())
        || !payload.source.version_tables.is_empty()
    {
        return None;
    }
    Some(FileRun {
        down: payload.direction == Direction::Down,
        before: SqlFileBefore {
            adopted: AdoptionExpectation {
                catalog: payload.before.catalog,
                allowed: vec![allowed],
                ledgers,
                others,
            },
            baseline,
            lock,
            version_tables,
            version,
            roles: false,
        },
        roles,
        files,
        search_path: payload.source.search_path?,
        timeout: Duration::from_secs(payload.timeout_seconds.into()),
    })
}

/// Read what a plan fixed and check that its only unit is that.
pub(crate) async fn admit<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    plan: Fixed<'_>,
    call: &CallContext,
    publications: &Publications,
) -> Result<(OpaqueId, FileRun), PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "apply.fixed-plan");
    let d::PlanIntent::ExternalFile { binding, file } = &plan.core.intent else {
        return Err(invalid());
    };
    let [unit] = plan.units else {
        return Err(invalid());
    };
    let x::UnitTemplate::Fixed { effect_id, .. } = &unit.template else {
        return Err(invalid());
    };
    let operation = sql_file_plan::operation(plan.lock, plan.adapter, &plan.target.profile)
        .ok_or_else(|| publications.error(ErrorCode::Unsupported, "plan.sql-profile"))?;
    let expected = Lowered::fixed(
        sql_file_plan::authored(operation, plan.resource, file),
        sql_file_plan::STEP,
        publications,
    )?
    .bind(
        plan.target.clone(),
        plan.core.policy.clone(),
        plan.plan_id,
        publications,
    )?;
    let payload = sql_file_plan::load(registry, stores, file, call, publications).await?;
    // A baseline is bound to itself.
    let origin = payload.origin.as_ref().unwrap_or(file);
    if file != &plan.core.candidate || origin != binding || &expected != unit {
        return Err(invalid());
    }
    let ledgers =
        history_input::ledger_locations(registry, stores, binding, call, publications).await?;
    Ok((
        effect_id.clone(),
        fixed(payload, ledgers).ok_or_else(invalid)?,
    ))
}

impl FileRun {
    /// The operator still allows running files that this history records, and
    /// whether they may change roles.
    pub(crate) fn allow(
        &mut self,
        policy: &RegisteredConnectionPolicy,
        graph: &OpaqueId,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<(), PortError> {
        let allowance = policy
            .sql_files(graph, call)
            .map_err(|code| publications.error(code, "apply.sql-file-policy"))?;
        let history = &self.before.adopted.allowed[0];
        let denied = |label| publications.error(ErrorCode::Denied, label);
        let allowance = allowance
            .filter(|allowance| {
                allowance.ledger.schema == history.schema && allowance.ledger.table == history.table
            })
            .ok_or_else(|| denied("apply.sql-file-policy"))?;
        if self.roles && !allowance.roles {
            return Err(denied("apply.sql-file-roles"));
        }
        self.before.roles = allowance.roles;
        Ok(())
    }

    /// Room for the longest statement and the schema read before and after.
    pub(crate) fn limits(limits: DriverLimits) -> DriverLimits {
        DriverLimits {
            statement_bytes: script::MAX_STATEMENT_BYTES,
            response_bytes: 128 * 1024 * 1024,
            ..limits
        }
    }

    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    pub(crate) fn before(&self) -> SqlFileBefore {
        self.before.clone()
    }

    /// Run every file and its record. Returns the commit's deadline.
    pub(crate) async fn apply(
        &self,
        pending: &mut PreparedLedgerMutation<'_>,
        control: &PgControl,
        deadline: Instant,
        publications: &Publications,
    ) -> Result<Instant, PortError> {
        let statements: Vec<Vec<_>> = self
            .files
            .iter()
            .map(|file| {
                let text = |range: &Range<usize>| &file.sql[range.clone()];
                file.statements.iter().map(text).collect()
            })
            .collect();
        let files: Vec<_> = self
            .files
            .iter()
            .zip(&statements)
            .map(|(file, statements)| SqlFile {
                statements,
                search_path: &self.search_path,
                record: &file.record,
                version: &file.version,
                checks: &file.checks,
            })
            .collect();
        match pending.apply_sql_files(&files, deadline).await {
            Ok(()) => Ok(deadline.max(Instant::now() + COMMIT)),
            Err(FailedSqlFile { file, failure }) => {
                if matches!(failure, SqlFileFailure::Driver(_)) {
                    stop(control).await;
                }
                Err(self.files[file].error(failure, publications))
            }
        }
    }

    /// No file started: `rule` says what is wrong with the history.
    pub(crate) fn not_started(&self, rule: &str, publications: &Publications) -> PortError {
        let AllowedLedger { schema, table, .. } = &self.before.adopted.allowed[0];
        let history = Some(format!("{schema}.{table}"));
        refused(&self.files[0].name, rule, history, publications)
    }
}

impl RunFile {
    fn error(&self, failure: SqlFileFailure, publications: &Publications) -> PortError {
        let refuse = |diagnostic: &str, parameters: &[(&str, &str)]| {
            publications.issue_text(
                &format!("migra.execution.{diagnostic}"),
                ErrorCode::Conflict,
                parameters,
            )
        };
        let (rule, object) = match failure {
            SqlFileFailure::Rejected { step, failure } => {
                let sqlstate = failure.sqlstate.as_deref().unwrap_or("unknown");
                let step = match step {
                    FileStep::Statement(index) => {
                        let start = self.statements[index].start;
                        let line = self.line + self.sql[..start].matches('\n').count() as u64;
                        return refuse(
                            "sql_statement_failed",
                            &[
                                ("file", plain(&self.name)),
                                ("statement", &(index + 1).to_string()),
                                ("line", &line.to_string()),
                                ("sqlstate", sqlstate),
                            ],
                        );
                    }
                    FileStep::Deferred => "deferred-constraints",
                    FileStep::Record => "history-record",
                };
                let file = plain(&self.name);
                return refuse(
                    "sql_step_failed",
                    &[("file", file), ("step", step), ("sqlstate", sqlstate)],
                );
            }
            SqlFileFailure::Check { index, answer } => {
                let (status, reason) = match outcome(answer) {
                    CheckOutcome::Error { reason } => ("error", reason),
                    _ => ("failed", "false_result".into()),
                };
                let when = match self.checks[index].0 {
                    CheckPhase::Before => "before",
                    CheckPhase::After => "after",
                };
                return refuse(
                    "sql_check_failed",
                    &[
                        ("file", plain(&self.name)),
                        ("check", plain(&self.check_names[index])),
                        ("when", when),
                        ("status", status),
                        ("reason", &reason),
                    ],
                );
            }
            SqlFileFailure::Driver(failure) => {
                if failure.code == DriverFailureCode::BudgetExceeded {
                    return publications.error(ErrorCode::BudgetExceeded, "apply.sql-output");
                }
                return driver(failure, publications);
            }
            SqlFileFailure::Refused(refusal) => match refusal {
                FileRefusal::OutsideDefinition(name) => ("definition-outside-scope", Some(name)),
                FileRefusal::OutsideRelation(name) => ("write-outside-scope", Some(name)),
                FileRefusal::History(name) => ("history-written-by-file", Some(name)),
                FileRefusal::NoHistory(name) => ("history-table-missing", Some(name)),
                FileRefusal::VersionTable(name) => ("version-table-differs", Some(name)),
                FileRefusal::NoVersionTable(name) => ("version-table-missing", Some(name)),
                FileRefusal::Schema => ("registered-schema-missing", None),
                FileRefusal::UnsupportedObject(name) => ("unsupported-object", Some(name)),
                FileRefusal::Record => ("history-record-changed", None),
                FileRefusal::Lock => ("guard-lock-released", None),
            },
        };
        refused(&self.name, rule, object, publications)
    }
}

/// A diagnostic carries plain names only.
fn plain(name: &str) -> &str {
    let known = |byte: u8| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte);
    if !name.is_empty() && name.bytes().all(known) {
        name
    } else {
        "unnamed"
    }
}

/// The current state, or what `file` did, breaks `rule`.
pub(crate) fn refused(
    file: &str,
    rule: &str,
    object: Option<String>,
    publications: &Publications,
) -> PortError {
    let object = plain(object.as_deref().unwrap_or_default());
    publications.issue_text(
        "migra.execution.sql_file_refused",
        ErrorCode::Conflict,
        &[("file", plain(file)), ("rule", rule), ("object", object)],
    )
}

/// A failure of the connection while the run was prepared or under way.
pub(crate) fn driver(failure: DriverFailure, publications: &Publications) -> PortError {
    if failure.code == DriverFailureCode::Deadline {
        return publications.error(ErrorCode::BudgetExceeded, "apply.sql-timeout");
    }
    crate::apply_command::postgres_error(publications, failure, "apply.postgresql")
}

/// Leave no statement running for a connection that was given up. The commit
/// was not sent, so the server rolls back either way.
pub(crate) async fn stop(control: &PgControl) {
    let _ = control.cancel(Instant::now() + CANCEL).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn payload() -> serde_json::Value {
        json!({"kind":"postgresql.migration.files","format_revision":1,"direction":"up",
            "origin":{"kind":"migra.data","format_revision":1,"digest":format!("sha256:{}", "0".repeat(64)),"byte_length":"1"},
            "source":{"kind":"migra.sql_source","format_revision":1,"source_id":"app","directory":"sql",
                "format":"plain","lock":"-7","search_path":["public"],
                "record":{"type":"insert","columns":{
                    "id":{"type":"version"},"name":{"type":"file_name"},"at":{"type":"applied_at"},
                    "ok":{"type":"constant","value":"t"},
                    "sum":{"type":"checksum","of":"file","algorithm":"sha256","encoding":"bytes"}}}},
            "files":[{"name":"0004_b.sql","version":"4","sha256":"ab".repeat(32),"checksum":"ab".repeat(32),
                "line":3,"statement_count":2,"sql":["select 1;\n", "\nselect 2;\n"]}],
            "before":{"basis":"adopted","catalog":{"objects":[]}},
            "history":{"spec":{"schema":"ops","table":"applied","key":["id"],
                    "columns":[{"name":"id","scalar":"integer"}]},
                "definition":{"engine":"postgresql","schema":"ops","table":"applied","key":["id"],
                    "columns":[{"name":"id","declared_type":"integer","not_null":true}],
                    "attributes":[["row_security","false"]]},
                "rows":[{"cells":[["integer","3"]]}]},
            "timeout_seconds":9})
    }

    fn run(change: impl FnOnce(&mut serde_json::Value)) -> Option<FileRun> {
        let mut value = payload();
        change(&mut value);
        let location = |schema: &str| x::LedgerLocation {
            table: "applied".into(),
            schema: Some(schema.into()),
        };
        fixed(
            serde_json::from_value(value).unwrap(),
            vec![location("ops"), location("old")],
        )
    }

    #[test]
    fn a_payload_fixes_the_whole_run() {
        let run = run(|value| {
            let mut later = value["files"][0].clone();
            later["name"] = json!("0005_c.sql");
            value["files"].as_array_mut().unwrap().push(later);
        })
        .unwrap();
        let [file, later] = run.files.as_slice() else {
            panic!("two files");
        };
        let [first, second] = file.statements.as_slice() else {
            panic!("two statements");
        };
        assert_eq!(&file.sql[first.clone()], "select 1");
        assert_eq!(&file.sql[second.clone()], "select 2");
        assert_eq!(run.before.lock, Some(-7));
        assert_eq!(
            run.before.adopted.others,
            [("old".to_owned(), "applied".to_owned())]
        );
        assert_eq!(run.timeout(), Duration::from_secs(9));
        let text = |value: &str| RecordedValue::Text(value.into());
        let recorded = |version: &str, name: &str| FileRecord::Insert {
            columns: vec![
                ("at".into(), RecordedValue::AppliedAt),
                ("id".into(), text(version)),
                ("name".into(), text(name)),
                ("ok".into(), text("t")),
                ("sum".into(), RecordedValue::Bytes(vec![0xab; 32])),
            ],
        };
        assert_eq!(file.record, recorded("0004", "0004_b.sql"));
        assert_eq!(later.record, recorded("0005", "0005_c.sql"));
    }

    #[test]
    fn a_payload_that_does_not_hold_together_never_runs() {
        assert!(run(|value| value["files"][0]["statement_count"] = json!(3)).is_none());
        assert!(run(|value| value["files"][0]["sql"] = json!(["commit"])).is_none());
        assert!(run(|value| value["history"]["spec"]["schema"] = json!("other")).is_none());
        assert!(run(|value| value["history"]["definition"]["engine"] = json!("sqlite")).is_none());
        assert!(
            run(|value| {
                value["files"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("checksum");
            })
            .is_none()
        );
    }

    #[test]
    fn a_baseline_starts_the_history_it_records() {
        let baseline = |record: serde_json::Value| {
            move |value: &mut serde_json::Value| {
                value.as_object_mut().unwrap().remove("origin");
                value["direction"] = json!("baseline");
                value["files"][0]["name"] = json!("schema.sql");
                value["files"][0]["version"] = json!("0100");
                value["source"]["format"] = json!("tern");
                value["source"]["record"] = record;
                value["history"]["rows"] = json!([]);
                let history = value["history"].as_object_mut().unwrap();
                history.remove("definition");
                history["spec"]["columns"] =
                    json!([{"name":"id","scalar":"integer"},{"name":"dirty","scalar":"boolean"}]);
            }
        };
        let inserts = json!({"type":"insert","columns":{"id":{"type":"version"}}});
        let advances = json!({"type":"advance"});
        for (record, before) in [(&inserts, None), (&advances, Some(100))] {
            let mut value = payload();
            baseline(record.clone())(&mut value);
            let payload: MigrationFiles = serde_json::from_value(value).unwrap();
            let state = |rows: &[(i64, bool)]| {
                let rows: Vec<_> = rows
                    .iter()
                    .map(|(version, dirty)| {
                        let version = LedgerValue::Integer(version.to_string());
                        vec![version, LedgerValue::Boolean(*dirty)]
                    })
                    .collect();
                history_state(&payload, &json!({"any":"table"}), &rows).unwrap()
            };
            use HistorySourceState::{Current, ExternalAdvance, LedgerDrift};
            assert_eq!(state(&[]), LedgerDrift);
            assert_eq!(state(&[(99, false)]), LedgerDrift);
            assert_eq!(state(&[(100, false)]), Current);
            if before.is_some() {
                assert_eq!(state(&[(101, false)]), ExternalAdvance);
                assert_eq!(state(&[(100, true)]), LedgerDrift);
            } else {
                assert_eq!(state(&[(100, false), (101, false)]), ExternalAdvance);
            }

            let run = run(baseline(record.clone())).unwrap();
            assert!(run.before.adopted.ledgers.is_empty());
            // Migra makes the table of tern itself, not one with a row per file.
            assert_eq!(run.before.baseline.unwrap().tern, before.is_some());
            assert_eq!(
                run.files[0].record,
                FileRecord::Insert {
                    columns: vec![("id".into(), RecordedValue::Text("0100".into()))]
                }
            );
        }
    }

    #[test]
    fn one_row_moves_by_its_key() {
        let to = |version: &str| FileRecord::Advance {
            column: "id".into(),
            version: version.into(),
        };
        let up = run(|value| value["source"]["record"] = json!({"type":"advance"})).unwrap();
        assert_eq!((&up.files[0].record, up.down), (&to("0004"), false));
        let down = run(|value| {
            value["source"]["record"] = json!({"type":"advance"});
            value["direction"] = json!("down");
            value["files"][0]["reverts"] = json!({"run_id":"run:1","version":"3"});
        })
        .unwrap();
        assert_eq!((&down.files[0].record, down.down), (&to("3"), true));
    }

    #[test]
    fn the_row_of_an_undone_file_goes_by_its_name() {
        let down = run(|value| {
            value["source"]["format"] = json!("tern");
            value["direction"] = json!("down");
            value["files"][0]["reverts"] = json!({"run_id":"run:1","version":"3"});
        })
        .unwrap();
        let text = |value: &str| RecordedValue::Text(value.into());
        let columns = vec![
            ("id".into(), text("0004")),
            ("name".into(), text("0004_b.sql")),
        ];
        assert_eq!(down.files[0].record, FileRecord::Remove { columns });
    }
}
