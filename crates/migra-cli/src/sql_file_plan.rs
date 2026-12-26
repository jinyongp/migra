//! Fix the next SQL files of a PostgreSQL history in a plan, the baseline file
//! an empty schema starts from, or the applied files to undo.
//!
//! The operator's `migra.sql_source` document names the directory, the format
//! and the history the files continue. A plan takes the first file that
//! history has not recorded, and the ones after it up to the last one asked
//! for. It fills in their values, and keeps the text it would run together
//! with the schema and the history rows it starts from.
use crate::{
    atomic_target::plan::{Lowered, empty_recipe},
    bootstrap_plan, build_artifacts as objects, data_pages,
    environment_outcome::Progress,
    history_input::{self, FrozenLedger, Origin},
    history_sqlx::{self, Listed},
    history_table, history_wrangler,
    initialization_command::Publications,
    live_status::{self, FileHistory},
    local_project_session::ProjectCommand,
    lock_command,
    plan_observation::{self, FileFacts},
    plan_publication,
    plan_selection::RegisteredSelection,
    sql_file_run,
};
use migra_adapter_postgres::{
    catalog,
    history::AllowedLedger,
    ledger::{version_table_holds, version_table_usable},
    script::{self, RefusalReason},
    sql_file::{self, BrokenReason},
};
use migra_app::{
    execution::{
        CheckAnswer, Checks, LedgerObservationReport, LedgerObservationSpec, LedgerRecordCheck,
        LedgerValue, ObservedLedger,
    },
    foundation::{CallContext, PortError},
};
use migra_contracts::{
    self as w, ArtifactRef, OpaqueId,
    cli::{
        HistorySchemaState, HistorySourceState, PathInput, PlanCreateData, SelectionInput,
        SqlFileView, SqlFilesView,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    documents::SourceSelector,
    domain as d, execution as x,
    external_history::{EntryState, Layout, SQLX, TableMap, Violation},
    postgres::{
        self as p, CheckOutcome, DeferredReason, Direction, HistoryBefore, MIGRATION_FILES,
        MigrationCheck, MigrationFiles, MigrationFilesKind, MigrationSql, RevertedFile,
        SchemaBasis, SchemaBefore, VersionTables,
    },
    registry::BuiltinRegistry,
    sql_source::{
        BaselineHistory, CheckPhase, ChecksumAlgorithm, ChecksumEncoding, ChecksumOf, FileChecks,
        FileFormat, Record, RecordValue, SqlSource, VersionTable,
    },
    storage::SourcePath,
};
use migra_core::{self as c, ErrorCode};
use migra_host::{
    authorization::AuthorizationFault, connection_policy::SqlFileLedger,
    local_authorization::LocalAuthorizationFault, local_roots::RegisteredLocalRoots,
};
use migra_platform::{ListedKind, PlatformErrorCode};
use migra_store::management::LocalManagementStore;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256, Sha384};
use std::collections::{BTreeMap, BTreeSet};

/// The document, then positions inside it.
const SOURCE: &str = "/body/intent/source_path";
const FILE: &str = "/body/intent/file_name";
const THROUGH: &str = "/body/intent/through_name";
const DOWN_TO: &str = "/body/intent/down_to";
/// Step of the plan's only unit.
pub(crate) const STEP: &str = "sql";
const DEFAULT_TIMEOUT_SECONDS: u32 = 300;

pub(crate) enum Start<'a> {
    /// The files a history has not recorded: `file`, which must be the first of
    /// them, or every one up to `through`. At least one of the two is given.
    Next {
        file: Option<&'a str>,
        through: Option<&'a str>,
    },
    /// The baseline of the document, in an empty schema.
    Baseline,
    /// The applied files above a version, which are undone.
    Down { to: u32 },
}

pub(crate) struct Create<'a> {
    pub source_path: &'a PathInput,
    pub start: Start<'a>,
    pub timeout_seconds: Option<u32>,
    pub requested: &'a SelectionInput,
    pub selected: &'a RegisteredSelection,
    pub request: &'a c::RequestId,
    pub meaning: w::Digest,
}

#[derive(Debug, Eq, PartialEq)]
struct Refused {
    pointer: String,
    rule: &'static str,
}

fn refused(pointer: impl Into<String>, rule: &'static str) -> Refused {
    Refused {
        pointer: pointer.into(),
        rule,
    }
}

fn in_source(at: &str, rule: &'static str) -> Refused {
    refused(format!("{SOURCE}{at}"), rule)
}

/// Another file of the directory, named by its version.
fn at_version(version: i64) -> String {
    format!("{SOURCE}/directory/{version}")
}

/// The files an operator can apply, by version. Anything the earlier tool
/// skips is left out.
fn files(format: FileFormat, listed: Vec<Listed>) -> Result<BTreeMap<i64, String>, Refused> {
    let mut found = BTreeMap::new();
    for entry in listed {
        if matches!(entry.kind, ListedKind::Directory) {
            continue;
        }
        let name = entry
            .name
            .ok_or_else(|| in_source("/directory", "file-name-encoding"))?;
        let Some(version) =
            sql_file::version(format, &name).map_err(|rule| in_source("/directory", rule))?
        else {
            continue;
        };
        if !matches!(entry.kind, ListedKind::File) {
            return Err(refused(at_version(version), "file-kind"));
        }
        if found.insert(version, name).is_some() {
            return Err(refused(at_version(version), "version-repeated"));
        }
    }
    Ok(found)
}

/// Versions the history has recorded.
#[derive(Debug, Default, Eq, PartialEq)]
struct Applied {
    /// Stands for every version before it too.
    up_to: Option<i64>,
    each: BTreeSet<i64>,
}

impl Applied {
    fn up_to(last: i64) -> Self {
        Self {
            up_to: Some(last),
            ..Self::default()
        }
    }

    fn contains(&self, version: i64) -> bool {
        self.up_to.is_some_and(|last| version <= last) || self.each.contains(&version)
    }

    fn last(&self) -> Option<i64> {
        self.up_to.max(self.each.last().copied())
    }

    /// Counts the versions that the baseline of this database stands for. Migra
    /// ran the one of version `begun`. If all rows are later than the
    /// `declared` one, the earlier tool started the database from that.
    fn since(mut self, begun: Option<i64>, declared: Option<i64>) -> Self {
        let before = declared.filter(|last| self.each.first().is_some_and(|first| last < first));
        self.up_to = self.up_to.max(begun).max(before);
        self
    }
}

/// How the adopted history was read, beyond its table and rows.
struct Shape {
    checkpoint: bool,
    /// Some row says its file is not applied, or does not say.
    undone: bool,
}

/// Read the applied versions the way `source` records new ones.
fn applied(
    source: &SqlSource,
    spec: &LedgerObservationSpec,
    shape: &Shape,
    rows: &[Vec<LedgerValue>],
) -> Result<Applied, Refused> {
    let column = |name: &String| spec.columns.iter().position(|column| &column.name == name);
    let version = |cell: &LedgerValue| match cell {
        LedgerValue::Integer(value) | LedgerValue::Text(value) => value.parse().ok(),
        _ => None,
    };
    let unread = || in_source("/source_id", "history-version");
    match &source.record {
        Record::Advance {} => {
            let ([key], true) = (spec.key.as_slice(), shape.checkpoint) else {
                return Err(in_source("/record/type", "record-layout"));
            };
            let [row] = rows else {
                return Err(in_source("/record/type", "history-one-row"));
            };
            let at = column(key).ok_or_else(unread)?;
            version(&row[at]).map(Applied::up_to).ok_or_else(unread)
        }
        Record::Insert { columns } => {
            if shape.checkpoint {
                return Err(in_source("/record/type", "record-layout"));
            }
            // A row for a file that is not applied leaves open what a second
            // row for the same file means.
            if shape.undone {
                return Err(in_source("/source_id", "history-state"));
            }
            let read = |wanted: fn(&RecordValue) -> bool| {
                columns
                    .iter()
                    .find_map(|(name, value)| column(name).filter(|_| wanted(value)))
            };
            let numbered = read(|value| matches!(value, RecordValue::Version {}));
            let at = numbered
                .or_else(|| read(|value| matches!(value, RecordValue::FileName {})))
                .ok_or_else(|| in_source("/record/columns", "history-column"))?;
            rows.iter()
                .map(|row| match (&row[at], numbered) {
                    (cell, Some(_)) => version(cell),
                    (LedgerValue::Text(name), None) => {
                        sql_file::version(source.format, name).ok().flatten()
                    }
                    _ => None,
                })
                .collect::<Option<_>>()
                .map(|each| Applied { up_to: None, each })
                .ok_or_else(unread)
        }
    }
}

fn named(files: &BTreeMap<i64, String>, requested: &str, at: &str) -> Result<i64, Refused> {
    files
        .iter()
        .find_map(|(version, name)| (name == requested).then_some(*version))
        .ok_or_else(|| refused(at, "file-missing"))
}

/// Every file from the first one the history has not recorded up to `last`, or
/// that one alone. `requested` must be that file. Versions only have to grow,
/// and files of recorded versions may be gone.
fn pending<'a>(
    files: &'a BTreeMap<i64, String>,
    applied: &Applied,
    requested: Option<&str>,
    last: Option<&str>,
) -> Result<Vec<(i64, &'a String)>, Refused> {
    let find = |name: Option<&str>, at| name.map(|name| named(files, name, at)).transpose();
    let requested = find(requested, FILE)?;
    let last = find(last, THROUGH)?;
    for (version, at) in [(requested, FILE), (last, THROUGH)] {
        if version.is_some_and(|version| applied.contains(version)) {
            return Err(refused(at, "file-applied"));
        }
    }
    let first = files
        .keys()
        .copied()
        .find(|version| !applied.contains(*version));
    // Running a later file would leave this one behind for good.
    if let (Some(first), Some(last)) = (first, applied.last())
        && first < last
    {
        return Err(refused(at_version(first), "file-order"));
    }
    // One of the two is not recorded, so there is a first one.
    let first = first.ok_or_else(|| refused(FILE, "file-missing"))?;
    if requested.is_some_and(|requested| requested != first) {
        return Err(refused(FILE, "file-not-next"));
    }
    let last = last.unwrap_or(first);
    let range: Vec<_> = files
        .range(first..=last)
        .map(|(version, name)| (*version, name))
        .collect();
    if range.len() > p::MIGRATION_FILES_MAX {
        return Err(refused(THROUGH, "file-range-limit"));
    }
    Ok(range)
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// The checksum column the history keeps, and how its value is made.
fn checksum(
    source: &SqlSource,
) -> Option<(&String, ChecksumOf, ChecksumAlgorithm, ChecksumEncoding)> {
    let Record::Insert { columns } = &source.record else {
        return None;
    };
    columns.iter().find_map(|(name, value)| match value {
        RecordValue::Checksum {
            of,
            algorithm,
            encoding,
        } => Some((name, *of, *algorithm, *encoding)),
        _ => None,
    })
}

fn digest(algorithm: ChecksumAlgorithm, bytes: &[u8]) -> String {
    match algorithm {
        ChecksumAlgorithm::Sha256 => hex(Sha256::digest(bytes)),
        ChecksumAlgorithm::Sha384 => hex(Sha384::digest(bytes)),
    }
}

/// Compare files that are still there with the checksums the history kept. The
/// row of a `baseline` belongs to that file, not to the one of its version.
/// The text an earlier tool ran is not known of a file only it can fill in.
fn unchanged(
    source: &SqlSource,
    spec: &LedgerObservationSpec,
    rows: &[Vec<LedgerValue>],
    (files, baseline): (&BTreeMap<i64, String>, Option<i64>),
    read: impl Fn(i64, &str) -> Result<Vec<u8>, PortError>,
    refuse: impl Fn(Refused) -> PortError,
) -> Result<(), PortError> {
    let column = |name: &String| spec.columns.iter().position(|column| &column.name == name);
    let Some((at, of, algorithm, encoding)) = checksum(source)
        .and_then(|(name, of, algorithm, encoding)| Some((column(name)?, of, algorithm, encoding)))
    else {
        return Ok(());
    };
    for row in rows {
        // The caller has read the versions of all rows.
        let Ok(Applied { each, .. }) = applied(
            source,
            spec,
            &Shape {
                checkpoint: false,
                undone: false,
            },
            std::slice::from_ref(row),
        ) else {
            continue;
        };
        let Some((version, name)) = each
            .first()
            .filter(|version| Some(**version) > baseline)
            .and_then(|version| Some((*version, files.get(version)?)))
        else {
            continue;
        };
        let known = match (&row[at], encoding) {
            (LedgerValue::Null, _) => continue,
            (LedgerValue::Text(value), ChecksumEncoding::Hex)
            | (LedgerValue::Blob(value), ChecksumEncoding::Bytes) => value,
            _ => return Err(refuse(in_source("/record/columns", "checksum-type"))),
        };
        let mut bytes = read(version, name)?;
        if of == ChecksumOf::Rendered {
            let text = std::str::from_utf8(&bytes).ok();
            let Some(rendered) = text.and_then(|text| sql_file::render(source, text).ok()) else {
                continue;
            };
            bytes = rendered.sql.into_bytes();
        }
        if &digest(algorithm, &bytes) != known {
            return Err(refuse(refused(at_version(version), "file-changed")));
        }
    }
    Ok(())
}

fn refusal_rule(reason: RefusalReason) -> &'static str {
    match reason {
        RefusalReason::TooLarge => "file-limit",
        RefusalReason::Nul => "file-nul",
        RefusalReason::Empty => "file-empty",
        RefusalReason::Unterminated => "file-unterminated",
        RefusalReason::PsqlCommand => "file-psql-command",
        RefusalReason::Parameter => "file-parameter",
        RefusalReason::Copy => "file-copy",
        RefusalReason::TransactionControl => "file-transaction-control",
        RefusalReason::OutsideTransaction => "file-outside-transaction",
        RefusalReason::Session => "file-session",
        RefusalReason::TextSetting => "file-text-setting",
        RefusalReason::Schema => "file-schema",
        RefusalReason::Role => "file-role",
        RefusalReason::RolePassword => "file-role-password",
        RefusalReason::OutsideScope => "file-outside-scope",
    }
}

fn broken_rule(reason: BrokenReason) -> &'static str {
    match reason {
        BrokenReason::OwnTransaction => "file-own-transaction",
        BrokenReason::Expression => "file-expression",
        BrokenReason::UnknownValue => "file-value",
    }
}

/// The text to run and the number of its statements, which may change `roles`.
/// `at` names the file.
fn script(
    source: &SqlSource,
    at: &str,
    text: &str,
    roles: bool,
) -> Result<(sql_file::Rendered, usize), Refused> {
    let rendered = sql_file::render(source, text).map_err(|broken| unrendered(at, &broken))?;
    counted(at, rendered, roles)
}

fn unrendered(at: &str, broken: &sql_file::Broken) -> Refused {
    refused(
        format!("{at}/lines/{}", broken.line),
        broken_rule(broken.reason),
    )
}

fn counted(
    at: &str,
    rendered: sql_file::Rendered,
    roles: bool,
) -> Result<(sql_file::Rendered, usize), Refused> {
    let found = script::statements(&rendered.sql).and_then(|found| match found.roles {
        Some(refusal) if !roles => Err(refusal),
        _ => Ok(found.ranges.len()),
    });
    let count = found.map_err(|refusal| {
        refused(
            format!(
                "{at}/statements/{}/lines/{}",
                refusal.statement,
                refusal.line + rendered.line - 1
            ),
            refusal_rule(refusal.reason),
        )
    })?;
    Ok((rendered, count))
}

/// The checks in `bytes`, the TOML file next to the SQL file that `at` names.
/// None has been asked yet.
fn checks(source: &SqlSource, at: &str, bytes: &[u8]) -> Result<Vec<MigrationCheck>, Refused> {
    let at = format!("{at}/checks");
    let document = migra_authoring::toml::parse(bytes, Default::default()).map_err(|failure| {
        let line = failure.range.map(|range| format!("/lines/{}", range.line));
        refused(at.clone() + &line.unwrap_or_default(), "checks-toml")
    })?;
    let listed: FileChecks =
        serde_json::from_value(document.value).map_err(|_| refused(&at, "checks-shape"))?;
    listed
        .validate()
        .map_err(|broken| refused(at.clone() + &broken.pointer, broken.code))?;
    (listed.checks.into_iter().enumerate())
        .map(|(index, check)| {
            let refuse = |rule| refused(format!("{at}/{index}/sql"), rule);
            let sql = sql_file::fill(source, &check.sql, 1)
                .map_err(|broken| refuse(broken_rule(broken.reason)))?;
            let query = script::check(&sql).ok_or_else(|| refuse("check-query"))?;
            Ok(MigrationCheck {
                name: check.name,
                sha256: history_wrangler::sha256(query.sql.as_bytes()),
                sql: query.sql,
                planned: CheckOutcome::Deferred {
                    reason: match check.when {
                        CheckPhase::Before => DeferredReason::LaterFile,
                        CheckPhase::After => DeferredReason::AfterEffect,
                    },
                },
                when: check.when,
            })
        })
        .collect()
}

/// Read the SQL file at `path`, which `at` names.
fn read_sql(
    roots: &RegisteredLocalRoots,
    path: &SourcePath,
    at: &str,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<u8>, PortError> {
    let limit = script::MAX_BYTES as u64;
    history_wrangler::read_up_to(roots, path, at, limit, call, publications)?
        .ok_or_else(|| publications.history_input(at, "file-missing"))
}

/// One plan holds the text of all its `files`. `at` names the last one.
fn together(files: &[MigrationSql], at: &str) -> Result<(), Refused> {
    let bytes: usize = files
        .iter()
        .flat_map(|file| &file.sql)
        .map(String::len)
        .sum();
    if bytes > script::MAX_BYTES {
        return Err(refused(at, "file-range-limit"));
    }
    Ok(())
}

/// Read the checks of the SQL file at `path`, if there are any.
fn read_checks(
    roots: &RegisteredLocalRoots,
    path: &SourcePath,
    at: &str,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<Vec<u8>>, PortError> {
    let mut path = path.clone();
    if let Some(name) = path.segments.pop() {
        let name = name.as_str();
        let stem = name.strip_suffix(".sql").unwrap_or(name);
        path.segments.push(format!("{stem}.checks.toml"));
    }
    history_wrangler::read_present(roots, &path, &format!("{at}/checks"), call, publications)
}

/// `bytes` of the file `name` as a run sends and records them, and its checks.
/// `at` names the file.
fn prepared(
    source: &SqlSource,
    at: &str,
    name: &str,
    version: &str,
    bytes: &[u8],
    checked: Option<Vec<u8>>,
    roles: bool,
) -> Result<MigrationSql, Refused> {
    let text = std::str::from_utf8(bytes).map_err(|_| refused(at, "file-encoding"))?;
    let (rendered, statement_count) = script(source, at, text, roles)?;
    Ok(MigrationSql {
        checks: checked.map_or(Ok(vec![]), |bytes| checks(source, at, &bytes))?,
        name: name.into(),
        version: version.into(),
        sha256: history_wrangler::sha256(bytes),
        checksum: checksum(source).map(|(_, of, algorithm, _)| {
            let kept = match of {
                ChecksumOf::File => bytes,
                ChecksumOf::Rendered => rendered.sql.as_bytes(),
            };
            digest(algorithm, kept)
        }),
        line: rendered.line as u64,
        statement_count: statement_count as u64,
        sql: p::pieces(&rendered.sql),
        template: rendered.template.as_deref().map(p::pieces),
        reverts: None,
    })
}

/// An applied file to undo.
struct Undone {
    run: OpaqueId,
    file: MigrationSql,
    /// The version a history of one row had before the file, as it was written.
    before: Option<String>,
}

/// The applied files above a version, read back run by run from the last one.
struct Undo {
    target: i64,
    /// Files that later runs have undone already.
    undone: usize,
    /// The last file first.
    files: Vec<Undone>,
    /// The version of the last file that stays.
    left: Option<i64>,
}

impl Undo {
    fn new(target: u32) -> Self {
        Self {
            target: target.into(),
            undone: 0,
            files: vec![],
            left: None,
        }
    }

    /// Whether a run before this one can have files to undo too. `None` when a
    /// file has no version.
    fn read(&mut self, run: &OpaqueId, payload: MigrationFiles) -> Option<bool> {
        match payload.direction {
            // It stands for everything before the first file.
            Direction::Baseline => return Some(false),
            Direction::Down => self.undone += payload.files.len(),
            Direction::Up => {
                let mut before = one_row(&payload);
                let mut files = vec![];
                for file in payload.files {
                    let after = before.as_ref().and_then(|_| digits(&file));
                    files.push((std::mem::replace(&mut before, after), file));
                }
                for (before, file) in files.into_iter().rev() {
                    if self.undone > 0 {
                        self.undone -= 1;
                        continue;
                    }
                    let version = file.version.parse().ok()?;
                    if version <= self.target {
                        self.left = Some(version);
                        return Some(false);
                    }
                    let run = run.clone();
                    self.files.push(Undone { run, file, before });
                }
            }
        }
        Some(true)
    }

    /// The files to undo, when that leaves the history at the version asked
    /// for. The history Migra continues starts at `origin`.
    fn files(self, origin: i64) -> Result<Vec<Undone>, Refused> {
        if self.target < origin {
            Err(refused(DOWN_TO, "down-beyond-origin"))
        } else if self.files.is_empty() || self.left.unwrap_or(origin) != self.target {
            Err(refused(DOWN_TO, "down-target"))
        } else if self.files.len() > p::MIGRATION_FILES_MAX {
            Err(refused(DOWN_TO, "file-range-limit"))
        } else {
            Ok(self.files)
        }
    }
}

/// The version of `file` as a history of one row gets it.
fn digits(file: &MigrationSql) -> Option<String> {
    (file.name.split_once('_')).map(|(version, _)| version.to_owned())
}

/// The version in the one row a run of `payload` found.
fn one_row(payload: &MigrationFiles) -> Option<String> {
    let Record::Advance {} = payload.source.record else {
        return None;
    };
    let spec = history_input::spec(&payload.source.source_id, &payload.history.spec)?;
    let at = (spec.columns.iter()).position(|column| spec.key.first() == Some(&column.name))?;
    let rows = history_input::cells(&payload.history.rows)?;
    match rows.first()?.get(at)? {
        LedgerValue::Integer(version) | LedgerValue::Text(version) => Some(version.clone()),
        _ => None,
    }
}

/// The SQL that undoes `applied`, from `bytes`, the same file now. `at` names
/// the file.
fn reverted(
    source: &SqlSource,
    at: &str,
    applied: &MigrationSql,
    bytes: &[u8],
    reverts: RevertedFile,
    roles: bool,
) -> Result<MigrationSql, Refused> {
    if history_wrangler::sha256(bytes) != applied.sha256 {
        return Err(refused(at, "file-changed"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| refused(at, "file-encoding"))?;
    let rendered = sql_file::render_down(source, text)
        .map_err(|broken| unrendered(at, &broken))?
        .ok_or_else(|| refused(at, "file-no-down"))?;
    let (rendered, statement_count) = counted(at, rendered, roles)?;
    Ok(MigrationSql {
        name: applied.name.clone(),
        version: applied.version.clone(),
        sha256: applied.sha256.clone(),
        checksum: applied.checksum.clone(),
        line: rendered.line as u64,
        statement_count: statement_count as u64,
        sql: p::pieces(&rendered.sql),
        template: rendered.template.as_deref().map(p::pieces),
        checks: vec![],
        reverts: Some(reverts),
    })
}

/// Read a JSON document of the operator. `at` names it.
fn document<T: serde::de::DeserializeOwned>(
    roots: &RegisteredLocalRoots,
    path: &str,
    at: &str,
    call: &CallContext,
    publications: &Publications,
) -> Result<T, PortError> {
    let refuse = |rule| publications.history_input(at, rule);
    let path = crate::drafts::path(path).ok_or_else(|| refuse("path"))?;
    let bytes = history_wrangler::read_input(roots, &path, at, call, publications)?;
    let value =
        w::codec::parse_json(&bytes, &objects::limits()).map_err(|_| refuse("document-json"))?;
    serde_json::from_value(value).map_err(|_| refuse("document-shape"))
}

/// The operator's document with its search path filled in.
fn read_source(
    roots: &RegisteredLocalRoots,
    path: &PathInput,
    schemas: &[OpaqueId],
    call: &CallContext,
    publications: &Publications,
) -> Result<(SqlSource, SourcePath), PortError> {
    let mut source: SqlSource = document(roots, &path.0, SOURCE, call, publications)?;
    source
        .validate()
        .map_err(|violation| history_input::at(publications, SOURCE, &violation))?;
    let directory = crate::drafts::path(&source.directory)
        .ok_or_else(|| publications.history_input(&format!("{SOURCE}/directory"), "path"))?;
    let registered = |schema: &String| schemas.iter().any(|known| &known.0 == schema);
    match &source.search_path {
        None => source.search_path = Some(schemas.iter().map(|name| name.0.clone()).collect()),
        Some(path) if path.first().is_some_and(registered) => {}
        Some(_) => {
            return Err(publications
                .history_input(&format!("{SOURCE}/search_path/0"), "search-path-registered"));
        }
    }
    let outside = |table: &VersionTable| !registered(&table.schema);
    if let Some(at) = source.version_tables.iter().position(outside) {
        let at = format!("{SOURCE}/version_tables/{at}");
        return Err(publications.history_input(&at, "version-table-outside-scope"));
    }
    Ok((source, directory))
}

/// `now` finds, fills in and records files the way `last`, the source of the
/// file applied last, did. New values may be added for later files.
fn continues(last: &SqlSource, now: &SqlSource) -> Result<(), Refused> {
    let kept = |(name, value)| now.values.get(name) == Some(value);
    for (at, same) in [
        ("/source_id", last.source_id == now.source_id),
        ("/directory", last.directory == now.directory),
        ("/format", last.format == now.format),
        ("/values", last.values.iter().all(kept)),
        ("/record", last.record == now.record),
    ] {
        if !same {
            return Err(in_source(at, "source-changed"));
        }
    }
    Ok(())
}

/// The operation of a plan whose payload is `candidate`.
pub(crate) fn authored(
    (registered, receipt_schema): (&d::OperationRegistration, &w::SchemaRef),
    resource: &str,
    candidate: &ArtifactRef,
) -> d::Operation {
    d::Operation {
        r#type: d::Name(MIGRATION_FILES.into()),
        version: d::PositiveInt(1),
        schema: registered.schema.clone(),
        resource: d::Name(resource.into()),
        payload: d::SchemaBoundPayload {
            schema: registered.payload_schema.clone(),
            template: candidate.clone(),
            bindings: Default::default(),
        },
        effects: vec![],
        transaction: d::TransactionRequirement::Required,
        completion: d::CompletionRequirement::EffectReceipt,
        recovery: d::RecoveryContract::TransactionReceipt {
            receipt_schema: receipt_schema.clone(),
        },
        output: None,
        required_capabilities: vec![],
    }
}

/// The locked operation and its payload schema.
pub(crate) fn operation<'a>(
    lock: &'a w::commands::LockDocument,
    descriptor: &'a x::AdapterDescriptor,
    profile: &d::FixedRuntimeProfileRef,
) -> Option<(&'a d::OperationRegistration, &'a w::SchemaRef)> {
    let (namespace, name) = MIGRATION_FILES.rsplit_once('.')?;
    let key = x::OperationKey {
        namespace: x::RegistryKey(namespace.into()),
        name: x::RegistryKey(name.into()),
        semantic_revision: d::PositiveInt(1),
    };
    let registered = lock.operations.iter().find(|entry| {
        entry.r#type.0 == MIGRATION_FILES
            && entry.version.0 == 1
            && entry.profiles.contains(&profile.profile_id)
    })?;
    let described = descriptor.operations.iter().find(|operation| {
        operation.key == key
            && operation.payload_schema == registered.payload_schema
            && operation.roles.contains(&x::Role::Execute)
    })?;
    descriptor
        .profiles
        .iter()
        .any(|entry| entry.profile_id == profile.profile_id && entry.operations.contains(&key))
        .then_some((registered, described.recovery_schema.as_ref()?))
}

/// The adopted ledger of `source_id` and how its history was read.
async fn adopted_ledger<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    adopted: &x::AdoptionEvidence,
    ledgers: &[FrozenLedger],
    source_id: &str,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<(usize, Shape)>, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "adoption.evidence");
    let Some(at) = ledgers
        .iter()
        .position(|ledger| ledger.spec.source_id.as_str() == source_id)
    else {
        return Ok(None);
    };
    let history = adopted.external_history_ref.as_ref().ok_or_else(invalid)?;
    let ArtifactDocument::ExternalHistoryEvidence(history) =
        objects::document(stores, registry, history, call, publications).await?
    else {
        return Err(invalid());
    };
    let source = history
        .sources
        .iter()
        .find(|source| source.source_id.0 == source_id)
        .ok_or_else(invalid)?;
    let mut shape = Shape {
        checkpoint: false,
        undone: false,
    };
    let mut states = BTreeSet::new();
    for (index, page) in std::iter::once(&source.normalized)
        .chain(source.normalized_pages.iter().flatten())
        .enumerate()
    {
        let ArtifactDocument::Data(page) =
            objects::document(stores, registry, page, call, publications).await?
        else {
            return Err(invalid());
        };
        let page = serde_json::to_value(page).map_err(|_| invalid())?;
        if index == 0 {
            shape.checkpoint = match page["layout"].as_str() {
                Some("checkpoint") => true,
                Some("entries") => false,
                _ => return Err(invalid()),
            };
        }
        for entry in page["entries"].as_array().into_iter().flatten() {
            states.insert(entry["state"].as_str().ok_or_else(invalid)?.to_owned());
        }
    }
    let has = |state: EntryState| states.contains(state.as_str());
    // SQLx lists the files it has not run as pending; those have no row. In a
    // mapped table no state column makes every row unknown, which is what
    // recorded means there, but one unknown row among others says nothing.
    shape.undone = source.source_type.0 != SQLX
        && (has(EntryState::RolledBack)
            || has(EntryState::Pending)
            || has(EntryState::Unknown) && states.len() > 1);
    Ok(Some((at, shape)))
}

/// The history the next files continue, as its origin left it.
struct Continued {
    spec: LedgerObservationSpec,
    /// The table definition and the rows of an adoption.
    adopted: Option<(Value, Vec<Vec<LedgerValue>>)>,
    shape: Shape,
    /// A baseline stands for every version up to its own.
    baseline: Option<i64>,
    /// The history tables that are no part of the schema.
    tables: Vec<(String, String)>,
    /// The schema an adoption fixed.
    schema: Option<ArtifactRef>,
}

async fn continued<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    origin: &ArtifactRef,
    source_id: &str,
    call: &CallContext,
    publications: &Publications,
) -> Result<Continued, PortError> {
    let corrupt = || publications.error(ErrorCode::IntegrityFailed, "plan.sql-files");
    let unknown = || publications.history_input(&format!("{SOURCE}/source_id"), "source-unknown");
    match history_input::origin(registry, stores, origin, call, publications).await? {
        Origin::Adoption(adopted) => {
            let (mut ledgers, _) =
                history_input::frozen_ledgers(registry, stores, &adopted, call, publications)
                    .await?;
            let (at, shape) = adopted_ledger(
                registry,
                stores,
                &adopted,
                &ledgers,
                source_id,
                call,
                publications,
            )
            .await?
            .ok_or_else(unknown)?;
            let tables = ledgers
                .iter()
                .filter_map(|ledger| Some((ledger.spec.schema.clone()?, ledger.spec.table.clone())))
                .collect();
            let ledger = ledgers.swap_remove(at);
            let rows = history_input::cells(&ledger.rows).ok_or_else(corrupt)?;
            Ok(Continued {
                spec: ledger.spec,
                adopted: Some((ledger.definition, rows)),
                shape,
                baseline: None,
                tables,
                schema: Some(adopted.schema),
            })
        }
        Origin::Baseline(payload) => {
            if payload.source.source_id != source_id {
                return Err(unknown());
            }
            let spec = history_input::spec(source_id, &payload.history.spec);
            let spec = spec.ok_or_else(corrupt)?;
            Ok(Continued {
                tables: vec![(spec.schema.clone().ok_or_else(corrupt)?, spec.table.clone())],
                spec,
                adopted: None,
                shape: Shape {
                    checkpoint: matches!(payload.source.record, Record::Advance {}),
                    undone: false,
                },
                baseline: Some(payload.files[0].version.parse().map_err(|_| corrupt())?),
                schema: None,
            })
        }
    }
}

/// Why a version table cannot be moved, from what [`version_table_usable`] and
/// [`version_table_holds`] found.
fn unmoved(answers: &[CheckAnswer]) -> Option<&'static str> {
    match answers {
        [CheckAnswer::True, CheckAnswer::True] => None,
        // No such schema, table or column.
        [CheckAnswer::Rejected(code), _]
            if matches!(code.as_str(), "3F000" | "42P01" | "42703") =>
        {
            Some("version-table-missing")
        }
        [CheckAnswer::True, CheckAnswer::False | CheckAnswer::Null] => {
            Some("version-table-differs")
        }
        _ => Some("version-table-access"),
    }
}

/// The first object that keeps a schema from being empty. Extensions and what
/// belongs to them may be there already.
fn occupied(catalog: &Value) -> Option<String> {
    let objects = ["objects", "unsupported"]
        .into_iter()
        .flat_map(|part| catalog[part].as_array().into_iter().flatten());
    let kept = |object: &&Value| {
        !matches!(
            object["kind"].as_str(),
            Some("schema" | "extension" | "default_privileges")
        )
    };
    objects.into_iter().find(kept).map(|object| {
        let part = |key: &str| object[key].as_str().unwrap_or_default().to_owned();
        format!("{}.{}", part("schema"), part("name"))
    })
}

/// The history a plan continues, as it is in the database.
struct Standing {
    origin: ArtifactRef,
    continued: Continued,
    definition: Value,
    rows: Vec<Vec<LedgerValue>>,
    /// What the last file left of the schema.
    file_state: Option<Vec<u8>>,
}

/// What a plan of SQL files is made from.
struct Ground<'a> {
    source: SqlSource,
    directory: SourcePath,
    selected: &'a RegisteredSelection,
    admitted: &'a bootstrap_plan::Admission,
    /// The history table the operator allows.
    ledger: SqlFileLedger,
    /// The operator lets files change roles.
    roles: bool,
    observed: &'a plan_observation::TargetObservation,
    history: FileHistory,
    timeout_seconds: u32,
}

impl Ground<'_> {
    /// `file` cannot be planned now.
    fn conflict(&self, file: &str, rule: &str, publications: &Publications) -> PortError {
        let table = format!("{}.{}", self.ledger.schema, self.ledger.table);
        sql_file_run::refused(file, rule, Some(table), publications)
    }

    /// No earlier run can still change the database.
    fn settled(&self, file: &str, publications: &Publications) -> Result<(), PortError> {
        // A run whose outcome is unknown commits only from the revision it was
        // planned at. While the database is still there it has not committed,
        // and of it and this plan only one ever will.
        let moved = |planned: &Option<i64>| {
            planned.is_none() || *planned != self.observed.authority_revision
        };
        if self.history.reserved || self.history.uncertain.iter().any(moved) {
            return Err(self.conflict(file, "run-unresolved", publications));
        }
        Ok(())
    }

    fn allowed(&self, spec: &LedgerObservationSpec) -> bool {
        spec.schema.as_deref() == Some(self.ledger.schema.as_str())
            && spec.table == self.ledger.table
    }

    async fn observe<E, S, P>(
        &self,
        project: &ProjectCommand<'_, E, S, P>,
        (ledger, allowed): (Option<LedgerObservationSpec>, Option<AllowedLedger>),
        facts: FileFacts,
        publications: &Publications,
    ) -> Result<LedgerObservationReport, PortError>
    where
        E: Fn(CodecFailure) -> CodecError,
        S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
        P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    {
        plan_observation::ledger_report(
            self.admitted.policy.clone(),
            project.host.shared_policy_source(),
            plan_observation::TargetBoundary {
                project: project.stores.project_id(),
                registration: self.selected,
                scope: self.admitted.scope.artifact(),
                profile: &self.admitted.profile,
            },
            ledger.into_iter().collect(),
            allowed.into_iter().collect(),
            facts,
            &project.context.call,
            publications,
        )
        .await
    }

    /// Ask the checks before the first file, the only ones that can already
    /// answer. What they find now is shown, not relied on.
    async fn ask<E, S, P>(
        &self,
        project: &ProjectCommand<'_, E, S, P>,
        files: &mut [MigrationSql],
        publications: &Publications,
    ) -> Result<(), PortError>
    where
        E: Fn(CodecFailure) -> CodecError,
        S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
        P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    {
        let corrupt = || publications.error(ErrorCode::IntegrityFailed, "plan.sql-files");
        let mut asked: Vec<_> = (files.iter_mut().take(1))
            .flat_map(|file| &mut file.checks)
            .filter(|check| check.when == CheckPhase::Before)
            .collect();
        if asked.is_empty() {
            return Ok(());
        }
        let queries = (asked.iter())
            .map(|check| script::check(&check.sql))
            .collect::<Option<_>>()
            .ok_or_else(corrupt)?;
        let facts = FileFacts {
            checks: Some(Checks {
                search_path: self.source.search_path.clone().ok_or_else(corrupt)?,
                queries,
            }),
            ..FileFacts::default()
        };
        let report = (self.observe(project, (None, None), facts, publications)).await?;
        if report.checks.len() != asked.len() {
            return Err(corrupt());
        }
        for (check, answer) in asked.iter_mut().zip(report.checks) {
            check.planned = sql_file_run::outcome(answer);
        }
        Ok(())
    }

    /// Every version table can be moved from `version`, the one of the last
    /// file. A conflict names `file`.
    async fn repeated<E, S, P>(
        &self,
        project: &ProjectCommand<'_, E, S, P>,
        file: &str,
        version: &str,
        publications: &Publications,
    ) -> Result<Option<String>, PortError>
    where
        E: Fn(CodecFailure) -> CodecError,
        S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
        P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    {
        let tables = &self.source.version_tables;
        if tables.is_empty() {
            return Ok(None);
        }
        let facts = FileFacts {
            checks: Some(Checks {
                search_path: vec![],
                queries: (tables.iter())
                    .flat_map(|table| {
                        [
                            version_table_usable(table),
                            version_table_holds(table, version),
                        ]
                    })
                    .collect(),
            }),
            ..FileFacts::default()
        };
        let report = (self.observe(project, (None, None), facts, publications)).await?;
        if report.checks.len() != 2 * tables.len() {
            return Err(publications.error(ErrorCode::IntegrityFailed, "plan.sql-files"));
        }
        for (table, answers) in tables.iter().zip(report.checks.chunks(2)) {
            if let Some(rule) = unmoved(answers) {
                let name = Some(format!("{}.{}", table.schema, table.table));
                return Err(sql_file_run::refused(file, rule, name, publications));
            }
        }
        Ok(Some(version.into()))
    }

    /// Read the history with `spec`, and what this connection can do.
    async fn report<E, S, P>(
        &self,
        project: &ProjectCommand<'_, E, S, P>,
        spec: Option<&LedgerObservationSpec>,
        publications: &Publications,
    ) -> Result<(Option<ObservedLedger>, LedgerRecordCheck, Option<Vec<u8>>), PortError>
    where
        E: Fn(CodecFailure) -> CodecError,
        S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
        P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    {
        let corrupt = || publications.error(ErrorCode::IntegrityFailed, "plan.sql-files");
        let allowed = spec.map(|spec| AllowedLedger {
            schema: self.ledger.schema.clone(),
            table: self.ledger.table.clone(),
            columns: (spec.columns.iter())
                .map(|column| column.name.clone())
                .collect(),
        });
        let facts = FileFacts {
            record_check: true,
            file_state: self.history.file_last,
            checks: None,
        };
        let ledgers = (spec.cloned(), allowed);
        let mut report = self.observe(project, ledgers, facts, publications).await?;
        let check = report.record_check.ok_or_else(corrupt)?;
        if !check.conforming_strings {
            return Err(publications.error(ErrorCode::Unsupported, "plan.sql-string-setting"));
        }
        let live = report.ledgers.pop();
        if live.is_some() != spec.is_some() || !report.ledgers.is_empty() {
            return Err(corrupt());
        }
        Ok((live, check, report.file_state))
    }

    /// The baseline file of the document, for a schema that is still empty.
    async fn baseline<E, S, P>(
        &self,
        project: &ProjectCommand<'_, E, S, P>,
        publications: &Publications,
    ) -> Result<MigrationFiles, PortError>
    where
        E: Fn(CodecFailure) -> CodecError,
        S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
        P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    {
        let call = &project.context.call;
        let roots = project.host.roots();
        let refuse = |refused: Refused| publications.history_input(&refused.pointer, refused.rule);
        let corrupt = || publications.error(ErrorCode::IntegrityFailed, "plan.sql-files");
        let at = format!("{SOURCE}/baseline/file");
        let Some(baseline) = &self.source.baseline else {
            return Err(refuse(in_source("/baseline", "baseline-missing")));
        };
        let path = crate::drafts::path(&baseline.file)
            .ok_or_else(|| publications.history_input(&at, "path"))?;
        let name = path.segments.last().ok_or_else(corrupt)?.as_str();
        self.settled(name, publications)?;
        if !self.history.fresh {
            return Err(self.conflict(name, "already-started", publications));
        }

        let schema = &self.ledger.schema;
        let (spec, checkpoint) = match &baseline.history {
            BaselineHistory::TableMap { path } => {
                let at = format!("{SOURCE}/baseline/history/path");
                let map: TableMap = document(roots, path, &at, call, publications)?;
                map.validate()
                    .map_err(|violation| history_input::at(publications, &at, &violation))?;
                if map.source_id != self.source.source_id {
                    return Err(publications.history_input(&at, "source-unknown"));
                }
                let schema = map.table.schema.clone().or_else(|| Some(schema.clone()));
                (
                    history_table::spec(&map, schema, history_table::Engine::Postgres)
                        .ok_or_else(corrupt)?,
                    map.layout == Layout::Checkpoint,
                )
            }
            BaselineHistory::Sqlx {} => {
                let mut spec = history_sqlx::spec(history_table::Engine::Postgres);
                spec.schema = Some(schema.clone());
                (spec, false)
            }
        };
        if !self.allowed(&spec) {
            return Err(publications.error(ErrorCode::Denied, "plan.sql-file-ledger"));
        }
        // The file can only make a table in a registered schema.
        let SourceSelector::PostgresqlSchemas(selector) = &self.selected.declaration.selector
        else {
            return Err(corrupt());
        };
        if !selector.names.iter().any(|name| &name.0 == schema) {
            return Err(refuse(in_source(
                "/baseline/history",
                "history-outside-scope",
            )));
        }
        founding(&self.source, name, &spec, checkpoint).map_err(refuse)?;

        let catalog = self.observed.catalog.clone().ok_or_else(corrupt)?;
        if let Some(object) = occupied(&catalog) {
            return Err(sql_file_run::refused(
                name,
                "schema-not-empty",
                Some(object),
                publications,
            ));
        }
        self.report(project, None, publications).await?;
        let bytes = read_sql(roots, &path, &at, call, publications)?;
        let checks = read_checks(roots, &path, &at, call, publications)?;
        let version = &baseline.version;
        let file = prepared(&self.source, &at, name, version, &bytes, checks, self.roles)
            .map_err(refuse)?;
        let mut files = vec![file];
        self.ask(project, &mut files, publications).await?;
        let (source, spec) = self.apart(&spec, None);
        Ok(MigrationFiles {
            kind: MigrationFilesKind::Files,
            format_revision: 1,
            direction: Direction::Baseline,
            origin: None,
            files,
            before: SchemaBefore {
                basis: SchemaBasis::Empty,
                catalog,
            },
            history: HistoryBefore {
                spec,
                definition: None,
                rows: vec![],
            },
            timeout_seconds: self.timeout_seconds,
            source,
        })
    }

    fn path(&self, name: &str) -> SourcePath {
        let mut path = self.directory.clone();
        path.segments.push(name.into());
        path
    }

    /// The history a plan continues, checked against the one in the database.
    /// A conflict names `file`.
    async fn standing<E, S, P>(
        &self,
        project: &ProjectCommand<'_, E, S, P>,
        file: &str,
        publications: &Publications,
    ) -> Result<Standing, PortError>
    where
        E: Fn(CodecFailure) -> CodecError,
        S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
        P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    {
        let ProjectCommand {
            registry, stores, ..
        } = *project;
        let call = &project.context.call;
        let refuse = |refused: Refused| publications.history_input(&refused.pointer, refused.rule);
        let error = |code, label| publications.error(code, label);
        let corrupt = || error(ErrorCode::IntegrityFailed, "plan.sql-files");
        let Some(origin) = &self.history.origin else {
            return Err(self.conflict(file, "not-adopted", publications));
        };
        let left = match self.history.files.last() {
            Some((_, file)) => Some((
                file,
                load(registry, stores, file, call, publications).await?,
            )),
            None => None,
        };
        let source = &self.source;
        let continued = continued(
            registry,
            stores,
            origin,
            &source.source_id,
            call,
            publications,
        )
        .await?;
        let spec = &continued.spec;
        if !self.allowed(spec) {
            return Err(error(ErrorCode::Denied, "plan.sql-file-ledger"));
        }
        if let Some((file, left)) = &left {
            // The origin of a baseline is the baseline itself.
            if left.origin.as_ref().unwrap_or(file) != origin {
                return Err(corrupt());
            }
            continues(&left.source, source).map_err(refuse)?;
        }

        // The database must still be what the files continue.
        let (live, check, file_state) = self.report(project, Some(spec), publications).await?;
        let ObservedLedger {
            definition, rows, ..
        } = live.ok_or_else(corrupt)?;
        let definition = history_table::postgres_definition(&definition);
        let unmoved = match (&left, &continued.adopted) {
            (Some((_, left)), _) => {
                sql_file_run::history_state(left, &definition, &rows).ok_or_else(corrupt)?
                    == HistorySourceState::Current
            }
            (None, Some(adopted)) => (&definition, &rows) == (&adopted.0, &adopted.1),
            (None, None) => return Err(corrupt()),
        };
        if !unmoved {
            return Err(self.conflict(file, "history-drift", publications));
        }
        if !check.lockable {
            return Err(error(ErrorCode::Denied, "plan.sql-history-lock"));
        }
        if let Record::Insert { columns } = &source.record
            && let Some(missing) = check
                .required
                .iter()
                .find(|name| !columns.contains_key(*name))
        {
            let violation = Violation {
                code: "record-column-missing",
                pointer: format!("/record/columns/{missing}"),
            };
            return Err(history_input::at(publications, SOURCE, &violation));
        }
        Ok(Standing {
            origin: origin.clone(),
            continued,
            definition,
            rows,
            file_state,
        })
    }

    /// The schema the recorded files left, without the history tables. A
    /// conflict names `file`.
    async fn schema<E, S, P>(
        &self,
        project: &ProjectCommand<'_, E, S, P>,
        file: &str,
        standing: &Standing,
        publications: &Publications,
    ) -> Result<SchemaBefore, PortError>
    where
        E: Fn(CodecFailure) -> CodecError,
        S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
        P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    {
        let corrupt = || publications.error(ErrorCode::IntegrityFailed, "plan.sql-files");
        let continued = &standing.continued;
        let before = catalog::exclude(
            self.observed.catalog.as_ref().ok_or_else(corrupt)?,
            &continued.tables,
        );
        if !before["unsupported"].as_array().is_some_and(Vec::is_empty) {
            return Err(publications.error(ErrorCode::Unsupported, "adoption.unsupported-object"));
        }
        let schema_drift = || {
            let scope = self.selected.selected.scope.0.clone();
            sql_file_run::refused(file, "schema-drift", Some(scope), publications)
        };
        let basis = if self.history.adopted_last {
            let schema = continued.schema.as_ref().ok_or_else(corrupt)?;
            let (schema, _) = data_pages::read(
                project.stores,
                project.registry,
                schema,
                &project.context.call,
                publications,
            )
            .await?;
            let fixed = catalog::exclude(&schema["catalog"], &continued.tables);
            if !catalog::same_schema(&before, &fixed) {
                return Err(schema_drift());
            }
            if fixed["format_revision"] == before["format_revision"] {
                SchemaBasis::Adopted
            } else {
                SchemaBasis::AdoptedWithoutPrivileges
            }
        } else if self.history.file_last.is_some() {
            let state = (standing.file_state.as_deref())
                .and_then(|state| sql_file_run::schema_state(state, &before))
                .ok_or_else(corrupt)?;
            if state != HistorySchemaState::Current {
                return Err(schema_drift());
            }
            SchemaBasis::LastFile
        } else {
            SchemaBasis::Observed
        };
        Ok(SchemaBefore {
            basis,
            catalog: before,
        })
    }

    /// What a plan of `files` fixes when it continues a history.
    fn continuing(
        &self,
        direction: Direction,
        standing: Standing,
        version: Option<String>,
        files: Vec<MigrationSql>,
        before: SchemaBefore,
    ) -> MigrationFiles {
        let (source, spec) = self.apart(&standing.continued.spec, version);
        MigrationFiles {
            kind: MigrationFilesKind::Files,
            format_revision: 1,
            direction,
            origin: Some(standing.origin),
            files,
            before,
            history: HistoryBefore {
                spec,
                definition: Some(standing.definition),
                rows: (standing.rows.iter())
                    .map(|row| {
                        let cells: Vec<_> = row.iter().map(history_input::cell).collect();
                        json!({ "cells": cells })
                    })
                    .collect(),
            },
            timeout_seconds: self.timeout_seconds,
            source,
        }
    }

    /// The document and the request of its history as a plan keeps them: what
    /// the version tables hold belongs to the history.
    fn apart(&self, spec: &LedgerObservationSpec, version: Option<String>) -> (SqlSource, Value) {
        let mut source = self.source.clone();
        let mut spec = history_input::spec_value(spec);
        let tables = std::mem::take(&mut source.version_tables);
        if !tables.is_empty() {
            spec["version_tables"] = json!(VersionTables { tables, version });
        }
        (source, spec)
    }

    /// The applied files above `target`, undone from the last one on.
    async fn down<E, S, P>(
        &self,
        project: &ProjectCommand<'_, E, S, P>,
        target: u32,
        publications: &Publications,
    ) -> Result<MigrationFiles, PortError>
    where
        E: Fn(CodecFailure) -> CodecError,
        S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
        P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    {
        let ProjectCommand {
            registry, stores, ..
        } = *project;
        let call = &project.context.call;
        let refuse = |refused: Refused| publications.history_input(&refused.pointer, refused.rule);
        let corrupt = || publications.error(ErrorCode::IntegrityFailed, "plan.sql-files");
        let source = &self.source;
        // Files of other tools have no part that undoes them.
        if source.format != FileFormat::Tern {
            return Err(refuse(in_source("/format", "down-format")));
        }
        let mut undo = Undo::new(target);
        for (run, file) in self.history.files.iter().rev() {
            let payload = load(registry, stores, file, call, publications).await?;
            if !undo.read(run, payload).ok_or_else(corrupt)? {
                break;
            }
        }
        // Without a file, a conflict names the directory.
        let last = (undo.files.first().map(|undone| &undone.file.name))
            .or(self.directory.segments.last())
            .cloned()
            .unwrap_or_default();
        self.settled(&last, publications)?;
        let standing = self.standing(project, &last, publications).await?;
        let Continued {
            spec,
            shape,
            adopted,
            baseline,
            ..
        } = &standing.continued;
        let origin = match adopted {
            // An empty history had no file yet.
            Some((_, rows)) => {
                let applied = applied(source, spec, shape, rows).map_err(refuse)?;
                applied.last().unwrap_or(0)
            }
            None => baseline.ok_or_else(corrupt)?,
        };
        let above = undo.files(origin).map_err(refuse)?;
        let mut files = vec![];
        for (index, undone) in above.iter().enumerate() {
            let applied = &undone.file;
            let at = at_version(applied.version.parse().map_err(|_| corrupt())?);
            let path = self.path(&applied.name);
            let roots = project.host.roots();
            let bytes = read_sql(roots, &path, &at, call, publications)?;
            let back = RevertedFile {
                run_id: undone.run.clone(),
                version: undone.before.clone().unwrap_or_else(|| {
                    (above.get(index + 1))
                        .map_or_else(|| target.to_string(), |next| next.file.version.clone())
                }),
            };
            let file = reverted(source, &at, applied, &bytes, back, self.roles);
            files.push(file.map_err(refuse)?);
            together(&files, DOWN_TO).map_err(refuse)?;
        }
        let before = (self.schema(project, &last, &standing, publications)).await?;
        let version = &files.first().ok_or_else(corrupt)?.version;
        let version = (self.repeated(project, &last, version, publications)).await?;
        Ok(self.continuing(Direction::Down, standing, version, files, before))
    }

    /// The files a history has not recorded, as [`Start::Next`] says.
    async fn next<E, S, P>(
        &self,
        project: &ProjectCommand<'_, E, S, P>,
        requested: Option<&str>,
        last: Option<&str>,
        publications: &Publications,
    ) -> Result<MigrationFiles, PortError>
    where
        E: Fn(CodecFailure) -> CodecError,
        S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
        P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    {
        let call = &project.context.call;
        let roots = project.host.roots();
        let refuse = |refused: Refused| publications.history_input(&refused.pointer, refused.rule);
        // What a conflict names.
        let file = requested.or(last).unwrap_or_default();
        self.settled(file, publications)?;
        let standing = self.standing(project, file, publications).await?;
        let Standing {
            continued, rows, ..
        } = &standing;
        let (source, spec) = (&self.source, &continued.spec);

        // The next files and the text they run.
        let listed = history_sqlx::list(roots, &self.directory, call).map_err(|code| {
            refuse(in_source(
                "/directory",
                match code {
                    PlatformErrorCode::Missing => "directory-missing",
                    PlatformErrorCode::BudgetExceeded => "directory-limit",
                    _ => "directory-read",
                },
            ))
        })?;
        // The baseline is for new installations and never a next file.
        let declared = source.baseline.as_ref();
        let baseline = declared.and_then(|at| crate::drafts::path(&at.file));
        let listed = (listed.into_iter())
            .filter(|entry| {
                let path = entry.name.as_deref().map(|name| self.path(name));
                path.is_none() || path != baseline
            })
            .collect();
        let found = files(source.format, listed).map_err(refuse)?;
        let versions = applied(source, spec, &continued.shape, rows).map_err(refuse)?;
        let declared = declared.and_then(|at| at.version.parse().ok());
        let versions = versions.since(continued.baseline, declared);
        let range = pending(&found, &versions, requested, last).map_err(refuse)?;
        let read = |pointer: &str, name: &str| {
            read_sql(roots, &self.path(name), pointer, call, publications)
        };
        unchanged(
            source,
            spec,
            rows,
            (&found, continued.baseline),
            |version, name| read(&at_version(version), name),
            refuse,
        )?;
        let mut planned = vec![];
        for (version, name) in range {
            let at = if requested == Some(name.as_str()) {
                FILE.to_owned()
            } else {
                at_version(version)
            };
            let bytes = read(&at, name)?;
            let checks = read_checks(roots, &self.path(name), &at, call, publications)?;
            let version = version.to_string();
            let file = prepared(source, &at, name, &version, &bytes, checks, self.roles);
            planned.push(file.map_err(refuse)?);
            together(&planned, THROUGH).map_err(refuse)?;
        }
        let before = (self.schema(project, file, &standing, publications)).await?;
        // Nothing applied yet is version 0.
        let version = versions.last().unwrap_or(0).to_string();
        let version = (self.repeated(project, file, &version, publications)).await?;
        self.ask(project, &mut planned, publications).await?;
        Ok(self.continuing(Direction::Up, standing, version, planned, before))
    }
}

/// The history a baseline leaves is recorded by `source`, and its row reads as
/// the version of the baseline `name`.
fn founding(
    source: &SqlSource,
    name: &str,
    spec: &LedgerObservationSpec,
    checkpoint: bool,
) -> Result<(), Refused> {
    let Some(baseline) = &source.baseline else {
        return Err(in_source("/baseline", "baseline-missing"));
    };
    let version = |name: &str| sql_file::version(source.format, name).ok().flatten();
    let number = version(&format!("{}_baseline.sql", baseline.version));
    if number.is_none() {
        return Err(in_source("/baseline/version", "file-version"));
    }
    let numbered = match &source.record {
        Record::Advance {} => true,
        Record::Insert { columns } => columns
            .values()
            .any(|value| matches!(value, RecordValue::Version {})),
    };
    if !numbered && version(name) != number {
        return Err(in_source("/baseline/file", "file-version"));
    }
    let cell = LedgerValue::Integer(baseline.version.clone());
    let rows = match &source.record {
        Record::Advance {} => vec![vec![cell; spec.columns.len()]],
        Record::Insert { .. } => vec![],
    };
    let shape = Shape {
        checkpoint,
        undone: false,
    };
    applied(source, spec, &shape, &rows).map(|_| ())
}

pub(crate) async fn create<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    create: Create<'_>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<PlanCreateData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let ProjectCommand {
        registry,
        stores,
        context,
        host,
    } = *project;
    let Create {
        source_path,
        start,
        timeout_seconds,
        requested,
        selected,
        request,
        meaning,
    } = create;
    let call = &context.call;
    let roots = host.roots();
    let error = |code, label| publications.error(code, label);
    let corrupt = || error(ErrorCode::IntegrityFailed, "plan.sql-files");
    let timeout_seconds = timeout_seconds.unwrap_or(DEFAULT_TIMEOUT_SECONDS);
    if !(1..=3600).contains(&timeout_seconds) {
        return Err(error(ErrorCode::InvalidInput, "plan.sql-timeout"));
    }
    let SourceSelector::PostgresqlSchemas(selector) = &selected.declaration.selector else {
        return Err(error(ErrorCode::Unsupported, "plan.connection-profile"));
    };
    let (source, directory) = read_source(roots, source_path, &selector.names, call, publications)?;

    // The locked profile runs SQL files, and the owner allows it here.
    let admitted = bootstrap_plan::admit(
        registry,
        stores,
        roots,
        selected,
        bootstrap_plan::BaselineMode::Observe,
        call,
        publications,
    )
    .await?;
    let ArtifactDocument::Adapter(descriptor) = objects::document(
        stores,
        registry,
        &admitted.profile.descriptor,
        call,
        publications,
    )
    .await?
    else {
        return Err(corrupt());
    };
    let operation = operation(&admitted.lock.document, &descriptor, &admitted.profile)
        .ok_or_else(|| error(ErrorCode::Unsupported, "plan.sql-profile"))?;
    let allowance = admitted
        .policy
        .sql_files(&selected.selected.graph, call)
        .map_err(|code| error(code, "plan.sql-file-policy"))?
        .ok_or_else(|| error(ErrorCode::Denied, "plan.sql-file-policy"))?;
    let recorded = |table: &VersionTable| {
        (&table.schema, &table.table) == (&allowance.ledger.schema, &allowance.ledger.table)
    };
    if let Some(at) = source.version_tables.iter().position(recorded) {
        let at = format!("{SOURCE}/version_tables/{at}");
        return Err(publications.history_input(&at, "version-table-history"));
    }

    let observed = plan_observation::observe(
        admitted.policy.clone(),
        host.shared_policy_source(),
        plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration: selected,
            scope: admitted.scope.artifact(),
            profile: &admitted.profile,
        },
        None,
        plan_observation::ObservationExtent::Catalog,
        call,
        publications,
    )
    .await?;
    let (physical_target_id, target_incarnation) =
        plan_observation::identity(&observed, publications)?;
    let project_id = OpaqueId(stores.project_id().as_str().into());
    let key = w::HistoryKey {
        physical_target_id,
        target_incarnation,
        project_id: project_id.clone(),
        scope_id: selected.selected.scope.clone(),
        graph_id: selected.selected.graph.clone(),
    };
    let history =
        live_status::external_file_history(registry, stores, call, &key, publications).await?;
    let ground = Ground {
        source,
        directory,
        selected,
        ledger: allowance.ledger,
        roles: allowance.roles,
        admitted: &admitted,
        observed: &observed,
        history,
        timeout_seconds,
    };
    let payload = match start {
        Start::Next { file, through } => ground.next(project, file, through, publications).await?,
        Start::Baseline => ground.baseline(project, publications).await?,
        Start::Down { to } => ground.down(project, to, publications).await?,
    };
    let origin = payload.origin.clone();
    let mut arrays = vec!["/history/rows".to_owned()];
    for at in 0..payload.files.len() {
        let parts = ["sql", "template", "checks"];
        arrays.extend(parts.map(|part| format!("/files/{at}/{part}")));
    }
    arrays.extend(data_pages::postgres_catalog("/before/catalog"));
    let payload = data_pages::freeze(
        registry,
        serde_json::to_value(&payload).map_err(|_| corrupt())?,
        &arrays,
        publications,
    )?;
    let candidate = payload.artifact().clone();
    let authored = authored(operation, &selected.selected.resource, &candidate);
    plan_publication::publish(
        registry,
        stores,
        plan_publication::ReadyPlan {
            request_id: request,
            meaning,
            requested,
            selected,
            recipe: empty_recipe(
                d::CandidateContext::Graph {
                    project_id,
                    graph_id: selected.selected.graph.clone(),
                },
                request,
            ),
            operation: None,
            files: Some(Lowered::fixed(authored, STEP, publications)?),
            absent_column: None,
            reverse: None,
            adoption: None,
            bootstrap: None,
            metadata_intent: Some(d::PlanIntent::ExternalFile {
                binding: origin.unwrap_or_else(|| candidate.clone()),
                file: candidate.clone(),
            }),
            candidate,
            scope_identity: None,
            restore_relation: None,
            lock: &admitted.lock.record,
            worktree_lock: lock_command::worktree_key(roots),
            runtime: admitted.runtime.requirement(),
            schema_bundle: admitted.runtime.schema_bundle(),
            profile: &admitted.profile,
            scope: &admitted.scope,
            observed: plan_publication::PlanObservation::Postgres(Box::new(observed)),
            pages: payload.into_material().collect(),
            alias: None,
        },
        call,
        publications,
        progress,
    )
    .await
}

/// Read the payload of a plan.
pub(crate) async fn load<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<MigrationFiles, PortError> {
    let (value, _) = data_pages::read(stores, registry, reference, call, publications).await?;
    serde_json::from_value(value)
        .ok()
        .filter(|payload: &MigrationFiles| {
            let files = payload.files.len();
            let down = payload.direction == Direction::Down;
            payload.format_revision == 1
                && (payload.files.iter()).all(|file| file.reverts.is_some() == down)
                && match payload.direction {
                    Direction::Up | Direction::Down => {
                        payload.origin.is_some()
                            && payload.history.definition.is_some()
                            && (1..=p::MIGRATION_FILES_MAX).contains(&files)
                    }
                    Direction::Baseline => payload.origin.is_none() && files == 1,
                }
        })
        .ok_or_else(|| publications.error(ErrorCode::IntegrityFailed, "plan.sql-files"))
}

/// The history table the files are recorded in.
pub(crate) fn table(payload: &MigrationFiles) -> Option<x::LedgerLocation> {
    let name = |key: &str| payload.history.spec[key].as_str().map(str::to_owned);
    Some(x::LedgerLocation {
        table: name("table")?,
        schema: Some(name("schema")?),
    })
}

/// What `plan show` reports of the files.
pub(crate) fn view(reference: &ArtifactRef, payload: MigrationFiles) -> Option<SqlFilesView> {
    // A baseline can keep leading zeros.
    let version = |text: &str| text.parse::<u64>().ok().map(|number| number.to_string());
    Some(SqlFilesView {
        table: table(&payload)?,
        payload_ref: reference.clone(),
        // A baseline starts a history itself.
        origin_ref: payload.origin.unwrap_or_else(|| reference.clone()),
        direction: payload.direction,
        lock: payload.source.advisory_lock().map(str::to_owned),
        version_tables: payload.history.version_tables()?.tables,
        source_id: payload.source.source_id,
        format: payload.source.format,
        files: payload
            .files
            .into_iter()
            .map(|file| {
                Some(SqlFileView {
                    name: file.name,
                    version: w::UInt64Decimal(version(&file.version)?),
                    sha256: file.sha256,
                    line: w::UInt64Decimal(file.line.to_string()),
                    statement_count: w::UInt64Decimal(file.statement_count.to_string()),
                    sql: file.sql.concat(),
                    checks: file.checks,
                    reverts: file.reverts,
                })
            })
            .collect::<Option<_>>()?,
        search_path: payload.source.search_path.unwrap_or_default(),
        schema_basis: payload.before.basis,
        timeout_seconds: payload.timeout_seconds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_app::execution::{LedgerColumn, LedgerScalar};
    use migra_core::{ScalarSemantics, StandardScalars};

    fn source(format: &str, record: Value) -> SqlSource {
        serde_json::from_value(json!({"kind":"migra.sql_source","format_revision":1,
            "source_id":"app","directory":"sql","format":format,"record":record}))
        .unwrap()
    }

    fn insert(columns: Value) -> SqlSource {
        source("plain", json!({"type":"insert","columns":columns}))
    }

    fn spec(columns: &[(&str, LedgerScalar)], key: &[&str]) -> LedgerObservationSpec {
        LedgerObservationSpec {
            source_id: StandardScalars.name("app".into()).unwrap(),
            schema: Some("public".into()),
            table: "history".into(),
            columns: columns
                .iter()
                .map(|(name, scalar)| LedgerColumn {
                    name: (*name).into(),
                    scalar: *scalar,
                })
                .collect(),
            key: key.iter().map(|name| (*name).into()).collect(),
        }
    }

    const ENTRIES: Shape = Shape {
        checkpoint: false,
        undone: false,
    };
    const CHECKPOINT: Shape = Shape {
        checkpoint: true,
        undone: false,
    };

    fn integer(value: &str) -> LedgerValue {
        LedgerValue::Integer(value.into())
    }

    fn rule<T: std::fmt::Debug>(result: Result<T, Refused>) -> (String, &'static str) {
        let refused = result.unwrap_err();
        (refused.pointer, refused.rule)
    }

    #[test]
    fn a_directory_gives_one_regular_file_per_version() {
        fn list<const N: usize>(entries: [(&str, ListedKind); N]) -> Vec<Listed> {
            entries
                .into_iter()
                .map(|(name, kind)| Listed {
                    name: Some(name.into()),
                    kind,
                })
                .collect()
        }
        use ListedKind::{Directory, File, Other};
        assert_eq!(
            files(
                FileFormat::Plain,
                list([
                    ("0010_b.up.sql", File),
                    ("0010_b.down.sql", File),
                    ("2_a.sql", File),
                    ("3_old.sql", Directory),
                    ("README.md", Other),
                ])
            )
            .unwrap(),
            BTreeMap::from([(2, "2_a.sql".into()), (10, "0010_b.up.sql".into())])
        );
        assert_eq!(
            rule(files(
                FileFormat::Plain,
                list([("1_a.sql", File), ("01_b.sql", File)])
            )),
            (at_version(1), "version-repeated")
        );
        assert_eq!(
            rule(files(FileFormat::Plain, list([("1_a.sql", Other)]))),
            (at_version(1), "file-kind")
        );
        assert_eq!(
            rule(files(FileFormat::Tern, list([("0_a.sql", File)]))),
            (format!("{SOURCE}/directory"), "file-version")
        );
    }

    #[test]
    fn versions_are_read_the_way_they_are_recorded() {
        let tern = source("tern", json!({"type":"advance"}));
        let one = spec(&[("version", LedgerScalar::IntegerOrText)], &["version"]);
        assert_eq!(
            applied(&tern, &one, &CHECKPOINT, &[vec![integer("7")]]),
            Ok(Applied::up_to(7))
        );
        let layout = (format!("{SOURCE}/record/type"), "record-layout");
        assert_eq!(rule(applied(&tern, &one, &ENTRIES, &[])), layout);
        assert_eq!(
            rule(applied(&tern, &one, &CHECKPOINT, &[])).1,
            "history-one-row"
        );
        assert_eq!(
            rule(applied(
                &tern,
                &one,
                &CHECKPOINT,
                &[vec![LedgerValue::Text("a1".into())]]
            ))
            .1,
            "history-version"
        );

        let many = spec(
            &[
                ("id", LedgerScalar::Integer),
                ("name", LedgerScalar::IntegerOrText),
            ],
            &["id"],
        );
        let rows = [
            vec![integer("3"), LedgerValue::Text("0003_a.sql".into())],
            vec![integer("5"), LedgerValue::Text("0005_b.sql".into())],
        ];
        for columns in [
            json!({"id":{"type":"version"},"name":{"type":"file_name"}}),
            json!({"name":{"type":"file_name"}}),
        ] {
            let read = applied(&insert(columns), &many, &ENTRIES, &rows).unwrap();
            assert_eq!((read.up_to, read.each), (None, BTreeSet::from([3, 5])));
        }
        let numbered = insert(json!({"id":{"type":"version"}}));
        assert_eq!(rule(applied(&numbered, &many, &CHECKPOINT, &rows)), layout);
        let undone = Shape {
            undone: true,
            ..ENTRIES
        };
        assert_eq!(
            rule(applied(&numbered, &many, &undone, &rows)).1,
            "history-state"
        );
        assert_eq!(
            rule(applied(
                &insert(json!({"other":{"type":"version"}})),
                &many,
                &ENTRIES,
                &rows
            ))
            .1,
            "history-column"
        );
    }

    #[test]
    fn a_recorded_file_that_changed_is_found() {
        let source = |of: &str| {
            insert(json!({"id":{"type":"version"},
                "sum":{"type":"checksum","of":of,"algorithm":"sha256","encoding":"hex"}}))
        };
        let spec = spec(
            &[("id", LedgerScalar::Integer), ("sum", LedgerScalar::Text)],
            &["id"],
        );
        let row = |version: &str, text: &str| {
            let sum = LedgerValue::Text(digest(ChecksumAlgorithm::Sha256, text.as_bytes()));
            vec![integer(version), sum]
        };
        let files = BTreeMap::from([(3, "3_x.sql".to_owned()), (4, "4_x.sql".to_owned())]);
        let compare = |source: &SqlSource, text: &str, rows: &[Vec<LedgerValue>], baseline| {
            let changed = std::cell::RefCell::new(None);
            let read = |version, _: &str| Ok(format!("{text} {version}").into_bytes());
            let refuse = |refused: Refused| {
                *changed.borrow_mut() = Some((refused.pointer, refused.rule));
                PortError {
                    code: ErrorCode::InvalidInput,
                    diagnostics: vec![],
                    retry: migra_core::Retry::Never,
                    phase: migra_core::Phase::Observation,
                }
            };
            let result = unchanged(source, &spec, rows, (&files, baseline), read, refuse);
            assert_eq!(result.is_err(), changed.borrow().is_some());
            changed.into_inner()
        };
        let compared = |rows: &[_], baseline| compare(&source("file"), "file", rows, baseline);
        // A file that is gone cannot be compared.
        let kept = [row("2", "any"), row("3", "file 3"), row("4", "file 4")];
        assert_eq!(compared(&kept, None), None);
        let changed = [row("3", "a baseline"), row("4", "file 4")];
        assert_eq!(
            compared(&changed, None),
            Some((at_version(3), "file-changed"))
        );
        assert_eq!(compared(&changed, Some(3)), None);
        let later = [row("3", "a baseline"), row("4", "another")];
        assert_eq!(
            compared(&later, Some(3)),
            Some((at_version(4), "file-changed"))
        );
        // Nor can one whose text only the earlier tool could fill in.
        let filled = [row("4", "public 4")];
        let mut tern = source("rendered");
        tern.format = FileFormat::Tern;
        let rendered = |text: &str| compare(&tern, text, &filled, None);
        assert_eq!(rendered("public"), None);
        assert_eq!(rendered("other"), Some((at_version(4), "file-changed")));
        assert_eq!(rendered("{{.schema | quote}}"), None);
    }

    #[test]
    fn only_the_first_pending_file_runs() {
        let found = |versions: &[i64]| -> BTreeMap<i64, String> {
            versions
                .iter()
                .map(|version| (*version, format!("{version}_x.sql")))
                .collect()
        };
        let since = |up_to, versions: &[i64]| Applied {
            up_to,
            each: versions.iter().copied().collect(),
        };
        let each = |versions: &[i64]| since(None, versions);
        let versions = |files: &_, applied: &_, requested, last| -> Result<Vec<i64>, _> {
            let range = pending(files, applied, requested, last)?;
            Ok(range.into_iter().map(|(version, _)| version).collect())
        };
        let next = |files: &_, applied: &_, name| versions(files, applied, Some(name), None);
        // Recorded files may be gone and versions may skip numbers.
        let seventh = Applied::up_to(7);
        assert_eq!(next(&found(&[9, 12]), &seventh, "9_x.sql"), Ok(vec![9]));
        assert_eq!(
            next(&found(&[3, 9]), &each(&[1, 3]), "9_x.sql"),
            Ok(vec![9])
        );
        assert_eq!(next(&found(&[1]), &each(&[]), "1_x.sql"), Ok(vec![1]));
        // A baseline of version 7 stands for file 2, which has no row.
        let baseline = since(Some(7), &[7, 9]);
        assert_eq!(
            next(&found(&[2, 9, 12]), &baseline, "12_x.sql"),
            Ok(vec![12])
        );
        for (files, applied, name, expected) in [
            (
                found(&[2, 8, 12]),
                baseline,
                "12_x.sql",
                (at_version(8), "file-order"),
            ),
            (
                found(&[9, 12]),
                Applied::up_to(7),
                "12_x.sql",
                (FILE.to_owned(), "file-not-next"),
            ),
            (
                found(&[7, 9]),
                Applied::up_to(7),
                "7_x.sql",
                (FILE.to_owned(), "file-applied"),
            ),
            (
                found(&[9]),
                Applied::up_to(7),
                "9_y.sql",
                (FILE.to_owned(), "file-missing"),
            ),
            // An older file nobody ran, asked for or not.
            (
                found(&[2, 9]),
                each(&[1, 3]),
                "9_x.sql",
                (at_version(2), "file-order"),
            ),
            (
                found(&[2, 9]),
                each(&[1, 3]),
                "2_x.sql",
                (at_version(2), "file-order"),
            ),
        ] {
            assert_eq!(rule(next(&files, &applied, name)), expected);
        }

        // A database that the earlier tool started from the declared baseline
        // has only rows of later versions.
        for (rows, begun, declared, expected) in [
            (&[8, 9][..], None, Some(7), Some(7)),
            (&[8, 9], None, None, None),
            (&[3, 9], None, Some(7), None),
            (&[7, 9], None, Some(7), None),
            (&[], None, Some(7), None),
            (&[7, 9], Some(7), Some(7), Some(7)),
        ] {
            assert_eq!(each(rows).since(begun, declared).up_to, expected);
        }

        // The last file alone is enough to name the range.
        let files = found(&[3, 9, 12, 20]);
        for first in [None, Some("9_x.sql")] {
            let through = |name| versions(&files, &seventh, first, Some(name));
            assert_eq!(through("9_x.sql"), Ok(vec![9]));
            assert_eq!(through("20_x.sql"), Ok(vec![9, 12, 20]));
        }
        let many = found(&(1..=129).collect::<Vec<_>>());
        let (all, none) = (Applied::up_to(20), each(&[]));
        for (files, applied, first, name, expected) in [
            (&files, &seventh, Some("9_x.sql"), "3_x.sql", "file-applied"),
            (&files, &seventh, None, "3_x.sql", "file-applied"),
            // Nothing is left to do.
            (&files, &all, None, "20_x.sql", "file-applied"),
            (&files, &seventh, None, "10_x.sql", "file-missing"),
            (&many, &none, None, "129_x.sql", "file-range-limit"),
        ] {
            assert_eq!(
                rule(versions(files, applied, first, Some(name))),
                (THROUGH.to_owned(), expected)
            );
        }
        let late = rule(versions(
            &found(&[2, 9]),
            &each(&[1, 3]),
            None,
            Some("9_x.sql"),
        ));
        assert_eq!(late, (at_version(2), "file-order"));
        let rest = versions(&many, &Applied::up_to(1), None, Some("129_x.sql"));
        assert_eq!(rest.unwrap().len(), 128);
    }

    #[test]
    fn a_baseline_is_recorded_the_way_its_history_is_read() {
        let based = |mut source: SqlSource, version: &str| {
            source.baseline = serde_json::from_value(json!({"file":"db/x.sql","version":version,
                "history":{"type":"table_map","path":"map.json"}}))
            .unwrap();
            source
        };
        let row = spec(
            &[
                ("version", LedgerScalar::IntegerOrText),
                ("dirty", LedgerScalar::Boolean),
            ],
            &["version"],
        );
        let advance = |format, version| based(source(format, json!({"type":"advance"})), version);
        let insert = |columns, version| based(insert(columns), version);
        let name = || json!({"name":{"type":"file_name"}});
        let entries = spec(&[("name", LedgerScalar::IntegerOrText)], &["name"]);
        for (source, file, spec, checkpoint) in [
            (advance("tern", "100"), "x.sql", &row, true),
            (advance("plain", "0"), "x.sql", &row, true),
            (
                insert(json!({"version":{"type":"version"}}), "0100"),
                "x.sql",
                &row,
                false,
            ),
            (insert(name(), "0100"), "100_x.sql", &entries, false),
        ] {
            assert_eq!(founding(&source, file, spec, checkpoint), Ok(()));
        }
        for (source, file, spec, checkpoint, at, expected) in [
            // tern counts from 1 in an int4 column.
            (
                advance("tern", "0"),
                "x.sql",
                &row,
                true,
                "/baseline/version",
                "file-version",
            ),
            (
                advance("tern", "2147483648"),
                "x.sql",
                &row,
                true,
                "/baseline/version",
                "file-version",
            ),
            // Its row would read as another version, or as none.
            (
                insert(name(), "100"),
                "99_x.sql",
                &entries,
                false,
                "/baseline/file",
                "file-version",
            ),
            (
                insert(name(), "100"),
                "x.sql",
                &entries,
                false,
                "/baseline/file",
                "file-version",
            ),
            (
                advance("tern", "100"),
                "x.sql",
                &row,
                false,
                "/record/type",
                "record-layout",
            ),
            (
                insert(json!({"id":{"type":"version"}}), "100"),
                "x.sql",
                &entries,
                false,
                "/record/columns",
                "history-column",
            ),
        ] {
            assert_eq!(
                rule(founding(&source, file, spec, checkpoint)),
                (format!("{SOURCE}{at}"), expected)
            );
        }
    }

    #[test]
    fn only_extensions_may_be_in_an_empty_schema() {
        let object = |kind: &str| json!({"kind":kind,"schema":"app","name":"x"});
        let kept = ["schema", "extension", "default_privileges"].map(object);
        let catalog = json!({"objects":kept,"unsupported":[]});
        assert_eq!(occupied(&catalog), None);
        for part in ["objects", "unsupported"] {
            let mut catalog = catalog.clone();
            catalog[part].as_array_mut().unwrap().push(object("table"));
            assert_eq!(occupied(&catalog).as_deref(), Some("app.x"));
        }
    }

    #[test]
    fn later_files_are_read_and_recorded_like_the_last_one() {
        let source = |change: fn(&mut Value)| -> SqlSource {
            let mut value = json!({"kind":"migra.sql_source","format_revision":1,"source_id":"app",
                "directory":"sql","format":"plain","search_path":["public"],
                "values":{"owner":{"type":"identifier","value":"app"}},
                "record":{"type":"insert","columns":{"id":{"type":"version"}}}});
            change(&mut value);
            serde_json::from_value(value).unwrap()
        };
        let last = source(|_| {});
        for allowed in [
            source(|_| {}),
            source(|value| value["search_path"] = json!(["app"])),
            source(|value| value["lock"] = json!("7")),
            source(|value| value["values"]["later"] = json!({"type":"text","value":"x"})),
        ] {
            assert_eq!(continues(&last, &allowed), Ok(()));
        }
        for (at, changed) in [
            ("source_id", source(|value| value["source_id"] = json!("b"))),
            (
                "directory",
                source(|value| value["directory"] = json!("old")),
            ),
            ("format", source(|value| value["format"] = json!("tern"))),
            (
                "values",
                source(|value| value["values"]["owner"]["value"] = json!("b")),
            ),
            ("values", source(|value| value["values"] = json!({}))),
            (
                "record",
                source(|value| value["record"]["columns"]["id"] = json!({"type":"file_name"})),
            ),
        ] {
            assert_eq!(
                rule(continues(&last, &changed)),
                (format!("{SOURCE}/{at}"), "source-changed")
            );
        }
    }

    #[test]
    fn refusals_name_the_line_in_the_original_file() {
        let tern = source("tern", json!({"type":"advance"}));
        let script = |text: &str| script(&tern, FILE, text, false);
        let (rendered, count) = script("\n\nSELECT 1;\nSELECT 2;\n").unwrap();
        assert_eq!((rendered.line, count), (3, 2));
        assert_eq!(
            rule(script("\n\nSELECT 1;\nCOMMIT;\n")),
            (
                format!("{FILE}/statements/2/lines/4"),
                "file-transaction-control"
            )
        );
        assert_eq!(
            rule(script("\nSELECT {{.name}};")),
            (format!("{FILE}/lines/2"), "file-value")
        );
        assert_eq!(rule(script("\n-- nothing\n")).1, "file-empty");
    }

    #[test]
    fn files_change_roles_only_when_the_operator_lets_them() {
        let tern = source("tern", json!({"type":"advance"}));
        let text = "\nSELECT 1;\nCREATE ROLE reader;\nGRANT reader TO writer;\n";
        assert_eq!(
            rule(script(&tern, FILE, text, false)),
            (format!("{FILE}/statements/2/lines/3"), "file-role")
        );
        assert_eq!(script(&tern, FILE, text, true).unwrap().1, 3);
        for (text, expected) in [
            ("CREATE ROLE a PASSWORD 'x';", "file-role-password"),
            ("ALTER ROLE ALL SET work_mem = '8MB';", "file-outside-scope"),
        ] {
            assert_eq!(rule(script(&tern, FILE, text, true)).1, expected);
        }
    }

    #[test]
    fn applied_files_are_undone_from_the_last_one() {
        let payload = |direction: Direction, versions: &[u32]| -> MigrationFiles {
            let files: Vec<_> = (versions.iter())
                .map(|version| {
                    json!({"name":format!("{version}_x.sql"),"version":version.to_string(),
                        "sha256":"ab".repeat(32),"line":1,"statement_count":1,"sql":["select 1"]})
                })
                .collect();
            serde_json::from_value(
                json!({"kind":"postgresql.migration.files","format_revision":1,
                "direction":direction,"source":source("tern", json!({"type":"advance"})),
                "files":files,"before":{"basis":"last_file","catalog":{}},
                "history":{"spec":{},"rows":[]},"timeout_seconds":9}),
            )
            .unwrap()
        };
        use Direction::{Baseline, Down, Up};
        // The files undone for `target`, and the runs read for them.
        let undo = |runs: &[(Direction, &[u32])], target, origin| {
            let mut undo = Undo::new(target);
            let read = (runs.iter().enumerate().rev())
                .take_while(|(run, (direction, versions))| {
                    let run = OpaqueId(run.to_string());
                    undo.read(&run, payload(*direction, versions)).unwrap()
                })
                .count();
            let files = undo.files(origin)?;
            let files: Vec<_> = (files.into_iter())
                .map(|undone| (undone.file.version, undone.run.0))
                .collect();
            Ok((files, read))
        };
        let of = |files: &[(&str, &str)]| -> Vec<(String, String)> {
            (files.iter())
                .map(|(version, run)| ((*version).to_owned(), (*run).to_owned()))
                .collect()
        };
        let runs: [(Direction, &[u32]); 3] = [(Baseline, &[7]), (Up, &[8, 9]), (Up, &[12])];
        assert_eq!(undo(&runs, 9, 7), Ok((of(&[("12", "2")]), 1)));
        // A part of a range stays.
        assert_eq!(undo(&runs, 8, 7), Ok((of(&[("12", "2"), ("9", "1")]), 1)));
        let all = of(&[("12", "2"), ("9", "1"), ("8", "1")]);
        assert_eq!(undo(&runs, 7, 7), Ok((all.clone(), 2)));
        assert_eq!(undo(&runs[1..], 3, 3).map(|(files, _)| files.len()), Ok(3));

        // Files a later run undid are passed over, also when they ran again.
        let runs: [(Direction, &[u32]); 8] = [
            (Up, &[8, 9]),
            (Up, &[12]),
            (Down, &[12, 9]),
            (Up, &[9]),
            (Down, &[9]),
            (Up, &[9, 12]),
            (Down, &[12]),
            (Down, &[9]),
        ];
        assert_eq!(undo(&runs, 7, 7).unwrap().0, of(&[("8", "0")]));
        assert_eq!(
            undo(&runs[..7], 7, 7).unwrap().0,
            of(&[("9", "5"), ("8", "0")])
        );

        let many: Vec<u32> = (8..=136).collect();
        for (runs, target, expected) in [
            (&runs[..], 6, "down-beyond-origin"),
            (&runs[..], 8, "down-target"),
            (&runs[..], 9, "down-target"),
            // No file was 10.
            (&runs[..2], 10, "down-target"),
            (&[], 7, "down-target"),
            (&[(Up, many.as_slice())], 7, "file-range-limit"),
        ] {
            assert_eq!(
                rule(undo(runs, target, 7)),
                (DOWN_TO.to_owned(), expected),
                "{target}"
            );
        }
        assert_eq!(undo(&[(Up, &many)], 8, 7).unwrap().0.len(), 128);

        // A text column gets back what it held.
        let mut run = payload(Up, &[8, 9]);
        run.files[0].name = "0008_x.sql".into();
        run.history.spec = json!({"table":"t","key":["v"],"columns":[
            {"name":"dirty","scalar":"boolean"},{"name":"v","scalar":"text"}]});
        run.history.rows = vec![json!({"cells":[["boolean",false],["text","0007"]]})];
        let mut undo = Undo::new(7);
        undo.read(&OpaqueId("run:1".into()), run).unwrap();
        let before: Vec<_> = (undo.files.into_iter())
            .map(|undone| undone.before.unwrap())
            .collect();
        assert_eq!(before, ["0008", "0007"]);
    }

    #[test]
    fn a_file_is_undone_by_what_it_said_when_applied() {
        let tern = source("tern", json!({"type":"advance"}));
        let file = |down: &str| {
            format!("\nSELECT 1;\n---- create above / drop below ----\n\nSELECT 2;\n{down}")
        };
        let undone = |text: &str| {
            let applied = prepared(
                &tern,
                FILE,
                "9_x.sql",
                "9",
                file("").as_bytes(),
                None,
                false,
            );
            let mut applied = applied.unwrap();
            if text != "changed" {
                applied.sha256 = history_wrangler::sha256(text.as_bytes());
            }
            let back = RevertedFile {
                run_id: OpaqueId("run:1".into()),
                version: "7".into(),
            };
            reverted(&tern, FILE, &applied, text.as_bytes(), back, false)
        };
        let found = undone(&file("SELECT 3;\n")).unwrap();
        assert_eq!(found.sql.concat(), "SELECT 2;\nSELECT 3;");
        assert_eq!((found.line, found.statement_count), (5, 2));
        assert_eq!(found.reverts.unwrap().version, "7");
        for (text, at, expected) in [
            ("changed", "", "file-changed"),
            ("SELECT 1;\n", "", "file-no-down"),
            (&file("SELECT {{.u}};"), "/lines/6", "file-value"),
            (
                &file("COMMIT;"),
                "/statements/2/lines/6",
                "file-transaction-control",
            ),
        ] {
            let expected = (format!("{FILE}{at}"), expected);
            assert_eq!(rule(undone(text)), expected, "{text}");
        }
    }

    #[test]
    fn checks_are_fixed_with_the_values_of_their_file() {
        let mut tern = source("tern", json!({"type":"advance"}));
        tern.values = serde_json::from_value(json!({"t":{"type":"identifier","value":"items"}}))
            .expect("a value");
        let document = |sql: &str| {
            format!(
                "[[checks]]\nname = \"first\"\nwhen = \"before\"\nsql = \"SELECT true\"\n\
                 [[checks]]\nname = \"second\"\nwhen = \"after\"\nsql = '''\n{sql}\n'''\n"
            )
        };
        let read = |text: &str| checks(&tern, FILE, text.as_bytes());
        let found = read(&document("SELECT count(*) > 0 FROM {{.t}}; -- any")).unwrap();
        let sql = "SELECT count(*) > 0 FROM items";
        let [first, second] = found.as_slice() else {
            panic!("two checks");
        };
        let deferred = |reason| CheckOutcome::Deferred { reason };
        assert_eq!(first.planned, deferred(DeferredReason::LaterFile));
        assert_eq!(
            second,
            &MigrationCheck {
                name: "second".into(),
                when: CheckPhase::After,
                sha256: hex(Sha256::digest(sql)),
                sql: sql.into(),
                planned: deferred(DeferredReason::AfterEffect),
            }
        );
        for (text, at, expected) in [
            ("a = 1\nb = \n".to_owned(), "/lines/2", "checks-toml"),
            ("checks = 1\n".to_owned(), "", "checks-shape"),
            (
                document("SELECT true").replace("second", "first"),
                "/1/name",
                "sql-checks.name",
            ),
            (document("SELECT {{.u}}"), "/1/sql", "file-value"),
            (document("DELETE FROM items"), "/1/sql", "check-query"),
        ] {
            let expected = (format!("{FILE}/checks{at}"), expected);
            assert_eq!(rule(read(&text)), expected, "{text}");
        }
    }
}
