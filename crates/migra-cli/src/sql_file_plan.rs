//! Fix the next SQL files of an adopted PostgreSQL history in a plan.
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
    history_input::{self, FrozenLedger},
    history_sqlx::{self, Listed},
    history_table, history_wrangler,
    initialization_command::Publications,
    local_project_session::ProjectCommand,
    lock_command, plan_observation, plan_publication,
    plan_selection::RegisteredSelection,
    sql_file_run,
};
use migra_adapter_postgres::{
    catalog,
    history::AllowedLedger,
    script::{self, RefusalReason},
    sql_file::{self, BrokenReason},
};
use migra_app::{
    execution::{LedgerObservationSpec, LedgerValue},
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
    external_history::{EntryState, SQLX, Violation},
    postgres::{
        self as p, Direction, HistoryBefore, MIGRATION_FILES, MigrationFiles, MigrationFilesKind,
        MigrationSql, SchemaBasis, SchemaBefore,
    },
    registry::BuiltinRegistry,
    sql_source::{
        ChecksumAlgorithm, ChecksumEncoding, ChecksumOf, FileFormat, Record, RecordValue, SqlSource,
    },
    storage::SourcePath,
};
use migra_core::{self as c, ErrorCode};
use migra_host::{
    authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault,
    local_roots::RegisteredLocalRoots,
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
/// Step of the plan's only unit.
pub(crate) const STEP: &str = "sql";
const DEFAULT_TIMEOUT_SECONDS: u32 = 300;

pub(crate) struct Create<'a> {
    pub source_path: &'a PathInput,
    pub file_name: &'a str,
    pub through_name: Option<&'a str>,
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
#[derive(Debug, Eq, PartialEq)]
enum Applied {
    /// One number stands for every version up to it.
    UpTo(i64),
    Each(BTreeSet<i64>),
}

impl Applied {
    fn contains(&self, version: i64) -> bool {
        match self {
            Self::UpTo(last) => version <= *last,
            Self::Each(versions) => versions.contains(&version),
        }
    }

    fn last(&self) -> Option<i64> {
        match self {
            Self::UpTo(last) => Some(*last),
            Self::Each(versions) => versions.last().copied(),
        }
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
            version(&row[at]).map(Applied::UpTo).ok_or_else(unread)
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
                .map(Applied::Each)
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

/// `requested` must be the first file the history has not recorded. Versions
/// only have to grow, and files of recorded versions may be gone.
fn next(files: &BTreeMap<i64, String>, applied: &Applied, requested: &str) -> Result<i64, Refused> {
    let version = named(files, requested, FILE)?;
    if applied.contains(version) {
        return Err(refused(FILE, "file-applied"));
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
    if first != Some(version) {
        return Err(refused(FILE, "file-not-next"));
    }
    Ok(version)
}

/// Every file from the next one, `first`, up to `requested`.
fn through<'a>(
    files: &'a BTreeMap<i64, String>,
    first: i64,
    requested: Option<&str>,
) -> Result<Vec<(i64, &'a String)>, Refused> {
    let last = requested.map_or(Ok(first), |name| named(files, name, THROUGH))?;
    // Files before the next one are recorded.
    if last < first {
        return Err(refused(THROUGH, "file-applied"));
    }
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

/// Compare files that are still there with the checksums the history kept.
fn unchanged(
    source: &SqlSource,
    spec: &LedgerObservationSpec,
    rows: &[Vec<LedgerValue>],
    files: &BTreeMap<i64, String>,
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
        let Ok(Applied::Each(version)) = applied(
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
        let Some((version, name)) = version
            .first()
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
        let changed = || refuse(refused(at_version(version), "file-changed"));
        let mut bytes = read(version, name)?;
        if of == ChecksumOf::Rendered {
            bytes = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| sql_file::render(source, text).ok())
                .ok_or_else(changed)?
                .sql
                .into_bytes();
        }
        if &digest(algorithm, &bytes) != known {
            return Err(changed());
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
        RefusalReason::OutsideScope => "file-outside-scope",
    }
}

/// The text to run and the number of its statements. `at` names the file.
fn script(
    source: &SqlSource,
    at: &str,
    text: &str,
) -> Result<(sql_file::Rendered, usize), Refused> {
    let rendered = sql_file::render(source, text).map_err(|broken| {
        refused(
            format!("{at}/lines/{}", broken.line),
            match broken.reason {
                BrokenReason::OwnTransaction => "file-own-transaction",
                BrokenReason::Expression => "file-expression",
                BrokenReason::UnknownValue => "file-value",
            },
        )
    })?;
    let count = script::statements(&rendered.sql)
        .map_err(|refusal| {
            refused(
                format!(
                    "{at}/statements/{}/lines/{}",
                    refusal.statement,
                    refusal.line + rendered.line - 1
                ),
                refusal_rule(refusal.reason),
            )
        })?
        .len();
    Ok((rendered, count))
}

/// The operator's document with its search path filled in.
fn read_source(
    roots: &RegisteredLocalRoots,
    path: &PathInput,
    schemas: &[OpaqueId],
    call: &CallContext,
    publications: &Publications,
) -> Result<(SqlSource, SourcePath), PortError> {
    let refuse = |rule| publications.history_input(SOURCE, rule);
    let path = crate::drafts::path(&path.0).ok_or_else(|| refuse("path"))?;
    let bytes = history_wrangler::read_input(roots, &path, SOURCE, call, publications)?;
    let value =
        w::codec::parse_json(&bytes, &objects::limits()).map_err(|_| refuse("document-json"))?;
    let mut source: SqlSource =
        serde_json::from_value(value).map_err(|_| refuse("document-shape"))?;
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
        file_name,
        through_name,
        timeout_seconds,
        requested,
        selected,
        request,
        meaning,
    } = create;
    let call = &context.call;
    let roots = host.roots();
    let refuse = |refused: Refused| publications.history_input(&refused.pointer, refused.rule);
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

    // The history the files continue.
    let boundary = || plan_observation::TargetBoundary {
        project: stores.project_id(),
        registration: selected,
        scope: admitted.scope.artifact(),
        profile: &admitted.profile,
    };
    let observed = plan_observation::observe(
        admitted.policy.clone(),
        host.shared_policy_source(),
        boundary(),
        None,
        plan_observation::ObservationExtent::RelationColumns,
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
        crate::live_status::external_file_history(registry, stores, call, &key, publications)
            .await?;
    let table = format!("{}.{}", allowance.ledger.schema, allowance.ledger.table);
    let conflict = |rule| sql_file_run::refused(file_name, rule, Some(table.clone()), publications);
    // A run whose outcome is unknown commits only from the revision it was
    // planned at. While the database is still there it has not committed, and
    // of it and this plan only one ever will.
    if history.reserved
        || history
            .uncertain
            .iter()
            .any(|planned| planned.is_none() || *planned != observed.authority_revision)
    {
        return Err(conflict("run-unresolved"));
    }
    let adoption = history.adoption.ok_or_else(|| conflict("not-adopted"))?;
    let last = match &history.file {
        Some(file) => Some(load(registry, stores, file, call, publications).await?),
        None => None,
    };
    let ArtifactDocument::AdoptionEvidence(adopted) =
        objects::document(stores, registry, &adoption, call, publications).await?
    else {
        return Err(corrupt());
    };
    let (ledgers, _) =
        history_input::frozen_ledgers(registry, stores, &adopted, call, publications).await?;
    let (at, shape) = adopted_ledger(
        registry,
        stores,
        &adopted,
        &ledgers,
        &source.source_id,
        call,
        publications,
    )
    .await?
    .ok_or_else(|| refuse(in_source("/source_id", "source-unknown")))?;
    let ledger = &ledgers[at];
    if ledger.spec.schema.as_deref() != Some(allowance.ledger.schema.as_str())
        || ledger.spec.table != allowance.ledger.table
    {
        return Err(error(ErrorCode::Denied, "plan.sql-file-ledger"));
    }
    if let Some(last) = &last {
        if last.origin != adoption {
            return Err(corrupt());
        }
        continues(&last.source, &source).map_err(refuse)?;
    }

    // The database must still be what the files continue.
    let report = plan_observation::ledger_report(
        admitted.policy.clone(),
        host.shared_policy_source(),
        boundary(),
        vec![ledger.spec.clone()],
        vec![AllowedLedger {
            schema: allowance.ledger.schema,
            table: allowance.ledger.table,
            columns: ledger
                .spec
                .columns
                .iter()
                .map(|column| column.name.clone())
                .collect(),
        }],
        true,
        history.file_last,
        call,
        publications,
    )
    .await?;
    let ([live], Some(check)) = (report.ledgers.as_slice(), &report.record_check) else {
        return Err(corrupt());
    };
    let rows = &live.rows;
    let unmoved = match &last {
        Some(last) => {
            sql_file_run::history_state(last, rows).ok_or_else(corrupt)?
                == HistorySourceState::Current
        }
        None => *rows == history_input::cells(&ledger.rows).ok_or_else(corrupt)?,
    };
    if !unmoved || history_table::postgres_definition(&live.definition) != ledger.definition {
        return Err(conflict("history-drift"));
    }
    if !check.conforming_strings {
        return Err(error(ErrorCode::Unsupported, "plan.sql-string-setting"));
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

    // The next files and the text they run.
    let listed = history_sqlx::list(roots, &directory, call).map_err(|code| {
        refuse(in_source(
            "/directory",
            match code {
                PlatformErrorCode::Missing => "directory-missing",
                PlatformErrorCode::BudgetExceeded => "directory-limit",
                _ => "directory-read",
            },
        ))
    })?;
    let found = files(source.format, listed).map_err(refuse)?;
    let versions = applied(&source, &ledger.spec, &shape, rows).map_err(refuse)?;
    let first = next(&found, &versions, file_name).map_err(refuse)?;
    let range = through(&found, first, through_name).map_err(refuse)?;
    let read = |pointer: &str, name: &str| {
        let mut path = directory.clone();
        path.segments.push(name.into());
        history_wrangler::read_input(roots, &path, pointer, call, publications)
    };
    unchanged(
        &source,
        &ledger.spec,
        rows,
        &found,
        |version, name| read(&at_version(version), name),
        refuse,
    )?;
    let recorded = checksum(&source).map(|(_, of, algorithm, _)| (of, algorithm));
    let mut planned = vec![];
    for (version, name) in range {
        let at = if version == first {
            FILE.to_owned()
        } else {
            at_version(version)
        };
        let bytes = read(&at, name)?;
        let text =
            std::str::from_utf8(&bytes).map_err(|_| refuse(refused(&*at, "file-encoding")))?;
        let (rendered, statement_count) = script(&source, &at, text).map_err(refuse)?;
        planned.push(MigrationSql {
            name: name.clone(),
            version: version.to_string(),
            sha256: history_wrangler::sha256(&bytes),
            checksum: recorded.map(|(of, algorithm)| {
                let kept = match of {
                    ChecksumOf::File => &bytes,
                    ChecksumOf::Rendered => rendered.sql.as_bytes(),
                };
                digest(algorithm, kept)
            }),
            line: rendered.line as u64,
            statement_count: statement_count as u64,
            sql: p::pieces(&rendered.sql),
            template: rendered.template.as_deref().map(p::pieces),
        });
    }

    // The schema the recorded files left, with every adopted history taken out.
    let locations: Vec<_> = ledgers
        .iter()
        .filter_map(|ledger| Some((ledger.spec.schema.clone()?, ledger.spec.table.clone())))
        .collect();
    let before = catalog::exclude(observed.catalog.as_ref().ok_or_else(corrupt)?, &locations);
    if !before["unsupported"].as_array().is_some_and(Vec::is_empty) {
        return Err(error(ErrorCode::Unsupported, "adoption.unsupported-object"));
    }
    let schema_drift = || {
        let scope = selected.selected.scope.0.clone();
        sql_file_run::refused(file_name, "schema-drift", Some(scope), publications)
    };
    let basis = if history.adopted_last {
        let (schema, _) =
            data_pages::read(stores, registry, &adopted.schema, call, publications).await?;
        let fixed = catalog::exclude(&schema["catalog"], &locations);
        if !catalog::same_schema(&before, &fixed) {
            return Err(schema_drift());
        }
        if fixed["format_revision"] == before["format_revision"] {
            SchemaBasis::Adopted
        } else {
            SchemaBasis::AdoptedWithoutPrivileges
        }
    } else if history.file_last.is_some() {
        let state = report
            .file_state
            .as_deref()
            .and_then(|state| sql_file_run::schema_state(state, &before))
            .ok_or_else(corrupt)?;
        if state != HistorySchemaState::Current {
            return Err(schema_drift());
        }
        SchemaBasis::LastFile
    } else {
        SchemaBasis::Observed
    };

    let mut arrays = vec!["/history/rows".to_owned()];
    for at in 0..planned.len() {
        arrays.extend(["sql", "template"].map(|part| format!("/files/{at}/{part}")));
    }
    arrays.extend(data_pages::postgres_catalog("/before/catalog"));
    let payload = MigrationFiles {
        kind: MigrationFilesKind::Files,
        format_revision: 1,
        direction: Direction::Up,
        origin: adoption.clone(),
        source,
        files: planned,
        before: SchemaBefore {
            basis,
            catalog: before,
        },
        history: HistoryBefore {
            spec: history_input::spec_value(&ledger.spec),
            definition: ledger.definition.clone(),
            rows: rows
                .iter()
                .map(|row| {
                    let cells: Vec<_> = row.iter().map(history_input::cell).collect();
                    json!({ "cells": cells })
                })
                .collect(),
        },
        timeout_seconds,
    };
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
                binding: adoption,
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
            payload.format_revision == 1
                && payload.direction == Direction::Up
                && (1..=p::MIGRATION_FILES_MAX).contains(&payload.files.len())
        })
        .ok_or_else(|| publications.error(ErrorCode::IntegrityFailed, "plan.sql-files"))
}

/// What `plan show` reports of the files.
pub(crate) fn view(reference: &ArtifactRef, payload: MigrationFiles) -> SqlFilesView {
    let name = |value: &Value| value.as_str().map(str::to_owned);
    SqlFilesView {
        payload_ref: reference.clone(),
        origin_ref: payload.origin,
        direction: payload.direction,
        lock: payload.source.advisory_lock().map(str::to_owned),
        source_id: payload.source.source_id,
        format: payload.source.format,
        files: payload
            .files
            .into_iter()
            .map(|file| SqlFileView {
                name: file.name,
                version: w::UInt64Decimal(file.version),
                sha256: file.sha256,
                line: w::UInt64Decimal(file.line.to_string()),
                statement_count: w::UInt64Decimal(file.statement_count.to_string()),
                sql: file.sql.concat(),
            })
            .collect(),
        table: x::LedgerLocation {
            table: name(&payload.history.spec["table"]).unwrap_or_default(),
            schema: name(&payload.history.spec["schema"]),
        },
        search_path: payload.source.search_path.unwrap_or_default(),
        schema_basis: payload.before.basis,
        timeout_seconds: payload.timeout_seconds,
    }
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
            Ok(Applied::UpTo(7))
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
        let both = BTreeSet::from([3, 5]);
        for columns in [
            json!({"id":{"type":"version"},"name":{"type":"file_name"}}),
            json!({"name":{"type":"file_name"}}),
        ] {
            assert_eq!(
                applied(&insert(columns), &many, &ENTRIES, &rows),
                Ok(Applied::Each(both.clone()))
            );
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
    fn only_the_first_pending_file_runs() {
        let found = |versions: &[i64]| -> BTreeMap<i64, String> {
            versions
                .iter()
                .map(|version| (*version, format!("{version}_x.sql")))
                .collect()
        };
        let each = |versions: &[i64]| Applied::Each(versions.iter().copied().collect());
        // Recorded files may be gone and versions may skip numbers.
        assert_eq!(next(&found(&[9, 12]), &Applied::UpTo(7), "9_x.sql"), Ok(9));
        assert_eq!(next(&found(&[3, 9]), &each(&[1, 3]), "9_x.sql"), Ok(9));
        assert_eq!(next(&found(&[1]), &each(&[]), "1_x.sql"), Ok(1));
        for (files, applied, name, expected) in [
            (
                found(&[9, 12]),
                Applied::UpTo(7),
                "12_x.sql",
                (FILE.to_owned(), "file-not-next"),
            ),
            (
                found(&[7, 9]),
                Applied::UpTo(7),
                "7_x.sql",
                (FILE.to_owned(), "file-applied"),
            ),
            (
                found(&[9]),
                Applied::UpTo(7),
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

        let files = found(&[3, 9, 12, 20]);
        let versions = |through| -> Vec<i64> {
            let range = super::through(&files, 9, through).unwrap();
            range.into_iter().map(|(version, _)| version).collect()
        };
        assert_eq!(versions(None), [9]);
        assert_eq!(versions(Some("9_x.sql")), [9]);
        assert_eq!(versions(Some("20_x.sql")), [9, 12, 20]);
        let many = found(&(1..=129).collect::<Vec<_>>());
        for (files, first, name, expected) in [
            (&files, 9, "3_x.sql", "file-applied"),
            (&files, 9, "10_x.sql", "file-missing"),
            (&many, 1, "129_x.sql", "file-range-limit"),
        ] {
            assert_eq!(
                rule(through(files, first, Some(name))),
                (THROUGH.to_owned(), expected)
            );
        }
        assert_eq!(through(&many, 2, Some("129_x.sql")).unwrap().len(), 128);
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
        let (rendered, count) = script(&tern, FILE, "\n\nSELECT 1;\nSELECT 2;\n").unwrap();
        assert_eq!((rendered.line, count), (3, 2));
        assert_eq!(
            rule(script(&tern, FILE, "\n\nSELECT 1;\nCOMMIT;\n")),
            (
                format!("{FILE}/statements/2/lines/4"),
                "file-transaction-control"
            )
        );
        assert_eq!(
            rule(script(&tern, FILE, "\nSELECT {{.name}};")),
            (format!("{FILE}/lines/2"), "file-value")
        );
        assert_eq!(rule(script(&tern, FILE, "\n-- nothing\n")).1, "file-empty");
    }
}
