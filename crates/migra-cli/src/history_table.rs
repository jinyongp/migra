//! `mapped.table` sources: the ledger columns a table map asks for and the
//! codec from the raw rows to the common history.
//!
//! Adapters read only the mapped columns and keep each cell in its storage
//! class. The codec reads keys and revisions from text or integers, ordinals
//! from integers, times from RFC 3339 text and states from text through the
//! map's `states`. A null in an optional column leaves that field empty.
use migra_app::execution::{LedgerColumn, LedgerObservationSpec, LedgerScalar, LedgerValue};
use migra_contracts::external_history::{
    Checksum, ChecksumEncoding, Entry, EntryState, History, Layout, TableMap, Violation, ordinal,
    timestamp,
};
use migra_core::{ScalarSemantics, StandardScalars};

/// Where the dirty flag of a checkpoint is stored: PostgreSQL booleans or
/// SQLite integers 0 and 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Engine {
    Postgres,
    Sqlite,
}

/// The ledger request for one table map at a resolved schema.
pub(crate) fn spec(
    map: &TableMap,
    schema: Option<String>,
    engine: Engine,
) -> Option<LedgerObservationSpec> {
    let columns = &map.columns;
    let scalar = |name: &String| {
        if columns.key.contains(name) || columns.revision.iter().flatten().any(|c| c == name) {
            LedgerScalar::IntegerOrText
        } else if columns.ordinal.as_ref() == Some(name) {
            LedgerScalar::Integer
        } else if columns.dirty.as_ref() == Some(name) {
            match engine {
                Engine::Postgres => LedgerScalar::Boolean,
                Engine::Sqlite => LedgerScalar::Integer,
            }
        } else if let Some(checksum) = columns.checksum.as_ref().filter(|c| &c.column == name) {
            match checksum.encoding {
                ChecksumEncoding::Text => LedgerScalar::Text,
                ChecksumEncoding::Blob => LedgerScalar::Blob,
            }
        } else {
            // state and recorded_at
            LedgerScalar::Text
        }
    };
    Some(LedgerObservationSpec {
        source_id: StandardScalars.name(map.source_id.clone()).ok()?,
        schema,
        table: map.table.name.clone(),
        columns: map
            .read_columns()
            .iter()
            .map(|name| LedgerColumn {
                name: name.clone(),
                scalar: scalar(name),
            })
            .collect(),
        key: columns.key.clone(),
    })
}

fn refused(code: &'static str, row: usize) -> Violation {
    Violation {
        code,
        pointer: format!("/rows/{row}"),
    }
}

/// Normalize rows read for `spec`, in key order. Violations point at the
/// row position, never at cell contents.
pub(crate) fn normalize(
    map: &TableMap,
    spec: &LedgerObservationSpec,
    rows: &[Vec<LedgerValue>],
) -> Result<History, Violation> {
    let index = |name: &String| {
        spec.columns
            .iter()
            .position(|column| &column.name == name)
            .expect("mapped column is requested")
    };
    let text = |value: &LedgerValue| match value {
        LedgerValue::Integer(value) | LedgerValue::Text(value) => Some(value.clone()),
        _ => None,
    };
    let parts = |row: &[LedgerValue], columns: &[String], at: usize| {
        columns
            .iter()
            .map(|column| text(&row[index(column)]).ok_or_else(|| refused("history.row-type", at)))
            .collect::<Result<Vec<_>, _>>()
    };
    let columns = &map.columns;
    let history = match map.layout {
        Layout::Entries => {
            let mut entries = Vec::with_capacity(rows.len());
            for (at, row) in rows.iter().enumerate() {
                let record_key = parts(row, &columns.key, at)?;
                let revision = match &columns.revision {
                    Some(revision) => parts(row, revision, at)?,
                    None => record_key.clone(),
                };
                let (state, source_status) = match &columns.state {
                    None => (EntryState::Unknown, None),
                    Some(column) => match &row[index(column)] {
                        LedgerValue::Null => (EntryState::Unknown, None),
                        LedgerValue::Text(value) => (
                            *map.states
                                .as_ref()
                                .and_then(|states| states.get(value))
                                .ok_or_else(|| refused("history.row-state", at))?,
                            Some(value.clone()),
                        ),
                        _ => return Err(refused("history.row-type", at)),
                    },
                };
                let ordinal = match columns.ordinal.as_ref().map(|c| &row[index(c)]) {
                    None | Some(LedgerValue::Null) => None,
                    Some(LedgerValue::Integer(value)) if ordinal(value) => Some(value.clone()),
                    Some(_) => return Err(refused("history.row-type", at)),
                };
                let recorded_at = match columns.recorded_at.as_ref().map(|c| &row[index(c)]) {
                    None | Some(LedgerValue::Null) => None,
                    Some(LedgerValue::Text(value)) if timestamp(value) => Some(value.clone()),
                    Some(_) => return Err(refused("history.row-type", at)),
                };
                let checksum = match &columns.checksum {
                    None => None,
                    Some(mapping) => match (&row[index(&mapping.column)], mapping.encoding) {
                        (LedgerValue::Null, _) => None,
                        (LedgerValue::Text(value), ChecksumEncoding::Text)
                        | (LedgerValue::Blob(value), ChecksumEncoding::Blob) => Some(Checksum {
                            algorithm: mapping.algorithm.clone(),
                            scope: mapping.scope,
                            value: value.clone(),
                        }),
                        _ => return Err(refused("history.row-type", at)),
                    },
                };
                entries.push(Entry {
                    record_key,
                    revision,
                    state,
                    parents: None,
                    ordinal,
                    recorded_at,
                    source_status,
                    checksum,
                });
            }
            History::Entries { entries }
        }
        Layout::Checkpoint => {
            let mut heads = Vec::with_capacity(rows.len());
            let mut dirty = columns.dirty.as_ref().map(|_| false);
            for (at, row) in rows.iter().enumerate() {
                heads.push(parts(row, &columns.key, at)?);
                if let Some(column) = &columns.dirty {
                    let set = match &row[index(column)] {
                        LedgerValue::Null => false,
                        LedgerValue::Boolean(value) => *value,
                        LedgerValue::Integer(value) if value == "0" || value == "1" => value == "1",
                        _ => return Err(refused("history.row-type", at)),
                    };
                    dirty = dirty.map(|dirty| dirty || set);
                }
            }
            History::Checkpoint { heads, dirty }
        }
    };
    // Entries follow the rows, so a position inside the history is a row.
    history.validate("").map_err(|violation| Violation {
        code: violation.code,
        pointer: violation
            .pointer
            .strip_prefix("/entries/")
            .or_else(|| violation.pointer.strip_prefix("/heads/"))
            .map_or(violation.pointer.clone(), |rest| format!("/rows/{rest}")),
    })?;
    Ok(history)
}

/// Live ledgers hold at most this many rows; more is a refused observation.
pub(crate) const MAX_ROWS: usize = 10_000;

/// Normalize one observed ledger and hold the plan on an unresolved entry.
/// Positions in diagnostics are rows of the named table map.
pub(crate) fn admit(
    map: &crate::history_input::Captured<TableMap>,
    spec: &LedgerObservationSpec,
    rows: &[Vec<LedgerValue>],
    publications: &crate::initialization_command::Publications,
) -> Result<History, migra_app::foundation::PortError> {
    if rows.len() > MAX_ROWS {
        return Err(publications.history_input(&map.pointer, "rows-limit"));
    }
    let history = normalize(&map.document, spec, rows).map_err(|violation| {
        publications.history_input(
            &format!("{}{}", map.pointer, violation.pointer),
            violation.code,
        )
    })?;
    if let Some((entry, state)) = history.incomplete().into_iter().next() {
        let entry = entry
            .strip_prefix("/entries/")
            .map_or(entry.clone(), |row| format!("/rows/{row}"));
        return Err(publications.history_incomplete(
            &map.document.source_id,
            &format!("{}{entry}", map.pointer),
            state,
        ));
    }
    Ok(history)
}

/// The history a live ledger's rows stand for, and whether files were
/// compared with the ledger's checksums.
pub(crate) struct Admitted {
    pub history: History,
    pub checksum_matched: Option<bool>,
}

pub(crate) type Admit<'a> = Box<
    dyn Fn(&[Vec<LedgerValue>]) -> Result<Admitted, migra_app::foundation::PortError>
        + Send
        + Sync
        + 'a,
>;

/// A SQLite reader's check of the ledger table it found: its definition,
/// the objects attached to it, and its `sqlite_sequence` value when asked.
pub(crate) type Shape<'a> = Box<
    dyn Fn(
            &migra_sqlite_schema::ledger::Definition,
            &[&migra_sqlite_schema::catalog::Entry],
            Option<&str>,
        ) -> Result<(), migra_app::foundation::PortError>
        + Send
        + Sync
        + 'a,
>;

/// One live ledger an adoption reads: the input position diagnostics name,
/// the columns it requests, and the codec from its rows to the history.
pub(crate) struct LiveRequest<'a> {
    pub pointer: String,
    /// The schema the input names, and where it is named.
    pub schema: Option<String>,
    pub schema_pointer: String,
    /// The request; PostgreSQL fills in the resolved schema.
    pub spec: LedgerObservationSpec,
    pub source_type: &'static str,
    pub input_digest: Option<migra_contracts::Digest>,
    /// SQLite only: read the ledger's `sqlite_sequence` value too.
    pub sequence: bool,
    /// SQLite only: what creates the ledger in an empty database, for a tool
    /// that would create it there itself.
    pub create: Option<String>,
    /// SQLite only: checked before the rows are admitted.
    pub shape: Option<Shape<'a>>,
    pub admit: Admit<'a>,
}

/// The live request of one table map.
pub(crate) fn mapped<'a>(
    map: &'a crate::history_input::Captured<TableMap>,
    engine: Engine,
    publications: &'a crate::initialization_command::Publications,
) -> Result<LiveRequest<'a>, migra_app::foundation::PortError> {
    let spec = spec(&map.document, None, engine)
        .ok_or_else(|| publications.history_input(&map.pointer, "source-id"))?;
    let requested = spec.clone();
    Ok(LiveRequest {
        pointer: map.pointer.clone(),
        schema: map.document.table.schema.clone(),
        schema_pointer: format!("{}/table/schema", map.pointer),
        spec,
        source_type: migra_contracts::external_history::MAPPED_TABLE,
        input_digest: Some(map.digest.clone()),
        sequence: false,
        create: None,
        shape: None,
        admit: Box::new(move |rows| {
            admit(map, &requested, rows, publications).map(|history| Admitted {
                history,
                checksum_matched: None,
            })
        }),
    })
}

/// Observe the live ledgers of a PostgreSQL adoption and turn each into a
/// `live_ledger` source. A table outside the registered schemas needs the
/// operator's external history policy, whose digest is returned.
pub(crate) async fn postgres<E, S, P>(
    project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    selected: &crate::plan_selection::RegisteredSelection,
    requests: Vec<LiveRequest<'_>>,
    publications: &crate::initialization_command::Publications,
) -> Result<
    (
        Vec<crate::history_input::PreparedSource>,
        Option<migra_contracts::Digest>,
    ),
    migra_app::foundation::PortError,
>
where
    E: Fn(migra_contracts::codec::CodecFailure) -> migra_contracts::commands::CodecError,
    S: Fn(
            migra_host::local_authorization::LocalAuthorizationFault,
            &migra_app::foundation::CallContext,
        ) -> migra_app::foundation::PortError
        + Send
        + Sync
        + Clone
        + 'static,
    P: Fn(
            migra_host::authorization::AuthorizationFault,
            &migra_app::foundation::CallContext,
        ) -> migra_app::foundation::PortError
        + Send
        + Sync
        + Clone,
{
    use migra_contracts::documents::SourceSelector;
    let SourceSelector::PostgresqlSchemas(selector) = &selected.declaration.selector else {
        return Err(publications.error(migra_core::ErrorCode::Unsupported, "adoption.profile"));
    };
    let schemas: Vec<_> = selector.names.iter().map(|name| name.0.clone()).collect();
    let mut specs: Vec<LedgerObservationSpec> = Vec::with_capacity(requests.len());
    for request in &requests {
        // One registered schema may be implied; otherwise the input names it.
        let schema = match (&request.schema, schemas.as_slice()) {
            (Some(schema), _) => schema.clone(),
            (None, [only]) => only.clone(),
            (None, _) => {
                return Err(publications.history_input(&request.schema_pointer, "schema-required"));
            }
        };
        let mut spec = request.spec.clone();
        spec.schema = Some(schema);
        if specs
            .iter()
            .any(|known| known.schema == spec.schema && known.table == spec.table)
        {
            return Err(publications.history_input(&request.pointer, "ledger-repeated"));
        }
        specs.push(spec);
    }
    let (observed, digest) = crate::state_query::observe_postgres_ledgers(
        project,
        selected,
        specs.clone(),
        publications,
    )
    .await?;
    if observed.len() != requests.len() {
        return Err(publications.error(
            migra_core::ErrorCode::IntegrityFailed,
            "adoption.ledger-observation",
        ));
    }
    let mut sources = Vec::with_capacity(requests.len());
    for ((request, spec), ledger) in requests.iter().zip(&specs).zip(observed) {
        let admitted = (request.admit)(&ledger.rows)?;
        let definition = &ledger.definition;
        sources.push(crate::history_input::live_source(
            project.registry,
            crate::history_input::LiveLedger {
                pointer: &request.pointer,
                source_type: request.source_type,
                input_digest: request.input_digest.as_ref(),
                checksum_matched: admitted.checksum_matched,
                spec,
                history: &admitted.history,
                definition: postgres_definition(definition),
                rows: ledger
                    .rows
                    .iter()
                    .map(|row| {
                        serde_json::json!({
                            "cells": row.iter().map(crate::history_input::cell).collect::<Vec<_>>(),
                        })
                    })
                    .collect(),
            },
            publications,
        )?);
    }
    Ok((sources, digest))
}

pub(crate) fn postgres_definition(
    definition: &migra_app::execution::LedgerDefinition,
) -> serde_json::Value {
    serde_json::json!({
        "engine": "postgresql",
        "schema": definition.schema, "table": definition.table, "key": definition.key,
        "columns": definition.columns.iter().map(|column| serde_json::json!({
            "name": column.name, "declared_type": column.declared_type,
            "not_null": column.not_null,
        })).collect::<Vec<_>>(),
        "attributes": definition.attributes,
    })
}

/// The definition behind [`postgres_definition`].
pub(crate) fn from_postgres_definition(
    value: &serde_json::Value,
) -> Option<migra_app::execution::LedgerDefinition> {
    if value["engine"] != "postgresql" {
        return None;
    }
    let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
    let definition = migra_app::execution::LedgerDefinition {
        schema: Some(text(&value["schema"])?),
        table: text(&value["table"])?,
        columns: value["columns"]
            .as_array()?
            .iter()
            .map(|column| {
                Some(migra_app::execution::ObservedLedgerColumn {
                    name: text(&column["name"])?,
                    declared_type: text(&column["declared_type"])?,
                    not_null: column["not_null"].as_bool()?,
                })
            })
            .collect::<Option<_>>()?,
        key: value["key"]
            .as_array()?
            .iter()
            .map(text)
            .collect::<Option<_>>()?,
        attributes: serde_json::from_value(value["attributes"].clone()).ok()?,
    };
    (&postgres_definition(&definition) == value).then_some(definition)
}

fn sqlite_definition(definition: &migra_sqlite_schema::ledger::Definition) -> serde_json::Value {
    serde_json::json!({
        "engine": "sqlite", "table": definition.table, "sql": definition.sql,
        "strict": definition.strict, "without_rowid": definition.without_rowid,
        "columns": definition.columns.iter().map(|column| serde_json::json!({
            "name": column.name, "declared_type": column.declared_type,
            "not_null": column.not_null,
        })).collect::<Vec<_>>(),
    })
}

/// The state of the live table and its rows after a file Migra applied, or
/// `None` when the plan of that file does not hold together.
pub(crate) type Continuation<'a> = &'a (
        dyn Fn(
    &serde_json::Value,
    &[Vec<LedgerValue>],
) -> Option<migra_contracts::cli::HistorySourceState>
            + Sync
    );

/// The state of each live ledger of `origin`, keyed by source ID:
/// `current` while the table and rows are unchanged, `external_advance` when
/// rows were only added, `ledger_drift` when a fixed row or the table
/// definition changed or the table is gone, `unknown` when it cannot be read.
/// Attached objects are compared by the apply guard, not here.
pub(crate) async fn source_states<E, S, P>(
    project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    selected: &crate::plan_selection::RegisteredSelection,
    origin: &migra_contracts::ArtifactRef,
    atomic: bool,
    // A source that a later file recorded itself in, and how its rows compare
    // with what that file left.
    continued: Option<(&str, Continuation<'_>)>,
    publications: &crate::initialization_command::Publications,
) -> Result<
    std::collections::BTreeMap<String, migra_contracts::cli::HistorySourceState>,
    migra_app::foundation::PortError,
>
where
    E: Fn(migra_contracts::codec::CodecFailure) -> migra_contracts::commands::CodecError,
    S: Fn(
            migra_host::local_authorization::LocalAuthorizationFault,
            &migra_app::foundation::CallContext,
        ) -> migra_app::foundation::PortError
        + Send
        + Sync
        + Clone
        + 'static,
    P: Fn(
            migra_host::authorization::AuthorizationFault,
            &migra_app::foundation::CallContext,
        ) -> migra_app::foundation::PortError
        + Send
        + Sync
        + Clone,
{
    use migra_contracts::cli::HistorySourceState as State;
    let call = &project.context.call;
    let invalid =
        || publications.error(migra_core::ErrorCode::IntegrityFailed, "adoption.evidence");
    use crate::history_input::{Origin, cells, frozen_ledgers, spec};
    let (registry, stores) = (project.registry, project.stores);
    // The table and rows of an adoption. A baseline fixed neither, but the
    // file committed last says what they are.
    let (specs, fixed): (Vec<_>, Vec<_>) =
        match crate::history_input::origin(registry, stores, origin, call, publications).await? {
            Origin::Adoption(adopted) => {
                let (frozen, _) =
                    frozen_ledgers(registry, stores, &adopted, call, publications).await?;
                frozen
                    .into_iter()
                    .map(|mut ledger| {
                        if let Some(definition) = ledger.definition.as_object_mut() {
                            definition.remove("objects");
                            definition.remove("create");
                        }
                        let rows = cells(&ledger.rows).ok_or_else(invalid)?;
                        Ok((ledger.spec, Some((ledger.definition, rows))))
                    })
                    .collect::<Result<Vec<_>, migra_app::foundation::PortError>>()?
                    .into_iter()
                    .unzip()
            }
            Origin::Baseline(payload) => {
                let source = &payload.source.source_id;
                let spec = spec(source, &payload.history.spec).ok_or_else(invalid)?;
                (vec![spec], vec![None])
            }
        };
    if specs.is_empty() {
        return Ok(Default::default());
    }
    // Each live read: the definition as frozen and the rows, or the state a
    // failed read stands for.
    type LiveRead = Result<(serde_json::Value, Vec<Vec<LedgerValue>>), State>;
    let live: Vec<LiveRead> = if atomic {
        use migra_sqlite_schema::ledger::Refusal;
        let requests = specs
            .iter()
            .map(sqlite_spec)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(invalid)?;
        match crate::atomic_target::read::observe_ledgers(
            project,
            selected,
            &requests,
            publications,
        )
        .await
        {
            Ok(observed) => observed
                .into_iter()
                .map(|result| match result {
                    Ok(observed) => Ok((
                        sqlite_definition(&observed.definition),
                        observed
                            .rows
                            .iter()
                            .map(|row| row.iter().map(sqlite_value).collect())
                            .collect(),
                    )),
                    Err(
                        Refusal::Missing
                        | Refusal::NotPlainTable
                        | Refusal::Column
                        | Refusal::ColumnType,
                    ) => Err(State::LedgerDrift),
                    Err(_) => Err(State::Unknown),
                })
                .collect(),
            Err(_) => specs.iter().map(|_| Err(State::Unknown)).collect(),
        }
    } else {
        match crate::state_query::observe_postgres_ledgers(
            project,
            selected,
            specs.clone(),
            publications,
        )
        .await
        {
            Ok((observed, _)) if observed.len() == specs.len() => observed
                .into_iter()
                .map(|ledger| Ok((postgres_definition(&ledger.definition), ledger.rows)))
                .collect(),
            // A missing table or changed column type refuses the whole read.
            Err(error) if error.code == migra_core::ErrorCode::Conflict => {
                specs.iter().map(|_| Err(State::LedgerDrift)).collect()
            }
            _ => specs.iter().map(|_| Err(State::Unknown)).collect(),
        }
    };
    let mut states = std::collections::BTreeMap::new();
    for ((spec, fixed), live) in specs.iter().zip(&fixed).zip(live) {
        let source = spec.source_id.as_str();
        let state = match (live, fixed) {
            (Err(state), _) => state,
            (Ok((live, _)), Some((definition, _))) if &live != definition => State::LedgerDrift,
            // Rows Migra recorded for later files extend the adopted run.
            (Ok((definition, rows)), _)
                if let Some((_, state)) = continued.filter(|(id, _)| *id == source) =>
            {
                state(&definition, &rows).ok_or_else(invalid)?
            }
            (Ok(_), None) => return Err(invalid()),
            (Ok((_, live_rows)), Some((_, rows))) if &live_rows == rows => State::Current,
            (Ok((_, live_rows)), Some((_, rows))) => {
                // Rows are unique by key, so containment is set inclusion.
                let live_rows: std::collections::BTreeSet<_> = live_rows
                    .iter()
                    .map(|row| {
                        row.iter()
                            .map(crate::history_input::cell)
                            .collect::<Vec<_>>()
                    })
                    .map(|row| serde_json::Value::Array(row).to_string())
                    .collect();
                if rows.iter().all(|row| {
                    live_rows.contains(
                        &serde_json::Value::Array(
                            row.iter().map(crate::history_input::cell).collect(),
                        )
                        .to_string(),
                    )
                }) {
                    State::ExternalAdvance
                } else {
                    State::LedgerDrift
                }
            }
        };
        states.insert(source.to_owned(), state);
    }
    Ok(states)
}

/// A Wrangler ledger after a file Migra applied: `current` with exactly the
/// fixed rows, `external_advance` with only rows after them, else drift.
/// Rows are `(id, name, applied_at)`; the fixed run is compared by id and name.
pub(crate) fn continuation_state(
    fixed: &[(i64, String)],
    live: &[Vec<LedgerValue>],
) -> migra_contracts::cli::HistorySourceState {
    use migra_contracts::cli::HistorySourceState as State;
    fn key(row: &[LedgerValue]) -> Option<(i64, &str)> {
        match (row.first(), row.get(1)) {
            (Some(LedgerValue::Integer(id)), Some(LedgerValue::Text(name))) => {
                Some((id.parse().ok()?, name.as_str()))
            }
            _ => None,
        }
    }
    let mut live_keys = Vec::with_capacity(live.len());
    for row in live {
        let Some(key) = key(row) else {
            return State::LedgerDrift;
        };
        live_keys.push(key);
    }
    // Wrangler reads rows in id order; the live read keeps that order.
    live_keys.sort_unstable();
    if live_keys.len() < fixed.len()
        || live_keys
            .iter()
            .zip(fixed)
            .any(|((id, name), (fixed_id, fixed_name))| id != fixed_id || name != fixed_name)
    {
        State::LedgerDrift
    } else if live_keys.len() == fixed.len() {
        State::Current
    } else {
        State::ExternalAdvance
    }
}

/// The SQLite request for a ledger spec; SQLite stores no boolean or
/// timestamp class, which [`spec`] never asks of it.
pub(crate) fn sqlite_spec(
    spec: &LedgerObservationSpec,
) -> Option<migra_sqlite_schema::ledger::Spec> {
    use migra_sqlite_schema::ledger::Scalar;
    Some(migra_sqlite_schema::ledger::Spec {
        table: spec.table.clone(),
        columns: spec
            .columns
            .iter()
            .map(|column| {
                Some((
                    column.name.clone(),
                    match column.scalar {
                        LedgerScalar::Integer => Scalar::Integer,
                        LedgerScalar::Text => Scalar::Text,
                        LedgerScalar::Blob => Scalar::Blob,
                        LedgerScalar::IntegerOrText => Scalar::IntegerOrText,
                        LedgerScalar::Boolean | LedgerScalar::Timestamp => return None,
                    },
                ))
            })
            .collect::<Option<_>>()?,
        key: spec.key.clone(),
        sequence: false,
    })
}

fn sqlite_value(cell: &migra_sqlite_schema::ledger::Cell) -> LedgerValue {
    use migra_sqlite_schema::ledger::Cell;
    match cell {
        Cell::Null => LedgerValue::Null,
        Cell::Integer(value) => LedgerValue::Integer(value.clone()),
        Cell::Text(value) => LedgerValue::Text(value.clone()),
        Cell::Blob(value) => LedgerValue::Blob(value.clone()),
    }
}

/// Observe the table maps of a SQLite or D1 adoption and turn each into a
/// `live_ledger` source. Ledgers live in `main`; each row keeps the spelling
/// the apply guard compares.
pub(crate) async fn atomic<E, S, P>(
    project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    selected: &crate::plan_selection::RegisteredSelection,
    requests: Vec<LiveRequest<'_>>,
    catalog: &migra_sqlite_schema::catalog::Catalog,
    publications: &crate::initialization_command::Publications,
) -> Result<
    (Vec<crate::history_input::PreparedSource>, Vec<String>),
    migra_app::foundation::PortError,
>
where
    E: Fn(migra_contracts::codec::CodecFailure) -> migra_contracts::commands::CodecError,
    S: Fn(
            migra_host::local_authorization::LocalAuthorizationFault,
            &migra_app::foundation::CallContext,
        ) -> migra_app::foundation::PortError
        + Send
        + Sync
        + Clone
        + 'static,
    P: Fn(
            migra_host::authorization::AuthorizationFault,
            &migra_app::foundation::CallContext,
        ) -> migra_app::foundation::PortError
        + Send
        + Sync
        + Clone,
{
    use migra_adapter_sqlite::shadow::Shadow;
    use migra_sqlite_schema::{catalog::Entry, ledger::Refusal};
    let mut specs: Vec<LedgerObservationSpec> = Vec::with_capacity(requests.len());
    let mut reads = Vec::with_capacity(requests.len());
    for request in &requests {
        if request
            .schema
            .as_deref()
            .is_some_and(|schema| schema != "main")
        {
            return Err(publications.history_input(&request.schema_pointer, "schema-unsupported"));
        }
        let spec = request.spec.clone();
        if specs
            .iter()
            .any(|known| known.table.eq_ignore_ascii_case(&spec.table))
        {
            return Err(publications.history_input(&request.pointer, "ledger-repeated"));
        }
        let mut read = sqlite_spec(&spec).ok_or_else(|| {
            publications.error(migra_core::ErrorCode::Internal, "adoption.ledger-spec")
        })?;
        read.sequence = request.sequence;
        reads.push(read);
        specs.push(spec);
    }
    let observed =
        crate::atomic_target::read::observe_ledgers(project, selected, &reads, publications)
            .await?;
    if observed.len() != requests.len() {
        return Err(publications.error(
            migra_core::ErrorCode::IntegrityFailed,
            "adoption.ledger-observation",
        ));
    }
    let mut sources = Vec::with_capacity(requests.len());
    let mut tables = Vec::with_capacity(requests.len());
    // Nothing at all is there yet, not even a schema Migra cannot compare.
    let empty = catalog.objects.is_empty() && catalog.unsupported.is_empty();
    for (((request, spec), read), ledger) in requests.iter().zip(&specs).zip(&reads).zip(observed) {
        let pointer = &request.pointer;
        // The table and its attached objects as the business schema read saw
        // them, or as this adoption creates them; apply compares them again.
        let attached = |table: &str| -> Vec<_> {
            let of_table = |entry: &&Entry| entry.table.eq_ignore_ascii_case(table);
            catalog.objects.iter().filter(of_table).cloned().collect()
        };
        let create = (request.create.as_deref())
            .filter(|_| empty && matches!(ledger, Err(Refusal::Missing)));
        let (ledger, objects) = match create {
            Some(sql) => Shadow::created(sql, read)
                .map(|(ledger, objects)| (Ok(ledger), objects))
                .map_err(|_| publications.history_input(pointer, "ledger-name"))?,
            None => {
                let objects = ledger
                    .as_ref()
                    .map(|found| attached(&found.definition.table));
                let objects = objects.unwrap_or_default();
                (ledger, objects)
            }
        };
        let ledger = ledger.map_err(|refusal| match refusal {
            Refusal::Missing => {
                publications.error(migra_core::ErrorCode::Conflict, "adoption.ledger-missing")
            }
            Refusal::Column | Refusal::ColumnType => {
                publications.error(migra_core::ErrorCode::Conflict, "adoption.ledger-shape")
            }
            Refusal::NotPlainTable => {
                publications.error(migra_core::ErrorCode::Unsupported, "adoption.ledger-shape")
            }
            Refusal::NullKey => publications.history_input(pointer, "row-key-null"),
            Refusal::DuplicateKey => publications.history_input(pointer, "row-key-repeated"),
            Refusal::Truncated => publications.history_input(pointer, "rows-limit"),
            Refusal::Invalid => publications.error(
                migra_core::ErrorCode::IntegrityFailed,
                "adoption.ledger-observation",
            ),
        })?;
        if let Some(shape) = &request.shape {
            shape(
                &ledger.definition,
                &objects.iter().collect::<Vec<_>>(),
                ledger.sequence.as_ref().and_then(Option::as_deref),
            )?;
        }
        let rows: Vec<Vec<LedgerValue>> = ledger
            .rows
            .iter()
            .map(|row| row.iter().map(sqlite_value).collect())
            .collect();
        let admitted = (request.admit)(&rows)?;
        tables.push(ledger.definition.table.clone());
        let definition = &ledger.definition;
        sources.push(crate::history_input::live_source(
            project.registry,
            crate::history_input::LiveLedger {
                pointer,
                source_type: request.source_type,
                input_digest: request.input_digest.as_ref(),
                checksum_matched: admitted.checksum_matched,
                spec,
                history: &admitted.history,
                definition: {
                    let mut value = sqlite_definition(definition);
                    value["objects"] = serde_json::json!(objects);
                    if let Some(sql) = create {
                        value["create"] = serde_json::json!(sql);
                    }
                    value
                },
                rows: rows
                    .iter()
                    .zip(&ledger.canonical)
                    .map(|(row, canonical)| {
                        serde_json::json!({
                            "cells": row.iter().map(crate::history_input::cell).collect::<Vec<_>>(),
                            "canonical": canonical,
                        })
                    })
                    .collect(),
            },
            publications,
        )?);
    }
    Ok((sources, tables))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn map(value: serde_json::Value) -> TableMap {
        let map: TableMap = serde_json::from_value(value).unwrap();
        map.validate().unwrap();
        map
    }

    fn entries() -> TableMap {
        map(json!({
            "kind":"migra.external_history_table_map","format_revision":1,
            "source_id":"ops","table":{"name":"schema_history"},"layout":"entries",
            "columns":{"key":["version"],"state":"status","ordinal":"rank",
                "recorded_at":"applied_at",
                "checksum":{"column":"digest","algorithm":"sha256","scope":"file_bytes",
                    "encoding":"blob"}},
            "states":{"ok":"applied","bad":"failed"}
        }))
    }

    #[test]
    fn columns_are_requested_once_with_their_scalar() {
        let requested = spec(&entries(), Some("public".into()), Engine::Postgres).unwrap();
        let scalars: Vec<_> = requested
            .columns
            .iter()
            .map(|c| (c.name.as_str(), c.scalar))
            .collect();
        assert_eq!(
            scalars,
            [
                ("version", LedgerScalar::IntegerOrText),
                ("status", LedgerScalar::Text),
                ("rank", LedgerScalar::Integer),
                ("applied_at", LedgerScalar::Text),
                ("digest", LedgerScalar::Blob),
            ]
        );
        assert_eq!(requested.key, ["version"]);
        let checkpoint = map(json!({
            "kind":"migra.external_history_table_map","format_revision":1,
            "source_id":"ops","table":{"name":"head"},"layout":"checkpoint",
            "columns":{"key":["id"],"dirty":"dirty"}
        }));
        for (engine, scalar) in [
            (Engine::Postgres, LedgerScalar::Boolean),
            (Engine::Sqlite, LedgerScalar::Integer),
        ] {
            assert_eq!(
                spec(&checkpoint, None, engine).unwrap().columns[1].scalar,
                scalar
            );
        }
    }

    #[test]
    fn rows_become_entries_and_bad_cells_name_their_row() {
        use LedgerValue as V;
        let map = entries();
        let spec = spec(&map, Some("public".into()), Engine::Postgres).unwrap();
        let row = |version: V, status: V| {
            vec![
                version,
                status,
                V::Integer("-3".into()),
                V::Text("2024-01-02T03:04:05Z".into()),
                V::Blob("00ff".into()),
            ]
        };
        let history = normalize(
            &map,
            &spec,
            &[
                row(V::Integer("1".into()), V::Text("ok".into())),
                row(V::Text("2a".into()), V::Null),
            ],
        )
        .unwrap();
        let History::Entries { entries } = &history else {
            panic!("{history:?}");
        };
        assert_eq!(entries[0].record_key, ["1"]);
        assert_eq!(entries[0].revision, ["1"]);
        assert_eq!(entries[0].state, EntryState::Applied);
        assert_eq!(entries[0].source_status.as_deref(), Some("ok"));
        assert_eq!(entries[0].ordinal.as_deref(), Some("-3"));
        assert_eq!(entries[0].checksum.as_ref().unwrap().value, "00ff");
        assert_eq!(entries[1].state, EntryState::Unknown);
        assert_eq!(history.incomplete(), []);
        let failed = normalize(
            &map,
            &spec,
            &[row(V::Integer("1".into()), V::Text("bad".into()))],
        )
        .unwrap();
        assert_eq!(failed.incomplete(), [("/entries/0".to_owned(), "failed")]);
        let code = |rows: &[Vec<V>]| normalize(&map, &spec, rows).unwrap_err();
        assert_eq!(
            code(&[row(V::Integer("1".into()), V::Text("other".into()))]),
            refused("history.row-state", 0)
        );
        let mut late = row(V::Integer("2".into()), V::Null);
        late[3] = V::Text("yesterday".into());
        assert_eq!(
            code(&[row(V::Integer("1".into()), V::Null), late]),
            refused("history.row-type", 1)
        );
        // An integer and a text key with the same spelling are one key.
        let twice = code(&[
            row(V::Integer("1".into()), V::Null),
            row(V::Text("1".into()), V::Null),
        ]);
        assert_eq!(twice.pointer, "/rows/1/record_key");
    }

    #[test]
    fn checkpoint_rows_are_heads_and_any_dirty_row_holds_the_source() {
        use LedgerValue as V;
        let map = map(json!({
            "kind":"migra.external_history_table_map","format_revision":1,
            "source_id":"ops","table":{"name":"head"},"layout":"checkpoint",
            "columns":{"key":["id"],"dirty":"dirty"}
        }));
        let spec = spec(&map, None, Engine::Sqlite).unwrap();
        let clean = normalize(
            &map,
            &spec,
            &[vec![V::Integer("7".into()), V::Integer("0".into())]],
        )
        .unwrap();
        assert_eq!(
            clean,
            History::Checkpoint {
                heads: vec![vec!["7".into()]],
                dirty: Some(false)
            }
        );
        let dirty = normalize(
            &map,
            &spec,
            &[
                vec![V::Integer("7".into()), V::Integer("0".into())],
                vec![V::Integer("8".into()), V::Integer("1".into())],
            ],
        )
        .unwrap();
        assert_eq!(dirty.incomplete(), [("/dirty".to_owned(), "dirty")]);
        assert_eq!(
            normalize(
                &map,
                &spec,
                &[vec![V::Integer("7".into()), V::Integer("2".into())]]
            )
            .unwrap_err(),
            refused("history.row-type", 0)
        );
    }

    #[test]
    fn rows_after_a_migra_file_are_an_external_advance() {
        use migra_contracts::cli::HistorySourceState as State;
        let row = |id: &str, name: &str| {
            vec![
                LedgerValue::Integer(id.into()),
                LedgerValue::Text(name.into()),
                LedgerValue::Text("2026-01-02 03:04:05".into()),
            ]
        };
        let fixed = [(1, "0001_a.sql".to_owned()), (2, "0002_b.sql".to_owned())];
        let state = |live: &[Vec<LedgerValue>]| super::continuation_state(&fixed, live);
        assert_eq!(
            state(&[row("1", "0001_a.sql"), row("2", "0002_b.sql")]),
            State::Current
        );
        // Wrangler took over again and recorded the next file.
        assert_eq!(
            state(&[
                row("1", "0001_a.sql"),
                row("2", "0002_b.sql"),
                row("3", "0003_c.sql")
            ]),
            State::ExternalAdvance
        );
        // A fixed row removed, renamed or renumbered.
        for live in [
            vec![row("1", "0001_a.sql")],
            vec![row("1", "0001_a.sql"), row("2", "other.sql")],
            vec![row("1", "0001_a.sql"), row("3", "0002_b.sql")],
        ] {
            assert_eq!(state(&live), State::LedgerDrift, "{live:?}");
        }
    }
}
