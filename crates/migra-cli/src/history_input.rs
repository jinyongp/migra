//! External history files named by an adoption request.
//!
//! Each file is captured through the project source snapshot: the path must
//! stay inside the registered project root, and the snapshot checks the
//! opened file's identity, size and digest before and after the read. The
//! plan then uses only the captured bytes, so later edits of the file never
//! reach a frozen plan or run.
use crate::{
    build_artifacts as objects, drafts, environment_outcome::Progress,
    initialization_command::Publications,
};
use migra_app::{
    execution::{LedgerObservationSpec, LedgerScalar, LedgerValue},
    foundation::{CallContext, PortError},
};
use migra_contracts::{
    self as w,
    cli::PathInput,
    codec::{CodecFailure, parse_json},
    commands::{ArtifactDocument, CodecError, CodecLimits},
    domain as d, execution as x,
    external_history::{
        ExternalHistoryManifest, History, MAPPED_TABLE, NORMALIZATION_REVISION, SQLX, TableMap,
    },
    postgres::{Direction, MigrationFiles},
    protocol::FrozenProtocolArtifact,
    registry::BuiltinRegistry,
    sql_source::Record,
    storage::SourceRole,
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_host::local_roots::RegisteredLocalRoots;
use migra_store::management::LocalManagementStore;
use serde_json::json;

/// One captured file: its position in the request, the snapshot digest of
/// its exact bytes and the decoded document.
pub(crate) struct Captured<T> {
    pub pointer: String,
    pub digest: w::Digest,
    pub document: T,
}

#[derive(Default)]
pub(crate) struct HistoryInputs {
    pub manifests: Vec<Captured<ExternalHistoryManifest>>,
    pub maps: Vec<Captured<TableMap>>,
    /// Migration files a built-in reader compares with its ledger, in the
    /// order they were requested.
    pub files: Vec<Captured<Vec<u8>>>,
}

/// The most migration files one adoption captures. Each takes tens of
/// milliseconds to store, and the whole plan has one minute.
pub(crate) const MAX_FILES: usize = 500;

/// One migration file a reader asks to capture, with its input position.
pub(crate) struct FileRequest {
    pub pointer: String,
    pub path: w::storage::SourcePath,
}

/// What a captured history input holds. The snapshot records every input as
/// a raw `NativeAsset` source, because a new catalog role would make the
/// catalogs of published releases unwritable.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    Manifest,
    Map,
    File,
}

const MANIFESTS: &str = "/body/intent/history_manifests";
const MAPS: &str = "/body/intent/history_table_maps";

fn limits() -> CodecLimits {
    CodecLimits {
        max_bytes: w::UInt64Decimal((4 * 1024 * 1024).to_string()),
        max_depth: 16,
        max_items: w::UInt64Decimal("400000".into()),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn read(
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    call: &CallContext,
    request: &c::RequestId,
    manifests: &[PathInput],
    maps: &[PathInput],
    files: Vec<FileRequest>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<HistoryInputs, PortError> {
    if manifests.is_empty() && maps.is_empty() && files.is_empty() {
        return Ok(HistoryInputs::default());
    }
    let mut inputs = vec![];
    for (index, path) in manifests.iter().enumerate() {
        let pointer = format!("{MANIFESTS}/{index}");
        let path =
            drafts::path(&path.0).ok_or_else(|| publications.history_input(&pointer, "path"))?;
        inputs.push((pointer, path, Input::Manifest));
    }
    for (index, path) in maps.iter().enumerate() {
        let pointer = format!("{MAPS}/{index}");
        let path =
            drafts::path(&path.0).ok_or_else(|| publications.history_input(&pointer, "path"))?;
        inputs.push((pointer, path, Input::Map));
    }
    for file in files {
        inputs.push((file.pointer, file.path, Input::File));
    }
    let mut requests = Vec::with_capacity(inputs.len());
    for (pointer, path, _) in &inputs {
        let path = path.clone();
        // The same file named twice would be two sources with one identity.
        if requests
            .iter()
            .any(|known: &w::storage::SourceEntryRequest| known.path == path)
        {
            return Err(publications.history_input(pointer, "path-repeated"));
        }
        requests.push(drafts::request(path, SourceRole::NativeAsset, None));
    }
    let canonical = w::codec::canonical_json(
        "migra/adoption-history-capture/1/jcs-rfc8785-v1",
        &serde_json::json!({"request": request.as_str()}),
    )
    .map_err(|_| publications.error(c::ErrorCode::Internal, "adoption.history-capture"))?;
    let operation = StandardScalars
        .identity(format!("adopt-history:{}", &canonical.digest.0[7..]))
        .map_err(|_| publications.error(c::ErrorCode::Internal, "adoption.history-capture"))?;
    let snapshot = drafts::capture(
        stores,
        roots,
        call,
        objects::shared(stores.project_id(), &operation),
        requests.clone(),
        publications,
        progress,
    )
    .await?;
    let mut out = HistoryInputs::default();
    for ((pointer, _, input), requested) in inputs.into_iter().zip(&requests) {
        let entry = snapshot
            .entries
            .iter()
            .find(|entry| entry.path == requested.path && entry.role == requested.role)
            .ok_or_else(|| {
                publications.error(c::ErrorCode::IntegrityFailed, "adoption.history-capture")
            })?;
        let bytes = drafts::read_entry(stores, entry, call, publications).await?;
        let digest = entry.blob.digest.clone();
        if input == Input::File {
            out.files.push(Captured {
                pointer,
                digest,
                document: bytes,
            });
            continue;
        }
        let value = parse_json(&bytes, &limits())
            .map_err(|_| publications.history_input(&pointer, "json"))?;
        match input {
            Input::Manifest => {
                let document: ExternalHistoryManifest = serde_json::from_value(value)
                    .map_err(|_| publications.history_input(&pointer, "document"))?;
                document
                    .validate()
                    .map_err(|violation| at(publications, &pointer, &violation))?;
                out.manifests.push(Captured {
                    pointer,
                    digest,
                    document,
                });
            }
            _ => {
                let document: TableMap = serde_json::from_value(value)
                    .map_err(|_| publications.history_input(&pointer, "document"))?;
                document
                    .validate()
                    .map_err(|violation| at(publications, &pointer, &violation))?;
                out.maps.push(Captured {
                    pointer,
                    digest,
                    document,
                });
            }
        }
    }
    Ok(out)
}

/// Report a rule with the position inside the named file. Positions are
/// numeric or schema field names; anything else falls back to the file.
pub(crate) fn at(
    publications: &Publications,
    pointer: &str,
    violation: &w::external_history::Violation,
) -> PortError {
    let inner = format!("{pointer}{}", violation.pointer);
    let safe = inner
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/_~-".contains(&b));
    publications.history_input(if safe { &inner } else { pointer }, violation.code)
}

/// One history source ready for a baseline: its evidence entry, the
/// artifacts it names in publication order, and its input position.
pub(crate) struct PreparedSource {
    pub pointer: String,
    pub source: x::ExternalHistorySource,
    pub material: Vec<FrozenProtocolArtifact>,
}

/// Evidence entries and the artifacts they name, in publication order.
pub(crate) fn split(
    sources: Vec<PreparedSource>,
) -> (Vec<x::ExternalHistorySource>, Vec<FrozenProtocolArtifact>) {
    let mut material = vec![];
    let sources = sources
        .into_iter()
        .map(|prepared| {
            material.extend(prepared.material);
            prepared.source
        })
        .collect();
    (sources, material)
}

/// Selection values a manifest must name.
pub(crate) struct ManifestScope<'a> {
    pub project_id: &'a str,
    pub physical_target_id: &'a str,
    pub scope_id: &'a str,
    pub graph_id: &'a str,
}

pub(crate) const NORMALIZED: &str = "migra.external_history_normalized";

/// Turn operator manifests into `operator_manifest` sources. Each manifest
/// must name the selected project, physical target, scope and graph, and no
/// source may hold an entry the operator has not resolved.
pub(crate) fn operator_sources<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    manifests: &[Captured<ExternalHistoryManifest>],
    scope: &ManifestScope<'_>,
    publications: &Publications,
) -> Result<Vec<PreparedSource>, PortError> {
    let mut out = vec![];
    for manifest in manifests {
        let target = &manifest.document.target;
        for (field, expected, observed) in [
            ("project_id", scope.project_id, &target.project_id),
            (
                "physical_target_id",
                scope.physical_target_id,
                &target.physical_target_id,
            ),
            ("scope_id", scope.scope_id, &target.scope_id),
            ("graph_id", scope.graph_id, &target.graph_id),
        ] {
            if expected != observed {
                return Err(publications.history_input(
                    &format!("{}/target/{field}", manifest.pointer),
                    "target-mismatch",
                ));
            }
        }
        for (index, source) in manifest.document.sources.iter().enumerate() {
            let pointer = format!("{}/sources/{index}", manifest.pointer);
            if let Some((entry, state)) = source.history.incomplete().into_iter().next() {
                return Err(publications.history_incomplete(
                    &source.source_id,
                    &format!("{pointer}/history{entry}"),
                    state,
                ));
            }
            let pages = normalized(
                registry,
                Described {
                    source_id: &source.source_id,
                    source_type: &source.source_type,
                    source_format_revision: source.source_format_revision,
                    input_digest: Some(&manifest.digest),
                },
                &source.history,
                publications,
            )?;
            out.push(PreparedSource {
                pointer,
                source: x::ExternalHistorySource {
                    source_id: d::Name(source.source_id.clone()),
                    source_type: d::Name(source.source_type.clone()),
                    source_format_revision: d::PositiveInt(source.source_format_revision),
                    normalization_revision: d::PositiveInt(NORMALIZATION_REVISION),
                    provenance: x::ExternalHistoryProvenance::OperatorManifest,
                    normalized: pages[0].artifact().clone(),
                    ledger: None,
                    normalized_pages: rest(&pages),
                    checksum_matched: None,
                },
                material: pages,
            });
        }
    }
    Ok(out)
}

fn rest(pages: &[FrozenProtocolArtifact]) -> Option<Vec<w::ArtifactRef>> {
    (pages.len() > 1).then(|| {
        pages[1..]
            .iter()
            .map(|page| page.artifact().clone())
            .collect()
    })
}

struct Described<'a> {
    source_id: &'a str,
    source_type: &'a str,
    source_format_revision: u32,
    input_digest: Option<&'a w::Digest>,
}

/// Freeze the normalized form of one history: a summary header and, for
/// entries, every entry in key order.
fn normalized<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    described: Described<'_>,
    history: &History,
    publications: &Publications,
) -> Result<Vec<FrozenProtocolArtifact>, PortError> {
    let (layout, mut header, items) = match history {
        History::Entries { entries } => {
            let mut entries = entries.clone();
            // Key order only fixes the stored representation.
            entries.sort_by(|a, b| a.record_key.cmp(&b.record_key));
            let items = entries
                .iter()
                .map(serde_json::to_value)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| {
                    publications.error(c::ErrorCode::Internal, "adoption.history-normalize")
                })?;
            let mut header = serde_json::Map::new();
            header.insert("entry_count".into(), json!(entries.len().to_string()));
            ("entries", header, items)
        }
        History::Checkpoint { heads, dirty } => {
            let mut header = serde_json::Map::new();
            header.insert("heads".into(), json!(heads));
            if let Some(dirty) = dirty {
                header.insert("dirty".into(), json!(dirty));
            }
            ("checkpoint", header, vec![])
        }
    };
    header.insert("source_type".into(), json!(described.source_type));
    header.insert(
        "source_format_revision".into(),
        json!(described.source_format_revision),
    );
    header.insert("layout".into(), json!(layout));
    if let Some(digest) = described.input_digest {
        header.insert("input_digest".into(), json!(digest));
    }
    pages(
        registry,
        NORMALIZED,
        described.source_id,
        header,
        "entries",
        items,
        publications,
    )
}

pub(crate) const LEDGER: &str = "migra.external_history_ledger";
pub(crate) const LEDGER_ROWS: &str = "migra.external_history_ledger_rows";

/// One cell in a `migra.data` artifact, which has no null:
/// `[class]` for null, `[class, value]` otherwise.
pub(crate) fn cell(value: &LedgerValue) -> serde_json::Value {
    match value {
        LedgerValue::Null => json!(["null"]),
        LedgerValue::Integer(value) => json!(["integer", value]),
        LedgerValue::Text(value) => json!(["text", value]),
        LedgerValue::Blob(value) => json!(["blob", value]),
        LedgerValue::Boolean(value) => json!(["boolean", value]),
        LedgerValue::Timestamp(value) => json!(["timestamp", value]),
    }
}

pub(crate) fn uncell(value: &serde_json::Value) -> Option<LedgerValue> {
    let text = || value.get(1)?.as_str().map(str::to_owned);
    Some(match value.get(0)?.as_str()? {
        "null" if value.as_array()?.len() == 1 => LedgerValue::Null,
        "integer" => LedgerValue::Integer(text()?),
        "text" => LedgerValue::Text(text()?),
        "blob" => LedgerValue::Blob(text()?),
        "boolean" => LedgerValue::Boolean(value.get(1)?.as_bool()?),
        "timestamp" => LedgerValue::Timestamp(text()?),
        _ => return None,
    })
}

pub(crate) fn scalar_name(scalar: LedgerScalar) -> &'static str {
    match scalar {
        LedgerScalar::Integer => "integer",
        LedgerScalar::Text => "text",
        LedgerScalar::Blob => "blob",
        LedgerScalar::Boolean => "boolean",
        LedgerScalar::Timestamp => "timestamp",
        LedgerScalar::IntegerOrText => "integer_or_text",
    }
}

pub(crate) fn scalar(name: &str) -> Option<LedgerScalar> {
    Some(match name {
        "integer" => LedgerScalar::Integer,
        "text" => LedgerScalar::Text,
        "blob" => LedgerScalar::Blob,
        "boolean" => LedgerScalar::Boolean,
        "timestamp" => LedgerScalar::Timestamp,
        "integer_or_text" => LedgerScalar::IntegerOrText,
        _ => return None,
    })
}

/// The request half of a frozen ledger: what to read and where.
pub(crate) fn spec_value(spec: &LedgerObservationSpec) -> serde_json::Value {
    let mut value = json!({
        "table": spec.table, "key": spec.key,
        "columns": spec.columns.iter().map(|column| json!({
            "name": column.name, "scalar": scalar_name(column.scalar),
        })).collect::<Vec<_>>(),
    });
    if let Some(schema) = &spec.schema {
        value["schema"] = json!(schema);
    }
    value
}

/// The request behind [`spec_value`].
pub(crate) fn spec(source_id: &str, value: &serde_json::Value) -> Option<LedgerObservationSpec> {
    Some(LedgerObservationSpec {
        source_id: StandardScalars.name(source_id.into()).ok()?,
        schema: value["schema"].as_str().map(str::to_owned),
        table: value["table"].as_str()?.to_owned(),
        columns: value["columns"]
            .as_array()?
            .iter()
            .map(|column| {
                Some(migra_app::execution::LedgerColumn {
                    name: column["name"].as_str()?.to_owned(),
                    scalar: scalar(column["scalar"].as_str()?)?,
                })
            })
            .collect::<Option<_>>()?,
        key: value["key"]
            .as_array()?
            .iter()
            .map(|name| name.as_str().map(str::to_owned))
            .collect::<Option<_>>()?,
    })
}

/// One frozen live ledger: the request, the engine definition and the rows,
/// each row an object with `cells` and any engine extras.
pub(crate) struct FrozenLedger {
    pub reference: x::ExternalLedgerRef,
    pub spec: LedgerObservationSpec,
    pub definition: serde_json::Value,
    pub rows: Vec<serde_json::Value>,
}

/// Every live ledger an adoption fixed, in source order, and the external
/// history policy digest that admitted them.
pub(crate) async fn frozen_ledgers<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    adopted: &x::AdoptionEvidence,
    call: &CallContext,
    publications: &Publications,
) -> Result<(Vec<FrozenLedger>, Option<w::Digest>), PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "adoption.history-page");
    let Some(history) = &adopted.external_history_ref else {
        return Ok((vec![], None));
    };
    let ArtifactDocument::ExternalHistoryEvidence(history) =
        objects::document(stores, registry, history, call, publications).await?
    else {
        return Err(invalid());
    };
    let mut out = vec![];
    for source in history.sources {
        let Some(ledger) = source.ledger else {
            continue;
        };
        let ArtifactDocument::Data(head) =
            objects::document(stores, registry, &ledger.definition, call, publications).await?
        else {
            return Err(invalid());
        };
        let head = serde_json::to_value(head).map_err(|_| invalid())?;
        if head["kind"] != LEDGER || head["source_id"] != source.source_id.0.as_str() {
            return Err(invalid());
        }
        let spec = spec(&source.source_id.0, &head["spec"]).ok_or_else(invalid)?;
        if spec.table != ledger.location.table || spec.schema != ledger.location.schema {
            return Err(invalid());
        }
        let mut rows = vec![];
        for (index, reference) in std::iter::once(&ledger.rows)
            .chain(ledger.row_pages.iter().flatten())
            .enumerate()
        {
            let ArtifactDocument::Data(page) =
                objects::document(stores, registry, reference, call, publications).await?
            else {
                return Err(invalid());
            };
            let mut page = serde_json::to_value(page).map_err(|_| invalid())?;
            if page["page"] != json!(index) || page["source_id"] != source.source_id.0.as_str() {
                return Err(invalid());
            }
            let serde_json::Value::Array(chunk) = page["rows"].take() else {
                return Err(invalid());
            };
            rows.extend(chunk);
        }
        out.push(FrozenLedger {
            reference: ledger.clone(),
            spec,
            definition: head["definition"].clone(),
            rows,
        });
    }
    Ok((out, history.history_policy_digest))
}

/// The external histories of a history key. Forward plans never write to them;
/// compatible records go through the external history writers.
pub(crate) async fn adopted_ledgers<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    key: &w::HistoryKey,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<x::LedgerLocation>, PortError> {
    match crate::live_status::origin_ref(registry, stores, call, key, publications).await? {
        Some(origin) => ledger_locations(registry, stores, &origin, call, publications).await,
        None => Ok(vec![]),
    }
}

/// Where the history of a database comes from.
pub(crate) enum Origin {
    Adoption(Box<x::AdoptionEvidence>),
    /// The SQL files payload of the baseline an empty schema started from.
    Baseline(Box<MigrationFiles>),
}

pub(crate) async fn origin<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Origin, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "adoption.evidence");
    if reference.kind != crate::bootstrap_plan::ADOPTION {
        let payload =
            crate::sql_file_plan::load(registry, stores, reference, call, publications).await?;
        return if payload.direction == Direction::Baseline {
            Ok(Origin::Baseline(Box::new(payload)))
        } else {
            Err(invalid())
        };
    }
    match objects::document(stores, registry, reference, call, publications).await? {
        ArtifactDocument::AdoptionEvidence(adopted) => Ok(Origin::Adoption(adopted)),
        _ => Err(invalid()),
    }
}

/// The live ledgers one adoption fixed, or the table a baseline made.
pub(crate) async fn ledger_locations<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<x::LedgerLocation>, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "adoption.evidence");
    let adopted = match origin(registry, stores, reference, call, publications).await? {
        Origin::Adoption(adopted) => adopted,
        Origin::Baseline(payload) => {
            return Ok(vec![
                crate::sql_file_plan::table(&payload).ok_or_else(invalid)?,
            ]);
        }
    };
    let Some(history) = &adopted.external_history_ref else {
        return Ok(vec![]);
    };
    let ArtifactDocument::ExternalHistoryEvidence(history) =
        objects::document(stores, registry, history, call, publications).await?
    else {
        return Err(invalid());
    };
    Ok(history
        .sources
        .into_iter()
        .filter_map(|source| Some(source.ledger?.location))
        .collect())
}

/// The raw cells of frozen rows.
pub(crate) fn cells(rows: &[serde_json::Value]) -> Option<Vec<Vec<LedgerValue>>> {
    rows.iter()
        .map(|row| row["cells"].as_array()?.iter().map(uncell).collect())
        .collect()
}

/// A table-map source read from the current database: its normalized
/// history, the ledger definition (`definition`, engine spelling) and the raw
/// rows, each row an object with `cells` and any engine extras.
pub(crate) struct LiveLedger<'a> {
    /// The input that asked for this ledger.
    pub pointer: &'a str,
    pub source_type: &'a str,
    /// Digest of the captured input bytes, when an input file describes it.
    pub input_digest: Option<&'a w::Digest>,
    pub checksum_matched: Option<bool>,
    pub spec: &'a LedgerObservationSpec,
    pub history: &'a History,
    pub definition: serde_json::Value,
    pub rows: Vec<serde_json::Value>,
}

pub(crate) fn live_source<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    live: LiveLedger<'_>,
    publications: &Publications,
) -> Result<PreparedSource, PortError> {
    let source_id = live.spec.source_id.as_str();
    let pages = normalized(
        registry,
        Described {
            source_id,
            source_type: live.source_type,
            source_format_revision: 1,
            input_digest: live.input_digest,
        },
        live.history,
        publications,
    )?;
    let definition = objects::freeze(
        registry,
        "migra.data",
        json!({"kind": LEDGER, "version": 1, "source_id": source_id,
            "spec": spec_value(live.spec), "definition": live.definition}),
        publications,
    )?;
    let rows = self::pages(
        registry,
        LEDGER_ROWS,
        source_id,
        serde_json::Map::new(),
        "rows",
        live.rows,
        publications,
    )?;
    let location = x::LedgerLocation {
        table: live.spec.table.clone(),
        schema: live.spec.schema.clone(),
    };
    let source = x::ExternalHistorySource {
        source_id: d::Name(source_id.into()),
        source_type: d::Name(live.source_type.into()),
        source_format_revision: d::PositiveInt(1),
        normalization_revision: d::PositiveInt(NORMALIZATION_REVISION),
        provenance: x::ExternalHistoryProvenance::LiveLedger,
        normalized: pages[0].artifact().clone(),
        ledger: Some(x::ExternalLedgerRef {
            location,
            definition: definition.artifact().clone(),
            rows: rows[0].artifact().clone(),
            row_pages: rest(&rows),
        }),
        normalized_pages: rest(&pages),
        checksum_matched: live.checksum_matched,
    };
    let mut material = pages;
    material.push(definition);
    material.extend(rows);
    Ok(PreparedSource {
        pointer: live.pointer.into(),
        source,
        material,
    })
}

/// Each page stays well inside the 1 MiB / 10,000 item artifact limits.
const PAGE_BYTES: usize = 768 * 1024;
const PAGE_ITEMS: usize = 8_000;

/// Items a `migra.data` value costs within the 10,000 item limit. The codec
/// counts every value and every key; finding an artifact's references counts
/// each schema a value passes, three for a `PublicValue` (its reference, the
/// `anyOf` and the matching branch) and four for an integer (`SafeInt`). The
/// second count is the larger one.
pub(crate) fn items(value: &serde_json::Value) -> usize {
    3 + match value {
        serde_json::Value::Number(_) => 1,
        serde_json::Value::Array(values) => values.iter().map(items).sum(),
        serde_json::Value::Object(map) => map.values().map(items).sum(),
        _ => 0,
    }
}

/// Freeze `values` as ordered `migra.data` pages. The first page carries
/// `header`; later pages name only the source and their position.
pub(crate) fn pages<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    kind: &str,
    source_id: &str,
    header: serde_json::Map<String, serde_json::Value>,
    field: &str,
    values: Vec<serde_json::Value>,
    publications: &Publications,
) -> Result<Vec<FrozenProtocolArtifact>, PortError> {
    let too_large = || publications.error(c::ErrorCode::BudgetExceeded, "adoption.history-page");
    let start = |index: usize| {
        let mut page = if index == 0 {
            header.clone()
        } else {
            serde_json::Map::new()
        };
        page.insert(
            "kind".into(),
            json!(if index == 0 {
                kind.to_owned()
            } else {
                format!("{kind}_page")
            }),
        );
        page.insert("version".into(), json!(1));
        page.insert("source_id".into(), json!(source_id));
        page.insert("page".into(), json!(index));
        page
    };
    let mut frozen = vec![];
    let mut page = start(0);
    let mut chunk: Vec<serde_json::Value> = vec![];
    let mut used = (items(&serde_json::Value::Object(page.clone())) + 1, 0usize);
    for value in values {
        let cost = (
            items(&value),
            serde_json::to_vec(&value).map_or(usize::MAX, |b| b.len() + 1),
        );
        if !chunk.is_empty() && (used.0 + cost.0 > PAGE_ITEMS || used.1 + cost.1 > PAGE_BYTES) {
            page.insert(
                field.into(),
                serde_json::Value::Array(std::mem::take(&mut chunk)),
            );
            frozen.push(objects::freeze(
                registry,
                "migra.data",
                serde_json::Value::Object(page),
                publications,
            )?);
            page = start(frozen.len());
            used = (items(&serde_json::Value::Object(page.clone())) + 1, 0);
        }
        if used.0 + cost.0 > PAGE_ITEMS || used.1 + cost.1 > PAGE_BYTES {
            return Err(too_large());
        }
        used = (used.0 + cost.0, used.1 + cost.1);
        chunk.push(value);
    }
    page.insert(field.into(), serde_json::Value::Array(chunk));
    frozen.push(objects::freeze(
        registry,
        "migra.data",
        serde_json::Value::Object(page),
        publications,
    )?);
    if frozen.len() > 1 + 64 {
        return Err(too_large());
    }
    Ok(frozen)
}

/// Whether `live`, a current catalog in the observation spelling, still equals
/// the business schema an adoption fixed, or `fixed` when a later Wrangler
/// file left another. Adopted ledgers stay outside it.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn schema_unchanged<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    adoption: &w::ArtifactRef,
    fixed: Option<&w::ArtifactRef>,
    live: &serde_json::Value,
    atomic: bool,
    call: &CallContext,
    publications: &Publications,
) -> Result<bool, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "adoption.evidence");
    let ArtifactDocument::AdoptionEvidence(adopted) =
        objects::document(stores, registry, adoption, call, publications).await?
    else {
        return Err(invalid());
    };
    // The schema keeps its catalog in pages.
    let (schema, _) = crate::data_pages::read(
        stores,
        registry,
        fixed.unwrap_or(&adopted.schema),
        call,
        publications,
    )
    .await?;
    let fixed = schema["catalog"].clone();
    let mut ledgers = vec![];
    if let Some(history) = &adopted.external_history_ref {
        let ArtifactDocument::ExternalHistoryEvidence(history) =
            objects::document(stores, registry, history, call, publications).await?
        else {
            return Err(invalid());
        };
        ledgers.extend(history.sources.into_iter().filter_map(|source| {
            let location = source.ledger?.location;
            Some((location.schema, location.table))
        }));
    }
    if atomic {
        // Adopted ledgers left the business schema at planning.
        let tables: Vec<_> = ledgers.into_iter().map(|(_, table)| table).collect();
        let live: migra_sqlite_schema::catalog::Catalog =
            serde_json::from_value(live.clone()).map_err(|_| invalid())?;
        let fixed: migra_sqlite_schema::catalog::Catalog =
            serde_json::from_value(fixed).map_err(|_| invalid())?;
        let live = live.business(&tables);
        // A schema a Wrangler file left comes from the shadow, which records
        // its own catalog revision.
        return Ok(crate::history_wrangler::same_schema(&live, &fixed)
            && live.unsupported == fixed.unsupported);
    }
    let ledgers: Vec<_> = ledgers
        .into_iter()
        .filter_map(|(schema, table)| Some((schema?, table)))
        .collect();
    use migra_adapter_postgres::catalog::{exclude, same_schema};
    Ok(same_schema(
        &exclude(live, &ledgers),
        &exclude(&fixed, &ledgers),
    ))
}

/// The history a baseline started, as its one record.
fn baseline_source(
    reference: &w::ArtifactRef,
    payload: MigrationFiles,
    provenance: x::ExternalHistoryProvenance,
    state: w::cli::HistorySourceState,
) -> Option<w::cli::ExternalHistorySourceView> {
    let table = crate::sql_file_plan::table(&payload)?;
    let version = payload.files.into_iter().next()?.version;
    let (layout, entry_count, heads) = match payload.source.record {
        Record::Advance {} => (
            w::cli::HistoryLayout::Checkpoint,
            None,
            Some(vec![vec![version]]),
        ),
        Record::Insert { .. } => (
            w::cli::HistoryLayout::Entries,
            Some(w::UInt64Decimal("1".into())),
            None,
        ),
    };
    let sqlx = payload.source.source_id == SQLX;
    Some(w::cli::ExternalHistorySourceView {
        source_id: payload.source.source_id,
        source_type: if sqlx { SQLX } else { MAPPED_TABLE }.into(),
        source_format_revision: 1,
        evidence_ref: reference.clone(),
        provenance,
        layout,
        state,
        entry_count,
        heads,
        table: Some(table),
        checksum_matched: None,
        wrangler: None,
    })
}

/// The optional `external_history` summary of an adoption or a SQL baseline;
/// `None` when the adoption fixed no history source. `state` reports each
/// source by its ID; `wrangler` summarizes the Wrangler source.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &w::ArtifactRef,
    schema_state: w::cli::HistorySchemaState,
    state: impl Fn(&str, &x::ExternalHistoryProvenance) -> w::cli::HistorySourceState,
    mut wrangler: Option<w::cli::WranglerSourceView>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<w::cli::ExternalHistoryView>, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "adoption.evidence");
    let adopted = match origin(registry, stores, reference, call, publications).await? {
        Origin::Adoption(adopted) => adopted,
        Origin::Baseline(payload) => {
            let provenance = x::ExternalHistoryProvenance::LiveLedger;
            let state = state(&payload.source.source_id, &provenance);
            let source =
                baseline_source(reference, *payload, provenance, state).ok_or_else(invalid)?;
            return Ok(Some(w::cli::ExternalHistoryView {
                format_revision: 1,
                schema_state,
                sources: vec![source],
            }));
        }
    };
    let Some(history) = &adopted.external_history_ref else {
        return Ok(None);
    };
    let ArtifactDocument::ExternalHistoryEvidence(history) =
        objects::document(stores, registry, history, call, publications).await?
    else {
        return Err(invalid());
    };
    let mut sources = vec![];
    for source in history.sources {
        let ArtifactDocument::Data(head) =
            objects::document(stores, registry, &source.normalized, call, publications).await?
        else {
            return Err(invalid());
        };
        let head = serde_json::to_value(head).map_err(|_| invalid())?;
        let (layout, entry_count, heads) = match head["layout"].as_str() {
            Some("entries") => (
                w::cli::HistoryLayout::Entries,
                Some(w::UInt64Decimal(
                    head["entry_count"].as_str().ok_or_else(invalid)?.into(),
                )),
                None,
            ),
            Some("checkpoint") => (
                w::cli::HistoryLayout::Checkpoint,
                None,
                Some(serde_json::from_value(head["heads"].clone()).map_err(|_| invalid())?),
            ),
            _ => return Err(invalid()),
        };
        // The Wrangler ledger carries its binding summary.
        let binding = (source.source_id.0 == crate::history_wrangler::SOURCE_ID
            && source.source_type.0 == w::external_history::WRANGLER_D1)
            .then(|| wrangler.take())
            .flatten();
        sources.push(w::cli::ExternalHistorySourceView {
            wrangler: binding,
            state: state(&source.source_id.0, &source.provenance),
            source_id: source.source_id.0,
            source_type: source.source_type.0,
            source_format_revision: source.source_format_revision.0,
            evidence_ref: source.normalized,
            provenance: source.provenance,
            layout,
            entry_count,
            heads,
            table: source.ledger.map(|ledger| ledger.location),
            checksum_matched: source.checksum_matched,
        });
    }
    Ok(Some(w::cli::ExternalHistoryView {
        format_revision: 1,
        schema_state,
        sources,
    }))
}
