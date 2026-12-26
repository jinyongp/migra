//! The pending files of an adopted Wrangler binding: fix the first of them, or
//! several in order, in a plan, show them, and turn the fixed payload into the
//! guarded effect batch.
//!
//! The history a plan continues is the adoption's ledger rows and business
//! schema, or the ledger prefix and schema the latest committed plan left.
//! Each plan checks the applied files' names and bytes against it, observes
//! the live ledger and schema, replays its files on a shadow of the fixed
//! schema, and fixes everything the batch compares.
use super::*;
use crate::{
    build_artifacts as objects, history_wrangler as h, local_project_session::ProjectCommand,
};
use migra_adapter_sqlite::shadow::{self, Shadow};
use migra_contracts::{
    ArtifactRef,
    cli::{
        CascadeView, ExternalFileEntry, ExternalFileMode, ExternalFileView, WranglerApplyMode,
        WranglerApproval,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    external_history::WRANGLER_D1,
    protocol::FrozenProtocolArtifact,
    registry::BuiltinRegistry,
    sqlite as s,
    storage::SourcePath,
};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_sqlite_schema::{
    catalog::{Catalog, Entry},
    external_file as batch,
};
use migra_store::management::LocalManagementStore;
use serde_json::Value;

/// Refusals about the request name fields under this pointer.
const BASE: &str = "/body/intent";
const PREFIX: &str = "migra.wrangler_ledger_prefix";
const APPROVAL: &str = "migra.wrangler_approval";
const SQL_FILE: &str = "migra.sql_file";
/// Room for the fence, the version update and the result in one request.
const FENCE_BYTES: usize = 64 * 1024;
/// The most files one plan runs, as for PostgreSQL.
const FILES_MAX: usize = w::postgres::MIGRATION_FILES_MAX;

pub(crate) struct Input<'a> {
    /// The first pending file, if the request names it.
    pub name: Option<&'a str>,
    /// The last file to run. Without it the first pending file runs alone.
    pub through: Option<&'a str>,
    pub expected_sha256: Option<&'a str>,
    pub mode: Option<WranglerApplyMode>,
    pub manifest: Option<&'a w::cli::PathInput>,
    pub allow_cascade: &'a [String],
}

/// The fixed files, ready for the plan publication.
pub(crate) struct Planned {
    pub binding: ArtifactRef,
    pub payload: FrozenProtocolArtifact,
    pub authored: d::Operation,
    /// Artifacts the payload names, published with the plan.
    pub material: Vec<FrozenProtocolArtifact>,
}

/// One applied ledger row the plan continues from. `canonical` is known for
/// rows read live by an earlier plan or the adoption.
#[derive(Clone)]
struct Applied {
    id: i64,
    name: String,
    sha256: String,
    canonical: Option<String>,
}

struct Fixed {
    binding_ref: ArtifactRef,
    binding: Value,
    applied: Vec<Applied>,
    schema_ref: ArtifactRef,
    schema: Catalog,
    approved: bool,
}

fn invalid_at(publications: &Publications, pointer: &str, rule: &'static str) -> PortError {
    publications.history_input(pointer, rule)
}

fn schema_catalog(value: &Value) -> Option<Catalog> {
    let catalog: Catalog = serde_json::from_value(value["catalog"].clone()).ok()?;
    (*value == plan::adoption_schema(&catalog)).then_some(catalog)
}

async fn data<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Value, PortError> {
    // A schema document keeps its catalog in pages.
    crate::data_pages::read(stores, registry, reference, call, publications)
        .await
        .map(|(value, _)| value)
}

pub(super) fn history_key(owner: &Owner) -> w::HistoryKey {
    w::HistoryKey {
        physical_target_id: OpaqueId(owner.physical.clone()),
        target_incarnation: OpaqueId(owner.incarnation.clone()),
        project_id: OpaqueId(owner.project.clone()),
        scope_id: OpaqueId(owner.scope.clone()),
        graph_id: OpaqueId(owner.graph.clone()),
    }
}

/// The history the next file continues: the adoption, or the latest
/// committed file after it.
async fn fixed<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    key: &w::HistoryKey,
    call: &CallContext,
    publications: &Publications,
) -> Result<Fixed, PortError> {
    let history =
        crate::live_status::external_file_history(registry, stores, call, key, publications)
            .await?;
    if history.reserved || !history.uncertain.is_empty() {
        return Err(conflict(publications, "wrangler.run-unresolved"));
    }
    let adoption = history
        .origin
        .ok_or_else(|| conflict(publications, "wrangler.not-adopted"))?;
    fixed_from(
        registry,
        stores,
        &adoption,
        history.files.last().map(|(_, file)| file),
        call,
        publications,
    )
    .await?
    .ok_or_else(|| conflict(publications, "wrangler.binding-missing"))
}

/// The fixed history of an adoption's Wrangler binding after `committed`, the
/// payload of the latest committed file; `None` when the adoption read no
/// binding.
async fn fixed_from<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    adoption: &ArtifactRef,
    committed: Option<&ArtifactRef>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<Fixed>, PortError> {
    let invalid = || corrupt(publications);
    let ArtifactDocument::AdoptionEvidence(evidence) =
        objects::document(stores, registry, adoption, call, publications).await?
    else {
        return Err(invalid());
    };
    let Some(binding_ref) = evidence.wrangler_binding_ref.clone() else {
        return Ok(None);
    };
    let binding = data(registry, stores, &binding_ref, call, publications).await?;
    if binding["kind"] != "migra.wrangler_binding" || binding["format_revision"] != 1 {
        return Err(invalid());
    }
    let table = binding["migrations_table"]
        .as_str()
        .ok_or_else(invalid)?
        .to_owned();
    if let Some(committed) = committed {
        // The committed batch compared the ledger and schema with the ones
        // its plan fixed, so the payload names what the file left.
        let value = data(registry, stores, committed, call, publications).await?;
        let payload: s::MigrationFile = serde_json::from_value(value).map_err(|_| invalid())?;
        let prefix = data(registry, stores, &payload.prefix, call, publications).await?;
        if prefix["kind"] != PREFIX
            || prefix["binding"] != json!(binding_ref)
            || prefix["table"] != table.as_str()
        {
            return Err(invalid());
        }
        let applied = prefix["entries"]
            .as_array()
            .ok_or_else(invalid)?
            .iter()
            .map(|entry| {
                Some(Applied {
                    id: entry["id"].as_str()?.parse().ok()?,
                    name: entry["name"].as_str()?.to_owned(),
                    sha256: entry["sha256"].as_str()?.to_owned(),
                    canonical: match &entry["canonical"] {
                        Value::Null => None,
                        value => Some(value.as_str()?.to_owned()),
                    },
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(invalid)?;
        let schema = data(registry, stores, &payload.after, call, publications).await?;
        return Ok(Some(Fixed {
            binding_ref,
            binding,
            applied,
            schema: schema_catalog(&schema).ok_or_else(invalid)?,
            schema_ref: payload.after,
            // A committed file required an approved run.
            approved: true,
        }));
    }
    let (frozen, _) =
        crate::history_input::frozen_ledgers(registry, stores, &evidence, call, publications)
            .await?;
    let ledger = frozen
        .iter()
        .find(|ledger| ledger.spec.source_id.as_str() == h::SOURCE_ID)
        .filter(|ledger| ledger.spec.table == table)
        .ok_or_else(invalid)?;
    let files = binding["applied"].as_array().ok_or_else(invalid)?;
    if files.len() != ledger.rows.len() {
        return Err(invalid());
    }
    let cells = crate::history_input::cells(&ledger.rows).ok_or_else(invalid)?;
    let applied = ledger
        .rows
        .iter()
        .zip(cells)
        .zip(files)
        .map(|((row, cells), file)| {
            use migra_app::execution::LedgerValue;
            let (LedgerValue::Integer(id), LedgerValue::Text(name)) =
                (cells.first()?, cells.get(1)?)
            else {
                return None;
            };
            (file["name"].as_str()? == name).then_some(())?;
            Some(Applied {
                id: id.parse().ok()?,
                name: name.clone(),
                sha256: file["sha256"].as_str()?.to_owned(),
                canonical: Some(row["canonical"].as_str()?.to_owned()),
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)?;
    let schema = data(registry, stores, &evidence.schema, call, publications).await?;
    Ok(Some(Fixed {
        approved: binding["approval"] == "matched",
        binding_ref,
        binding,
        applied,
        schema: schema_catalog(&schema).ok_or_else(invalid)?,
        schema_ref: evidence.schema,
    }))
}

/// What `status --live` and `plan show` compare a Wrangler ledger with: the
/// fixed rows, the business schema they left, and the source summary.
pub(crate) struct Continued {
    /// `(id, name)` of each applied row, in id order.
    pub rows: Vec<(i64, String)>,
    pub schema: ArtifactRef,
    pub source: w::cli::WranglerSourceView,
}

/// The Wrangler history an adoption continues after `committed`, the payload
/// of the latest committed file; `None` when the adoption read no Wrangler
/// binding.
pub(crate) async fn continued<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    adoption: &ArtifactRef,
    committed: Option<&ArtifactRef>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<Continued>, PortError> {
    let Some(fixed) = fixed_from(registry, stores, adoption, committed, call, publications).await?
    else {
        return Ok(None);
    };
    Ok(Some(Continued {
        rows: fixed
            .applied
            .iter()
            .map(|row| (row.id, row.name.clone()))
            .collect(),
        schema: fixed.schema_ref,
        source: w::cli::WranglerSourceView {
            binding_ref: fixed.binding_ref,
            trust: if fixed.approved {
                WranglerApproval::Matched
            } else {
                WranglerApproval::ObservedOnly
            },
            last_applied: fixed.applied.last().map_or(w::Nullable::Null, |row| {
                w::Nullable::Value(w::cli::WranglerLedgerEntry {
                    id: w::UInt64Decimal(row.id.to_string()),
                    name: row.name.clone(),
                })
            }),
            next: None,
        },
    }))
}

/// The files a plan runs before the one its payload describes, from the
/// document its `prefix` names. The rows of all of them end its entries.
fn earlier(payload: &s::MigrationFile, prefix: &Value) -> Option<Vec<s::EarlierFile>> {
    let files: Vec<s::EarlierFile> = match prefix.get("files") {
        Some(files) => serde_json::from_value(files.clone()).ok()?,
        None => vec![],
    };
    let rows = (prefix["entries"].as_array()?).get(payload.ledger.rows.len()..)?;
    let names =
        |row: &Value, name: &str, sha256: &str| row["name"] == name && row["sha256"] == sha256;
    let (last, others) = rows.split_last()?;
    let listed = others.len() == files.len()
        && names(last, &payload.file.name, &payload.file.sha256)
        && (others.iter().zip(&files)).all(|(row, file)| names(row, &file.name, &file.sha256));
    listed.then_some(files)
}

/// The Wrangler source of a fixed plan: the history it continues and the
/// first file it runs.
pub(crate) async fn planned_source<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<w::cli::WranglerSourceView, PortError> {
    let invalid = || corrupt(publications);
    let value = data(registry, stores, reference, call, publications).await?;
    let payload: s::MigrationFile = serde_json::from_value(value).map_err(|_| invalid())?;
    let prefix = data(registry, stores, &payload.prefix, call, publications).await?;
    let earlier = earlier(&payload, &prefix).ok_or_else(invalid)?;
    let applied = payload.ledger.rows.len();
    let last_applied = match applied.checked_sub(1).map(|last| &prefix["entries"][last]) {
        Some(entry) => w::Nullable::Value(w::cli::WranglerLedgerEntry {
            id: w::UInt64Decimal(entry["id"].as_str().ok_or_else(invalid)?.into()),
            name: entry["name"].as_str().ok_or_else(invalid)?.into(),
        }),
        None => w::Nullable::Null,
    };
    let mode = file_mode(payload.mode);
    let (name, sha256) = match earlier.into_iter().next() {
        Some(first) => (first.name, first.sha256),
        None => (payload.file.name, payload.file.sha256),
    };
    Ok(w::cli::WranglerSourceView {
        binding_ref: payload.binding,
        // A plan needs an approved run.
        trust: WranglerApproval::Matched,
        last_applied,
        next: Some(w::cli::WranglerNextFile { name, sha256, mode }),
    })
}

fn file_mode(mode: s::FileMode) -> ExternalFileMode {
    match mode {
        s::FileMode::Online => ExternalFileMode::Online,
        s::FileMode::Maintenance => ExternalFileMode::Maintenance,
        s::FileMode::Unspecified => ExternalFileMode::Unspecified,
    }
}

fn refusal_rule(reason: shadow::Reason) -> &'static str {
    use shadow::Reason;
    match reason {
        Reason::Encoding => "file-encoding",
        Reason::Nul => "file-nul",
        Reason::Parameter => "file-parameter",
        Reason::Span => "file-span",
        Reason::Kind => "file-statement-kind",
        Reason::Protected => "file-protected-name",
        Reason::Denied => "file-denied",
        Reason::Rows => "file-returns-rows",
        Reason::Budget => "file-budget",
        Reason::Engine => "file-engine",
        Reason::Schema => "file-schema",
    }
}

fn action(value: shadow::Action) -> s::CascadeAction {
    match value {
        shadow::Action::Cascade => s::CascadeAction::Cascade,
        shadow::Action::SetNull => s::CascadeAction::SetNull,
        shadow::Action::SetDefault => s::CascadeAction::SetDefault,
    }
}

/// The children that the parents a file drops could delete rows of or change.
fn cascades(report: &shadow::FileReport, allow_cascade: &[String]) -> Vec<s::Cascade> {
    (report.cascades.iter())
        .map(|pair| s::Cascade {
            parent: pair.parent.clone(),
            child: pair.child.clone(),
            action: action(pair.action),
            line: pair.position.line as u64,
            column: pair.position.column as u64,
            columns: (pair.columns.iter())
                .map(|(name, default)| s::KeyColumn {
                    name: name.clone(),
                    default: default.clone(),
                })
                .collect(),
            allowed: (allow_cascade.iter())
                .any(|allowed| allowed.eq_ignore_ascii_case(&pair.child)),
        })
        .collect()
}

/// The children whose rows the batch counts before and after the file.
pub(crate) fn preserved(cascades: &[s::Cascade]) -> Vec<batch::Preserved> {
    let mut out: Vec<batch::Preserved> = vec![];
    for pair in cascades.iter().filter(|pair| !pair.allowed) {
        let columns = match pair.action {
            s::CascadeAction::Cascade => None,
            s::CascadeAction::SetNull => Some(
                pair.columns
                    .iter()
                    .map(|column| (column.name.clone(), None))
                    .collect(),
            ),
            s::CascadeAction::SetDefault => Some(
                pair.columns
                    .iter()
                    .map(|column| (column.name.clone(), column.default.clone()))
                    .collect::<Vec<_>>(),
            ),
        };
        match out
            .iter_mut()
            .find(|item| item.child.eq_ignore_ascii_case(&pair.child))
        {
            Some(item) => match (&mut item.columns, columns) {
                (_, None) => item.columns = None,
                (Some(known), Some(more)) => known.extend(more),
                (None, Some(_)) => {}
            },
            None => out.push(batch::Preserved {
                child: pair.child.clone(),
                columns,
            }),
        }
    }
    out
}

fn entries(objects: &[s::CatalogEntry]) -> Vec<Entry> {
    objects
        .iter()
        .map(|entry| Entry {
            kind: entry.kind.clone(),
            name: entry.name.clone(),
            table: entry.table.clone(),
            sql: entry.sql.clone(),
        })
        .collect()
}

/// The fixed operation of a plan that runs `file`, checked as the plan
/// built it.
pub(super) async fn loaded<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    authored: &d::Operation,
    file: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Loaded, PortError> {
    if authored.r#type.0 != batch::OPERATION
        || authored.version.0 != 1
        || authored.transaction != d::TransactionRequirement::Required
        || authored.completion != d::CompletionRequirement::EffectReceipt
        || authored.output.is_some()
        || !authored.effects.is_empty()
        || !matches!(
            authored.recovery,
            d::RecoveryContract::TransactionReceipt { .. }
        )
        || !authored.payload.bindings.is_empty()
        || !authored.required_capabilities.is_empty()
        || authored.payload.template != *file
    {
        return Err(corrupt(publications));
    }
    let loaded = Loaded::load(registry, stores, file, call, publications).await?;
    if loaded.payload.source_type != WRANGLER_D1 || loaded.payload.format_revision != 1 {
        return Err(corrupt(publications));
    }
    Ok(loaded)
}

/// A guard condition and its parameters.
type Condition = (String, Vec<String>);

/// The payload with the files and schemas it names, as the batch needs them.
pub(crate) struct Loaded {
    pub payload: s::MigrationFile,
    /// The files that run before the one of `payload`, in order.
    pub earlier: Vec<s::EarlierFile>,
    pub before: Catalog,
    pub after: Catalog,
}

impl Loaded {
    pub(crate) async fn load<E: Fn(CodecFailure) -> CodecError>(
        registry: &BuiltinRegistry<E>,
        stores: &LocalManagementStore,
        reference: &ArtifactRef,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<Self, PortError> {
        let invalid = || corrupt(publications);
        let value = data(registry, stores, reference, call, publications).await?;
        let payload: s::MigrationFile = serde_json::from_value(value).map_err(|_| invalid())?;
        let before = data(registry, stores, &payload.before, call, publications).await?;
        let after = data(registry, stores, &payload.after, call, publications).await?;
        let prefix = data(registry, stores, &payload.prefix, call, publications).await?;
        Ok(Self {
            before: schema_catalog(&before).ok_or_else(invalid)?,
            after: schema_catalog(&after).ok_or_else(invalid)?,
            earlier: earlier(&payload, &prefix).ok_or_else(invalid)?,
            payload,
        })
    }

    /// Every file with its ledger row. SQLite numbers the rows one after
    /// another, and the payload has the number of the last.
    fn files(&self) -> Option<Vec<batch::File<'_>>> {
        let payload = &self.payload;
        let last: i64 = payload.ledger.next_id.parse().ok()?;
        let first = last.checked_sub(i64::try_from(self.earlier.len()).ok()?)?;
        let files = (self.earlier.iter())
            .map(|file| (&file.name, &file.statements, &file.checked, &file.cascades))
            .chain([(
                &payload.file.name,
                &payload.statements,
                &payload.checked,
                &payload.cascades,
            )]);
        let files = files.zip(first..);
        Some(
            files
                .map(|((name, statements, checked, cascades), id)| batch::File {
                    statements: statements
                        .iter()
                        .map(|statement| batch::FileStatement {
                            sql: &statement.sql,
                            releases_deferral: statement.releases_deferral,
                            checked: &statement.checked,
                        })
                        .collect(),
                    checked,
                    preserved: preserved(cascades),
                    id,
                    name,
                })
                .collect(),
        )
    }

    fn spec(&self) -> Option<migra_sqlite_schema::ledger::Spec> {
        let mut spec = crate::history_table::sqlite_spec(&h::spec(&self.payload.ledger.table))?;
        spec.sequence = true;
        Some(spec)
    }

    /// The conditions before the files and the guarded body after them.
    pub(crate) fn batch(&self) -> Option<(Vec<Condition>, Vec<migra_sqlite_schema::Statement>)> {
        self.batch_of(self.earlier.len() + 1)
    }

    /// [`Self::batch`] with the first `count` files only.
    fn batch_of(
        &self,
        count: usize,
    ) -> Option<(Vec<Condition>, Vec<migra_sqlite_schema::Statement>)> {
        let payload = &self.payload;
        let spec = self.spec()?;
        let ledger_objects = entries(&payload.ledger.objects);
        let recorded = batch::Recorded {
            spec: &spec,
            key: "id",
            name_column: "name",
            before: &payload.ledger.rows,
            sequence: payload.ledger.sequence.as_deref(),
        };
        let mut before = vec![
            catalog::business_unchanged(&self.before.objects, &payload.protected, true).ok()?,
            catalog::ledger_unchanged(&ledger_objects, &payload.ledger.table, true).ok()?,
        ];
        before.extend(batch::before(&recorded).ok()?);
        let after = vec![
            catalog::business_unchanged(&self.after.objects, &payload.protected, true).ok()?,
            catalog::ledger_unchanged(&ledger_objects, &payload.ledger.table, true).ok()?,
        ];
        let body = batch::body(self.files()?.get(..count)?, &recorded, after).ok()?;
        Some((before, body))
    }

    /// Whether one request carries the first `count` files.
    fn fits(&self, count: usize) -> bool {
        let Some((before, body)) = self.batch_of(count) else {
            return false;
        };
        let before = (before.into_iter())
            .map(|(condition, params)| migra_sqlite_schema::Statement::new(condition, params));
        let mut bytes = FENCE_BYTES;
        for statement in before.chain(body) {
            let Ok(json) = serde_json::to_vec(&statement) else {
                return false;
            };
            bytes += json.len();
            if !statement.within_limits() || bytes > migra_sqlite_schema::MAX_REQUEST_BYTES {
                return false;
            }
        }
        true
    }
}

/// Fix pending files of the adopted Wrangler binding.
#[allow(clippy::too_many_arguments)]
pub(super) async fn plan<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    prepared: &Prepared,
    selected: &RegisteredSelection,
    auth: &AuthHandle,
    scope: &ArtifactRef,
    operation_schema: w::SchemaRef,
    receipt_schema: w::SchemaRef,
    payload_schema: w::SchemaRef,
    input: Input<'_>,
    publications: &Publications,
) -> Result<Planned, PortError>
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
    let call = &context.call;
    let invalid = || corrupt(publications);
    let freeze = |kind, value| objects::freeze(registry, kind, value, publications);
    let database = read::d1_database(project, selected, publications)?
        .ok_or_else(|| publications.error(ErrorCode::Unsupported, "plan.wrangler-profile"))?;
    let key = history_key(&prepared.owner);
    let fixed = fixed(registry, stores, &key, call, publications).await?;
    let binding = &fixed.binding;
    if binding["account_id"] != database.account_id.as_str()
        || binding["database_id"] != database.database_id.as_str()
        || binding["profile"] != prepared.policy.profile.profile_id.0.as_str()
    {
        return Err(conflict(publications, "wrangler.binding-target"));
    }
    let table = binding["migrations_table"]
        .as_str()
        .ok_or_else(invalid)?
        .to_owned();
    let segments = |value: &Value| -> Option<Vec<String>> {
        value
            .as_array()?
            .iter()
            .map(|segment| segment.as_str().map(str::to_owned))
            .collect()
    };
    let rules = h::Selected {
        account_id: Some(database.account_id.clone()),
        database_id: database.database_id.clone(),
        dir: SourcePath {
            segments: segments(&binding["migrations_dir"]).ok_or_else(invalid)?,
        },
        table: table.clone(),
        pattern: binding["migrations_pattern"]
            .as_str()
            .ok_or_else(invalid)?
            .to_owned(),
    };
    // The same files in the same order as when the binding was fixed.
    let roots = host.roots();
    let found = h::discover(BASE, roots, &rules, call, publications)?;
    let applied = &fixed.applied;
    for (index, earlier) in applied.iter().enumerate() {
        let pointer = h::file_at(BASE, index);
        let Some(file) = found.get(index) else {
            return Err(invalid_at(publications, &pointer, "file-missing"));
        };
        let bytes = h::read_input(roots, &file.path, &pointer, call, publications)?;
        if earlier.name != file.name {
            return Err(invalid_at(publications, &pointer, "file-order"));
        }
        if earlier.sha256 != h::sha256(&bytes) {
            return Err(invalid_at(publications, &pointer, "file-changed"));
        }
    }
    // The pending files to run: the first one, or all up to the one named.
    let pending = &found[applied.len()..];
    let name_pointer = format!("{BASE}/name");
    let through_pointer = format!("{BASE}/through");
    let count = match input.through {
        None => 1,
        Some(through) if applied.iter().any(|file| file.name == through) => {
            return Err(invalid_at(publications, &through_pointer, "file-applied"));
        }
        Some(through) => pending
            .iter()
            .position(|file| file.name == through)
            .map(|last| last + 1)
            .ok_or_else(|| invalid_at(publications, &through_pointer, "file-missing"))?,
    };
    let Some(pending) = pending.get(..count) else {
        return Err(invalid_at(publications, &name_pointer, "file-not-pending"));
    };
    if input.name.is_some_and(|name| pending[0].name != name) {
        return Err(invalid_at(publications, &name_pointer, "file-not-next"));
    }
    if count > FILES_MAX {
        return Err(invalid_at(
            publications,
            &through_pointer,
            "file-range-limit",
        ));
    }
    let pending = pending
        .iter()
        .enumerate()
        .map(|(index, file)| {
            let pointer = h::file_at(BASE, applied.len() + index);
            h::read_input(roots, &file.path, &pointer, call, publications)
                .map(|bytes| (&file.name, h::sha256(&bytes), bytes))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if input
        .expected_sha256
        .is_some_and(|expected| expected != pending[0].1)
    {
        return Err(invalid_at(
            publications,
            &format!("{BASE}/expected_sha256"),
            "sha256-mismatch",
        ));
    }
    // An observed-only run needs a deploy manifest for the applied files.
    let earlier: Vec<_> = applied
        .iter()
        .map(|file| h::Hashed {
            name: file.name.clone(),
            sha256: file.sha256.clone(),
        })
        .collect();
    let approval = match (input.manifest, fixed.approved) {
        (None, true) => None,
        (None, false) => return Err(conflict(publications, "wrangler.approval-required")),
        (Some(path), approved) => {
            let pointer = format!("{BASE}/applied_manifest_path");
            let path = crate::drafts::path(&path.0)
                .filter(|path| !path.segments.is_empty())
                .ok_or_else(|| invalid_at(publications, &pointer, "path"))?;
            let manifest_bytes = h::read_input(roots, &path, &pointer, call, publications)?;
            let checked = h::manifest(&manifest_bytes).and_then(|manifest| {
                h::approve(
                    &manifest,
                    &database.account_id,
                    &database.database_id,
                    &earlier,
                )
                .map(|()| manifest)
            });
            let manifest = checked.map_err(|refused| {
                invalid_at(
                    publications,
                    &h::rebase(BASE, &refused.pointer),
                    refused.rule,
                )
            })?;
            if approved {
                None
            } else {
                Some(freeze(
                    "migra.data",
                    json!({"kind": APPROVAL, "format_revision": 1, "binding": fixed.binding_ref,
                        "manifest": {"digest": migra_contracts::codec::sha256(&manifest_bytes),
                            "source_revision": manifest.source_revision},
                        "applied": earlier.iter()
                            .map(|file| json!({"name": file.name, "sha256": file.sha256}))
                            .collect::<Vec<_>>()}),
                )?)
            }
        }
    };
    // The live ledger and schema must still be the fixed history.
    let ledgers: Vec<String> =
        crate::history_input::adopted_ledgers(registry, stores, &key, call, publications)
            .await?
            .into_iter()
            .map(|ledger| ledger.table)
            .collect();
    if !ledgers
        .iter()
        .any(|ledger| ledger.eq_ignore_ascii_case(&table))
    {
        return Err(invalid());
    }
    let mut spec = crate::history_table::sqlite_spec(&h::spec(&table)).ok_or_else(invalid)?;
    spec.sequence = true;
    let observed = read::observe_ledgers(project, selected, &[spec.clone()], publications)
        .await?
        .pop()
        .ok_or_else(invalid)?
        .map_err(|_| conflict(publications, "adoption.ledger-shape"))?;
    let subject = CredentialTarget::Unresolved {
        target: read::target(prepared, selected, scope)?,
    };
    let live = prepared.observe_catalog(context, auth, subject).await?;
    let attached: Vec<_> = live
        .objects
        .iter()
        .filter(|entry| entry.table.eq_ignore_ascii_case(&table))
        .collect();
    h::shape(&observed.definition, &attached)
        .map_err(|_| conflict(publications, "wrangler.ledger-shape"))?;
    if observed.rows.len() != applied.len()
        || observed
            .rows
            .iter()
            .zip(&observed.canonical)
            .zip(applied)
            .any(|((row, canonical), fixed)| {
                use migra_sqlite_schema::ledger::Cell;
                !matches!(
                    (row.first(), row.get(1)),
                    (Some(Cell::Integer(id)), Some(Cell::Text(name)))
                        if id.parse() == Ok(fixed.id) && *name == fixed.name
                ) || fixed
                    .canonical
                    .as_ref()
                    .is_some_and(|known| known != canonical)
            })
    {
        return Err(conflict(publications, "wrangler.ledger-drift"));
    }
    let sequence = observed.sequence.clone().ok_or_else(invalid)?;
    let business = live.business(&ledgers);
    if !business.unsupported.is_empty() || !h::same_schema(&business, &fixed.schema) {
        return Err(conflict(publications, "adoption.schema-drift"));
    }
    // Replay the files on the fixed schema, with every adopted ledger kept.
    let mut replay = Shadow::empty().map_err(|_| invalid())?;
    replay
        .load(&fixed.schema.objects)
        .map_err(|_| conflict(publications, "wrangler.schema-restore"))?;
    let mut files = vec![];
    let mut left = None;
    for (index, (name, sha256, bytes)) in pending.into_iter().enumerate() {
        let pointer = h::file_at(BASE, applied.len() + index);
        let report = replay
            .apply(&bytes, &ledgers)
            .map_err(|refusal| invalid_at(publications, &pointer, refusal_rule(refusal.reason)))?;
        if index == 0 && !h::same_schema(&report.before, &fixed.schema) {
            return Err(conflict(publications, "wrangler.schema-restore"));
        }
        // The batch compares every object the files leave.
        if !report.after.unsupported.is_empty() {
            return Err(invalid_at(publications, &pointer, "file-schema"));
        }
        let cascades = cascades(&report, input.allow_cascade);
        // A counted child must still exist after the file.
        for item in preserved(&cascades) {
            if !report
                .after
                .objects
                .iter()
                .any(|entry| entry.kind == "table" && entry.name.eq_ignore_ascii_case(&item.child))
            {
                return Err(invalid_at(publications, &pointer, "cascade-child-dropped"));
            }
        }
        files.push(s::EarlierFile {
            name: name.clone(),
            sha256,
            text: String::from_utf8(bytes).map_err(|_| invalid())?,
            statements: report
                .statements
                .into_iter()
                .map(|statement| s::FileStatement {
                    line: statement.position.line as u64,
                    column: statement.position.column as u64,
                    sql: statement.sql,
                    releases_deferral: statement.kind == shadow::Kind::DeferForeignKeys(false),
                    checked: statement.checked,
                })
                .collect(),
            checked: report.checked,
            cascades,
        });
        left = Some(report.after);
    }
    let left = left.ok_or_else(invalid)?;
    for (index, allowed) in input.allow_cascade.iter().enumerate() {
        if !files
            .iter()
            .flat_map(|file| &file.cascades)
            .any(|pair| pair.child.eq_ignore_ascii_case(allowed))
        {
            return Err(invalid_at(
                publications,
                &format!("{BASE}/allow_cascade/{index}"),
                "cascade-unknown",
            ));
        }
    }
    let max_id = observed.rows.last().and_then(|row| match row.first() {
        Some(migra_sqlite_schema::ledger::Cell::Integer(id)) => id.parse().ok(),
        _ => None,
    });
    let seq = match &sequence {
        Some(value) => Some(value.parse::<i64>().map_err(|_| invalid())?),
        None => None,
    };
    let first_id = batch::next_id(max_id, seq);
    let last_id = first_id.and_then(|id| id.checked_add(i64::try_from(count).ok()? - 1));
    let (Some(first_id), Some(last_id)) = (first_id, last_id) else {
        return Err(conflict(publications, "wrangler.ledger-id"));
    };
    // The rows these files add have no canonical text until they are read
    // again; data documents carry no `null`, so the field is left out.
    let added: Vec<_> = files
        .iter()
        .zip(first_id..)
        .map(|(file, id)| json!({"id": id.to_string(), "name": file.name, "sha256": file.sha256}))
        .collect();
    let last = files.pop().ok_or_else(invalid)?;
    // Freeze the files, the schema after them and the ledger they leave.
    let paged = |value, parts: &[&str]| {
        let parts: Vec<_> = parts.iter().map(|part| (*part).to_owned()).collect();
        crate::data_pages::freeze(registry, value, &parts, publications)
    };
    let source = paged(
        json!({"kind": SQL_FILE, "format_revision": 1, "name": last.name, "text": last.text}),
        &["/text"],
    )?;
    let after = crate::data_pages::freeze(
        registry,
        plan::adoption_schema(&left),
        &crate::data_pages::catalog("/catalog"),
        publications,
    )?;
    let mut prefix_entries: Vec<_> = applied
        .iter()
        .zip(&observed.canonical)
        .map(|(file, canonical)| {
            json!({"id": file.id.to_string(), "name": file.name, "sha256": file.sha256,
                "canonical": canonical})
        })
        .collect();
    prefix_entries.extend(added);
    let mut prefix = json!({"kind": PREFIX, "format_revision": 1, "binding": fixed.binding_ref,
        "table": table, "entries": prefix_entries});
    if !files.is_empty() {
        prefix["files"] = serde_json::to_value(&files).map_err(|_| invalid())?;
    }
    let prefix = paged(prefix, &["/entries", "/files"])?;
    let catalog_entries = |entries: &[&Entry]| -> Vec<s::CatalogEntry> {
        entries
            .iter()
            .map(|entry| s::CatalogEntry {
                kind: entry.kind.clone(),
                name: entry.name.clone(),
                table: entry.table.clone(),
                sql: entry.sql.clone(),
            })
            .collect()
    };
    let payload = s::MigrationFile {
        kind: s::MigrationFileKind::File,
        format_revision: 1,
        source_type: WRANGLER_D1.into(),
        binding: fixed.binding_ref.clone(),
        file: s::FileSource {
            name: last.name,
            sha256: last.sha256,
            source: source.artifact().clone(),
        },
        mode: match input.mode {
            Some(WranglerApplyMode::Online) => s::FileMode::Online,
            Some(WranglerApplyMode::Maintenance) => s::FileMode::Maintenance,
            None => s::FileMode::Unspecified,
        },
        statements: last.statements,
        checked: last.checked,
        before: fixed.schema_ref.clone(),
        after: after.artifact().clone(),
        ledger: s::FileLedger {
            table,
            objects: catalog_entries(&attached),
            rows: observed.canonical.clone(),
            sequence,
            next_id: last_id.to_string(),
        },
        protected: ledgers,
        cascades: last.cascades,
        allow_cascade: input.allow_cascade.to_vec(),
        approval: approval.as_ref().map(|item| item.artifact().clone()),
        prefix: prefix.artifact().clone(),
    };
    let loaded = Loaded {
        payload,
        earlier: files,
        before: fixed.schema.clone(),
        after: left,
    };
    // One request carries all the files; they are never split. A range names
    // the first file that has no room, so that a shorter one can be planned.
    if !loaded.fits(count) {
        let full = (1..count).find(|fewer| !loaded.fits(*fewer));
        let index = full.unwrap_or(count) - 1;
        if index == 0 {
            return Err(publications.error(ErrorCode::BudgetExceeded, "wrangler.batch-limit"));
        }
        let pointer = h::file_at(BASE, applied.len() + index);
        return Err(invalid_at(publications, &pointer, "file-range-limit"));
    }
    let payload_artifact = paged(
        serde_json::to_value(&loaded.payload).map_err(|_| invalid())?,
        &["/statements", "/checked", "/ledger/rows", "/ledger/objects"],
    )?;
    let authored = d::Operation {
        r#type: d::Name(batch::OPERATION.into()),
        version: d::PositiveInt(1),
        schema: operation_schema,
        resource: d::Name(selected.selected.resource.clone()),
        payload: d::SchemaBoundPayload {
            schema: payload_schema,
            template: payload_artifact.artifact().clone(),
            bindings: Default::default(),
        },
        effects: vec![],
        transaction: d::TransactionRequirement::Required,
        completion: d::CompletionRequirement::EffectReceipt,
        recovery: d::RecoveryContract::TransactionReceipt { receipt_schema },
        output: None,
        required_capabilities: vec![],
    };
    let mut material: Vec<_> = source.into_material().collect();
    material.extend(after.into_material());
    material.extend(prefix.into_material());
    material.extend(approval);
    material.extend(payload_artifact.pages);
    Ok(Planned {
        binding: fixed.binding_ref,
        payload: payload_artifact.parent,
        authored,
        material,
    })
}

fn cascade_views(cascades: &[s::Cascade]) -> Vec<CascadeView> {
    (cascades.iter())
        .map(|pair| CascadeView {
            parent: pair.parent.clone(),
            child: pair.child.clone(),
            action: match pair.action {
                s::CascadeAction::Cascade => w::cli::CascadeAction::Cascade,
                s::CascadeAction::SetNull => w::cli::CascadeAction::SetNull,
                s::CascadeAction::SetDefault => w::cli::CascadeAction::SetDefault,
            },
            allowed: pair.allowed,
        })
        .collect()
}

/// What `plan show` reports of the fixed files.
pub(crate) async fn view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<ExternalFileView, PortError> {
    let loaded = Loaded::load(registry, stores, reference, call, publications).await?;
    let recorded = loaded.files().ok_or_else(|| corrupt(publications))?;
    let payload = &loaded.payload;
    let sources = (loaded.earlier.iter())
        .map(|file| (&file.sha256, &file.cascades))
        .chain([(&payload.file.sha256, &payload.cascades)]);
    let files: Vec<_> = (recorded.iter().zip(sources))
        .map(|(file, (sha256, cascades))| ExternalFileEntry {
            name: file.name.into(),
            sha256: sha256.clone(),
            ledger_id: w::UInt64Decimal(file.id.to_string()),
            statement_count: w::UInt64Decimal(file.statements.len().to_string()),
            cascades: cascade_views(cascades),
        })
        .collect();
    let payload = loaded.payload;
    Ok(ExternalFileView {
        payload_ref: reference.clone(),
        source_type: payload.source_type,
        file_name: payload.file.name,
        sha256: payload.file.sha256,
        mode: file_mode(payload.mode),
        // A plan needs an approved run; the first one records the approval.
        approval: WranglerApproval::Matched,
        approval_recorded: payload.approval.is_some(),
        ledger_id: w::UInt64Decimal(payload.ledger.next_id),
        statement_count: w::UInt64Decimal(payload.statements.len().to_string()),
        schema_ref: payload.after,
        cascades: cascade_views(&payload.cascades),
        allow_cascade: payload.allow_cascade,
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(kind: &str) -> ArtifactRef {
        ArtifactRef {
            kind: kind.into(),
            format_revision: 1,
            digest: w::Digest(format!("sha256:{}", "0".repeat(64))),
            byte_length: w::UInt64Decimal("1".into()),
        }
    }

    fn pair(child: &str, action: s::CascadeAction, allowed: bool) -> s::Cascade {
        s::Cascade {
            parent: "parent".into(),
            child: child.into(),
            action,
            line: 1,
            column: 1,
            columns: vec![s::KeyColumn {
                name: "p".into(),
                default: Some("0".into()),
            }],
            allowed,
        }
    }

    fn loaded(cascades: Vec<s::Cascade>) -> Loaded {
        let table = |name: &str| Entry {
            kind: "table".into(),
            name: name.into(),
            table: name.into(),
            sql: Some(format!("CREATE TABLE {name} (id INTEGER)")),
        };
        let catalog = |names: &[&str]| Catalog {
            format_revision: 1,
            objects: names.iter().map(|name| table(name)).collect(),
            columns: vec![],
            indexes: vec![],
            foreign_keys: vec![],
            unsupported: vec![],
        };
        Loaded {
            payload: s::MigrationFile {
                kind: s::MigrationFileKind::File,
                format_revision: 1,
                source_type: WRANGLER_D1.into(),
                binding: reference("migra.data"),
                file: s::FileSource {
                    name: "0002_b.sql".into(),
                    sha256: "a".repeat(64),
                    source: reference("migra.data"),
                },
                mode: s::FileMode::Maintenance,
                statements: vec![
                    s::FileStatement {
                        line: 1,
                        column: 1,
                        sql: "PRAGMA defer_foreign_keys = ON".into(),
                        releases_deferral: false,
                        checked: vec![],
                    },
                    s::FileStatement {
                        line: 2,
                        column: 1,
                        sql: "CREATE TABLE b (id INTEGER REFERENCES a)".into(),
                        releases_deferral: false,
                        checked: vec![],
                    },
                    s::FileStatement {
                        line: 3,
                        column: 1,
                        sql: "PRAGMA defer_foreign_keys = OFF".into(),
                        releases_deferral: true,
                        checked: vec!["b".into()],
                    },
                ],
                checked: vec!["b".into()],
                before: reference("migra.data"),
                after: reference("migra.data"),
                ledger: s::FileLedger {
                    table: "d1_migrations".into(),
                    objects: vec![],
                    rows: vec!["[\"integer\",\"1\"]".into()],
                    sequence: Some("1".into()),
                    next_id: "2".into(),
                },
                protected: vec!["d1_migrations".into()],
                cascades,
                allow_cascade: vec![],
                approval: Some(reference("migra.data")),
                prefix: reference("migra.data"),
            },
            earlier: vec![],
            before: catalog(&["a"]),
            after: catalog(&["a", "b"]),
        }
    }

    /// Data documents carry no `null`: a constraint index, a ledger without a
    /// sequence row and a key without a default leave their fields out.
    #[test]
    fn a_payload_without_optional_values_freezes_as_data() {
        let registry = BuiltinRegistry::load(|cause| CodecError {
            code: cause.code,
            diagnostics: vec![],
        })
        .unwrap();
        let mut child = pair("child", s::CascadeAction::SetNull, false);
        child.columns = vec![s::KeyColumn {
            name: "p".into(),
            default: None,
        }];
        let mut payload = loaded(vec![child]).payload;
        payload.ledger.sequence = None;
        payload.ledger.objects = vec![s::CatalogEntry {
            kind: "index".into(),
            name: "sqlite_autoindex_d1_migrations_1".into(),
            table: "d1_migrations".into(),
            sql: None,
        }];
        let value = serde_json::to_value(&payload).unwrap();
        fn has_null(value: &Value) -> bool {
            match value {
                Value::Null => true,
                Value::Array(items) => items.iter().any(has_null),
                Value::Object(fields) => fields.values().any(has_null),
                _ => false,
            }
        }
        assert!(!has_null(&value), "{value}");
        let frozen = w::codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &value).unwrap();
        let reference = w::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: frozen.digest,
            byte_length: w::UInt64Decimal(frozen.bytes.len().to_string()),
        };
        migra_contracts::protocol::ProtocolCodec::new(&registry)
            .freeze_artifact(&reference, &frozen.bytes, crate::build_artifacts::limits())
            .unwrap();
        assert_eq!(
            serde_json::from_value::<s::MigrationFile>(value).unwrap(),
            payload
        );
    }

    #[test]
    fn counted_children_merge_per_table_and_skip_allowed_ones() {
        use s::CascadeAction::*;
        let counted = preserved(&[
            pair("set_null", SetNull, false),
            pair("set_null", SetDefault, false),
            pair("deleted", SetNull, false),
            pair("deleted", Cascade, false),
            pair("allowed", Cascade, true),
        ]);
        assert_eq!(counted.len(), 2);
        assert_eq!(counted[0].child, "set_null");
        // SET NULL counts non-null keys; SET DEFAULT keys off their default.
        assert_eq!(
            counted[0].columns,
            Some(vec![("p".into(), None), ("p".into(), Some("0".into()))])
        );
        // A deleting pair counts every row of the child.
        assert_eq!(counted[1].child, "deleted");
        assert_eq!(counted[1].columns, None);
    }

    #[test]
    fn the_batch_checks_before_the_file_and_records_the_row_after_it() {
        let file = loaded(vec![]);
        let (before, body) = file.batch().unwrap();
        // The business schema, the ledger objects, its rows and sequence.
        assert!(before.len() >= 3, "{before:?}");
        let sql: Vec<_> = body
            .iter()
            .map(|statement| statement.sql.as_str())
            .collect();
        let at = |needle: &str| {
            sql.iter()
                .position(|sql| sql.contains(needle))
                .unwrap_or_else(|| panic!("{needle}: {sql:#?}"))
        };
        let created = at("CREATE TABLE b");
        let released = at("defer_foreign_keys = OFF");
        let recorded = at("INSERT INTO main.\"d1_migrations\"");
        assert!(created < released && released < recorded, "{sql:#?}");
        // A foreign key check of the planned tables comes right before the
        // deferral ends and after the file.
        let checks: Vec<_> = body
            .iter()
            .enumerate()
            .filter(|(_, statement)| statement.sql.contains("pragma_foreign_key_check(t.value)"))
            .map(|(index, statement)| (index, statement.params.clone()))
            .collect();
        assert_eq!(checks.len(), 2, "{sql:#?}");
        assert!(checks[0].0 < released && released < checks[1].0);
        assert!(
            checks
                .iter()
                .all(|(_, params)| params == &["[\"b\"]".to_owned()])
        );
        assert!(
            !sql.iter()
                .any(|sql| sql.contains("FROM pragma_foreign_key_check)"))
        );
        assert!(!sql.iter().any(|sql| sql.contains(batch::CASCADE_WATCH)));
        assert!(
            body.iter()
                .any(|statement| statement.params.contains(&"0002_b.sql".to_owned()))
        );
    }

    #[test]
    fn earlier_files_come_with_their_rows_and_keep_to_one_request() {
        let mut file = loaded(vec![]);
        file.payload.ledger.next_id = "4".into();
        let made = |name: &str, bytes: usize| s::EarlierFile {
            name: name.into(),
            sha256: "b".repeat(64),
            text: String::new(),
            statements: vec![s::FileStatement {
                line: 1,
                column: 1,
                sql: format!("CREATE TABLE {name} (id /*{}*/)", "-".repeat(bytes)),
                releases_deferral: false,
                checked: vec![],
            }],
            checked: vec![],
            cascades: vec![],
        };
        let row = |id: &str, name: &str, sha256: &str| json!({"id":id,"name":name,"sha256":sha256.repeat(64)});
        let mut prefix = json!({"entries": [row("1", "0001_a.sql", "0"), row("2", "one", "b"),
            row("3", "two", "b"), row("4", "0002_b.sql", "a")]});
        // Every row belongs to a file, so a plan without the list is refused.
        assert!(earlier(&file.payload, &prefix).is_none());
        prefix["files"] = json!([made("one", 0), made("two", 0)]);
        file.earlier = earlier(&file.payload, &prefix).unwrap();
        let files = file.files().unwrap();
        let rows: Vec<_> = files.iter().map(|file| (file.id, file.name)).collect();
        assert_eq!(rows, [(2, "one"), (3, "two"), (4, "0002_b.sql")]);
        prefix["files"] = json!([made("two", 0), made("one", 0)]);
        assert!(earlier(&file.payload, &prefix).is_none());

        assert!(file.fits(3));
        let wide = migra_sqlite_schema::MAX_SQL_BYTES - 1_000;
        file.earlier = (0..30).map(|at| made(&format!("t{at}"), wide)).collect();
        file.payload.ledger.next_id = "32".into();
        assert!(file.fits(10) && !file.fits(31));
        file.earlier = vec![made("one", wide + 1_000)];
        assert!(!file.fits(1));
    }

    #[test]
    fn a_counted_child_is_watched_and_dropped_inside_the_batch() {
        let (_, body) = loaded(vec![pair("child", s::CascadeAction::Cascade, false)])
            .batch()
            .unwrap();
        let watch: Vec<_> = body
            .iter()
            .filter(|statement| statement.sql.contains(batch::CASCADE_WATCH))
            .map(|statement| statement.sql.as_str())
            .collect();
        assert!(
            watch.first().unwrap().starts_with("CREATE TABLE"),
            "{watch:#?}"
        );
        assert!(
            watch.iter().any(|sql| sql.starts_with("CREATE TRIGGER"))
                && watch.iter().any(|sql| sql.starts_with("DROP TRIGGER")),
            "{watch:#?}"
        );
        assert!(
            watch.last().unwrap().starts_with("DROP TABLE"),
            "{watch:#?}"
        );
        // The child table itself is never counted.
        assert!(
            !body
                .iter()
                .any(|statement| statement.sql.contains("count(*) FROM main.\"child\""))
        );
        let (_, body) = loaded(vec![pair("child", s::CascadeAction::Cascade, true)])
            .batch()
            .unwrap();
        assert!(
            !body
                .iter()
                .any(|statement| statement.sql.contains(batch::CASCADE_WATCH))
        );
    }
}
