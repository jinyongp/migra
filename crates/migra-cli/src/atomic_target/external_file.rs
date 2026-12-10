//! The pending files of an adopted Wrangler binding: fix one of them in a
//! plan, show it, and turn the fixed payload into the guarded effect batch.
//!
//! The history a plan continues is the adoption's ledger rows and business
//! schema, or the ledger prefix and schema the latest committed file left.
//! Each plan checks the earlier files' names and bytes against it, observes
//! the live ledger and schema, replays the file on a shadow of the fixed
//! schema, and fixes everything the batch compares.
use super::*;
use crate::{
    build_artifacts as objects, history_wrangler as h, local_project_session::ProjectCommand,
};
use migra_adapter_sqlite::shadow::{self, Shadow};
use migra_contracts::{
    ArtifactRef,
    cli::{CascadeView, ExternalFileMode, ExternalFileView, WranglerApplyMode, WranglerApproval},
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

pub(crate) struct Input<'a> {
    pub name: &'a str,
    pub expected_sha256: Option<&'a str>,
    pub mode: Option<WranglerApplyMode>,
    pub manifest: Option<&'a w::cli::PathInput>,
    pub allow_cascade: &'a [String],
}

/// A fixed file, ready for the plan publication.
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

fn conflict(publications: &Publications, label: &'static str) -> PortError {
    publications.error(ErrorCode::Conflict, label)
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

fn history_key(owner: &Owner) -> w::HistoryKey {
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
    let (adoption, receipt, unsettled) =
        crate::live_status::external_file_history(registry, stores, call, key, publications)
            .await?;
    if unsettled {
        return Err(conflict(publications, "wrangler.run-unresolved"));
    }
    let adoption = adoption.ok_or_else(|| conflict(publications, "wrangler.not-adopted"))?;
    fixed_from(registry, stores, &adoption, receipt, call, publications)
        .await?
        .ok_or_else(|| conflict(publications, "wrangler.binding-missing"))
}

/// The fixed history of an adoption's Wrangler binding after `receipt`, the
/// latest committed file; `None` when the adoption read no binding.
async fn fixed_from<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    adoption: &ArtifactRef,
    receipt: Option<x::PlanRunReceipt>,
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
    if let Some(receipt) = receipt {
        let committed = receipt.external_file.ok_or_else(invalid)?;
        let prefix = data(
            registry,
            stores,
            &committed.ledger_prefix,
            call,
            publications,
        )
        .await?;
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
        let schema = data(registry, stores, &committed.schema, call, publications).await?;
        return Ok(Some(Fixed {
            binding_ref,
            binding,
            applied,
            schema: schema_catalog(&schema).ok_or_else(invalid)?,
            schema_ref: committed.schema,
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

/// The Wrangler history an adoption continues after `receipt`, the latest
/// committed file; `None` when the adoption read no Wrangler binding.
pub(crate) async fn continued<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    adoption: &ArtifactRef,
    receipt: Option<x::PlanRunReceipt>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<Continued>, PortError> {
    let Some(fixed) = fixed_from(registry, stores, adoption, receipt, call, publications).await?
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

/// The Wrangler source of a fixed plan: the history it continues and the
/// file it runs.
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
    let entries = prefix["entries"].as_array().ok_or_else(invalid)?;
    // The last entry is the row the plan adds.
    let [earlier @ .., _] = entries.as_slice() else {
        return Err(invalid());
    };
    let last_applied = match earlier.last() {
        Some(entry) => w::Nullable::Value(w::cli::WranglerLedgerEntry {
            id: w::UInt64Decimal(entry["id"].as_str().ok_or_else(invalid)?.into()),
            name: entry["name"].as_str().ok_or_else(invalid)?.into(),
        }),
        None => w::Nullable::Null,
    };
    Ok(w::cli::WranglerSourceView {
        binding_ref: payload.binding,
        // A plan needs an approved run.
        trust: WranglerApproval::Matched,
        last_applied,
        next: Some(w::cli::WranglerNextFile {
            name: payload.file.name,
            sha256: payload.file.sha256,
            mode: file_mode(payload.mode),
        }),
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
        Reason::ForeignKey => "file-foreign-key",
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

/// The payload with the schemas it names, as the batch needs them.
pub(crate) struct Loaded {
    pub payload: s::MigrationFile,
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
        Ok(Self {
            before: schema_catalog(&before).ok_or_else(invalid)?,
            after: schema_catalog(&after).ok_or_else(invalid)?,
            payload,
        })
    }

    fn spec(&self) -> Option<migra_sqlite_schema::ledger::Spec> {
        let mut spec = crate::history_table::sqlite_spec(&h::spec(&self.payload.ledger.table))?;
        spec.sequence = true;
        Some(spec)
    }

    /// The conditions before the file and the guarded body after them.
    pub(crate) fn batch(&self) -> Option<(Vec<Condition>, Vec<migra_sqlite_schema::Statement>)> {
        let payload = &self.payload;
        let spec = self.spec()?;
        let ledger_objects = entries(&payload.ledger.objects);
        let next_id = payload.ledger.next_id.parse().ok()?;
        let recorded = batch::Recorded {
            spec: &spec,
            key: "id",
            name_column: "name",
            before: &payload.ledger.rows,
            sequence: payload.ledger.sequence.as_deref(),
            next_id,
            name: &payload.file.name,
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
        let statements: Vec<_> = payload
            .statements
            .iter()
            .map(|statement| batch::FileStatement {
                sql: &statement.sql,
                releases_deferral: statement.releases_deferral,
                checked: &statement.checked,
            })
            .collect();
        let body = batch::body(
            &statements,
            &payload.checked,
            &preserved(&payload.cascades),
            &recorded,
            after,
        )
        .ok()?;
        Some((before, body))
    }

    /// What the receipt keeps for the next plan.
    pub(crate) fn receipt(&self) -> x::ExternalFileReceipt {
        let payload = &self.payload;
        x::ExternalFileReceipt {
            source_type: d::Name(payload.source_type.clone()),
            file_name: payload.file.name.clone(),
            sha256: payload.file.sha256.clone(),
            mode: d::Name(mode_name(payload.mode).into()),
            ledger_prefix: payload.prefix.clone(),
            schema: payload.after.clone(),
            allow_cascade: payload.allow_cascade.clone(),
            approval: payload.approval.clone(),
        }
    }
}

fn mode_name(mode: s::FileMode) -> &'static str {
    match mode {
        s::FileMode::Online => "online",
        s::FileMode::Maintenance => "maintenance",
        s::FileMode::Unspecified => "unspecified",
    }
}

/// Fix the next pending file of the adopted Wrangler binding.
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
    let next = applied.len();
    let mut hashed = vec![];
    for (index, file) in found.iter().take(next + 1).enumerate() {
        let pointer = h::file_at(BASE, index);
        let bytes = h::read_input(roots, &file.path, &pointer, call, publications)?;
        if let Some(earlier) = applied.get(index) {
            if earlier.name != file.name {
                return Err(invalid_at(publications, &pointer, "file-order"));
            }
            if earlier.sha256 != h::sha256(&bytes) {
                return Err(invalid_at(publications, &pointer, "file-changed"));
            }
        }
        hashed.push((file.name.clone(), bytes));
    }
    if hashed.len() < next {
        return Err(invalid_at(
            publications,
            &h::file_at(BASE, hashed.len()),
            "file-missing",
        ));
    }
    let name_pointer = format!("{BASE}/name");
    let Some((name, bytes)) = hashed.get(next) else {
        return Err(invalid_at(publications, &name_pointer, "file-not-pending"));
    };
    if name != input.name {
        return Err(invalid_at(publications, &name_pointer, "file-not-next"));
    }
    let sha256 = h::sha256(bytes);
    if input
        .expected_sha256
        .is_some_and(|expected| expected != sha256)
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
    // Replay the file on the fixed schema, with every adopted ledger kept.
    let file_pointer = h::file_at(BASE, next);
    let mut replay = Shadow::empty().map_err(|_| invalid())?;
    replay
        .load(&fixed.schema.objects)
        .map_err(|_| conflict(publications, "wrangler.schema-restore"))?;
    let report = replay
        .apply(bytes, &ledgers)
        .map_err(|refusal| invalid_at(publications, &file_pointer, refusal_rule(refusal.reason)))?;
    if !h::same_schema(&report.before, &fixed.schema) {
        return Err(conflict(publications, "wrangler.schema-restore"));
    }
    // The batch compares every object the file leaves.
    if !report.after.unsupported.is_empty() {
        return Err(invalid_at(publications, &file_pointer, "file-schema"));
    }
    for (index, allowed) in input.allow_cascade.iter().enumerate() {
        if !report
            .cascades
            .iter()
            .any(|pair| pair.child.eq_ignore_ascii_case(allowed))
        {
            return Err(invalid_at(
                publications,
                &format!("{BASE}/allow_cascade/{index}"),
                "cascade-unknown",
            ));
        }
    }
    let cascades: Vec<_> = report
        .cascades
        .iter()
        .map(|pair| s::Cascade {
            parent: pair.parent.clone(),
            child: pair.child.clone(),
            action: action(pair.action),
            line: pair.position.line as u64,
            column: pair.position.column as u64,
            columns: pair
                .columns
                .iter()
                .map(|(name, default)| s::KeyColumn {
                    name: name.clone(),
                    default: default.clone(),
                })
                .collect(),
            allowed: input
                .allow_cascade
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&pair.child)),
        })
        .collect();
    // A counted child must still exist after the file.
    for item in preserved(&cascades) {
        if !report
            .after
            .objects
            .iter()
            .any(|entry| entry.kind == "table" && entry.name.eq_ignore_ascii_case(&item.child))
        {
            return Err(invalid_at(
                publications,
                &file_pointer,
                "cascade-child-dropped",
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
    let next_id =
        batch::next_id(max_id, seq).ok_or_else(|| conflict(publications, "wrangler.ledger-id"))?;
    // Freeze the file, the schema after it and the ledger it leaves.
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let source = freeze(
        "migra.data",
        json!({"kind": SQL_FILE, "format_revision": 1, "name": name, "text": text}),
    )?;
    let after = crate::data_pages::freeze(
        registry,
        plan::adoption_schema(&report.after),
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
    // The row this file adds has no canonical text until it is read again;
    // data documents carry no `null`, so the field is left out.
    prefix_entries.push(json!({"id": next_id.to_string(), "name": name, "sha256": sha256}));
    let prefix = freeze(
        "migra.data",
        json!({"kind": PREFIX, "format_revision": 1, "binding": fixed.binding_ref,
            "table": table, "entries": prefix_entries}),
    )?;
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
            name: name.clone(),
            sha256,
            source: source.artifact().clone(),
        },
        mode: match input.mode {
            Some(WranglerApplyMode::Online) => s::FileMode::Online,
            Some(WranglerApplyMode::Maintenance) => s::FileMode::Maintenance,
            None => s::FileMode::Unspecified,
        },
        statements: report
            .statements
            .iter()
            .map(|statement| s::FileStatement {
                line: statement.position.line as u64,
                column: statement.position.column as u64,
                sql: statement.sql.clone(),
                releases_deferral: statement.kind == shadow::Kind::DeferForeignKeys(false),
                checked: statement.checked.clone(),
            })
            .collect(),
        checked: report.checked.clone(),
        before: fixed.schema_ref.clone(),
        after: after.artifact().clone(),
        ledger: s::FileLedger {
            table,
            objects: catalog_entries(&attached),
            rows: observed.canonical.clone(),
            sequence,
            next_id: next_id.to_string(),
        },
        protected: ledgers,
        cascades,
        allow_cascade: input.allow_cascade.to_vec(),
        approval: approval.as_ref().map(|item| item.artifact().clone()),
        prefix: prefix.artifact().clone(),
    };
    let loaded = Loaded {
        payload: payload.clone(),
        before: fixed.schema.clone(),
        after: report.after.clone(),
    };
    // One request carries the whole file; it is never split.
    let (before, body) = loaded
        .batch()
        .ok_or_else(|| publications.error(ErrorCode::BudgetExceeded, "wrangler.batch-limit"))?;
    let mut bytes_sent = FENCE_BYTES;
    for statement in body.iter().chain(
        before
            .iter()
            .map(|(condition, params)| {
                migra_sqlite_schema::Statement::new(condition.clone(), params.clone())
            })
            .collect::<Vec<_>>()
            .iter(),
    ) {
        if !statement.within_limits() {
            return Err(publications.error(ErrorCode::BudgetExceeded, "wrangler.batch-limit"));
        }
        bytes_sent += serde_json::to_vec(statement).map_err(|_| invalid())?.len();
    }
    if bytes_sent > migra_sqlite_schema::MAX_REQUEST_BYTES {
        return Err(publications.error(ErrorCode::BudgetExceeded, "wrangler.batch-limit"));
    }
    let payload_artifact = freeze(
        "migra.data",
        serde_json::to_value(&payload).map_err(|_| invalid())?,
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
    let mut material = vec![source];
    material.extend(after.into_material());
    material.push(prefix);
    material.extend(approval);
    Ok(Planned {
        binding: fixed.binding_ref,
        payload: payload_artifact,
        authored,
        material,
    })
}

/// What `plan show` reports of a fixed file.
pub(crate) async fn view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<ExternalFileView, PortError> {
    let value = data(registry, stores, reference, call, publications).await?;
    let payload: s::MigrationFile =
        serde_json::from_value(value).map_err(|_| corrupt(publications))?;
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
        cascades: payload
            .cascades
            .iter()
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
            .collect(),
        allow_cascade: payload.allow_cascade,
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
        // The receipt keeps what the next plan continues from.
        let receipt = file.receipt();
        assert_eq!(receipt.file_name, "0002_b.sql");
        assert_eq!(receipt.mode.0, "maintenance");
        assert_eq!(receipt.schema, file.payload.after);
        assert_eq!(receipt.ledger_prefix, file.payload.prefix);
        assert!(receipt.approval.is_some());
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
