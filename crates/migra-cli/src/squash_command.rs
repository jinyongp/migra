//! Explicit catalog lifecycle for exact preservation packages.
use crate::{
    archive_file, artifact_command, build_artifacts as objects, environment_outcome::Progress,
    initialization_command::Publications, squash_history, squash_package,
};
use migra_app::{
    foundation::{CallContext, PortError, UseCaseContext},
    planning::{ProjectRequestRecord, ProjectRequestState, ProjectRequestWorkflow},
    storage::{ProjectRecordRead, ProjectRequestEntry, ProjectRequestReserve},
};
use migra_contracts::{
    self as w, ConditionStatus, Nullable, OpaqueId, Revision,
    cli::{
        ArtifactInput, CheckResult, FormatRevisionOne, GateResult, MutationDisposition,
        MutationResult, SquashCreateInput, SquashEntryView, SquashLifecycle, SquashMode,
        SquashPackageKind, SquashPackageRecord, SquashReverseView, SquashView,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d,
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::{ProjectRecord, ProjectRecordKey, StoreOperationResult},
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_store::management::LocalManagementStore;

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "squash.retained-package")
}

pub(crate) struct Stored {
    pub(crate) catalog: ProjectRecord,
    pub(crate) record: SquashPackageRecord,
    manifest: d::SquashManifest,
    schema: w::SchemaRef,
}

impl Stored {
    fn view(self) -> SquashView {
        let record = self.record;
        SquashView {
            id: record.id,
            candidate: record.manifest.clone(),
            manifest: record.manifest,
            manifest_schema: self.schema,
            source_graph_revision: self.manifest.source_catalog_revision,
            originals: self.manifest.source_artifacts,
            entries: record.routes,
            reverse: self
                .manifest
                .reverse_checkpoints
                .into_iter()
                .map(|checkpoint| SquashReverseView {
                    checkpoint: checkpoint.recipe.recipe,
                    closure: checkpoint
                        .required_originals
                        .into_iter()
                        .chain(checkpoint.required_data)
                        .collect(),
                })
                .collect(),
            validation: vec![record.source_graph, record.support_policy],
            lifecycle: record.lifecycle,
            catalog_revision: Nullable::Value(self.catalog.revision),
        }
    }
}

pub(crate) async fn create<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    input: &SquashCreateInput,
    request_id: &mut Option<OpaqueId>,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<SquashView, PortError> {
    let bad = || invalid(publications);
    if input.mode != SquashMode::Package {
        return Err(publications.error(ErrorCode::Unsupported, "squash.rewrite-profile"));
    }
    let operation =
        artifact_command::operation(stores, "squash-create", request_id, call, publications)?;
    let id = OpaqueId(format!(
        "squash:{}",
        &w::codec::sha256(operation.as_str().as_bytes()).0[7..]
    ));
    let meaning = w::codec::canonical_json(
        "migra/squash-request/1/jcs-rfc8785-v1",
        &serde_json::to_value(input).map_err(|_| bad())?,
    )
    .map_err(|_| bad())?
    .digest;
    if let Some(original) =
        original_write(registry, stores, &id, &operation, call, publications).await?
    {
        if original.record.meaning_digest != meaning {
            return Err(publications.error(ErrorCode::Conflict, "squash.request-meaning"));
        }
        progress.replayed = true;
        progress.completed = true;
        progress.effect = Some(w::EffectStatus::None);
        return Ok(original.view());
    }
    let from = squash_history::endpoint(registry, stores, &input.from, call, publications).await?;
    let to = squash_history::endpoint(registry, stores, &input.to, call, publications).await?;
    let range = squash_history::range(
        registry,
        stores,
        &from,
        &to,
        input.scope.as_deref().unwrap_or_default(),
        call,
        publications,
    )
    .await?;
    let package = squash_package::build(registry, stores, &range, &id, call, publications).await?;
    for document in [&package.graph, &package.support, &package.manifest]
        .into_iter()
        .chain(package.routes.iter().map(|(_, route)| route))
    {
        objects::publish(
            stores,
            registry,
            &operation,
            document,
            call,
            publications,
            progress,
        )
        .await?;
    }
    let payload = SquashPackageRecord {
        kind: SquashPackageKind::Record,
        format_revision: FormatRevisionOne(1),
        id: id.clone(),
        manifest: package.manifest.artifact().clone(),
        source_graph: package.graph.artifact().clone(),
        originals: package.versions,
        routes: package
            .routes
            .into_iter()
            .map(|(id, route)| SquashEntryView {
                id,
                route_ref: route.artifact().clone(),
            })
            .collect(),
        lifecycle: SquashLifecycle::Prepared,
        support_policy: package.support.artifact().clone(),
        source_catalog_revision: range.source_revision,
        meaning_digest: meaning,
        archive: None,
        transition_meaning: None,
    };
    let artifact = objects::freeze(
        registry,
        "migra.squash_record",
        serde_json::to_value(payload).map_err(|_| bad())?,
        publications,
    )?;
    let stored = artifact_command::put(
        registry,
        stores,
        &operation,
        key(&id),
        &artifact,
        c::ExpectedRevision::Absent,
        call,
        publications,
        progress,
    )
    .await?;
    progress.completed = true;
    progress.effect = Some(w::EffectStatus::Complete);
    read_record(registry, stores, &id, stored, call, publications)
        .await
        .map(Stored::view)
}

pub(crate) async fn show<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<SquashView, PortError> {
    Ok(require(registry, stores, id, call, publications)
        .await?
        .view())
}

pub(crate) async fn check<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<GateResult, PortError> {
    let saved = require(registry, stores, id, call, publications).await?;
    validate(registry, stores, &saved, call, publications).await?;
    Ok(GateResult {
        checks: vec![CheckResult {
            code: "squash.original_lineage".into(),
            status: ConditionStatus::Satisfied,
            subject_ref: id.0.clone(),
            evidence_refs: vec![saved.record.manifest, saved.record.source_graph],
            diagnostics: vec![],
        }],
        checked_layers: vec!["squash.original_lineage".into()],
        unchecked_layers: vec![w::cli::UncheckedLayer {
            layer: "target_eligibility".into(),
            reason: "A target observation is required to evaluate an entry route.".into(),
        }],
    })
}

pub(crate) async fn transition<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    revision: &Revision,
    support: Option<&ArtifactInput>,
    request_id: &mut Option<OpaqueId>,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<MutationResult<SquashView>, PortError> {
    let bad = || invalid(publications);
    let mut saved = require(registry, stores, id, call, publications).await?;
    let expected = w::raw_core::revision(revision)
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "squash.catalog-revision"))?;
    let (prior, next) = if support.is_some() {
        (SquashLifecycle::Published, SquashLifecycle::Retired)
    } else {
        (SquashLifecycle::Prepared, SquashLifecycle::Published)
    };
    let operation = artifact_command::operation(
        stores,
        if support.is_some() {
            "squash-retire"
        } else {
            "squash-publish"
        },
        request_id,
        call,
        publications,
    )?;
    let meaning = w::codec::canonical_json(
        "migra/squash-transition/1/jcs-rfc8785-v1",
        &serde_json::json!({"squash_id":id,"revision":revision,"support":support}),
    )
    .map_err(|_| bad())?
    .digest;
    if let Some(original) =
        original_write(registry, stores, id, &operation, call, publications).await?
    {
        if original.record.transition_meaning.as_ref() != Some(&meaning)
            || original.record.lifecycle != next
        {
            return Err(publications.error(ErrorCode::Conflict, "squash.request-meaning"));
        }
        progress.completed = true;
        progress.replayed = true;
        progress.effect = Some(w::EffectStatus::None);
        return Ok(transition_view(original, true));
    }
    if let Some(reference) = support {
        let (observed, _) =
            artifact_command::resolve(registry, stores, reference, call, publications).await?;
        if observed != saved.record.support_policy {
            return Err(publications.error(ErrorCode::Conflict, "squash.support-policy"));
        }
    }
    if saved.record.lifecycle != prior || &saved.catalog.revision != revision {
        return Err(publications.error(ErrorCode::Conflict, "squash.catalog-revision"));
    }
    validate(registry, stores, &saved, call, publications).await?;
    if next == SquashLifecycle::Published {
        let bytes =
            archive_file::capture(registry, stores, &saved.record.manifest, call, publications)
                .await?;
        let blob = archive_file::blob_ref(&bytes);
        crate::documents::mutation::upload(
            stores,
            &operation,
            &blob,
            &bytes,
            call,
            publications,
            progress,
        )
        .await?;
        saved.record.archive = Some(blob);
    } else {
        verified_archive(registry, stores, &saved.record, call, publications).await?;
    }
    saved.record.lifecycle = next;
    saved.record.transition_meaning = Some(meaning);
    let artifact = objects::freeze(
        registry,
        "migra.squash_record",
        serde_json::to_value(&saved.record).map_err(|_| bad())?,
        publications,
    )?;
    saved.catalog = artifact_command::put(
        registry,
        stores,
        &operation,
        key(id),
        &artifact,
        c::ExpectedRevision::Exact { revision: expected },
        call,
        publications,
        progress,
    )
    .await?;
    progress.effect = Some(w::EffectStatus::Complete);
    progress.completed = true;
    Ok(transition_view(saved, false))
}

fn transition_view(saved: Stored, replayed: bool) -> MutationResult<SquashView> {
    let revision = saved.catalog.revision.clone();
    let receipt = saved.catalog.payload.clone();
    MutationResult {
        resource: Nullable::Value(saved.view()),
        revision: Nullable::Value(revision),
        disposition: MutationDisposition::Committed,
        replayed,
        receipt_ref: Nullable::Value(receipt),
        recovery: Nullable::Null,
    }
}

async fn original_write<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    operation: &c::OperationId,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<Stored>, PortError> {
    use migra_app::storage::StoreOperationObservation;
    let write = objects::address(operation, "artifact-project-record", &id.0);
    match stores
        .projects
        .resolve_operation(write, call.clone())
        .await?
    {
        StoreOperationObservation::NotRecorded => Ok(None),
        StoreOperationObservation::Committed {
            result: StoreOperationResult::ProjectWritten { record },
            ..
        } => read_record(registry, stores, id, record, call, publications)
            .await
            .map(Some),
        StoreOperationObservation::Rejected { error } => Err(error),
        StoreOperationObservation::Unknown { .. } => {
            Err(publications.error(ErrorCode::Unavailable, "squash.original-transition"))
        }
        _ => Err(invalid(publications)),
    }
}

async fn verified_archive<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    record: &SquashPackageRecord,
    call: &CallContext,
    publications: &Publications,
) -> Result<archive_file::Archive, PortError> {
    let blob = record
        .archive
        .as_ref()
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "squash.original-archive"))?;
    let native = w::raw_core::blob(blob).map_err(|_| invalid(publications))?;
    let bytes = archive_file::read_blob(stores, native, call, publications).await?;
    if archive_file::blob_ref(&bytes) != *blob {
        return Err(invalid(publications));
    }
    let archive = archive_file::read(registry, &bytes, publications)?;
    if archive.manifest.root != record.manifest
        || !record.originals.iter().all(|original| {
            archive.manifest.closure.artifacts.contains(&original.plan)
                && archive
                    .manifest
                    .closure
                    .artifacts
                    .contains(&original.receipt)
        })
    {
        return Err(invalid(publications));
    }
    Ok(archive)
}

const RESTORE: &str = "squash_restore_source";

pub(crate) fn is_restore(entry: &ProjectRequestEntry) -> bool {
    matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == RESTORE)
}

fn restore_key(operation: &c::OperationId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!(
            "migra.squash-restore.{}",
            &w::codec::sha256(operation.as_str().as_bytes()).0[7..]
        ),
    }
}

async fn read_restore<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<
    (
        OpaqueId,
        w::ArtifactRef,
        c::OperationId,
        Option<ProjectRecord>,
    ),
    PortError,
> {
    let bad = || invalid(publications);
    let ProjectRequestState::Prepared {
        operation_id,
        closure,
        compile_attempt: None,
    } = &entry.record.state
    else {
        return Err(bad());
    };
    let reference = w::semantic_json::artifact_ref(closure).map_err(|_| bad())?;
    let ArtifactDocument::SquashRecord(record) =
        objects::document(stores, registry, &reference, call, publications).await?
    else {
        return Err(bad());
    };
    let initial = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: restore_key(operation_id),
            ctx: call.clone(),
        })
        .await?;
    Ok((record.id, reference, operation_id.clone(), initial))
}

async fn restore_result<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    row: &ProjectRecord,
    id: &OpaqueId,
    original: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<w::cli::SquashRestoreData, PortError> {
    let bad = || invalid(publications);
    let ArtifactDocument::Data(document) =
        objects::document(stores, registry, &row.payload, call, publications).await?
    else {
        return Err(bad());
    };
    let value = serde_json::to_value(document).map_err(|_| bad())?;
    if value["kind"] != "migra.squash_restore_result"
        || value["squash_id"] != id.0
        || value["original"] != serde_json::to_value(original).map_err(|_| bad())?
    {
        return Err(bad());
    }
    Ok(w::cli::SquashRestoreData {
        squash_id: id.clone(),
        recovered: serde_json::from_value(value["recovered"].clone()).map_err(|_| bad())?,
        reused: serde_json::from_value(value["reused"].clone()).map_err(|_| bad())?,
        missing: vec![],
        receipt_ref: Nullable::Value(row.payload.clone()),
    })
}

pub(crate) async fn restore_view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<w::cli::RequestData, PortError> {
    let (id, original, operation, result) =
        read_restore(registry, stores, entry, call, publications).await?;
    let (disposition, receipt_ref) = match result {
        Some(row) => (
            w::cli::RequestDisposition::Committed,
            restore_result(registry, stores, &row, &id, &original, call, publications)
                .await?
                .receipt_ref,
        ),
        None => {
            let ProjectRecordKey::ArtifactNamedRef { name } = restore_key(&operation) else {
                return Err(invalid(publications));
            };
            let write = objects::address(&operation, "artifact-project-record", &name);
            let status = match stores
                .projects
                .resolve_operation(write, call.clone())
                .await?
            {
                migra_app::storage::StoreOperationObservation::NotRecorded => {
                    w::cli::RequestDisposition::Accepted
                }
                migra_app::storage::StoreOperationObservation::Rejected { .. } => {
                    w::cli::RequestDisposition::Rejected
                }
                _ => w::cli::RequestDisposition::Unknown,
            };
            (status, Nullable::Null)
        }
    };
    let now = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "squash.restore-clock"))?;
    Ok(w::cli::RequestData {
        request_id: OpaqueId(entry.record.request_id.as_str().into()),
        semantic_digest: w::semantic_json::digest(
            &entry.record.meaning_digest,
            crate::plan_publication::MEANING,
        )
        .map_err(|_| invalid(publications))?,
        resource_refs: vec![id.0],
        run_id: Nullable::Null,
        receipt_ref,
        disposition,
        observed_at: w::foundation::Timestamp(now.utc.as_str().into()),
        replayed: false,
    })
}

pub(crate) async fn restore<E, S, P>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    host: &crate::local_project::LocalProjectOwner<S, P>,
    context: &UseCaseContext,
    id: &OpaqueId,
    request_id: &mut Option<OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<w::cli::SquashRestoreData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let call = &context.call;
    let operation =
        artifact_command::operation(stores, "squash-restore", request_id, call, publications)?;
    let request: c::RequestId = w::raw_core::identity(request_id.as_ref().expect("assigned"))
        .map_err(|_| invalid(publications))?;
    crate::environment_mutation::link(publications, &request, None, None);
    let meaning = w::codec::canonical_json(
        crate::plan_publication::MEANING,
        &serde_json::json!({
            "command": RESTORE, "project": stores.project_id().as_str(), "squash_id": id,
        }),
    )
    .map_err(|_| invalid(publications))?
    .digest;
    let meaning = w::raw_core::digest(&meaning, crate::plan_publication::MEANING)
        .map_err(|_| invalid(publications))?;
    let address = crate::plan_set::writer_address(stores, request.as_str(), publications)?;
    let _writer = host
        .roots()
        .state()
        .acquire_resource_writer(&address.0[7..], &crate::local_initialization::native(call))
        .map_err(|error| {
            publications.error(
                crate::local_errors::native(&error.code),
                "squash.restore-writer",
            )
        })?;
    let (original, archive) = if let Some(entry) = stores
        .projects
        .lookup_request(stores.project_id().clone(), request.clone(), call.clone())
        .await?
    {
        if !is_restore(&entry) || entry.record.meaning_digest != meaning {
            return Err(publications.error(ErrorCode::Conflict, "squash.restore-request"));
        }
        let (saved_id, original, prior, result) =
            read_restore(registry, stores, &entry, call, publications).await?;
        if saved_id != *id || prior != operation {
            return Err(invalid(publications));
        }
        if let Some(row) = result {
            let original =
                restore_result(registry, stores, &row, id, &original, call, publications).await?;
            progress.replayed = true;
            progress.completed = true;
            progress.effect = Some(w::EffectStatus::None);
            return Ok(original);
        }
        let ArtifactDocument::SquashRecord(record) =
            objects::document(stores, registry, &original, call, publications).await?
        else {
            return Err(invalid(publications));
        };
        let archive = verified_archive(registry, stores, &record, call, publications).await?;
        (original, archive)
    } else {
        let errors = publications.clone();
        use migra_store::initialization::supersession::InitializationRequestObservation as Init;
        match host
            .initialization_request(&request, move |authority, call| {
                errors.store(authority, call)
            })
            .await
            .map_err(|error| crate::local_project_session::failure(publications, error))?
        {
            Init::NotRecorded => {}
            Init::Recorded { .. } => {
                return Err(publications.error(ErrorCode::Conflict, "squash.restore-request"));
            }
            Init::Unresolved { .. } => {
                return Err(publications.error(ErrorCode::Unavailable, "squash.restore-request"));
            }
        }
        let stored = require(registry, stores, id, call, publications).await?;
        let archive =
            verified_archive(registry, stores, &stored.record, call, publications).await?;
        let reference = stored.catalog.payload;
        let closure = w::raw_core::artifact(&reference).map_err(|_| invalid(publications))?;
        let reserved = crate::build_command::effect(
            stores
                .projects
                .reserve_request(ProjectRequestReserve {
                    project_id: stores.project_id().clone(),
                    ctx: call.clone(),
                    record: ProjectRequestRecord {
                        request_id: request,
                        meaning_digest: meaning,
                        workflow: ProjectRequestWorkflow::Management {
                            command_id: StandardScalars
                                .name(RESTORE.into())
                                .expect("registered command"),
                        },
                        state: ProjectRequestState::Prepared {
                            operation_id: operation.clone(),
                            closure: closure.clone(),
                            compile_attempt: None,
                        },
                    },
                })
                .await,
            publications,
            progress,
        )?;
        if !matches!(reserved.record.state, ProjectRequestState::Prepared { operation_id, closure: original, compile_attempt: None }
            if operation_id == operation && original == closure)
        {
            return Err(publications.error(ErrorCode::Conflict, "squash.restore-request"));
        }
        (reference, archive)
    };
    let (recovered, reused) = archive
        .restore(registry, stores, &operation, call, publications, progress)
        .await?;
    let result = objects::freeze(
        registry,
        "migra.data",
        serde_json::json!({
            "kind": "migra.squash_restore_result", "squash_id": id, "original": original,
            "recovered": recovered, "reused": reused,
        }),
        publications,
    )?;
    let row = artifact_command::put(
        registry,
        stores,
        &operation,
        restore_key(&operation),
        &result,
        c::ExpectedRevision::Absent,
        call,
        publications,
        progress,
    )
    .await?;
    progress.effect = Some(if recovered.is_empty() {
        w::EffectStatus::None
    } else {
        w::EffectStatus::Complete
    });
    progress.observing_original = recovered.is_empty();
    progress.completed = true;
    Ok(w::cli::SquashRestoreData {
        squash_id: id.clone(),
        recovered,
        reused,
        missing: vec![],
        receipt_ref: Nullable::Value(row.payload),
    })
}

pub(crate) async fn explain<E, S, P>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    host: &crate::local_project::LocalProjectOwner<S, P>,
    context: &migra_app::foundation::UseCaseContext,
    input: &w::cli::SquashExplainInput,
    publications: &Publications,
) -> Result<w::cli::SquashExplainData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(migra_host::local_authorization::LocalAuthorizationFault, &CallContext) -> PortError
        + Send
        + Sync
        + Clone
        + 'static,
    P: Fn(migra_host::authorization::AuthorizationFault, &CallContext) -> PortError
        + Send
        + Sync
        + Clone,
{
    let call = &context.call;
    let saved = require(registry, stores, &input.squash_id, call, publications).await?;
    let range = validate(registry, stores, &saved, call, publications).await?;
    let observed = crate::state_query::inspect(
        registry,
        host,
        stores,
        context,
        &w::cli::InspectInput {
            selection: input.selection.clone(),
            coverage: vec![],
        },
        publications,
    )
    .await?;
    let w::cli::BoundSelectionView::Database { selection } = &observed.selection else {
        return Err(invalid(publications));
    };
    let within_original = selection.physical_target_id
        == Nullable::Value(range.history.physical_target_id.clone())
        && selection.target_incarnation
            == Nullable::Value(range.history.target_incarnation.clone())
        && selection.project_id == range.history.project_id
        && selection.scope_id == range.history.scope_id
        && selection.graph_id == Nullable::Value(range.history.graph_id.clone());
    let ArtifactDocument::Data(data) = objects::document(
        stores,
        registry,
        &observed.observation_ref,
        call,
        publications,
    )
    .await?
    else {
        return Err(invalid(publications));
    };
    let state = serde_json::to_value(data).map_err(|_| invalid(publications))?;
    let revision = state["state"]["authority_revision"]
        .as_str()
        .and_then(|value| value.parse::<u64>().ok());
    let retained = crate::history_query::status(
        registry,
        stores,
        call,
        &w::cli::FilterInput {
            selection: w::cli::SelectionInput {
                target: Some(selection.target_ref.clone()),
                scope: Some(selection.scope_id.clone()),
                graph: Some(range.history.graph_id.clone()),
                ..Default::default()
            },
            page: w::cli::PageInput {
                limit: Some(w::cli::PositiveLimit(128)),
                cursor: None,
            },
        },
        publications,
    )
    .await?;
    let mut unresolved = Vec::new();
    let mut active = false;
    for row in retained.items {
        if row.history_key == Nullable::Value(range.history.clone()) {
            active |= !row.active_runs.is_empty();
            unresolved.extend(row.unresolved_effects);
        }
    }
    unresolved.sort_by(|left, right| left.0.cmp(&right.0));
    unresolved.dedup();
    let eligible = within_original
        && saved.record.lifecycle == SquashLifecycle::Published
        && !active
        && unresolved.is_empty()
        && retained.scope.complete_for_requested_scope
        && observed
            .gate
            .checks
            .iter()
            .all(|check| check.status == ConditionStatus::Satisfied);
    let entry = if eligible {
        range.originals.iter().position(|original| {
            original
                .record
                .authority_revision
                .as_ref()
                .and_then(|after| w::raw_core::unsigned(after).ok())
                .and_then(|after| after.checked_sub(1))
                == revision
                && revision.is_some()
        })
    } else {
        None
    };
    let finished = eligible
        && revision.is_some()
        && range
            .originals
            .last()
            .and_then(|original| original.record.authority_revision.as_ref())
            .and_then(|after| w::raw_core::unsigned(after).ok())
            == revision;
    let route = entry
        .and_then(|index| saved.record.routes.get(index))
        .map(|view| view.route_ref.clone());
    let reusable_receipts = entry
        .or_else(|| finished.then_some(saved.record.originals.len()))
        .map(|index| {
            saved
                .record
                .originals
                .iter()
                .take(index)
                .map(|original| original.receipt.clone())
                .collect()
        })
        .unwrap_or_default();
    let remaining_obligations = saved
        .manifest
        .entries
        .first()
        .into_iter()
        .flat_map(|entry| &entry.obligations)
        .map(|mapping| format!("{}@{}", mapping.source.id.0, mapping.source.revision.0))
        .collect();
    let status = if route.is_some() || finished {
        ConditionStatus::Satisfied
    } else if saved.record.lifecycle == SquashLifecycle::Retired {
        ConditionStatus::Unsatisfied
    } else {
        ConditionStatus::Unknown
    };
    let gate = GateResult { checks: vec![CheckResult {
        code: "squash.entry_route".into(), status, subject_ref: input.squash_id.0.clone(), diagnostics: vec![],
        evidence_refs: vec![saved.record.source_graph.clone(), observed.observation_ref],
    }], checked_layers: (status != ConditionStatus::Unknown).then(|| "squash.entry_route".into()).into_iter().collect(),
        unchecked_layers: (status == ConditionStatus::Unknown).then(|| w::cli::UncheckedLayer {
            layer: "squash.entry_route".into(), reason: "The current authority and retained receipts did not establish one supported entry.".into(),
        }).into_iter().collect() };
    let required_archive = saved.manifest.source_artifacts.clone();
    Ok(w::cli::SquashExplainData {
        squash: saved.view(),
        selection: observed.selection,
        observed_at: Nullable::Value(observed.observed_at),
        route: route.map_or(Nullable::Null, Nullable::Value),
        reusable_receipts,
        remaining_obligations,
        unresolved_effects: unresolved,
        required_archive,
        gate,
    })
}

pub(crate) async fn validate<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    saved: &Stored,
    call: &CallContext,
    publications: &Publications,
) -> Result<squash_history::Range, PortError> {
    let range = squash_history::restore(
        registry,
        stores,
        &saved.record.originals,
        &saved.record.source_catalog_revision,
        call,
        publications,
    )
    .await?;
    let expected = squash_package::build(
        registry,
        stores,
        &range,
        &saved.record.id,
        call,
        publications,
    )
    .await?;
    if expected.manifest.artifact() != &saved.record.manifest
        || expected.graph.artifact() != &saved.record.source_graph
        || expected.support.artifact() != &saved.record.support_policy
        || expected.routes.len() != saved.record.routes.len()
        || !expected
            .routes
            .iter()
            .zip(&saved.record.routes)
            .all(|((id, artifact), route)| {
                id == &route.id && artifact.artifact() == &route.route_ref
            })
    {
        return Err(invalid(publications));
    }
    Ok(range)
}

fn key(id: &OpaqueId) -> ProjectRecordKey {
    ProjectRecordKey::Squash { id: id.clone() }
}

pub(crate) async fn require<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<Stored, PortError> {
    read_exact(registry, stores, id, call, publications)
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "squash.id"))
}

async fn read_exact<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<Stored>, PortError> {
    if w::raw_core::identity::<c::identity::Squash>(id).is_err() {
        return Err(publications.error(ErrorCode::InvalidInput, "squash.id"));
    }
    let Some(row) = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: key(id),
            ctx: call.clone(),
        })
        .await?
    else {
        return Ok(None);
    };
    read_record(registry, stores, id, row, call, publications)
        .await
        .map(Some)
}

async fn read_record<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    row: ProjectRecord,
    call: &CallContext,
    publications: &Publications,
) -> Result<Stored, PortError> {
    if row.key != key(id) {
        return Err(invalid(publications));
    }
    let ArtifactDocument::SquashRecord(saved) =
        objects::document(stores, registry, &row.payload, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    let content = match objects::read(stores, &saved.manifest, call, publications).await {
        Ok(content) => content,
        Err(error) if error.code == ErrorCode::NotFound && saved.archive.is_some() => {
            verified_archive(registry, stores, &saved, call, publications)
                .await?
                .artifacts
                .iter()
                .find(|artifact| artifact.artifact() == &saved.manifest)
                .ok_or_else(|| invalid(publications))?
                .bytes()
                .to_vec()
        }
        Err(error) => return Err(error),
    };
    let decoded = ProtocolCodec::new(registry)
        .verify_artifact(&saved.manifest, &content, objects::limits())
        .map_err(|_| invalid(publications))?;
    let ArtifactDocument::Squash(manifest) = decoded.value else {
        return Err(invalid(publications));
    };
    if &saved.id != id
        || &manifest.squash_id != id
        || saved.source_graph != manifest.source_graph
        || saved.source_catalog_revision != manifest.source_catalog_revision
        || saved.support_policy != manifest.support_policy
    {
        return Err(invalid(publications));
    }
    Ok(Stored {
        catalog: row,
        record: *saved,
        manifest: *manifest,
        schema: decoded.contract,
    })
}
