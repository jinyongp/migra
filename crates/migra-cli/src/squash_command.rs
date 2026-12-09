//! Explicit catalog lifecycle for exact preservation packages.
use crate::{
    archive_file, artifact_command, build_artifacts as objects, environment_outcome::Progress,
    initialization_command::Publications, squash_history, squash_package,
};
use migra_app::{
    foundation::{CallContext, PortError},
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
    foundation::Timestamp,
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
    retirement_eligible_at: Option<Timestamp>,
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
            retirement_eligible_at: self.retirement_eligible_at,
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
    let package = squash_package::build(
        registry,
        stores,
        &range,
        &id,
        input.mode,
        call,
        publications,
    )
    .await?;
    for document in package
        .bootstrap
        .iter()
        .chain([&package.graph, &package.support, &package.manifest])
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
        retirement_eligible_at_unix: None,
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
        progress.reporting(call, publications),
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
    let range = validate(registry, stores, &saved, call, publications).await?;
    let mut layers = vec!["squash.original_lineage".to_owned()];
    let mut unchecked_layers = vec![w::cli::UncheckedLayer {
        layer: "target_eligibility".into(),
        reason: "A target observation is required to evaluate an entry route.".into(),
    }];
    if saved.record.lifecycle == SquashLifecycle::Prepared {
        unchecked_layers.push(w::cli::UncheckedLayer {
            layer: "squash.archive".into(),
            reason: "Publication retains an exact archive of the original closure.".into(),
        });
    } else {
        verified_archive(registry, stores, &saved.record, call, publications).await?;
        layers.push("squash.archive".into());
    }
    if crate::squash_bootstrap::route_candidate(&saved.manifest).is_some() {
        layers.push("squash.bootstrap_rewrite".into());
    } else if let Some(review) =
        bootstrap_review(registry, stores, &saved, call, publications).await?
    {
        let reason = if review["atomic_source"].is_object()
            && !squash_package::is_initial_atomic_source(
                registry,
                stores,
                &range,
                call,
                publications,
            )
            .await?
        {
            "Bootstrap requires the first authority transaction and a candidate with no base or declared external effects."
        } else {
            review["reason"]
                .as_str()
                .ok_or_else(|| invalid(publications))?
        };
        unchecked_layers.push(w::cli::UncheckedLayer {
            layer: "squash.bootstrap_rewrite".into(),
            reason: reason.into(),
        });
    }
    Ok(GateResult {
        checks: layers
            .iter()
            .map(|layer| CheckResult {
                code: layer.clone(),
                status: ConditionStatus::Satisfied,
                subject_ref: id.0.clone(),
                evidence_refs: vec![
                    saved.record.manifest.clone(),
                    saved.record.source_graph.clone(),
                ],
                diagnostics: vec![],
            })
            .collect(),
        checked_layers: layers,
        unchecked_layers,
    })
}

pub(crate) async fn transition<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    revision: &Revision,
    support: Option<&ArtifactInput>,
    request_id: &mut Option<OpaqueId>,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<MutationResult<SquashView>, PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let bad = || invalid(publications);
    let mut saved = require(registry, stores, id, call, publications).await?;
    let expected = w::raw_core::revision(revision)
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "squash.catalog-revision"))?;
    let prior = if support.is_some() {
        SquashLifecycle::Published
    } else {
        SquashLifecycle::Prepared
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
            || if support.is_some() {
                original.record.retirement_eligible_at_unix.is_none()
            } else {
                original.record.lifecycle != SquashLifecycle::Published
                    || original.record.retirement_eligible_at_unix.is_some()
            }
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
    if support.is_none() {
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
        saved.record.lifecycle = SquashLifecycle::Published;
    } else {
        verified_archive(registry, stores, &saved.record, call, publications).await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| publications.error(ErrorCode::Unavailable, "squash.retirement-clock"))?;
        match retirement(saved.record.retirement_eligible_at_unix.as_ref(), now) {
            Retirement::Announce(eligible) => {
                saved.retirement_eligible_at =
                    Some(retirement_timestamp(&eligible).ok_or_else(bad)?);
                saved.record.retirement_eligible_at_unix = Some(eligible);
            }
            Retirement::Wait => {
                return Err(publications.error(ErrorCode::Conflict, "squash.retirement-grace"));
            }
            Retirement::Finish => saved.record.lifecycle = SquashLifecycle::Retired,
            Retirement::Invalid => return Err(bad()),
        }
    }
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
        progress.reporting(call, publications),
    )
    .await?;
    progress.effect = Some(w::EffectStatus::Complete);
    progress.completed = true;
    Ok(transition_view(saved, false))
}

const RETIREMENT_GRACE: u64 = 90 * 24 * 60 * 60;

#[derive(Debug, PartialEq)]
enum Retirement {
    Announce(w::UInt64Decimal),
    Wait,
    Finish,
    Invalid,
}

fn retirement(existing: Option<&w::UInt64Decimal>, now: std::time::Duration) -> Retirement {
    match existing {
        Some(eligible) => match w::raw_core::unsigned(eligible) {
            Ok(seconds) if seconds <= now.as_secs() => Retirement::Finish,
            Ok(_) => Retirement::Wait,
            Err(_) => Retirement::Invalid,
        },
        None => now
            .as_secs()
            .checked_add(RETIREMENT_GRACE + u64::from(now.subsec_nanos() != 0))
            .map(|eligible| Retirement::Announce(w::UInt64Decimal(eligible.to_string())))
            .unwrap_or(Retirement::Invalid),
    }
}

fn retirement_timestamp(eligible: &w::UInt64Decimal) -> Option<Timestamp> {
    let seconds = w::raw_core::unsigned(eligible).ok()?;
    let time = migra_host::clock::from_unix(seconds, 0).ok()?;
    Some(Timestamp(time.as_str().into()))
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
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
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
    let crate::local_project_session::ProjectCommand {
        registry,
        stores,
        context,
        host,
    } = *command_project;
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
        progress.reporting(call, publications),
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
            wrangler: None,
        },
        publications,
    )
    .await?;
    let w::cli::BoundSelectionView::Database { selection } = &observed.selection else {
        return Err(invalid(publications));
    };
    let history = match (
        &selection.physical_target_id,
        &selection.target_incarnation,
        &selection.graph_id,
    ) {
        (Nullable::Value(physical), Nullable::Value(incarnation), Nullable::Value(graph))
            if selection.project_id == range.history.project_id
                && graph == &range.history.graph_id =>
        {
            Some(w::HistoryKey {
                physical_target_id: physical.clone(),
                target_incarnation: incarnation.clone(),
                project_id: selection.project_id.clone(),
                scope_id: selection.scope_id.clone(),
                graph_id: graph.clone(),
            })
        }
        _ => None,
    };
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
        if matches!(&row.history_key, Nullable::Value(id) if Some(id) == history.as_ref()) {
            active |= !row.active_runs.is_empty();
            unresolved.extend(row.unresolved_effects);
        }
    }
    unresolved.sort_by(|left, right| left.0.cmp(&right.0));
    unresolved.dedup();
    let eligible = saved.record.lifecycle == SquashLifecycle::Published
        && !active
        && unresolved.is_empty()
        && retained.scope.complete_for_requested_scope
        && observed
            .gate
            .checks
            .iter()
            .all(|check| check.status == ConditionStatus::Satisfied);
    let prefix = match (eligible, history, revision) {
        (true, Some(history), Some(revision)) => {
            let scope: w::Revision = serde_json::from_value(state["scope_revision"].clone())
                .map_err(|_| invalid(publications))?;
            let (generation, receipts) = squash_history::read_history(
                registry,
                stores,
                &history,
                &scope,
                call,
                publications,
            )
            .await?;
            if !matches!(&retained.consistency, w::cli::ReadConsistency::Snapshot { revision } if revision == &generation)
            {
                return Err(publications.error(ErrorCode::Conflict, "squash.catalog-revision"));
            }
            let first = range
                .originals
                .first()
                .ok_or_else(|| invalid(publications))?;
            let at_source_start = history == range.history
                && matches!(&first.execution.admission_target.identity, w::BindingIdentity::DatabaseGraph { scope_revision, .. } if scope_revision == &scope)
                && first
                    .record
                    .authority_revision
                    .as_ref()
                    .and_then(|after| w::raw_core::unsigned(after).ok())
                    .and_then(|after| after.checked_sub(1))
                    == Some(revision);
            squash_history::prefix_receipts(&range, &receipts, revision)
                .or_else(|| at_source_start.then(Vec::new))
        }
        _ => None,
    };
    let route = prefix
        .as_ref()
        .and_then(|receipts| saved.record.routes.get(receipts.len()))
        .map(|view| view.route_ref.clone());
    let reusable_receipts = prefix.clone().unwrap_or_default();
    let remaining_obligations = saved
        .manifest
        .entries
        .first()
        .into_iter()
        .flat_map(|entry| &entry.obligations)
        .map(|mapping| format!("{}@{}", mapping.source.id.0, mapping.source.revision.0))
        .collect();
    let status = if prefix.is_some() {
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
        if saved
            .manifest
            .entries
            .iter()
            .any(|entry| matches!(entry.route, d::SquashRoute::Bootstrap { .. }))
        {
            SquashMode::Bootstrap
        } else if bootstrap_review(registry, stores, saved, call, publications)
            .await?
            .is_some()
        {
            SquashMode::Optimize
        } else {
            SquashMode::Package
        },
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

pub(crate) async fn bootstrap_route<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    retained_execution: bool,
    call: &CallContext,
    publications: &Publications,
) -> Result<(w::ArtifactRef, w::ArtifactRef, squash_history::Range), PortError> {
    let saved = require(registry, stores, id, call, publications).await?;
    if saved.record.lifecycle != SquashLifecycle::Published
        && !(retained_execution && saved.record.lifecycle == SquashLifecycle::Retired)
    {
        return Err(publications.error(ErrorCode::Conflict, "squash.bootstrap-publication"));
    }
    let candidate = crate::squash_bootstrap::route_candidate(&saved.manifest)
        .ok_or_else(|| publications.error(ErrorCode::Unsupported, "squash.rewrite-profile"))?;
    let range = validate(registry, stores, &saved, call, publications).await?;
    verified_archive(registry, stores, &saved.record, call, publications).await?;
    Ok((saved.record.manifest, candidate.clone(), range))
}

async fn bootstrap_review<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    saved: &Stored,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<serde_json::Value>, PortError> {
    let ArtifactDocument::Data(policy) = objects::document(
        stores,
        registry,
        &saved.record.support_policy,
        call,
        publications,
    )
    .await?
    else {
        return Err(invalid(publications));
    };
    let value = serde_json::to_value(policy).map_err(|_| invalid(publications))?;
    Ok(value.get("bootstrap_review").cloned())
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
        || (saved.lifecycle == SquashLifecycle::Prepared
            && saved.retirement_eligible_at_unix.is_some())
    {
        return Err(invalid(publications));
    }
    let retirement_eligible_at = saved
        .retirement_eligible_at_unix
        .as_ref()
        .map(|eligible| retirement_timestamp(eligible).ok_or_else(|| invalid(publications)))
        .transpose()?;
    Ok(Stored {
        catalog: row,
        record: *saved,
        manifest: *manifest,
        schema: decoded.contract,
        retirement_eligible_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn retirement_requires_a_complete_grace_period_from_the_first_notice() {
        let now = Duration::new(1_800_000_000, 700_000_000);
        let Retirement::Announce(eligible) = retirement(None, now) else {
            panic!("expected a retirement notice");
        };
        let boundary = now.as_secs() + 90 * 86_400 + 1;
        assert_eq!(eligible.0, boundary.to_string());
        assert_eq!(retirement(Some(&eligible), now), Retirement::Wait);
        assert_eq!(
            retirement(Some(&eligible), Duration::new(boundary - 1, 999_999_999)),
            Retirement::Wait
        );
        assert_eq!(
            retirement(Some(&eligible), Duration::from_secs(boundary)),
            Retirement::Finish
        );
    }
}
