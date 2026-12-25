//! Project-owned dispatch record and terminal receipt projection.
use crate::{
    build_artifacts as objects, build_command, environment_outcome::Progress,
    initialization_command::Publications,
};
use migra_app::{
    foundation::{CallContext, PortError},
    storage::{ProjectRecordBatch, ProjectRecordRead, ProjectRecordWrite},
};
use migra_contracts::{
    self as w, ArtifactRef, EffectStatus, Nullable, OpaqueId,
    cli::{OutputAvailability, RunData, RunStatus, RunSummary},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d,
    execution::{PlanRunReceipt, PlanRunReceiptKind, RetainedRun, RetainedRunState},
    protocol::{FrozenProtocolArtifact, ProtocolCodec},
    registry::BuiltinRegistry,
    storage::{ProjectReadCondition, ProjectRecord, ProjectRecordKey},
};
use migra_core::{self as c, ErrorCode};
use migra_store::management::LocalManagementStore;

#[path = "run_store/activation.rs"]
pub(crate) mod activation;
#[path = "run_store/events.rs"]
pub(crate) mod events;

pub(crate) fn status_label(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Accepted => "Reserved",
        RunStatus::Running => "Running",
        RunStatus::Paused => "Paused",
        RunStatus::Succeeded => "Succeeded",
        RunStatus::Failed => "Failed",
        RunStatus::Unknown => "Outcome unknown",
        RunStatus::CancelRequested => "Cancellation requested",
        RunStatus::Cancelled => "Cancelled",
    }
}

/// The ID of the run that `request` starts for `plan`. Other Migra homes can use
/// the same request ID for another database, and a home can continue both.
pub(crate) fn run_id(request: &OpaqueId, plan: &ArtifactRef) -> OpaqueId {
    request_run_id(&OpaqueId(format!("{}\0{}", request.0, plan.digest.0)))
}

/// The ID from the request alone, as Migra 0.5.0 and older made it for every
/// run. A prune, which stays in this home, still has it.
pub(crate) fn request_run_id(request: &OpaqueId) -> OpaqueId {
    OpaqueId(format!(
        "run:{}",
        &w::codec::sha256(request.0.as_bytes()).0[7..]
    ))
}

pub(crate) fn has_own_id(run: &RetainedRun) -> bool {
    run.run_id == run_id(&run.request_id, &run.plan)
        || run.run_id == request_run_id(&run.request_id)
}

fn run_key(id: &OpaqueId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!("migra.run.{}", id.0),
    }
}

pub(crate) struct StoredRun {
    pub row: ProjectRecord,
    pub run: RetainedRun,
}

pub(crate) fn uncertain(state: &RetainedRunState) -> bool {
    matches!(
        state,
        RetainedRunState::Dispatching {}
            | RetainedRunState::CancelRequested {}
            | RetainedRunState::Unknown { .. }
    )
}

pub(crate) fn transition(from: &RetainedRunState, to: &RetainedRunState) -> bool {
    use RetainedRunState::*;
    match from {
        Reserved {} => matches!(to, Dispatching {} | Cancelled {} | Rejected { .. }),
        Dispatching {} => matches!(
            to,
            Committed { .. } | Rejected { .. } | Unknown { .. } | CancelRequested {}
        ),
        CancelRequested {} => matches!(to, Committed { .. } | Cancelled {}),
        // An authoritative terminal no-effect record can settle an unknown
        // attempt just as an authoritative commit receipt can.
        Unknown { .. } => matches!(to, Committed { .. } | Rejected { .. } | CancelRequested {}),
        Committed { .. } | Rejected { .. } | Cancelled {} => false,
    }
}

pub(crate) fn same_attempt(left: &RetainedRun, right: &RetainedRun) -> bool {
    left.project_id == right.project_id
        && left.kind == right.kind
        && left.format_revision == right.format_revision
        && left.run_id == right.run_id
        && left.attempt_id == right.attempt_id
        && left.request_id == right.request_id
        && left.meaning_digest == right.meaning_digest
        && left.plan_id == right.plan_id
        && left.plan == right.plan
        && left.runtime == right.runtime
        && left.accepted_at == right.accepted_at
        && left.effect_id == right.effect_id
}

pub(crate) async fn read<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<StoredRun>, PortError> {
    w::raw_core::identity::<c::identity::Run>(id)
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "run.id"))?;
    let Some(row) = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: run_key(id),
            ctx: call.clone(),
        })
        .await?
    else {
        return Ok(None);
    };
    read_row(registry, stores, row, call, publications)
        .await
        .map(Some)
}

pub(crate) async fn read_row<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    row: ProjectRecord,
    call: &CallContext,
    publications: &Publications,
) -> Result<StoredRun, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.retained-state");
    let bytes = objects::read(stores, &row.payload, call, publications).await?;
    let decoded = ProtocolCodec::new(registry)
        .verify_artifact(&row.payload, &bytes, objects::limits())
        .map_err(|_| invalid())?;
    let ArtifactDocument::RetainedRun(run) = decoded.value else {
        return Err(invalid());
    };
    if decoded.contract != row.schema
        || row.key != run_key(&run.run_id)
        || run.project_id.0 != stores.project_id().as_str()
        || !has_own_id(&run)
    {
        return Err(invalid());
    }
    Ok(StoredRun { row, run: *run })
}

/// The run that this home started for `request`.
pub(crate) async fn of_request<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    request: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<StoredRun>, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.retained-state");
    let Some(row) = request_row(stores, request, call).await? else {
        return Ok(None);
    };
    let ArtifactDocument::ProjectRequest(record) =
        objects::document(stores, registry, &row.payload, call, publications).await?
    else {
        return Err(invalid());
    };
    if !matches!(&record.workflow, d::ProjectRequestWorkflow::Management { command_id } if command_id.0 == "apply")
    {
        return Ok(None);
    }
    let run = match record.state {
        d::ProjectRequestState::Prepared { closure, .. } => closure,
        d::ProjectRequestState::Completed { result, .. } => match *result {
            d::ProjectRequestResult::Management { result } => result,
            _ => return Err(invalid()),
        },
        _ => return Err(invalid()),
    };
    let ArtifactDocument::RetainedRun(run) =
        objects::document(stores, registry, &run, call, publications).await?
    else {
        return Err(invalid());
    };
    (read(registry, stores, &run.run_id, call, publications).await?)
        .filter(|stored| &stored.run.request_id == request)
        .ok_or_else(invalid)
        .map(Some)
}

pub(crate) async fn project<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    original: &StoredRun,
    replayed: bool,
    call: &CallContext,
    publications: &Publications,
) -> Result<RunData, PortError> {
    let run = &original.run;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.result-receipt");
    let (status, effect, receipt_ref, unresolved_effects) = match &run.state {
        RetainedRunState::Reserved {} => (
            RunStatus::Accepted,
            EffectStatus::NotStarted,
            Nullable::Null,
            vec![],
        ),
        RetainedRunState::CancelRequested {} => (
            RunStatus::CancelRequested,
            EffectStatus::Unknown,
            Nullable::Null,
            run.effect_id.clone().into_iter().collect(),
        ),
        RetainedRunState::Cancelled {} => (
            RunStatus::Cancelled,
            EffectStatus::None,
            Nullable::Null,
            vec![],
        ),
        RetainedRunState::Dispatching {} | RetainedRunState::Unknown { .. } => (
            RunStatus::Unknown,
            EffectStatus::Unknown,
            Nullable::Null,
            run.effect_id.clone().into_iter().collect(),
        ),
        RetainedRunState::Rejected { .. } => (
            RunStatus::Failed,
            EffectStatus::None,
            Nullable::Null,
            vec![],
        ),
        RetainedRunState::Committed { receipt } => {
            let ArtifactDocument::PlanRunReceipt(checked) =
                objects::document(stores, registry, receipt, call, publications).await?
            else {
                return Err(invalid());
            };
            if !matches_receipt(run, &checked) {
                return Err(invalid());
            }
            (
                RunStatus::Succeeded,
                if run.effect_id.is_some() {
                    EffectStatus::Complete
                } else {
                    EffectStatus::None
                },
                Nullable::Value(receipt.clone()),
                vec![],
            )
        }
    };
    Ok(RunData {
        plan_id: run.plan_id.clone(),
        run: Nullable::Value(RunSummary {
            id: run.run_id.clone(),
            plan_id: run.plan_id.clone(),
            status,
            revision: original.row.revision.clone(),
            effect_status: effect,
            unresolved_effects,
            original_runtime: run.runtime.clone(),
            accepted_at: run.accepted_at.clone(),
            updated_at: run.updated_at.clone(),
        }),
        replayed,
        observations: vec![],
        receipt_ref,
        output_availability: if effect == EffectStatus::Unknown {
            OutputAvailability::Unknown
        } else {
            OutputAvailability::Available
        },
        resume_allowed: matches!(run.state, RetainedRunState::Reserved {}),
        replacement_run: Nullable::Null,
    })
}

pub(crate) fn matches_receipt(run: &RetainedRun, receipt: &PlanRunReceipt) -> bool {
    run.request_id == receipt.request_id
        && run.meaning_digest == receipt.meaning_digest
        && run.plan == receipt.plan
        && run.runtime == receipt.runtime
        && run.run_id == receipt.run_id
        && run.attempt_id == receipt.attempt_id
        && run.effect_id == receipt.effect_id
        && match (
            &receipt.effect_id,
            &receipt.authority_revision,
            &receipt.authority_bootstrap,
        ) {
            (Some(_), Some(revision), None) => {
                revision.0.parse::<i64>().is_ok_and(|value| value > 1)
            }
            (Some(_), Some(revision), Some(manifest)) => {
                revision.0 == "1" && manifest.kind == "migra.authority_bootstrap"
            }
            (None, None, None) => true,
            _ => false,
        }
}

pub(crate) async fn store<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &RetainedRun,
    original: Option<&StoredRun>,
    additional_fences: Vec<ProjectReadCondition>,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<StoredRun, PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    store_with_activation(
        registry,
        stores,
        run,
        original,
        additional_fences,
        false,
        progress.reporting(call, publications),
    )
    .await
}

pub(crate) async fn reserve<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &RetainedRun,
    fences: Vec<ProjectReadCondition>,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<StoredRun, PortError> {
    store_with_activation(
        registry,
        stores,
        run,
        None,
        fences,
        true,
        progress.reporting(call, publications),
    )
    .await
}

async fn store_with_activation<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &RetainedRun,
    original: Option<&StoredRun>,
    additional_fences: Vec<ProjectReadCondition>,
    new_activation: bool,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<StoredRun, PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.record-publication");
    if run.project_id.0 != stores.project_id().as_str() || !has_own_id(run) {
        return Err(invalid());
    }
    match original {
        None if !matches!(run.state, RetainedRunState::Reserved {}) => return Err(invalid()),
        Some(original) => {
            if !transition(&original.run.state, &run.state) {
                return Err(publications.error(ErrorCode::Conflict, "run.original-transition"));
            }
            if !same_attempt(&original.run, run) {
                return Err(publications.error(ErrorCode::Conflict, "run.original-identity"));
            }
        }
        _ => {}
    }
    let mut retained = run.clone();
    retained.previous = original.map(|record| record.row.payload.clone());
    let request = request_row(stores, &run.request_id, call).await?;
    let (record_revision, request_revision) = match (original, request) {
        (None, None) => (c::ExpectedRevision::Absent, c::ExpectedRevision::Absent),
        (Some(original), Some(row)) => {
            let ArtifactDocument::ProjectRequest(prior) =
                objects::document(stores, registry, &row.payload, call, publications).await?
            else {
                return Err(invalid());
            };
            if prior.meaning_digest != run.meaning_digest
                || prior.request_id != run.request_id
                || !matches!(prior.state, d::ProjectRequestState::Prepared { closure, .. } if closure == original.row.payload)
            {
                return Err(publications.error(ErrorCode::Conflict, "run.request-meaning"));
            }
            (
                c::ExpectedRevision::Exact {
                    revision: w::raw_core::revision(&original.row.revision)
                        .map_err(|_| invalid())?,
                },
                c::ExpectedRevision::Exact {
                    revision: w::raw_core::revision(&row.revision).map_err(|_| invalid())?,
                },
            )
        }
        _ => return Err(publications.error(ErrorCode::Conflict, "run.request-history")),
    };
    let activation = if new_activation {
        Some(activation::expected(registry, stores, run, call, publications).await?)
    } else {
        None
    };
    write(
        registry,
        stores,
        retained,
        Expected {
            run: record_revision,
            request: Some(request_revision),
            activation,
            plan: None,
        },
        additional_fences,
        progress.reporting(call, publications),
    )
    .await
}

/// Records that the run of another Migra home committed, as the database it
/// changed says. A run that is committed or unsettled here stays as it is:
/// `run reconcile` settles it.
pub(crate) async fn import<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    mut run: RetainedRun,
    plan: Option<&FrozenProtocolArtifact>,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<(), PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.record-publication");
    let settled = |run: &RetainedRun| {
        uncertain(&run.state) || matches!(run.state, RetainedRunState::Committed { .. })
    };
    let exact = |row: &ProjectRecord| {
        w::raw_core::revision(&row.revision)
            .map(|revision| c::ExpectedRevision::Exact { revision })
            .map_err(|_| invalid())
    };
    let local = read(registry, stores, &run.run_id, call, publications).await?;
    if local.as_ref().is_some_and(|local| settled(&local.run)) {
        return Ok(());
    }
    run.previous = local.as_ref().map(|local| local.row.payload.clone());
    // The same request ID can belong to another command here. It keeps it.
    let request = match request_row(stores, &run.request_id, call).await? {
        None => Some(c::ExpectedRevision::Absent),
        Some(row) => {
            let ArtifactDocument::ProjectRequest(prior) =
                objects::document(stores, registry, &row.payload, call, publications).await?
            else {
                return Err(invalid());
            };
            let same = match &prior.state {
                d::ProjectRequestState::Prepared { closure, .. } => {
                    Some(closure) == run.previous.as_ref()
                }
                d::ProjectRequestState::Completed { result, .. } => matches!(&**result,
                    d::ProjectRequestResult::Management { result } if Some(result) == run.previous.as_ref()),
                _ => false,
            };
            same.then(|| exact(&row)).transpose()?
        }
    };
    let activation = activation::vacant(registry, stores, &run, call, publications).await?;
    let id = run.run_id.clone();
    let expected = Expected {
        run: match &local {
            None => c::ExpectedRevision::Absent,
            Some(local) => exact(&local.row)?,
        },
        request,
        activation,
        plan,
    };
    let result = write(
        registry,
        stores,
        run,
        expected,
        vec![],
        progress.reporting(call, publications),
    )
    .await;
    match result {
        Err(error) if error.code == ErrorCode::Conflict => {
            // Another command imported it first.
            read(registry, stores, &id, call, publications)
                .await?
                .filter(|winner| settled(&winner.run))
                .map(|_| ())
                .ok_or(error)
        }
        result => result.map(|_| ()),
    }
}

pub(crate) fn receipt(
    run: &RetainedRun,
    revision: Option<i64>,
    bootstrap: Option<w::ArtifactRef>,
) -> PlanRunReceipt {
    PlanRunReceipt {
        kind: PlanRunReceiptKind::Receipt,
        format_revision: 1,
        request_id: run.request_id.clone(),
        meaning_digest: run.meaning_digest.clone(),
        plan: run.plan.clone(),
        runtime: run.runtime.clone(),
        run_id: run.run_id.clone(),
        attempt_id: run.attempt_id.clone(),
        effect_id: run.effect_id.clone(),
        authority_revision: revision.map(|value| w::UInt64Decimal(value.to_string())),
        authority_bootstrap: bootstrap,
    }
}

async fn request_row(
    stores: &LocalManagementStore,
    id: &OpaqueId,
    call: &CallContext,
) -> Result<Option<ProjectRecord>, PortError> {
    stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: ProjectRecordKey::RequestReceipt { id: id.clone() },
            ctx: call.clone(),
        })
        .await
}

/// The rows that one state of a run changes together. `None` leaves a row out.
struct Expected<'a> {
    run: c::ExpectedRevision,
    request: Option<c::ExpectedRevision>,
    activation: Option<c::ExpectedRevision>,
    /// The record of the run's plan, which is not here yet.
    plan: Option<&'a FrozenProtocolArtifact>,
}

async fn write<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: RetainedRun,
    expected: Expected<'_>,
    additional_fences: Vec<ProjectReadCondition>,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<StoredRun, PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.record-publication");
    let operation = w::raw_core::identity(&run.run_id).map_err(|_| invalid())?;
    let frozen = objects::freeze(
        registry,
        "migra.retained_run",
        serde_json::to_value(&run).map_err(|_| invalid())?,
        publications,
    )?;
    let projected = match run.state {
        RetainedRunState::Reserved {}
        | RetainedRunState::Dispatching {}
        | RetainedRunState::CancelRequested {}
        | RetainedRunState::Unknown { .. } => d::ProjectRequestState::Prepared {
            operation_id: run.attempt_id.clone(),
            closure: frozen.artifact().clone(),
            compile_attempt: None,
        },
        RetainedRunState::Committed { .. }
        | RetainedRunState::Rejected { .. }
        | RetainedRunState::Cancelled {} => d::ProjectRequestState::Completed {
            result: Box::new(d::ProjectRequestResult::Management {
                result: frozen.artifact().clone(),
            }),
            observed_at: run.updated_at.clone(),
        },
    };
    let request = objects::freeze(
        registry,
        "migra.project_request",
        serde_json::to_value(d::ProjectRequestRecord {
            kind: d::ProjectRequestKind::MigraProjectRequest,
            format_version: 1,
            request_id: run.request_id.clone(),
            meaning_digest: run.meaning_digest.clone(),
            workflow: d::ProjectRequestWorkflow::Management {
                command_id: d::Name("apply".into()),
            },
            state: projected,
        })
        .map_err(|_| invalid())?,
        publications,
    )?;
    let write = objects::address(&operation, "run-commit", &frozen.artifact().digest.0);
    // A competing invocation must hit the row CAS, even if both writers chose
    // the same timestamp and exact next state.
    let write = objects::address(&write, "run-writer", call.correlation_id.as_str());
    let activation = activation::freeze(registry, &run, publications)?;
    let documents: Vec<_> = [
        (run_key(&run.run_id), &frozen, Some(expected.run)),
        (
            ProjectRecordKey::RequestReceipt {
                id: run.request_id.clone(),
            },
            &request,
            expected.request,
        ),
        (
            activation::key(&run.plan_id),
            &activation,
            expected.activation,
        ),
    ]
    .into_iter()
    .filter_map(|(key, document, expected)| Some((key, document, expected?)))
    .chain(expected.plan.map(|plan| {
        let key = crate::plan_command::key(&run.plan_id);
        (key, plan, c::ExpectedRevision::Absent)
    }))
    .collect();
    let written: Vec<_> = (documents.iter())
        .map(|(key, document, _)| (key.clone(), document.artifact().clone()))
        .collect();
    let mut writes = Vec::with_capacity(documents.len());
    for (key, document, expected) in documents {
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
        let pin = build_command::retain(
            stores,
            &operation,
            document.artifact(),
            call,
            publications,
            progress,
        )
        .await?;
        writes.push(ProjectRecordWrite {
            operation_id: write.clone(),
            project_id: stores.project_id().clone(),
            key,
            expected,
            schema: w::raw_core::schema(document.schema()).map_err(|_| invalid())?,
            payload: w::raw_core::artifact(document.artifact()).map_err(|_| invalid())?,
            references: ProtocolCodec::new(registry)
                .artifact_references(document.artifact(), document.bytes(), objects::limits())
                .map_err(|_| invalid())?,
            runtime_pin_ids: vec![pin],
            ctx: call.clone(),
        });
    }
    let result = build_command::effect(
        stores
            .projects
            .compare_batch(ProjectRecordBatch {
                operation_id: write,
                project_id: stores.project_id().clone(),
                expected_generation: None,
                writes,
                read_conditions: additional_fences,
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )?;
    let rows = result.records;
    if rows.len() != written.len()
        || (rows.iter().zip(&written))
            .any(|(row, (key, payload))| row.key != *key || row.payload != *payload)
    {
        return Err(invalid());
    }
    let row = rows.into_iter().next().ok_or_else(invalid)?;
    Ok(StoredRun { row, run })
}

pub(crate) fn text_lines(view: &RunData) -> Vec<crate::text::Detail> {
    use crate::text::Detail;
    let Nullable::Value(run) = &view.run else {
        return vec![];
    };
    let mut lines = vec![
        Detail::exact("Run", run.id.0.clone()),
        Detail::exact("Plan", run.plan_id.0.clone()),
    ];
    if view.replayed {
        lines.push("Original result restored.".into());
    }
    lines.push(Detail::Required(
        match run.status {
            RunStatus::Succeeded if run.effect_status == EffectStatus::None => "No changes needed",
            RunStatus::Succeeded => "Changes committed",
            RunStatus::Failed => "Run failed",
            RunStatus::Unknown => "Original commit outcome unresolved",
            RunStatus::Cancelled => "Run cancelled",
            RunStatus::CancelRequested => {
                "Cancellation recorded. Original effect remains unresolved."
            }
            RunStatus::Accepted => "Run reserved. Dispatch has not started.",
            _ => "Execution pending",
        }
        .into(),
    ));
    lines
}
