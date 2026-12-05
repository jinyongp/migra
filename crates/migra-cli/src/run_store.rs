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
    self as w, EffectStatus, Nullable, OpaqueId,
    cli::{OutputAvailability, RunData, RunStatus, RunSummary},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d,
    execution::{PlanRunReceipt, RetainedRun, RetainedRunState},
    protocol::ProtocolCodec,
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

pub(crate) fn run_id(request: &OpaqueId) -> OpaqueId {
    OpaqueId(format!(
        "run:{}",
        &w::codec::sha256(request.0.as_bytes()).0[7..]
    ))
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
        || run_id(&run.request_id) != run.run_id
    {
        return Err(invalid());
    }
    Ok(StoredRun { row, run: *run })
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
    if run.project_id.0 != stores.project_id().as_str() || run_id(&run.request_id) != run.run_id {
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
    let operation = w::raw_core::identity(&run.run_id).map_err(|_| invalid())?;
    let mut retained = run.clone();
    retained.previous = original.map(|record| record.row.payload.clone());
    let frozen = objects::freeze(
        registry,
        "migra.retained_run",
        serde_json::to_value(&retained).map_err(|_| invalid())?,
        publications,
    )?;
    let request_key = ProjectRecordKey::RequestReceipt {
        id: run.request_id.clone(),
    };
    let request = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: request_key.clone(),
            ctx: call.clone(),
        })
        .await?;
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
    let mut documents = vec![
        (run_key(&run.run_id), &frozen, record_revision),
        (request_key, &request, request_revision),
    ];
    let activation;
    if new_activation {
        activation = activation::freeze(registry, run, publications)?;
        documents.push((
            activation::key(&run.plan_id),
            &activation,
            activation::expected(registry, stores, run, call, publications).await?,
        ));
    }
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
    let mut rows = result.records.into_iter();
    let row = rows.next().ok_or_else(invalid)?;
    let request_row = rows.next().ok_or_else(invalid)?;
    let anchor = rows.next();
    if row.key != run_key(&run.run_id)
        || row.payload != *frozen.artifact()
        || request_row.key
            != (ProjectRecordKey::RequestReceipt {
                id: run.request_id.clone(),
            })
        || request_row.payload != *request.artifact()
        || anchor.is_some() != new_activation
        || anchor.is_some_and(|row| row.key != activation::key(&run.plan_id))
        || rows.next().is_some()
    {
        return Err(invalid());
    }
    Ok(StoredRun { row, run: retained })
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
