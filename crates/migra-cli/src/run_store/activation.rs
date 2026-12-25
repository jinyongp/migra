//! One immutable activation per plan, with durable request aliases.
use super::{StoredRun, read, same_attempt};
use crate::{
    build_artifacts as objects, build_command, history_query, initialization_command::Publications,
};
use migra_app::{
    foundation::{CallContext, PortError},
    planning::{ProjectRequestRecord, ProjectRequestState, ProjectRequestWorkflow},
    storage::{ProjectRecordRead, ProjectRequestEntry, ProjectRequestReserve},
};
use migra_contracts::{
    self as w, ArtifactRef, Digest, Nullable, OpaqueId,
    cli::{RequestData, RequestDisposition, RunStatus},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    execution::RetainedRun,
    protocol::FrozenProtocolArtifact,
    registry::BuiltinRegistry,
    storage::{ProjectRecord, ProjectRecordKey},
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_store::management::LocalManagementStore;

const KIND: &str = "migra.plan_activation";
const MEANING: &str = crate::plan_publication::MEANING;
const ALIAS: &str = "apply_alias";

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "apply.plan-activation")
}

pub(crate) fn key(plan: &OpaqueId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!(
            "migra.activation.{}",
            &w::codec::sha256(plan.0.as_bytes()).0[7..]
        ),
    }
}

pub(super) fn freeze<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    run: &RetainedRun,
    publications: &Publications,
) -> Result<FrozenProtocolArtifact, PortError> {
    document(
        registry,
        &run.project_id,
        &run.plan_id,
        &run.plan,
        Some(&run.run_id),
        publications,
    )
}

pub(crate) fn document<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    project: &OpaqueId,
    id: &OpaqueId,
    plan: &ArtifactRef,
    run: Option<&OpaqueId>,
    publications: &Publications,
) -> Result<FrozenProtocolArtifact, PortError> {
    let mut value =
        serde_json::json!({ "kind": KIND, "project": project, "plan_id": id, "plan": plan });
    if let Some(run) = run {
        value["run"] = serde_json::Value::String(run.0.clone());
    }
    objects::freeze(registry, "migra.data", value, publications)
}

async fn indexed<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    plan_id: &OpaqueId,
    plan: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<(ProjectRecord, Option<OpaqueId>)>, PortError> {
    if let Some(row) = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: key(plan_id),
            ctx: call.clone(),
        })
        .await?
    {
        let ArtifactDocument::Data(data) =
            objects::document(stores, registry, &row.payload, call, publications).await?
        else {
            return Err(invalid(publications));
        };
        let value = serde_json::to_value(data).map_err(|_| invalid(publications))?;
        let run: Option<OpaqueId> = value
            .get("run")
            .map(|id| serde_json::from_value(id.clone()))
            .transpose()
            .map_err(|_| invalid(publications))?;
        let fixed_plan: ArtifactRef =
            serde_json::from_value(value["plan"].clone()).map_err(|_| invalid(publications))?;
        if value["kind"] != KIND
            || value["project"] != stores.project_id().as_str()
            || value["plan_id"] != plan_id.0
            || &fixed_plan != plan
        {
            return Err(invalid(publications));
        }
        return Ok(Some((row, run)));
    }
    Ok(None)
}

/// The revision at which the plan of `run` can still name its run. `None` when
/// it names one already, or when another plan of this home has the ID.
pub(super) async fn vacant<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &RetainedRun,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<c::ExpectedRevision>, PortError> {
    match expected(registry, stores, run, call, publications).await {
        Ok(revision) => Ok(Some(revision)),
        Err(error) if matches!(error.code, ErrorCode::Conflict | ErrorCode::IntegrityFailed) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub(super) async fn expected<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &RetainedRun,
    call: &CallContext,
    publications: &Publications,
) -> Result<c::ExpectedRevision, PortError> {
    match indexed(
        registry,
        stores,
        &run.plan_id,
        &run.plan,
        call,
        publications,
    )
    .await?
    {
        None => Ok(c::ExpectedRevision::Absent),
        Some((row, None)) => Ok(c::ExpectedRevision::Exact {
            revision: w::raw_core::revision(&row.revision).map_err(|_| invalid(publications))?,
        }),
        Some((_, Some(_))) => {
            Err(publications.error(ErrorCode::Conflict, "apply.plan-already-activated"))
        }
    }
}

pub(crate) async fn original<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    plan_id: &OpaqueId,
    plan: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<StoredRun>, PortError> {
    if let Some((_, activation)) =
        indexed(registry, stores, plan_id, plan, call, publications).await?
    {
        let Some(run) = activation else {
            return Ok(None);
        };
        let stored = read(registry, stores, &run, call, publications)
            .await?
            .filter(|original| &original.run.plan_id == plan_id && &original.run.plan == plan)
            .ok_or_else(|| invalid(publications))?;
        return Ok(Some(stored));
    }

    // An older catalog may have run records without an activation index.
    // Do not dispatch if a bounded, stable scan cannot establish their absence.
    let mut prior = None;
    let mut cursor = None;
    let mut generation = None;
    let mut remaining = history_query::entry_budget(call);
    loop {
        if remaining == 0 {
            return Err(publications.error(ErrorCode::BudgetExceeded, "apply.activation-history"));
        }
        let page = history_query::scan(
            stores,
            call,
            "migra.retained_run",
            remaining.min(128),
            cursor.as_ref(),
            publications,
        )
        .await?;
        if generation
            .as_ref()
            .is_some_and(|seen| seen != &page.generation)
        {
            return Err(publications.error(ErrorCode::Conflict, "apply.activation-history"));
        }
        generation = Some(page.generation);
        remaining -= page.items.len() as u32;
        for row in page.items {
            let stored = super::read_row(registry, stores, row, call, publications).await?;
            if &stored.run.plan_id != plan_id {
                continue;
            }
            if &stored.run.plan != plan {
                return Err(invalid(publications));
            }
            if prior.replace(stored).is_some() {
                return Err(
                    publications.error(ErrorCode::Conflict, "apply.ambiguous-original-activation")
                );
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(prior);
        }
    }
}

pub(crate) fn is_alias(entry: &ProjectRequestEntry) -> bool {
    matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == ALIAS)
}

pub(crate) async fn record_alias<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    request: &c::RequestId,
    meaning: &Digest,
    original: &StoredRun,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<(), PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    if original.run.meaning_digest != *meaning {
        return Err(publications.error(ErrorCode::Conflict, "apply.activation-meaning"));
    }
    let operation = StandardScalars
        .identity(format!(
            "apply-alias:{}",
            &w::codec::sha256(request.as_str().as_bytes()).0[7..]
        ))
        .map_err(|_| invalid(publications))?;
    let outcome = build_command::effect(
        stores
            .projects
            .reserve_request(ProjectRequestReserve {
                project_id: stores.project_id().clone(),
                ctx: call.clone(),
                record: ProjectRequestRecord {
                    request_id: request.clone(),
                    meaning_digest: w::raw_core::digest(meaning, MEANING)
                        .map_err(|_| invalid(publications))?,
                    workflow: ProjectRequestWorkflow::Management {
                        command_id: StandardScalars.name(ALIAS.into()).expect("fixed workflow"),
                    },
                    state: ProjectRequestState::Prepared {
                        operation_id: operation,
                        closure: w::raw_core::artifact(&original.row.payload)
                            .map_err(|_| invalid(publications))?,
                        compile_attempt: None,
                    },
                },
            })
            .await,
        publications,
        progress,
    )?;
    let saved = alias(registry, stores, &outcome, meaning, call, publications).await?;
    if same_attempt(&saved.run, &original.run) {
        Ok(())
    } else {
        Err(invalid(publications))
    }
}

pub(crate) async fn alias<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    entry: &ProjectRequestEntry,
    meaning: &Digest,
    call: &CallContext,
    publications: &Publications,
) -> Result<StoredRun, PortError> {
    let original_meaning = w::semantic_json::digest(&entry.record.meaning_digest, MEANING)
        .map_err(|_| invalid(publications))?;
    if !is_alias(entry) || &original_meaning != meaning {
        return Err(publications.error(ErrorCode::Conflict, "apply.request-meaning"));
    }
    let ProjectRequestState::Prepared {
        closure,
        compile_attempt: None,
        ..
    } = &entry.record.state
    else {
        return Err(invalid(publications));
    };
    let reference = w::semantic_json::artifact_ref(closure).map_err(|_| invalid(publications))?;
    let ArtifactDocument::RetainedRun(anchor) =
        objects::document(stores, registry, &reference, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    let stored = read(registry, stores, &anchor.run_id, call, publications)
        .await?
        .filter(|stored| {
            same_attempt(&stored.run, &anchor) && &stored.run.meaning_digest == meaning
        })
        .ok_or_else(|| invalid(publications))?;
    Ok(stored)
}

pub(crate) async fn request_view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<RequestData, PortError> {
    let meaning = w::semantic_json::digest(&entry.record.meaning_digest, MEANING)
        .map_err(|_| invalid(publications))?;
    let original = alias(registry, stores, entry, &meaning, call, publications).await?;
    let view = super::project(registry, stores, &original, false, call, publications).await?;
    let Nullable::Value(run) = view.run else {
        return Err(invalid(publications));
    };
    let disposition = match run.status {
        RunStatus::Succeeded => RequestDisposition::Committed,
        RunStatus::Failed | RunStatus::Cancelled => RequestDisposition::Rejected,
        RunStatus::Accepted => RequestDisposition::Accepted,
        _ => RequestDisposition::Unknown,
    };
    let observed = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "apply.alias-clock"))?;
    Ok(RequestData {
        request_id: OpaqueId(entry.record.request_id.as_str().into()),
        semantic_digest: meaning,
        resource_refs: vec![
            format!("project:{}", stores.project_id().as_str()),
            format!("plan:{}", run.plan_id.0),
        ],
        run_id: Nullable::Value(run.id),
        receipt_ref: view.receipt_ref,
        disposition,
        observed_at: w::foundation::Timestamp(observed.utc.as_str().into()),
        replayed: false,
    })
}
