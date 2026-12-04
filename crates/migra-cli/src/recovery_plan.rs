//! A recovery plan is a reference to an original attempt and its retained runtime.
use crate::{
    build_artifacts as objects, environment_outcome::Progress,
    initialization_command::Publications, plan_command, plan_publication,
    plan_selection::RegisteredSelection, run_store,
};
use migra_app::{
    foundation::{CallContext, PortError},
    planning::{ProjectRequestResult, ProjectRequestState, ProjectRequestWorkflow},
    storage::ProjectRequestEntry,
};
use migra_contracts::{
    self as w, Nullable, OpaqueId,
    cli::{
        BoundSelectionView, FormatRevisionOne, PlanCreateData, PlanRecord, PlanRecordKind,
        RecoveryResultKind, RecoveryResultRecord, RequestData, RequestDisposition, RunData,
        RunStatus, SelectionInput,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d,
    registry::BuiltinRegistry,
};
use migra_core::{self as c, ErrorCode, Phase, Retry};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_store::management::LocalManagementStore;

pub(crate) const APPLY: &str = "apply_recovery";

pub(crate) fn original_run(intent: &d::PlanIntent) -> Option<&OpaqueId> {
    match intent {
        d::PlanIntent::Recover { from_run } | d::PlanIntent::Repair { from_run, .. } => {
            Some(from_run)
        }
        _ => None,
    }
}

pub(crate) struct RecoverySelection<'a> {
    pub selection: &'a SelectionInput,
    pub current: &'a RegisteredSelection,
    pub from_run: &'a OpaqueId,
    pub correction: Option<&'a w::ArtifactRef>,
}

pub(crate) async fn create<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    request: &c::RequestId,
    meaning: &w::Digest,
    recovery: RecoverySelection<'_>,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<PlanCreateData, PortError> {
    let RecoverySelection {
        selection,
        current,
        from_run,
        correction,
    } = recovery;
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "plan.original-recovery");
    let run = run_store::read(registry, stores, from_run, call, publications)
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "plan.original-run"))?;
    let original =
        plan_command::show(registry, stores, call, &run.run.plan_id, publications).await?;
    let (Nullable::Value(summary), Nullable::Value(mut core)) = (original.summary, original.core)
    else {
        return Err(invalid());
    };
    let BoundSelectionView::Database {
        selection: mut bound,
    } = summary.selection
    else {
        return Err(invalid());
    };
    if summary.r#ref != run.run.plan || !summary.ready || original_run(&core.intent).is_some() {
        return Err(invalid());
    }
    if current.selected.target != bound.target_ref
        || current.selected.scope != bound.scope_id
        || Nullable::Value(current.selected.graph.clone()) != bound.graph_id
        || current.target.revision != bound.target_binding_revision
        || current.scope.revision != bound.scope_revision
    {
        return Err(publications.error(ErrorCode::Conflict, "plan.original-run-selection"));
    }
    let ArtifactDocument::ExecutionManifest(execution) =
        objects::document(stores, registry, &core.execution, call, publications).await?
    else {
        return Err(invalid());
    };
    if execution.runtime_closure != run.run.runtime {
        return Err(invalid());
    }
    let ArtifactDocument::Plan(mut manifest) =
        objects::document(stores, registry, &summary.r#ref, call, publications).await?
    else {
        return Err(invalid());
    };
    let plan_id = plan_publication::id(request);
    let operation = w::raw_core::identity(&plan_id).map_err(|_| invalid())?;
    let request_id = OpaqueId(request.as_str().into());
    let project_id = OpaqueId(stores.project_id().as_str().into());
    let intent = if let Some(evidence) = correction {
        check_correction(registry, stores, &run.run, evidence, call, publications).await?;
        d::PlanIntent::Repair {
            from_run: from_run.clone(),
            correction_evidence: evidence.clone(),
        }
    } else {
        d::PlanIntent::Recover {
            from_run: from_run.clone(),
        }
    };
    let link = d::RecoveryLink {
        run_id: run.run.run_id.clone(),
        expected_revision: run.row.revision.clone(),
    };
    core.intent = intent.clone();
    core.recovery_link = Some(link.clone());
    core.retention
        .extend([run.row.payload.clone(), run.run.plan.clone()]);
    if let Some(evidence) = correction
        && !core.retention.contains(evidence)
    {
        core.retention.push(evidence.clone());
    }
    manifest.intent = intent.clone();
    manifest.recovery_link = Some(link);
    manifest.retention = core.retention.clone();
    let freeze = |kind, value| objects::freeze(registry, kind, value, publications);
    let manifest = freeze(
        "migra.plan",
        serde_json::to_value(&manifest).map_err(|_| invalid())?,
    )?;
    core.plan = manifest.artifact().clone();
    bound.requested = selection.clone();
    let record = freeze(
        "migra.plan_record",
        serde_json::to_value(PlanRecord {
            kind: PlanRecordKind::Record,
            format_revision: 1,
            project_id: project_id.clone(),
            request_id: request_id.clone(),
            id: plan_id,
            manifest: manifest.artifact().clone(),
            selection: BoundSelectionView::Database { selection: bound },
            required_permissions: vec![w::PermissionSpec {
                action: "target.observe".into(),
                scope: w::PermissionScope::Target,
                resource_path: None,
            }],
            diagnostics: vec![],
            ready_at_creation: true,
        })
        .map_err(|_| invalid())?,
    )?;
    let now = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "plan.clock"))?;
    let receipt = freeze(
        "migra.project_request",
        serde_json::to_value(d::ProjectRequestRecord {
            kind: d::ProjectRequestKind::MigraProjectRequest,
            format_version: 1,
            request_id: request_id.clone(),
            meaning_digest: meaning.clone(),
            workflow: d::ProjectRequestWorkflow::Plan {
                intent: Box::new(intent),
                selection: Box::new(d::PlanSelection::Single {
                    target: d::ScalarTargetSelection {
                        registered_target_id: current.selected.target.clone(),
                        scope_id: current.selected.scope.clone(),
                        graph_id: current.selected.graph.clone(),
                        environment: selection.env.clone().map(d::Name),
                        binding_id: current.selected.binding.as_ref().map(|(id, _)| id.clone()),
                    },
                }),
            },
            state: d::ProjectRequestState::Completed {
                result: Box::new(d::ProjectRequestResult::Plan {
                    receipt: Box::new(d::PlanReceipt {
                        request_id,
                        meaning_digest: meaning.clone(),
                        plan: manifest.artifact().clone(),
                        observation_refs: vec![core.policy.clone()],
                        core,
                        receipt: record.artifact().clone(),
                    }),
                }),
                observed_at: d::Timestamp(now.utc.as_str().into()),
            },
        })
        .map_err(|_| invalid())?,
    )?;
    for artifact in [&manifest, &record, &receipt] {
        objects::publish(
            stores,
            registry,
            &operation,
            artifact,
            call,
            publications,
            progress,
        )
        .await?;
    }
    let fences = vec![
        plan_publication::exact(run.row.key, run.row.revision),
        plan_publication::exact(
            w::storage::ProjectRecordKey::Target {
                id: current.selected.target.clone(),
            },
            current.target.revision.clone(),
        ),
    ];
    plan_publication::commit(
        registry,
        stores,
        request,
        meaning,
        crate::plan_publication::PlanPublication {
            manifest: &manifest,
            record: &record,
            receipt: &receipt,
        },
        fences,
        progress.reporting(call, publications),
    )
    .await
}

async fn check_correction<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &w::execution::RetainedRun,
    evidence: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<(), PortError> {
    use w::execution::RetainedRunState as State;
    let conflict = || publications.error(ErrorCode::Conflict, "repair.correction-evidence");
    let ArtifactDocument::PlanRunReceipt(receipt) =
        objects::document(stores, registry, evidence, call, publications).await?
    else {
        return Err(publications.error(ErrorCode::InvalidInput, "repair.correction-kind"));
    };
    if !run_store::matches_receipt(run, &receipt)
        || !match &run.state {
            State::Committed { receipt } => receipt == evidence,
            state => run_store::uncertain(state) && run.effect_id.is_some(),
        }
    {
        return Err(conflict());
    }
    Ok(())
}

pub(crate) async fn execute<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    request: &c::RequestId,
    meaning: &w::Digest,
    plan: &d::BoundPlanCore,
    run_id: &OpaqueId,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<RunData, PortError>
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
    progress.observing_original = true;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "apply.original-recovery");
    let link = plan
        .recovery_link
        .as_ref()
        .filter(|link| &link.run_id == run_id)
        .ok_or_else(invalid)?;
    let request_id = OpaqueId(request.as_str().into());
    let operation = crate::artifact_command::operation(
        stores,
        APPLY,
        &mut Some(request_id.clone()),
        call,
        publications,
    )?;
    let original = stores
        .projects
        .lookup_request(stores.project_id().clone(), request.clone(), call.clone())
        .await?;
    let key = w::storage::ProjectRecordKey::RequestReceipt {
        id: request_id.clone(),
    };
    if let Some(original) = &original {
        if w::semantic_json::digest(&original.record.meaning_digest, plan_publication::MEANING)
            .map_err(|_| invalid())?
            != *meaning
            || !matches!(&original.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == APPLY)
        {
            return Err(publications.error(ErrorCode::Conflict, "apply.request-meaning"));
        }
        if let ProjectRequestState::Completed { result, .. } = &original.record.state {
            let saved =
                read_result(registry, stores, result, &request_id, call, publications).await?;
            if &saved.original_run != run_id || saved.plan != plan.plan {
                return Err(invalid());
            }
            let mut view = saved.data;
            view.replayed = true;
            progress.effect = Some(w::EffectStatus::None);
            progress.completed = true;
            progress.replayed = true;
            return Ok(view);
        }
        if !matches!(&original.record.state, ProjectRequestState::Prepared { closure, .. } if w::semantic_json::artifact_ref(closure).ok().as_ref() == Some(&plan.plan))
        {
            return Err(invalid());
        }
    }
    let run = run_store::read(registry, stores, run_id, call, publications)
        .await?
        .ok_or_else(invalid)?;
    let mut traversed = false;
    for original in &plan.retention {
        if original.kind != "migra.retained_run" {
            continue;
        }
        let ArtifactDocument::RetainedRun(previous) =
            objects::document(stores, registry, original, call, publications).await?
        else {
            return Err(invalid());
        };
        if run_store::same_attempt(&run.run, &previous) {
            traversed =
                link.expected_revision == run.row.revision || !run_store::uncertain(&run.run.state);
        }
    }
    if !traversed {
        return Err(publications.error(ErrorCode::Conflict, "apply.original-run-revision"));
    }
    let correction = match &plan.intent {
        d::PlanIntent::Repair {
            correction_evidence,
            ..
        } => {
            check_correction(
                registry,
                stores,
                &run.run,
                correction_evidence,
                call,
                publications,
            )
            .await?;
            Some(correction_evidence)
        }
        _ => None,
    };
    let mut request_record = d::ProjectRequestRecord {
        kind: d::ProjectRequestKind::MigraProjectRequest,
        format_version: 1,
        request_id,
        meaning_digest: meaning.clone(),
        workflow: d::ProjectRequestWorkflow::Management {
            command_id: d::Name(APPLY.into()),
        },
        state: d::ProjectRequestState::Prepared {
            operation_id: OpaqueId(operation.as_str().into()),
            closure: plan.plan.clone(),
            compile_attempt: None,
        },
    };
    let expected = if let Some(original) = original {
        c::ExpectedRevision::Exact {
            revision: original.revision,
        }
    } else {
        let prepared = objects::freeze(
            registry,
            "migra.project_request",
            serde_json::to_value(&request_record).map_err(|_| invalid())?,
            publications,
        )?;
        let saved = crate::artifact_command::put(
            registry,
            stores,
            &operation,
            key.clone(),
            &prepared,
            c::ExpectedRevision::Absent,
            progress.reporting(call, publications),
        )
        .await?;
        c::ExpectedRevision::Exact {
            revision: w::raw_core::revision(&saved.revision).map_err(|_| invalid())?,
        }
    };
    let result = crate::apply_command::reconcile::execute(
        registry,
        stores,
        context,
        host,
        run_id,
        publications,
        progress,
    )
    .await?;
    if !matches!(&result.run, Nullable::Value(run) if &run.id == run_id) {
        return Err(invalid());
    }
    if progress.effect == Some(w::EffectStatus::Unknown)
        || matches!(&result.run, Nullable::Value(run) if matches!(run.status, w::cli::RunStatus::Accepted | w::cli::RunStatus::Running | w::cli::RunStatus::Paused | w::cli::RunStatus::CancelRequested | w::cli::RunStatus::Unknown))
    {
        return Err(PortError {
            retry: Retry::ReconcileFirst,
            phase: Phase::Observation,
            ..publications.error(ErrorCode::Unavailable, "apply.recovery-observation")
        });
    }
    if correction.is_some_and(|expected| result.receipt_ref != Nullable::Value(expected.clone())) {
        return Err(publications.error(ErrorCode::Conflict, "repair.original-receipt"));
    }
    let retained = objects::freeze(
        registry,
        "migra.recovery_result",
        serde_json::to_value(RecoveryResultRecord {
            kind: RecoveryResultKind::RecoveryResult,
            format_revision: FormatRevisionOne(1),
            plan: plan.plan.clone(),
            request_id: request_record.request_id.clone(),
            original_run: run_id.clone(),
            data: result.clone(),
        })
        .map_err(|_| invalid())?,
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        &operation,
        &retained,
        call,
        publications,
        progress,
    )
    .await?;
    let now = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "apply.recovery-clock"))?;
    request_record.state = d::ProjectRequestState::Completed {
        result: Box::new(d::ProjectRequestResult::Management {
            result: retained.artifact().clone(),
        }),
        observed_at: d::Timestamp(now.utc.as_str().into()),
    };
    let receipt = objects::freeze(
        registry,
        "migra.project_request",
        serde_json::to_value(&request_record).map_err(|_| invalid())?,
        publications,
    )?;
    crate::artifact_command::put(
        registry,
        stores,
        &objects::address(&operation, "recovery-result", ""),
        key,
        &receipt,
        expected,
        progress.reporting(call, publications),
    )
    .await?;
    progress.effect = Some(w::EffectStatus::None);
    progress.completed = true;
    Ok(result)
}

async fn read_result<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    result: &ProjectRequestResult,
    request_id: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<RecoveryResultRecord, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "request.original-recovery");
    let ProjectRequestResult::Management { result } = result else {
        return Err(invalid());
    };
    let result = w::semantic_json::artifact_ref(result).map_err(|_| invalid())?;
    let ArtifactDocument::RecoveryResult(saved) =
        objects::document(stores, registry, &result, call, publications).await?
    else {
        return Err(invalid());
    };
    if &saved.request_id != request_id
        || !matches!(&saved.data.run, Nullable::Value(run) if run.id == saved.original_run)
    {
        return Err(invalid());
    }
    Ok(*saved)
}

pub(crate) async fn request_view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<RequestData, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "request.original-recovery");
    let request_id = OpaqueId(entry.record.request_id.as_str().into());
    let (plan, run, receipt_ref, disposition) = match &entry.record.state {
        ProjectRequestState::Completed { result, .. } => {
            let view =
                read_result(registry, stores, result, &request_id, call, publications).await?;
            let Nullable::Value(run) = view.data.run else {
                return Err(invalid());
            };
            let status = match run.status {
                RunStatus::Succeeded => RequestDisposition::Committed,
                RunStatus::Failed | RunStatus::Cancelled => RequestDisposition::Rejected,
                _ => return Err(invalid()),
            };
            (view.plan, view.original_run, view.data.receipt_ref, status)
        }
        ProjectRequestState::Prepared { closure, .. } => {
            let closure = w::semantic_json::artifact_ref(closure).map_err(|_| invalid())?;
            let ArtifactDocument::Plan(plan) =
                objects::document(stores, registry, &closure, call, publications).await?
            else {
                return Err(invalid());
            };
            let Some(from_run) = original_run(&plan.intent) else {
                return Err(invalid());
            };
            (
                closure,
                from_run.clone(),
                Nullable::Null,
                RequestDisposition::Unknown,
            )
        }
        _ => return Err(invalid()),
    };
    let now = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "request.recovery-clock"))?;
    Ok(RequestData {
        request_id,
        semantic_digest: w::semantic_json::digest(
            &entry.record.meaning_digest,
            plan_publication::MEANING,
        )
        .map_err(|_| invalid())?,
        resource_refs: vec![format!("plan:{}", plan.digest.0), format!("run:{}", run.0)],
        run_id: Nullable::Value(run),
        receipt_ref,
        disposition,
        observed_at: w::foundation::Timestamp(now.utc.as_str().into()),
        replayed: false,
    })
}
