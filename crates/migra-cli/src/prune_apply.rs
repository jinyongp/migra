//! A project's exact request reservation fences storage deletion without
//! advancing the runtime catalog. Only the authorized local prune path dispatches.
use crate::{
    build_artifacts as objects, environment_outcome::Progress,
    initialization_command::Publications, local_project::LocalProjectOwner, lock_command,
    plan_publication, prune_plan,
};
use migra_app::{
    foundation::{CallContext, MutationOutcome, PortError},
    planning::{ProjectRequestState, ProjectRequestWorkflow},
    storage::{
        ProjectRecordBatch, ProjectRecordRead, ProjectRecordWrite, ProjectRequestEntry, PruneApply,
    },
};
use migra_contracts::{
    self as w, Nullable, OpaqueId,
    cli::{BoundSelectionView, RequestData, RequestDisposition, RunData, RunStatus, RunSummary},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain::PlanIntent,
    registry::BuiltinRegistry,
    storage::{ProjectRecord, ProjectRecordKey, PruneCandidate, ResourceSubject},
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_store::management::LocalManagementStore;
use serde_json::json;

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "prune.fixed-activation")
}

fn run_key(run: &OpaqueId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!("migra.prune-run.{}", run.0),
    }
}

fn result_key(run: &OpaqueId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!("migra.prune-result.{}", run.0),
    }
}

pub(crate) fn is_apply(entry: &ProjectRequestEntry) -> bool {
    matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == "apply_prune")
}

async fn row(
    stores: &LocalManagementStore,
    key: ProjectRecordKey,
    call: &CallContext,
) -> Result<Option<ProjectRecord>, PortError> {
    stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key,
            ctx: call.clone(),
        })
        .await
}

async fn completed<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &OpaqueId,
    plan: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<RunData>, PortError> {
    let Some(row) = row(stores, result_key(run), call).await? else {
        return Ok(None);
    };
    let ArtifactDocument::Data(value) =
        objects::document(stores, registry, &row.payload, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    let bad = || invalid(publications);
    let value = serde_json::to_value(value).map_err(|_| bad())?;
    if value["kind"] != "migra.prune_result"
        || value["project_id"] != stores.project_id().as_str()
        || value["run_id"] != run.0
        || value["plan_id"] != plan.0
    {
        return Err(bad());
    }
    let at: w::domain::Timestamp =
        serde_json::from_value(value["observed_at"].clone()).map_err(|_| bad())?;
    Ok(Some(RunData {
        plan_id: plan.clone(),
        run: Nullable::Value(RunSummary {
            id: run.clone(),
            plan_id: plan.clone(),
            status: RunStatus::Succeeded,
            revision: row.revision,
            effect_status: w::EffectStatus::Complete,
            unresolved_effects: vec![],
            original_runtime: serde_json::from_value(value["runtime"].clone())
                .map_err(|_| bad())?,
            accepted_at: at.clone(),
            updated_at: at,
        }),
        replayed: true,
        observations: vec![],
        receipt_ref: Nullable::Value(row.payload),
        output_availability: w::cli::OutputAvailability::Available,
        resume_allowed: false,
        replacement_run: Nullable::Null,
    }))
}

struct PrunePlanBasis<'a> {
    pub plan: &'a OpaqueId,
    pub plan_row: &'a ProjectRecord,
    pub policy: &'a w::ArtifactRef,
}

async fn reserve<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    basis: PrunePlanBasis<'_>,
    run: &OpaqueId,
    request: OpaqueId,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<(), PortError> {
    let PrunePlanBasis {
        plan,
        plan_row,
        policy,
    } = basis;
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let bad = || invalid(publications);
    let plan_operation: c::OperationId = w::raw_core::identity(plan).map_err(|_| bad())?;
    let pin: c::PinId = StandardScalars
        .identity(
            objects::address(
                &plan_operation,
                "completion-pin",
                &plan_row.payload.digest.0,
            )
            .as_str()
            .into(),
        )
        .map_err(|_| bad())?;
    let operation_id = objects::address(&plan_operation, "reserve-prune-request", &request.0);
    let run_key = run_key(run);
    let request_key = ProjectRecordKey::RequestReceipt { id: request };
    let mut fences = vec![plan_publication::exact(
        plan_row.key.clone(),
        plan_row.revision.clone(),
    )];
    let write = |key, schema, payload, references| ProjectRecordWrite {
        operation_id: operation_id.clone(),
        project_id: stores.project_id().clone(),
        key,
        schema,
        payload,
        references,
        runtime_pin_ids: vec![pin.clone()],
        expected: c::ExpectedRevision::Absent,
        ctx: call.clone(),
    };
    let mut writes = vec![write(
        request_key,
        w::raw_core::schema(&plan_row.schema).map_err(|_| bad())?,
        w::raw_core::artifact(&plan_row.payload).map_err(|_| bad())?,
        plan_row.references.clone(),
    )];
    if let Some(prior) = row(stores, run_key.clone(), call).await? {
        if &prior.payload != policy {
            return Err(bad());
        }
        fences.push(plan_publication::exact(run_key, prior.revision));
    } else {
        let schema = registry
            .contract(&w::commands::ContractId {
                kind: "migra.data".into(),
                revision: 1,
            })
            .map_err(|_| bad())?;
        writes.push(write(
            run_key,
            w::raw_core::schema(schema).map_err(|_| bad())?,
            w::raw_core::artifact(policy).map_err(|_| bad())?,
            vec![],
        ));
    }
    crate::build_command::effect(
        stores
            .projects
            .compare_batch(ProjectRecordBatch {
                operation_id,
                project_id: stores.project_id().clone(),
                expected_generation: None,
                writes,
                read_conditions: fences,
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )?;
    Ok(())
}

pub(crate) struct PruneRequest<'a> {
    pub plan: &'a OpaqueId,
    pub request: &'a mut Option<OpaqueId>,
}

pub(crate) async fn apply<E, S, P>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    host: &LocalProjectOwner<S, P>,
    request_input: PruneRequest<'_>,
    call: &CallContext,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<RunData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let PruneRequest { plan, request } = request_input;
    let run = crate::run_store::run_id(plan);
    let request = request
        .get_or_insert_with(|| {
            let identity = format!("{}\0{}", stores.project_id().as_str(), plan.0);
            OpaqueId(format!(
                "apply:{}",
                &w::codec::sha256(identity.as_bytes()).0[7..]
            ))
        })
        .clone();
    let id: c::RequestId = w::raw_core::identity(&request)
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "apply.request-id"))?;
    crate::environment_mutation::link(publications, &id, None, None);
    let lock = |key: &str| {
        let address = crate::plan_set::writer_address(stores, key, publications)?;
        host.roots()
            .state()
            .acquire_resource_writer(&address.0[7..], &crate::local_initialization::native(call))
            .map_err(|error| {
                publications.error(crate::local_errors::native(&error.code), "prune.writer")
            })
    };
    let plan_lock = w::codec::domain_digest("migra/prune-writer/1", plan.0.as_bytes())
        .map_err(|_| invalid(publications))?;
    let _plan_writer = host
        .roots()
        .state()
        .acquire_resource_writer(
            &plan_lock.0[7..],
            &crate::local_initialization::native(call),
        )
        .map_err(|error| {
            publications.error(crate::local_errors::native(&error.code), "prune.writer")
        })?;
    let _request_writer = lock(id.as_str())?;
    let bad = || invalid(publications);
    let plan_row = row(stores, crate::plan_command::key(plan), call)
        .await?
        .ok_or_else(bad)?;
    let ArtifactDocument::PlanRecord(record) =
        objects::document(stores, registry, &plan_row.payload, call, publications).await?
    else {
        return Err(bad());
    };
    let ArtifactDocument::Plan(manifest) =
        objects::document(stores, registry, &record.manifest, call, publications).await?
    else {
        return Err(bad());
    };
    let PlanIntent::Prune {
        objects: targets, ..
    } = &manifest.intent
    else {
        return Err(bad());
    };
    if record.id != *plan
        || record.project_id.0 != stores.project_id().as_str()
        || !matches!(record.selection, BoundSelectionView::Storage { .. })
    {
        return Err(bad());
    }
    let preparation = prune_plan::preparation(plan, publications)?;
    let proposal = stores
        .prune
        .issued(preparation.clone(), call.clone())
        .await?
        .ok_or_else(|| publications.error(ErrorCode::Conflict, "prune.proposal-not-issued"))?;
    let ArtifactDocument::Data(fixed) =
        objects::document(stores, registry, &manifest.policy, call, publications).await?
    else {
        return Err(bad());
    };
    let fixed = serde_json::to_value(fixed).map_err(|_| bad())?;
    let candidates: Vec<PruneCandidate> =
        serde_json::from_value(fixed["candidates"].clone()).map_err(|_| bad())?;
    if candidates != proposal.candidates
        || candidates
            .iter()
            .map(|candidate| match &candidate.subject {
                ResourceSubject::Artifact { artifact } => Some(artifact),
                _ => None,
            })
            .ne(targets.iter().map(Some))
    {
        return Err(bad());
    }
    if let Some(existing) = stores
        .projects
        .lookup_request(stores.project_id().clone(), id.clone(), call.clone())
        .await?
    {
        if !is_apply(&existing)
            || !matches!(existing.record.state,
            ProjectRequestState::Prepared { operation_id, closure, compile_attempt:None }
                if operation_id.as_str() == plan.0 && w::semantic_json::artifact_ref(&closure).ok().as_ref() == Some(&record.manifest))
        {
            return Err(publications.error(ErrorCode::Conflict, "apply.request-identity"));
        }
    } else {
        let errors = publications.clone();
        use migra_store::initialization::supersession::InitializationRequestObservation as Init;
        match host
            .initialization_request(&id, move |authority, call| errors.store(authority, call))
            .await
            .map_err(|error| crate::local_project_session::failure(publications, error))?
        {
            Init::NotRecorded => {}
            Init::Recorded { .. } => {
                return Err(publications.error(ErrorCode::Conflict, "apply.request-identity"));
            }
            Init::Unresolved { .. } => {
                return Err(publications.error(ErrorCode::Unavailable, "apply.request-history"));
            }
        }
        reserve(
            registry,
            stores,
            PrunePlanBasis {
                plan,
                plan_row: &plan_row,
                policy: &manifest.policy,
            },
            &run,
            request,
            progress.reporting(call, publications),
        )
        .await?;
    }
    if let Some(data) = completed(registry, stores, &run, plan, call, publications).await? {
        progress.replayed = true;
        progress.completed = true;
        progress.effect = Some(w::EffectStatus::None);
        return Ok(data);
    }
    let ArtifactDocument::ExecutionManifest(execution) =
        objects::document(stores, registry, &manifest.execution, call, publications).await?
    else {
        return Err(bad());
    };
    let ArtifactDocument::ExecutionRuntimeClosure(runtime) = objects::document(
        stores,
        registry,
        &execution.runtime_closure,
        call,
        publications,
    )
    .await?
    else {
        return Err(bad());
    };
    let lock = lock_command::read_lock(registry, host.roots(), stores, call, publications).await?;
    if runtime.project_lock != lock.record.payload
        || lock_command::file_status(host.roots(), &runtime.project_lock, call, publications)?
            != w::ConditionStatus::Satisfied
    {
        return Err(publications.error(ErrorCode::Conflict, "prune.runtime-lock"));
    }
    let pin = lock.document.cli.as_ref().ok_or_else(bad)?;
    let image = lock_command::running_image(call, publications)?;
    let actual = crate::version::build_identity(*image.sha256()).map_err(|_| bad())?;
    let active = migra_host::cached_release::verify_cached_release(
        host.roots().state(),
        &pin.version,
        actual.target,
        call,
    )
    .map_err(|error| lock_command::cache_failure(publications, &error))?
    .runtime_identity(1)
    .map_err(|_| bad())?;
    if active.requirement() != &runtime.requirement
        || active.schema_bundle() != &runtime.schema_bundle
        || active.admit_running_image(&lock.document, &image).is_err()
    {
        return Err(publications.error(ErrorCode::Conflict, "prune.runtime-image"));
    }
    let operation_id = objects::address(&preparation, "prune-apply", "");
    let expected = w::raw_core::revision(&proposal.catalog_generation).map_err(|_| bad())?;
    let outcome = stores
        .prune
        .apply(PruneApply {
            operation_id: operation_id.clone(),
            proposal,
            expected,
            ctx: call.clone(),
        })
        .await;
    let (result, replayed) = match outcome {
        MutationOutcome::Committed { value, .. } => (value, false),
        MutationOutcome::Unchanged { value, .. } => (value, true),
        MutationOutcome::Rejected { error } => {
            progress.effect = Some(w::EffectStatus::None);
            return Err(error);
        }
        MutationOutcome::Unknown { .. } => {
            progress.effect = Some(w::EffectStatus::Unknown);
            return Err(publications.error(ErrorCode::Unavailable, "prune.original-outcome"));
        }
    };
    progress.effect = Some(w::EffectStatus::Complete);
    let timestamp = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "prune.clock"))?;
    let receipt = objects::freeze(
        registry,
        "migra.data",
        json!({
            "kind":"migra.prune_result", "project_id":stores.project_id().as_str(), "plan_id":plan, "run_id":run,
            "runtime":execution.runtime_closure, "observed_at":timestamp.utc.as_str(), "result":result,
        }),
        publications,
    )?;
    crate::artifact_command::put(
        registry,
        stores,
        &operation_id,
        result_key(&run),
        &receipt,
        c::ExpectedRevision::Absent,
        progress.reporting(call, publications),
    )
    .await?;
    let mut data = completed(registry, stores, &run, plan, call, publications)
        .await?
        .ok_or_else(bad)?;
    data.replayed = replayed;
    progress.replayed = replayed;
    progress.effect = Some(if replayed {
        w::EffectStatus::None
    } else {
        w::EffectStatus::Complete
    });
    progress.completed = true;
    Ok(data)
}

pub(crate) async fn show<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<RunData>, PortError> {
    let Some(row) = row(stores, run_key(run), call).await? else {
        return Ok(None);
    };
    let ArtifactDocument::Data(marker) =
        objects::document(stores, registry, &row.payload, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    let marker = serde_json::to_value(marker).map_err(|_| invalid(publications))?;
    let plan = OpaqueId(
        marker["plan_id"]
            .as_str()
            .ok_or_else(|| invalid(publications))?
            .into(),
    );
    if marker["kind"] != "migra.prune_preparation"
        || marker["project_id"] != stores.project_id().as_str()
        || crate::run_store::run_id(&plan) != *run
    {
        return Err(invalid(publications));
    }
    let mut result = completed(registry, stores, run, &plan, call, publications)
        .await?
        .ok_or_else(|| publications.error(ErrorCode::Unavailable, "prune.original-outcome"))?;
    result.replayed = false;
    Ok(Some(result))
}

pub(crate) async fn request_view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<RequestData, PortError> {
    let ProjectRequestState::Prepared { operation_id, .. } = &entry.record.state else {
        return Err(invalid(publications));
    };
    let plan = OpaqueId(operation_id.as_str().into());
    let run = crate::run_store::run_id(&plan);
    let result = completed(registry, stores, &run, &plan, call, publications).await?;
    let at = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "prune.clock"))?;
    Ok(RequestData {
        request_id: OpaqueId(entry.record.request_id.as_str().into()),
        semantic_digest: w::semantic_json::digest(
            &entry.record.meaning_digest,
            plan_publication::MEANING,
        )
        .map_err(|_| invalid(publications))?,
        resource_refs: vec![plan.0],
        run_id: Nullable::Value(run),
        disposition: if result.is_some() {
            RequestDisposition::Committed
        } else {
            RequestDisposition::Unknown
        },
        receipt_ref: result.map_or(Nullable::Null, |data| data.receipt_ref),
        observed_at: w::foundation::Timestamp(at.utc.as_str().into()),
        replayed: false,
    })
}
