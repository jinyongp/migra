//! Foreground execution of one retained transaction-bound PostgreSQL plan.
use crate::{
    build_artifacts as objects, environment_outcome::Progress,
    initialization_command::Publications, local_project::LocalProjectOwner, lock_command,
    plan_command, plan_lowering, plan_observation, plan_selection, run_store, sql_file_run,
};
use migra_adapter_postgres::{
    credentials::{CredentialConnect, connect_with_credential},
    driver::{DriverFailure, DriverFailureCode, PgSession},
    guard::DatabaseGuard,
    ledger::{
        AbsentColumnWitness, AuthorityIdentity, BootstrapFailure, LedgerMutation,
        LedgerPreparation, LedgerRecordKey, LedgerWriteOutcome, ReverseHistory, RunEvidence,
        ScopedEffectOrigin, ScopedLedgerTarget,
    },
    payload::{PayloadClass, PayloadCodec},
    sql::SqlBuildLimits,
};
use migra_app::{
    execution::*,
    foundation::{CallContext, PortError, UseCaseContext},
};
use migra_contracts::{
    self as w, EffectStatus, Nullable, OpaqueId,
    cli::{ApplyInput, BoundSelectionView, PlanRefInput, RunData},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d, execution as x,
    registry::BuiltinRegistry,
    storage::ProjectRecordKey,
};
use migra_core::{self as c, ErrorCode};
use migra_host::{
    authorization::AuthorizationFault, connection_policy::RegisteredConnectionPolicy,
    local_authorization::LocalAuthorizationFault,
};
use migra_store::management::LocalManagementStore;
use std::{collections::HashSet, sync::Arc, time::Instant};

const EFFECT_MEANING: &str = "migra/execution_request_meaning/1/jcs-rfc8785-v1";

#[cfg(all(test, feature = "bundled-sqlite"))]
mod tests;

#[path = "apply_command/control.rs"]
pub(crate) mod control;
#[path = "apply_command/reconcile.rs"]
pub(crate) mod reconcile;

pub(crate) async fn execute<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    request: &ApplyInput,
    request_id: &mut Option<OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<RunData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    execute_owned(
        command_project,
        request,
        request_id,
        None,
        publications,
        progress,
    )
    .await
}

pub(crate) async fn execute_owned<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    request: &ApplyInput,
    request_id: &mut Option<OpaqueId>,
    worker: Option<&crate::worker_command::Worker>,
    publications: &mut Publications,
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
    let invalid = |publications: &Publications| {
        publications.error(ErrorCode::IntegrityFailed, "apply.fixed-plan")
    };
    let PlanRefInput::Stored { plan_id } = &request.plan else {
        return Err(publications.error(ErrorCode::Unsupported, "apply.plan-file"));
    };
    if request.detach != request.runner.is_some() || worker.is_some() && !request.detach {
        return Err(publications.error(ErrorCode::InvalidInput, "apply.detached-runner"));
    }
    let queue = request.detach && worker.is_none();
    let request_id = request_id
        .get_or_insert_with(|| {
            let identity = format!("{}\u{0}{}", stores.project_id().as_str(), plan_id.0);
            OpaqueId(format!(
                "apply:{}",
                &w::codec::sha256(identity.as_bytes()).0[7..]
            ))
        })
        .clone();
    let request_key: c::RequestId = w::raw_core::identity(&request_id)
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "apply.request-id"))?;
    crate::environment_mutation::link(publications, &request_key, None, None);
    // An approval does not change what is asked for.
    let body = ApplyInput {
        allow_data_loss: None,
        ..request.clone()
    };
    let meaning = w::codec::canonical_json(
        crate::plan_publication::MEANING,
        &serde_json::json!({
            "command": "apply", "project_id": stores.project_id().as_str(), "body": body,
        }),
    )
    .map_err(|_| invalid(publications))?
    .digest;
    let view = plan_command::show(registry, stores, call, plan_id, publications).await?;
    if let Nullable::Value(core) = &view.core
        && let Some(from_run) = crate::recovery_plan::original_run(&core.intent)
    {
        if request.detach || worker.is_some() {
            return Err(publications.error(ErrorCode::Unsupported, "apply.detached-recovery"));
        }
        let errors = publications.clone();
        match host.initialization_request(&request_key, move |authority, call| errors.store(authority, call)).await
            .map_err(|failure| crate::local_project_session::failure(publications, failure))?
        {
            migra_store::initialization::supersession::InitializationRequestObservation::NotRecorded => {}
            migra_store::initialization::supersession::InitializationRequestObservation::Recorded { .. } =>
                return Err(publications.error(ErrorCode::Conflict, "apply.request-identity")),
            migra_store::initialization::supersession::InitializationRequestObservation::Unresolved { .. } =>
                return Err(publications.error(ErrorCode::Unavailable, "apply.request-history")),
        }
        return crate::recovery_plan::execute(
            command_project,
            &request_key,
            &meaning,
            core,
            from_run,
            publications,
            progress,
        )
        .await;
    }
    let existing = run_store::of_request(registry, stores, &request_id, call, publications).await?;
    if let Some(original) = &existing {
        if original.run.meaning_digest != meaning {
            return Err(publications.error(ErrorCode::Conflict, "apply.request-meaning"));
        }
        if queue || !matches!(original.run.state, x::RetainedRunState::Reserved {}) {
            return replay_activation(
                registry,
                stores,
                original,
                request,
                queue,
                progress.reporting(call, publications),
            )
            .await;
        }
    }
    if worker.is_some() && existing.is_none() {
        return Err(publications.error(ErrorCode::NotFound, "worker.original-job"));
    }
    if existing.is_none()
        && let Some(entry) = stores
            .projects
            .lookup_request(
                stores.project_id().clone(),
                request_key.clone(),
                call.clone(),
            )
            .await?
    {
        if run_store::activation::is_alias(&entry) {
            let original = run_store::activation::alias(
                registry,
                stores,
                &entry,
                &meaning,
                call,
                publications,
            )
            .await?;
            return replay_activation(
                registry,
                stores,
                &original,
                request,
                queue,
                progress.reporting(call, publications),
            )
            .await;
        }
        return Err(publications.error(ErrorCode::Conflict, "apply.request-identity"));
    }
    let errors = publications.clone();
    if existing.is_none() {
        match host.initialization_request(&request_key, move |authority, call| errors.store(authority, call)).await
        .map_err(|failure| crate::local_project_session::failure(publications, failure))?
    {
        migra_store::initialization::supersession::InitializationRequestObservation::NotRecorded => {}
        migra_store::initialization::supersession::InitializationRequestObservation::Recorded { .. } =>
            return Err(publications.error(ErrorCode::Conflict, "apply.request-identity")),
        migra_store::initialization::supersession::InitializationRequestObservation::Unresolved { .. } =>
            return Err(publications.error(ErrorCode::Unavailable, "apply.request-history")),
    }
    }
    let (Nullable::Value(summary), Nullable::Value(core)) = (view.summary, view.core) else {
        return Err(publications.error(ErrorCode::InvalidInput, "apply.single-plan-required"));
    };
    let run_id = match &existing {
        Some(original) => original.run.run_id.clone(),
        None => run_store::run_id(&request_id, &summary.r#ref),
    };
    if core.policy.kind == crate::atomic_target::OBSERVATION {
        if request.detach || worker.is_some() {
            return Err(publications.error(ErrorCode::Unsupported, "apply.detached-runner"));
        }
        return crate::atomic_target::run::apply(
            command_project,
            crate::atomic_target::run::Apply {
                summary: &summary,
                core: &core,
                request_id: &request_id,
                meaning: &meaning,
                original: existing.as_ref(),
            },
            publications,
            progress,
        )
        .await;
    }
    if existing.is_none()
        && let Some(original) = run_store::activation::original(
            registry,
            stores,
            plan_id,
            &summary.r#ref,
            call,
            publications,
        )
        .await?
    {
        if original.run.request_id != request_id {
            run_store::activation::record_alias(
                registry,
                stores,
                &request_key,
                &meaning,
                &original,
                progress.reporting(call, publications),
            )
            .await?;
        } else if original.run.meaning_digest != meaning {
            return Err(publications.error(ErrorCode::Conflict, "apply.request-meaning"));
        }
        return replay_activation(
            registry,
            stores,
            &original,
            request,
            queue,
            progress.reporting(call, publications),
        )
        .await;
    }
    if summary.ready
        && matches!(
            core.intent,
            d::PlanIntent::Baseline {
                initialize_authority: true,
                ..
            }
        )
    {
        if request.detach {
            return Err(publications.error(ErrorCode::Unsupported, "baseline.detached-apply"));
        }
        let result = crate::bootstrap_plan::apply(
            command_project,
            crate::bootstrap_plan::BootstrapExecution {
                summary: &summary,
                plan: &core,
                request_id: &request_id,
                meaning: &meaning,
                original: existing.as_ref(),
                recovering: false,
            },
            publications,
            progress,
        )
        .await;
        if result
            .as_ref()
            .is_err_and(|error| error.code == ErrorCode::Conflict)
            && existing.is_none()
            && let Some(original) = run_store::activation::original(
                registry,
                stores,
                plan_id,
                &summary.r#ref,
                call,
                publications,
            )
            .await?
            && original.run.request_id != request_id
        {
            run_store::activation::record_alias(
                registry,
                stores,
                &request_key,
                &meaning,
                &original,
                progress.reporting(call, publications),
            )
            .await?;
            return replay_activation(
                registry,
                stores,
                &original,
                request,
                queue,
                progress.reporting(call, publications),
            )
            .await;
        }
        return result;
    }
    let reversing = matches!(
        core.intent,
        d::PlanIntent::Down { .. } | d::PlanIntent::Revert { .. }
    );
    let adopting = matches!(core.intent, d::PlanIntent::Adopt { .. });
    let scoping = matches!(core.intent, d::PlanIntent::Scope { .. });
    let restoring = matches!(core.intent, d::PlanIntent::Restore { .. });
    let baselining = matches!(
        core.intent,
        d::PlanIntent::Baseline {
            initialize_authority: false,
            ..
        }
    );
    let filing = matches!(core.intent, d::PlanIntent::ExternalFile { .. });
    if !summary.ready
        || !(reversing
            || adopting
            || baselining
            || scoping
            || restoring
            || filing
            || matches!(core.intent, d::PlanIntent::Forward { .. }))
    {
        return Err(publications.error(ErrorCode::Conflict, "apply.plan-not-ready"));
    }
    let BoundSelectionView::Database { selection } = summary.selection else {
        return Err(publications.error(ErrorCode::Unsupported, "apply.target-profile"));
    };
    let ArtifactDocument::ExecutionManifest(execution) =
        objects::document(stores, registry, &core.execution, call, publications).await?
    else {
        return Err(invalid(publications));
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
        return Err(invalid(publications));
    };
    let ArtifactDocument::PostgresPlanObservation(observed) =
        objects::document(stores, registry, &core.policy, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    if observed.target != execution.admission_target {
        return Err(invalid(publications));
    }
    if reversing != observed.reverse_table.is_some()
        || (adopting || reversing || baselining || scoping || restoring || filing)
            && observed.absent_column.is_some()
    {
        return Err(invalid(publications));
    }
    let profile = &execution.admission_target.profile;
    let roots = host.roots();
    let lock = lock_command::read_lock(registry, roots, stores, call, publications).await?;
    let locked = &lock.record.payload;
    crate::lock_file::check(registry, stores, roots, locked, call, publications)?;
    if runtime.project_lock != *locked
        || !lock.document.profiles.contains(profile)
        || runtime.providers != [profile.descriptor.clone(), profile.runtime_manifest.clone()]
    {
        return Err(publications.error(ErrorCode::Conflict, "apply.original-runtime"));
    }
    let admitted = lock_command::active_runtime(roots, &lock.document, call, publications)?;
    lock_command::verify_execution_runtime(&admitted, &runtime, publications)?;
    let enrolled = request
        .runner
        .as_ref()
        .map(|id| {
            crate::worker_command::Worker::load(roots, stores.project_id(), id, call, publications)
        })
        .transpose()?;
    if let Some(enrolled) = &enrolled {
        if enrolled.requirement() != &runtime.requirement
            || worker.is_some_and(|worker| !worker.matches(enrolled))
        {
            return Err(publications.error(ErrorCode::Conflict, "worker.original-policy"));
        }
        if queue {
            enrolled.presence(roots, call, publications)?;
        }
    }
    let current = if scoping {
        crate::scope_plan::registered(
            registry,
            stores,
            context,
            host,
            &selection.requested,
            &selection.scope_id,
            publications,
        )
        .await?
    } else {
        plan_selection::read(
            registry,
            stores,
            context,
            host.authorization(),
            &selection.requested,
            publications,
        )
        .await?
    };
    let current_extent = objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(&current.declaration.selector).map_err(|_| invalid(publications))?,
        publications,
    )?;
    if current_extent.artifact() != &observed.management_scope
        || current.target.payload != observed.target.binding
        || current.target.revision != observed.target.binding_revision
        || current.selected.scope != selection.scope_id
        || current.scope.revision != selection.scope_revision
        || match (&selection.binding_revision, &current.selected.binding) {
            (Nullable::Null, None) => false,
            (Nullable::Value(expected), Some((id, revision))) => {
                expected != revision || selection.binding_id != Nullable::Value(id.clone())
            }
            _ => true,
        }
        || (!scoping && selection.graph_id != Nullable::Value(current.selected.graph.clone()))
    {
        return Err(publications.error(ErrorCode::Conflict, "apply.binding-revision"));
    }
    let ArtifactDocument::Adapter(descriptor) =
        objects::document(stores, registry, &profile.descriptor, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    let operation = plan_lowering::lower(
        registry,
        stores,
        &execution.recipe,
        crate::plan_lowering::LoweringTarget {
            lock: &lock.document,
            adapter: &descriptor,
            profile,
            scope: &current.declaration.selector,
        },
        call,
        publications,
    )
    .await?;
    let bootstrap = if matches!(core.intent, d::PlanIntent::Forward { .. }) {
        let ArtifactDocument::Candidate(candidate) =
            objects::document(stores, registry, &core.candidate, call, publications).await?
        else {
            return Err(invalid(publications));
        };
        let bootstrap = crate::squash_bootstrap::binding(
            registry,
            stores,
            &core.candidate,
            &candidate,
            false,
            call,
            publications,
        )
        .await?;
        match (&bootstrap, core.guard_contracts.as_slice()) {
            (None, []) => (),
            (Some(binding), [package])
                if package == &binding.package
                    && binding.extent == observed.management_scope
                    && &binding.profile == profile
                    && observed.authority_revision.0 == "1"
                    && execution.candidate == core.candidate =>
            {
                let ArtifactDocument::Ir(recipe) =
                    objects::document(stores, registry, &candidate.ir, call, publications).await?
                else {
                    return Err(invalid(publications));
                };
                if *recipe != execution.recipe {
                    return Err(invalid(publications));
                }
                let w::BindingIdentity::DatabaseGraph { history, .. } = &observed.target.identity
                else {
                    return Err(invalid(publications));
                };
                crate::squash_bootstrap::require_settled(
                    registry,
                    stores,
                    history,
                    Some(&run_id),
                    call,
                    publications,
                )
                .await?;
            }
            _ => return Err(invalid(publications)),
        }
        bootstrap
    } else {
        None
    };
    let mut adoption_fence = None;
    let effect = if let d::PlanIntent::Restore {
        source,
        concurrent_write_policy,
    } = &core.intent
    {
        if operation.is_some()
            || !execution.units.is_empty()
            || source != &core.candidate
            || !descriptor.roles.contains(&x::Role::Execute)
            || !matches!(&execution.recipe.context, d::CandidateContext::Metadata { intent, project_id, .. }
                if intent.as_ref() == &core.intent && project_id.0 == stores.project_id().as_str())
        {
            return Err(invalid(publications));
        }
        let restore = crate::restore_plan::admit(
            registry,
            stores,
            source,
            concurrent_write_policy,
            &current.declaration.selector,
            call,
            publications,
        )
        .await?;
        if !matches!(&observed.absent_relation, Some(relation)
            if relation.schema == restore.table().schema.as_str() && relation.name == restore.table().name.as_str())
        {
            return Err(invalid(publications));
        }
        Some((
            OpaqueId(format!("effect:restore:{}", &plan_id.0[5..])),
            DispatchInput::Restore(restore),
        ))
    } else if let d::PlanIntent::Scope { to_scope_revision } = &core.intent {
        if operation.is_some() || !execution.units.is_empty() || observed.absent_relation.is_some()
        {
            return Err(invalid(publications));
        }
        let (previous, next) =
            crate::scope_plan::fixed(registry, stores, &core.candidate, call, publications).await?;
        let w::BindingIdentity::DatabaseScope {
            physical_target_id,
            incarnation,
            project_id,
            scope_id,
            scope_revision,
            graphs,
        } = &observed.target.identity
        else {
            return Err(invalid(publications));
        };
        if to_scope_revision != &next.revision
            || next.revision != current.scope.revision
            || next.extent != observed.management_scope
            || &next.project_id != project_id
            || &next.scope_id != scope_id
            || previous
                .as_ref()
                .map_or("scope-unadmitted", |prior| prior.revision.0.as_str())
                != scope_revision.0
            || graphs
                .iter()
                .map(|graph| &graph.graph_id)
                .ne(next.graphs.iter())
        {
            return Err(invalid(publications));
        }
        let authority = AuthorityIdentity {
            physical_target_id: w::raw_core::identity(physical_target_id)
                .map_err(|_| invalid(publications))?,
            target_incarnation: w::raw_core::identity(incarnation)
                .map_err(|_| invalid(publications))?,
        };
        crate::scope_plan::check_pending(
            registry,
            stores,
            &authority,
            Some(&run_id),
            call,
            publications,
        )
        .await?;
        Some((
            OpaqueId(format!("effect:scope:{}", &plan_id.0[5..])),
            DispatchInput::Scope { previous, next },
        ))
    } else if let d::PlanIntent::Baseline {
        state,
        management_scope,
        initialize_authority: false,
    } = &core.intent
    {
        if operation.is_some()
            || !execution.units.is_empty()
            || observed.absent_relation.is_some()
            || state != &core.candidate
            || management_scope.value != observed.management_scope
            || !descriptor.roles.contains(&x::Role::Execute)
            || !matches!(&execution.recipe.context, d::CandidateContext::Metadata { intent, project_id, .. }
                if intent.as_ref() == &core.intent && project_id.0 == stores.project_id().as_str())
        {
            return Err(invalid(publications));
        }
        let w::BindingIdentity::DatabaseGraph {
            history,
            scope_revision,
            ..
        } = &observed.target.identity
        else {
            return Err(invalid(publications));
        };
        let (snapshot, _) =
            crate::data_pages::read(stores, registry, state, call, publications).await?;
        let expected = [
            ("/project_id", serde_json::json!(history.project_id)),
            ("/target_id", serde_json::json!(current.selected.target)),
            (
                "/target_revision",
                serde_json::json!(observed.target.binding_revision),
            ),
            ("/scope_id", serde_json::json!(history.scope_id)),
            ("/scope_revision", serde_json::json!(scope_revision)),
            ("/graph_id", serde_json::json!(history.graph_id)),
            ("/profile", serde_json::json!(profile)),
            ("/policy/digest", serde_json::json!(observed.policy_digest)),
            (
                "/state/physical_target_id",
                serde_json::json!(history.physical_target_id),
            ),
            (
                "/state/target_incarnation",
                serde_json::json!(history.target_incarnation),
            ),
            (
                "/state/authority_revision",
                serde_json::json!(observed.authority_revision),
            ),
            (
                "/state/scope",
                serde_json::json!(current.declaration.selector),
            ),
        ];
        let columns = crate::bootstrap_plan::baseline_columns(&snapshot, &expected, publications)?;
        Some((
            OpaqueId(format!("effect:baseline:{}", &plan_id.0[5..])),
            DispatchInput::Baseline(columns),
        ))
    } else if let d::PlanIntent::Adopt {
        squash: d::ArtifactSelector::Exact { artifact },
    } = &core.intent
    {
        if operation.is_none() || !execution.units.is_empty() || observed.absent_relation.is_some()
        {
            return Err(invalid(publications));
        }
        let adoption = crate::squash_adoption::execution(
            registry,
            stores,
            artifact,
            crate::squash_adoption::AdoptionExecution {
                target: &observed.target,
                scope: &observed.management_scope,
                revision: &observed.authority_revision,
                candidate: &core.candidate,
            },
            call,
            publications,
        )
        .await?;
        adoption_fence = Some(adoption.fence);
        Some((
            crate::squash_adoption::effect(plan_id),
            DispatchInput::Adopt(adoption.tables),
        ))
    } else if adopting {
        return Err(invalid(publications));
    } else if filing {
        if operation.is_some() || observed.absent_relation.is_some() {
            return Err(invalid(publications));
        }
        let (effect, run) = sql_file_run::admit(
            registry,
            stores,
            sql_file_run::Fixed {
                plan_id,
                core: &core,
                units: &execution.units,
                target: &observed.target,
                lock: &lock.document,
                adapter: &descriptor,
                resource: &current.selected.resource,
            },
            call,
            publications,
        )
        .await?;
        // A run that was reserved already had the approval.
        if run.down && existing.is_none() && request.allow_data_loss != Some(true) {
            return Err(publications.error(ErrorCode::Denied, "apply.allow-data-loss"));
        }
        Some((effect, DispatchInput::SqlFile(Box::new(run))))
    } else if let Some(guard) = &observed.reverse_table {
        let Some(operation) = operation else {
            return Err(invalid(publications));
        };
        if !execution.units.is_empty()
            || observed.absent_relation.is_some()
            || observed.absent_column.is_some()
        {
            return Err(invalid(publications));
        }
        let (witness, origin) = crate::reverse_plan::execution_witness(
            registry,
            stores,
            guard,
            crate::reverse_plan::ReverseExecution {
                target: &observed.target,
                scope: &observed.management_scope,
                operation: &operation,
                authority_revision: &observed.authority_revision,
            },
            call,
            publications,
        )
        .await?;
        Some((
            crate::reverse_plan::effect(plan_id),
            DispatchInput::Reverse { witness, origin },
        ))
    } else {
        match (operation, execution.units.as_slice()) {
            (None, [])
                if observed.absent_relation.is_none() && observed.absent_column.is_none() =>
            {
                None
            }
            (Some(table), [unit]) => {
                let column = match (
                    &table.column,
                    &observed.absent_relation,
                    &observed.absent_column,
                ) {
                    (None, Some(relation), None)
                        if table.schema == relation.schema && table.name == relation.name =>
                    {
                        None
                    }
                    (Some(name), None, Some(reference)) => {
                        let ArtifactDocument::Data(value) =
                            objects::document(stores, registry, reference, call, publications)
                                .await?
                        else {
                            return Err(invalid(publications));
                        };
                        let observed: AbsentColumnWitness = serde_json::from_value(
                            serde_json::to_value(value).map_err(|_| invalid(publications))?,
                        )
                        .map_err(|_| invalid(publications))?;
                        if &observed.column != name
                            || observed.relation.schema != table.schema
                            || observed.relation.table != table.name
                        {
                            return Err(invalid(publications));
                        }
                        Some(observed)
                    }
                    _ => return Err(invalid(publications)),
                };
                if &table.bind(
                    observed.target.clone(),
                    core.policy.clone(),
                    plan_id,
                    publications,
                )? != unit
                {
                    return Err(invalid(publications));
                }
                let x::UnitTemplate::Fixed { effect_id, unit } = &unit.template else {
                    return Err(invalid(publications));
                };
                let dispatch = match unit {
                    x::ExecutionUnit::Single { operation }
                        if bootstrap.is_some() && column.is_none() =>
                    {
                        DispatchInput::Bootstrap(Box::new((
                            bootstrap.ok_or_else(|| invalid(publications))?.templates,
                            operation.operation.payload.template.clone(),
                        )))
                    }
                    x::ExecutionUnit::Single { operation } => DispatchInput::Forward {
                        template: operation.operation.payload.template.clone(),
                        column,
                    },
                    x::ExecutionUnit::AtomicGroup { members, .. } if column.is_none() => {
                        let [
                            x::AtomicMember::Invoke { operation: first },
                            x::AtomicMember::Invoke { operation: second },
                        ] = members.as_slice()
                        else {
                            return Err(invalid(publications));
                        };
                        DispatchInput::AtomicPair(Box::new([
                            first.operation.payload.template.clone(),
                            second.operation.payload.template.clone(),
                        ]))
                    }
                    _ => return Err(invalid(publications)),
                };
                Some((effect_id.clone(), dispatch))
            }
            _ => return Err(invalid(publications)),
        }
    };
    let accepted = match &existing {
        Some(original) => original.run.accepted_at.clone(),
        None => clock(publications)?,
    };
    let mut run = x::RetainedRun {
        kind: x::RetainedRunKind::Run,
        format_revision: 1,
        project_id: OpaqueId(stores.project_id().as_str().into()),
        request_id,
        meaning_digest: meaning,
        plan_id: plan_id.clone(),
        plan: summary.r#ref,
        runtime: execution.runtime_closure.clone(),
        run_id: run_id.clone(),
        attempt_id: OpaqueId(format!("attempt:{}", &run_id.0[4..])),
        accepted_at: accepted.clone(),
        updated_at: accepted,
        state: x::RetainedRunState::Reserved {},
        effect_id: effect.as_ref().map(|(id, _)| id.clone()),
        previous: None,
    };
    let authorization_revision = observed
        .authority_revision
        .0
        .parse::<i64>()
        .ok()
        .filter(|value| (1..i64::MAX).contains(value))
        .ok_or_else(|| invalid(publications))?;
    let receipt = freeze_receipt(
        registry,
        &run,
        effect.as_ref().map(|_| authorization_revision + 1),
        publications,
    )?;
    let statements = if let Some((id, input)) = effect
        && !queue
    {
        let decode = |bytes: &[u8]| {
            PayloadCodec
                .decode(
                    PayloadClass::Transactional,
                    bytes,
                    objects::limits(),
                    SqlBuildLimits {
                        statement_bytes: 65_536,
                        columns: 1600,
                    },
                )
                .map_err(|_| invalid(publications))
        };
        let mut statement = match input {
            DispatchInput::Forward { template, column } => {
                let bytes = objects::read(stores, &template, call, publications).await?;
                let statement = decode(&bytes)?;
                if let Some(witness) = column {
                    DispatchStatement::NullableColumn { statement, witness }
                } else {
                    DispatchStatement::Forward(statement)
                }
            }
            DispatchInput::AtomicPair(templates) => {
                let [first, second] = *templates;
                let first = decode(&objects::read(stores, &first, call, publications).await?)?;
                let second = decode(&objects::read(stores, &second, call, publications).await?)?;
                DispatchStatement::AtomicPair(Box::new([first, second]))
            }
            DispatchInput::Bootstrap(documents) => {
                let ([first, second], replacement) = *documents;
                let first = decode(&objects::read(stores, &first, call, publications).await?)?;
                let second = decode(&objects::read(stores, &second, call, publications).await?)?;
                let replacement =
                    decode(&objects::read(stores, &replacement, call, publications).await?)?;
                DispatchStatement::Bootstrap(Box::new(([first, second], replacement)))
            }
            DispatchInput::Reverse { witness, origin } => {
                DispatchStatement::Reverse { witness, origin }
            }
            DispatchInput::Adopt(tables) => DispatchStatement::Adopt(tables),
            DispatchInput::Baseline(columns) => DispatchStatement::Baseline(columns),
            DispatchInput::Restore(restore) => DispatchStatement::Restore(restore),
            DispatchInput::Scope { previous, next } => DispatchStatement::Scope { previous, next },
            DispatchInput::SqlFile(run) => DispatchStatement::SqlFile(run),
        };
        let target =
            w::raw_core::identity(&current.selected.target).map_err(|_| invalid(publications))?;
        let scope =
            w::raw_core::identity(&current.selected.scope).map_err(|_| invalid(publications))?;
        let policy = RegisteredConnectionPolicy::load(
            Arc::clone(roots.state()),
            stores.project_id(),
            &target,
            &scope,
            call,
        )
        .map_err(|code| publications.error(code, "apply.connection-policy"))?;
        if let DispatchStatement::SqlFile(run) = &mut statement {
            run.allow(&policy, &current.selected.graph, call, publications)?;
        }
        let binding = target_binding(&observed.target, publications)?;
        let (mut prepared, lease) = plan_observation::prepare(
            Arc::new(policy),
            host.shared_policy_source(),
            plan_observation::TargetBoundary {
                project: stores.project_id(),
                registration: &current,
                scope: &observed.management_scope,
                profile,
            },
            observed
                .absent_relation
                .into_iter()
                .map(|relation| (relation.schema, relation.name))
                .collect(),
            plan_observation::Access::Execute(&binding),
            call,
            publications,
        )
        .await?;
        if scoping
            && let Some(scope) = prepared.registration.scope.as_mut()
            && let Some(context) = scope.authority_context.as_mut()
        {
            context.graph_id = None;
        }
        if filing {
            let limits = &mut prepared.registration.limits;
            *limits = sql_file_run::FileRun::limits(*limits);
        }
        Some((statement, (prepared, lease), binding, id))
    } else {
        None
    };
    let mut fences = vec![
        crate::plan_publication::exact(lock.record.key.clone(), lock.record.revision.clone()),
        crate::plan_publication::exact(
            ProjectRecordKey::Target {
                id: current.selected.target.clone(),
            },
            current.target.revision,
        ),
    ];
    fences.extend(adoption_fence);
    if let Some((id, revision)) = current.selected.binding {
        fences.push(crate::plan_publication::exact(
            ProjectRecordKey::Binding { id },
            revision,
        ));
    }
    if let Some((id, revision)) = current.selected.environment {
        fences.push(crate::plan_publication::exact(
            ProjectRecordKey::Environment { id },
            revision,
        ));
    }
    let assignment = enrolled.as_ref().map(|worker| worker.assignment(&run));
    if let (Some(enrolled), Some(assignment)) = (&enrolled, &assignment) {
        if queue {
            crate::worker_command::reserve_assignment(
                registry,
                stores,
                assignment,
                crate::worker_command::profile(enrolled),
                call,
                publications,
                progress,
            )
            .await?;
        } else {
            let original = crate::worker_command::original_assignment(
                registry,
                stores,
                &run_id,
                call,
                publications,
            )
            .await?;
            if original.as_ref() != Some(assignment)
                || crate::worker_command::read_acceptance(
                    registry,
                    stores,
                    assignment,
                    call,
                    publications,
                )
                .await?
                .is_none()
            {
                return Err(publications.error(ErrorCode::Conflict, "worker.original-assignment"));
            }
        }
    }
    publications.error_phase = w::Phase::Materialization;
    let reserved = match existing {
        Some(original) if original.run == run => original,
        Some(_) => return Err(invalid(publications)),
        None => {
            let reservation = run_store::reserve(
                registry,
                stores,
                &run,
                fences.clone(),
                call,
                publications,
                progress,
            )
            .await;
            match reservation {
                Ok(reserved) => reserved,
                Err(error) if error.code == ErrorCode::Conflict => {
                    let Some(winner) = run_store::activation::original(
                        registry,
                        stores,
                        plan_id,
                        &run.plan,
                        call,
                        publications,
                    )
                    .await?
                    else {
                        return Err(error);
                    };
                    if winner.run.request_id != run.request_id {
                        run_store::activation::record_alias(
                            registry,
                            stores,
                            &request_key,
                            &run.meaning_digest,
                            &winner,
                            progress.reporting(call, publications),
                        )
                        .await?;
                    } else if winner.run.meaning_digest != run.meaning_digest {
                        return Err(error);
                    }
                    return replay_activation(
                        registry,
                        stores,
                        &winner,
                        request,
                        queue,
                        progress.reporting(call, publications),
                    )
                    .await;
                }
                Err(error) => return Err(error),
            }
        }
    };
    if let Some(assignment) = assignment.as_ref().filter(|_| queue) {
        return crate::worker_command::accepted_result(
            registry,
            stores,
            &reserved,
            assignment,
            false,
            progress.reporting(call, publications),
        )
        .await;
    }
    run.updated_at = clock(publications)?;
    run.state = x::RetainedRunState::Dispatching {};
    let original = match run_store::store(
        registry,
        stores,
        &run,
        Some(&reserved),
        fences,
        progress.reporting(call, publications),
    )
    .await
    {
        Ok(record) => record,
        Err(error) if error.code == ErrorCode::Conflict => {
            let latest = run_store::read(registry, stores, &run_id, call, publications).await?;
            if let Some(latest) = latest
                && latest.row.revision != reserved.row.revision
            {
                return original_result(
                    registry,
                    stores,
                    &latest,
                    true,
                    call,
                    publications,
                    progress,
                )
                .await;
            }
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    if let Some(pending) = run_store::read(registry, stores, &run_id, call, publications).await?
        && matches!(pending.run.state, x::RetainedRunState::CancelRequested {})
        && pending.run.previous.as_ref() == Some(&original.row.payload)
    {
        run.state = x::RetainedRunState::Cancelled {};
        run.updated_at = clock(publications)?;
        let cancelled = run_store::store(
            registry,
            stores,
            &run,
            Some(&pending),
            vec![],
            progress.reporting(call, publications),
        )
        .await?;
        return original_result(
            registry,
            stores,
            &cancelled,
            false,
            call,
            publications,
            progress,
        )
        .await;
    }
    let result = if let Some((statement, prepared, binding, effect_id)) = statements {
        dispatch(
            prepared,
            binding,
            statement,
            DispatchEffect {
                run: &run,
                receipt: &receipt,
                revision: authorization_revision,
                request: request_key,
                effect_id,
            },
            async |kept, deadline| {
                crate::run_import::gather(
                    registry,
                    stores,
                    &run,
                    kept,
                    deadline,
                    call,
                    publications,
                )
                .await
            },
            publications,
        )
        .await
    } else {
        Ok(())
    };
    let call = &crate::initialization_command::renewed(call);
    let may_have_committed = run.effect_id.is_some()
        && result
            .as_ref()
            .err()
            .is_none_or(|error| error.retry == c::Retry::ReconcileFirst);
    if may_have_committed {
        progress.effect = Some(EffectStatus::Unknown);
    }
    run.updated_at = clock(publications)?;
    let operation = w::raw_core::identity(&run_id).map_err(|_| invalid(publications))?;
    match result {
        Ok(()) => {
            progress.effect = if run.effect_id.is_some() {
                Some(EffectStatus::Unknown)
            } else {
                Some(EffectStatus::None)
            };
            let published = objects::publish(
                stores,
                registry,
                &operation,
                &receipt,
                call,
                publications,
                progress,
            )
            .await;
            if published.is_err() && may_have_committed {
                progress.effect = Some(EffectStatus::Unknown);
            }
            published?;
            run.state = x::RetainedRunState::Committed {
                receipt: receipt.artifact().clone(),
            };
        }
        Err(error) if error.retry == c::Retry::ReconcileFirst => {
            run.state = x::RetainedRunState::Unknown {
                diagnostics: publications.wire(&error),
            };
        }
        Err(error) => {
            run.state = x::RetainedRunState::Rejected {
                error: Box::new(migra_app::project_requests::retain_port_error(
                    &error,
                    publications.wire(&error),
                )),
            };
        }
    }
    let native_effect_may_have_committed =
        run.effect_id.is_some() && !matches!(run.state, x::RetainedRunState::Rejected { .. });
    let stored = run_store::store(
        registry,
        stores,
        &run,
        Some(&original),
        vec![],
        progress.reporting(call, publications),
    )
    .await;
    let stored = match stored {
        Err(error) if error.code == ErrorCode::Conflict => {
            // A read-only reconciler can publish the receipt while apply is
            // completing locally. Accept only that exact result.
            match run_store::read(registry, stores, &run_id, call, publications).await? {
                Some(winner) if matches!(&winner.run.state, x::RetainedRunState::Committed { receipt: original } if original == receipt.artifact()) => {
                    Ok(winner)
                }
                Some(winner)
                    if matches!(winner.run.state, x::RetainedRunState::CancelRequested {}) =>
                {
                    match run.state {
                        x::RetainedRunState::Unknown { .. } => Ok(winner),
                        x::RetainedRunState::Committed { .. }
                        | x::RetainedRunState::Rejected { .. } => {
                            if matches!(run.state, x::RetainedRunState::Rejected { .. }) {
                                run.state = x::RetainedRunState::Cancelled {};
                            }
                            run_store::store(
                                registry,
                                stores,
                                &run,
                                Some(&winner),
                                vec![],
                                progress.reporting(call, publications),
                            )
                            .await
                        }
                        _ => Err(error),
                    }
                }
                // It can also find that this attempt never committed.
                Some(winner)
                    if !matches!(run.state, x::RetainedRunState::Committed { .. })
                        && matches!(
                            winner.run.state,
                            x::RetainedRunState::Rejected { .. }
                                | x::RetainedRunState::Cancelled {}
                        ) =>
                {
                    Ok(winner)
                }
                _ => Err(error),
            }
        }
        other => other,
    };
    if stored.is_err() && native_effect_may_have_committed {
        progress.effect = Some(EffectStatus::Unknown);
    }
    original_result(
        registry,
        stores,
        &stored?,
        false,
        call,
        publications,
        progress,
    )
    .await
}

fn clock(publications: &Publications) -> Result<d::Timestamp, PortError> {
    migra_host::clock::observe()
        .map(|stamp| d::Timestamp(stamp.utc.as_str().into()))
        .map_err(|_| publications.error(ErrorCode::Unavailable, "apply.clock"))
}

pub(crate) fn target_binding(
    target: &x::TargetBinding,
    publications: &Publications,
) -> Result<TargetBinding, PortError> {
    let build = || {
        let mut budget = w::raw_core::ValueBudget {
            nodes: 256,
            max_depth: 12,
            string_bytes: 32_768,
        };
        Ok::<_, CodecFailure>(TargetBinding {
            binding: w::raw_core::artifact(&target.binding)?,
            binding_revision: w::raw_core::revision(&target.binding_revision)?,
            identity: w::raw_core::binding_identity(&target.identity, &mut budget)?,
            resource_name: w::raw_core::name(&target.resource_name)?,
            profile: w::raw_core::runtime_profile(&target.profile)?,
        })
    };
    build().map_err(|_| publications.error(ErrorCode::IntegrityFailed, "apply.binding"))
}

fn freeze_receipt<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    run: &x::RetainedRun,
    revision: Option<i64>,
    publications: &Publications,
) -> Result<w::protocol::FrozenProtocolArtifact, PortError> {
    let value = serde_json::to_value(run_store::receipt(run, revision, None))
        .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "apply.receipt"))?;
    objects::freeze(registry, "migra.plan_run_receipt", value, publications)
}

enum DispatchInput {
    Forward {
        template: w::ArtifactRef,
        column: Option<AbsentColumnWitness>,
    },
    AtomicPair(Box<[w::ArtifactRef; 2]>),
    Bootstrap(Box<([w::ArtifactRef; 2], w::ArtifactRef)>),
    Adopt(Vec<crate::squash_adoption::Table>),
    Baseline(serde_json::Value),
    Restore(migra_adapter_postgres::restore::TableRestore),
    Scope {
        previous: Option<migra_adapter_postgres::ledger::ScopeAdmission>,
        next: migra_adapter_postgres::ledger::ScopeAdmission,
    },
    Reverse {
        witness: migra_adapter_postgres::ledger::ReverseWitness,
        origin: ScopedEffectOrigin,
    },
    SqlFile(Box<sql_file_run::FileRun>),
}

enum DispatchStatement {
    Forward(migra_adapter_postgres::sql::GeneratedStatement),
    AtomicPair(Box<[migra_adapter_postgres::sql::GeneratedStatement; 2]>),
    Bootstrap(Box<BootstrapStatements>),
    NullableColumn {
        statement: migra_adapter_postgres::sql::GeneratedStatement,
        witness: AbsentColumnWitness,
    },
    Adopt(Vec<crate::squash_adoption::Table>),
    Baseline(serde_json::Value),
    Restore(migra_adapter_postgres::restore::TableRestore),
    Scope {
        previous: Option<migra_adapter_postgres::ledger::ScopeAdmission>,
        next: migra_adapter_postgres::ledger::ScopeAdmission,
    },
    Reverse {
        witness: migra_adapter_postgres::ledger::ReverseWitness,
        origin: ScopedEffectOrigin,
    },
    SqlFile(Box<sql_file_run::FileRun>),
}

type BootstrapStatements = (
    [migra_adapter_postgres::sql::GeneratedStatement; 2],
    migra_adapter_postgres::sql::GeneratedStatement,
);

struct DispatchEffect<'a> {
    pub run: &'a x::RetainedRun,
    pub receipt: &'a w::protocol::FrozenProtocolArtifact,
    pub revision: i64,
    pub request: RequestId,
    pub effect_id: OpaqueId,
}

async fn dispatch(
    (prepared, lease): (plan_observation::PreparedPostgres, Box<dyn SecretLease>),
    binding: TargetBinding,
    statement: DispatchStatement,
    effect: DispatchEffect<'_>,
    // What the run leaves in the database, given the committed runs without a
    // record there and the documents that are there.
    evidence: impl AsyncFnOnce(
        (Vec<String>, HashSet<String>),
        Instant,
    ) -> Result<RunEvidence, PortError>,
    publications: &Publications,
) -> Result<(), PortError> {
    let DispatchEffect {
        run,
        receipt,
        revision,
        request,
        effect_id,
    } = effect;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "apply.fixed-execution");
    let error =
        |failure, _: &CallContext| postgres_error(publications, failure, "apply.postgresql");
    let (session, mut deadline) = connect(&prepared, lease, &error).await?;
    let control = session.control();
    if let DispatchStatement::SqlFile(run) = &statement {
        deadline = Instant::now() + run.timeout();
    }
    let Some(mut guarded) = DatabaseGuard::acquire(session, deadline)
        .await
        .map_err(|failure| error(failure, &prepared.call))?
    else {
        return Err(match &statement {
            DispatchStatement::SqlFile(run) => run.not_started("history-in-use", publications),
            _ => publications.error(ErrorCode::Conflict, "apply.guard-busy"),
        });
    };
    let kept = (guarded.kept_runs(deadline).await)
        .map_err(|failure| crate::run_import::failed(failure, publications))?;
    let evidence = match kept {
        Some((committed, documents)) => {
            let created = crate::run_import::created(&prepared.codec, &committed.created)
                .ok_or_else(|| publications.error(ErrorCode::IntegrityFailed, "history.evidence"))?
                .run_id;
            let earlier: Vec<_> = std::iter::once(created.as_str().to_owned())
                .chain(committed.effects)
                .filter(|id| !committed.recorded.contains(id))
                .collect();
            Some(evidence((earlier, documents), deadline).await?)
        }
        None => None,
    };
    let mutation = original_mutation(
        &binding,
        run,
        receipt,
        revision,
        request,
        &effect_id,
        publications,
    )?;
    let scope = scoped_target(&prepared).ok_or_else(invalid)?;
    let original = {
        let admission = match &statement {
            DispatchStatement::Forward(_) | DispatchStatement::AtomicPair(_) => {
                guarded
                    .prepare_scoped_mutation(mutation, scope, deadline)
                    .await
            }
            DispatchStatement::Bootstrap(statements) => {
                let ([first, second], replacement) = statements.as_ref();
                guarded
                    .prepare_scoped_bootstrap_table(
                        mutation,
                        scope,
                        [first, second],
                        replacement,
                        deadline,
                    )
                    .await
            }
            DispatchStatement::NullableColumn { witness, .. } => {
                guarded
                    .prepare_scoped_nullable_column(mutation, scope, witness, deadline)
                    .await
            }
            DispatchStatement::Adopt(tables) => {
                let evidence = tables
                    .iter()
                    .map(crate::squash_adoption::Table::evidence)
                    .collect::<Vec<_>>();
                guarded
                    .prepare_scoped_metadata_mutation(mutation, scope, &evidence, deadline)
                    .await
            }
            DispatchStatement::Baseline(columns) => {
                guarded
                    .prepare_scoped_baseline(mutation, scope, columns, deadline)
                    .await
            }
            DispatchStatement::Scope { previous, next } => {
                guarded
                    .prepare_scope_transition(mutation, scope, previous.as_ref(), next, deadline)
                    .await
            }
            DispatchStatement::Restore(restore) => {
                guarded
                    .prepare_scoped_restore(mutation, scope, restore, deadline)
                    .await
            }
            DispatchStatement::Reverse { witness, origin } => {
                guarded
                    .prepare_scoped_reverse(
                        mutation,
                        scope,
                        witness,
                        Some(ReverseHistory {
                            origin,
                            revision_budget: crate::history_query::entry_budget(&prepared.call),
                        }),
                        deadline,
                    )
                    .await
            }
            DispatchStatement::SqlFile(run) => {
                let admission = guarded
                    .prepare_scoped_sql_file(mutation, scope, run.before(), deadline)
                    .await;
                if admission.is_err() {
                    sql_file_run::stop(&control).await;
                }
                admission
            }
        }
        .map_err(|failure| {
            if matches!(statement, DispatchStatement::SqlFile(_))
                && failure.code == DriverFailureCode::Deadline
            {
                sql_file_run::driver(failure, publications)
            } else if matches!(
                failure.sqlstate.as_deref(),
                Some("42P01" | "42703" | "40001" | "40P01")
            ) {
                publications.error(ErrorCode::Conflict, "apply.guard-precondition")
            } else {
                error(failure, &prepared.call)
            }
        })?;
        match admission {
            LedgerPreparation::Conflict => {
                return Err(match &statement {
                    DispatchStatement::SqlFile(run) => {
                        run.not_started("changed-after-plan", publications)
                    }
                    _ => publications.error(ErrorCode::Conflict, "apply.guard-precondition"),
                });
            }
            LedgerPreparation::Busy => {
                return Err(match &statement {
                    DispatchStatement::SqlFile(run) => {
                        run.not_started("history-in-use", publications)
                    }
                    _ => invalid(),
                });
            }
            LedgerPreparation::Original(receipt) => receipt,
            LedgerPreparation::Ready(mut transaction) => {
                let rechecked = prepared
                    .authority
                    .revalidate(AuthorizationRecheck {
                        ctx: &prepared.call,
                        handle: &prepared.auth,
                        scope: AuthorizationScope::Target { binding },
                        actions: vec![AuthorizationAction::Dispatch],
                    })
                    .await;
                let authorization =
                    match rechecked {
                        Ok(AuthorizationDecision::Allowed { snapshot, .. })
                            if snapshot.actor == prepared.actor =>
                        {
                            Ok(())
                        }
                        Ok(AuthorizationDecision::Denied {
                            verdict: DeniedVerdict::Unknown { .. },
                            ..
                        }) => Err(publications
                            .error(ErrorCode::Unavailable, "apply.current-dispatch-permission")),
                        Ok(_) => Err(publications
                            .error(ErrorCode::Denied, "apply.current-dispatch-permission")),
                        Err(error) => Err(error),
                    };
                if let Err(error) = authorization {
                    let _ = transaction.rollback(deadline).await;
                    return Err(error);
                }
                let reversing = matches!(statement, DispatchStatement::Reverse { .. });
                match statement {
                    DispatchStatement::Adopt(_)
                    | DispatchStatement::Baseline(_)
                    | DispatchStatement::Scope { .. } => {}
                    DispatchStatement::Restore(restore) => {
                        let _ = transaction.restore_table(&restore, deadline).await;
                    }
                    DispatchStatement::Forward(statement)
                    | DispatchStatement::NullableColumn { statement, .. } => {
                        let _ = transaction.execute_schema(&statement, deadline).await;
                    }
                    DispatchStatement::AtomicPair(statements) => {
                        let [first, second] = statements.as_ref();
                        let _ = transaction
                            .execute_atomic_table_pair([first, second], deadline)
                            .await;
                    }
                    DispatchStatement::Bootstrap(statements) => {
                        let _ = transaction.execute_schema(&statements.1, deadline).await;
                    }
                    DispatchStatement::Reverse { witness, origin } => {
                        let _ = transaction
                            .reverse_schema(&witness, &origin.run, &origin.effect, deadline)
                            .await;
                    }
                    DispatchStatement::SqlFile(run) => {
                        match run
                            .apply(&mut transaction, &control, deadline, publications)
                            .await
                        {
                            Ok(commit) => deadline = commit,
                            Err(error) => {
                                let _ = transaction.rollback(deadline).await;
                                return Err(error);
                            }
                        }
                    }
                }
                // An SQL file is checked for writes outside its scope first.
                if let Some(evidence) = &evidence {
                    let _ = transaction.keep_evidence(evidence, deadline).await;
                }
                match transaction.commit(deadline).await {
                    LedgerWriteOutcome::Committed(receipt) => receipt,
                    LedgerWriteOutcome::NotCommitted { failure, .. } => {
                        use migra_adapter_postgres::driver::TransactionEndFailure as End;
                        let failure = match failure {
                            BootstrapFailure::Driver(failure)
                            | BootstrapFailure::Finalization(
                                End::NotSent { failure, .. }
                                | End::Rejected { failure, .. }
                                | End::Unknown { failure, .. },
                            ) => failure,
                        };
                        return Err(
                        if reversing && failure.code == migra_adapter_postgres::driver::DriverFailureCode::InvalidConfiguration {
                            publications.error(ErrorCode::Conflict, "reverse.changed-or-contains-data")
                        } else if matches!(
                            failure.sqlstate.as_deref(),
                            Some("42P07" | "42710" | "40001" | "40P01")
                        ) {
                            publications.error(ErrorCode::Conflict, "apply.transaction-rejected")
                        } else {
                            error(failure, &prepared.call)
                        },
                    );
                    }
                    LedgerWriteOutcome::Unknown { .. } => {
                        let mut error = publications
                            .error(ErrorCode::Unavailable, "apply.commit-acknowledgement");
                        error.retry = c::Retry::ReconcileFirst;
                        return Err(error);
                    }
                }
            }
        }
    };
    if original.record != receipt.bytes() || original.authority_revision != revision + 1 {
        let mut error = invalid();
        error.retry = c::Retry::ReconcileFirst;
        return Err(error);
    }
    let _ = guarded.release(deadline).await;
    Ok(())
}

pub(crate) fn postgres_error(
    publications: &Publications,
    failure: DriverFailure,
    site: &'static str,
) -> PortError {
    plan_observation::inspection_error(
        publications,
        migra_adapter_postgres::inspection::InspectionFailure::Driver(failure),
        site,
    )
}

pub(crate) async fn connect(
    prepared: &plan_observation::PreparedPostgres,
    mut lease: Box<dyn SecretLease>,
    error: &(impl Fn(DriverFailure, &CallContext) -> PortError + Sync),
) -> Result<(PgSession, Instant), PortError> {
    let registration = &prepared.registration;
    let deadline = prepared.call.deadline.unwrap_or_else(Instant::now);
    let deadline = deadline.min(Instant::now() + registration.endpoint.connect_timeout);
    let session = connect_with_credential(
        lease.as_mut(),
        BuiltinSecretUse {
            ctx: &prepared.call,
            auth: &prepared.secret_auth,
            purpose: prepared.purpose.clone(),
            recipient: BuiltinSecretRecipient {
                component: registration.component.clone(),
                profile: registration.profile.clone(),
                role: BuiltinSecretRole::Authentication,
            },
        },
        CredentialConnect {
            endpoint: registration.endpoint.clone(),
            protection: registration.protection.clone(),
            provider: registration.credential_provider.clone(),
            requirement: registration.server,
            limits: registration.limits,
            deadline,
        },
        error,
    )
    .await?
    .session;
    lease.close().await?;
    Ok((session, deadline))
}

pub(crate) fn scoped_target(
    prepared: &plan_observation::PreparedPostgres,
) -> Option<ScopedLedgerTarget<'_>> {
    let registration = &prepared.registration;
    let scope = registration.scope.as_ref()?;
    Some(ScopedLedgerTarget {
        endpoint: &registration.endpoint,
        context: scope.authority_context.as_ref()?,
        scope: &scope.reference,
        schemas: &scope.schemas,
        absent_relations: &scope.absent_relations,
        codec: &prepared.codec,
    })
}

fn original_mutation(
    binding: &TargetBinding,
    run: &x::RetainedRun,
    receipt: &w::protocol::FrozenProtocolArtifact,
    revision: i64,
    request_id: RequestId,
    effect_id: &OpaqueId,
    publications: &Publications,
) -> Result<LedgerMutation, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.original-effect");
    let (physical_target_id, incarnation) = match &binding.identity {
        BindingIdentity::DatabaseGraph { history, .. } => {
            (&history.physical_target_id, &history.target_incarnation)
        }
        BindingIdentity::DatabaseScope {
            physical_target_id,
            incarnation,
            ..
        } => (physical_target_id, incarnation),
        _ => return Err(invalid()),
    };
    let meaning = w::codec::canonical_json(EFFECT_MEANING, &serde_json::json!({
        "plan": run.plan, "request_id": run.request_id, "run_id": run.run_id, "effect_id": effect_id,
    })).map_err(|_| invalid())?;
    Ok(LedgerMutation {
        request_id,
        meaning_digest: w::raw_core::digest(&meaning.digest, EFFECT_MEANING)
            .map_err(|_| invalid())?,
        authority: AuthorityIdentity {
            physical_target_id: physical_target_id.clone(),
            target_incarnation: incarnation.clone(),
        },
        expected_authority_revision: revision,
        expected_record_revision: None,
        key: LedgerRecordKey::Effect {
            run_id: w::raw_core::identity(&run.run_id).map_err(|_| invalid())?,
            effect_id: w::raw_core::identity(effect_id).map_err(|_| invalid())?,
        },
        record: receipt.bytes().to_vec(),
    })
}

async fn replay_activation<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    original: &run_store::StoredRun,
    request: &ApplyInput,
    queue: bool,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<RunData, PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    if queue {
        let run = &original.run;
        let assignment = crate::worker_command::original_assignment(
            registry,
            stores,
            &run.run_id,
            call,
            publications,
        )
        .await?
        .filter(|assignment| {
            assignment.request == run.request_id
                && assignment.meaning == run.meaning_digest
                && assignment.plan == run.plan
                && assignment.runtime == run.runtime
                && request.runner.as_ref() == Some(&assignment.runner)
        })
        .ok_or_else(|| {
            publications.error(ErrorCode::IntegrityFailed, "worker.original-assignment")
        })?;
        return crate::worker_command::accepted_result(
            registry,
            stores,
            original,
            &assignment,
            true,
            progress.reporting(call, publications),
        )
        .await;
    }
    original_result(
        registry,
        stores,
        original,
        true,
        call,
        publications,
        progress,
    )
    .await
}

pub(crate) async fn original_result<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    original: &run_store::StoredRun,
    replayed: bool,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<RunData, PortError> {
    progress.replayed = replayed;
    match &original.run.state {
        x::RetainedRunState::Committed { .. } => {
            let projected =
                run_store::project(registry, stores, original, replayed, call, publications)
                    .await?;
            progress.completed = true;
            progress.effect = Some(if original.run.effect_id.is_some() {
                EffectStatus::Complete
            } else {
                EffectStatus::None
            });
            Ok(projected)
        }
        x::RetainedRunState::Rejected { error } => {
            progress.effect = Some(EffectStatus::None);
            let diagnostics = publications
                .archive
                .import(&error.diagnostics)
                .map_err(|_| {
                    publications.error(ErrorCode::IntegrityFailed, "apply.original-diagnostics")
                })?;
            Err(migra_app::project_requests::restore_port_error(
                error,
                diagnostics,
            ))
        }
        x::RetainedRunState::Reserved {} | x::RetainedRunState::Cancelled {} => {
            progress.effect = Some(EffectStatus::None);
            run_store::project(registry, stores, original, replayed, call, publications).await
        }
        x::RetainedRunState::Dispatching {}
        | x::RetainedRunState::Unknown { .. }
        | x::RetainedRunState::CancelRequested {} => {
            progress.effect = Some(EffectStatus::Unknown);
            run_store::project(registry, stores, original, replayed, call, publications).await
        }
    }
}
