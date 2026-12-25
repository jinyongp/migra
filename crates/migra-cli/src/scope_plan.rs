//! Explicit scope admission. It holds the authority revision and graph
//! membership fixed while preserving all original migration receipts.
use crate::{
    bootstrap_plan, build_artifacts as objects,
    environment_outcome::Progress,
    initialization_command::Publications,
    local_project::LocalProjectOwner,
    plan_observation, plan_publication,
    plan_selection::{self, RegisteredSelection},
};
use migra_adapter_postgres::ledger::{AuthorityIdentity, ScopeAdmission};
use migra_app::{
    foundation::{CallContext, PortError, UseCaseContext},
    management::environment_read::{EnvironmentReader, EnvironmentViewLookup},
};
use migra_contracts::{
    self as w, ArtifactRef, OpaqueId, Revision,
    cli::{BindingView, PlanCreateData, PlanIntentInput, SelectionInput},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    documents::SourceSelector,
    domain as d,
    registry::BuiltinRegistry,
};
use migra_core::{self as c, ErrorCode};
use migra_host::{
    authorization::AuthorizationFault, connection_policy::RegisteredConnectionPolicy,
    local_authorization::LocalAuthorizationFault,
};
use migra_store::management::LocalManagementStore;
use std::collections::BTreeSet;

fn conflict(publications: &Publications) -> PortError {
    publications.error(ErrorCode::Conflict, "scope.authority-state")
}

pub(crate) async fn registered<E, S, P>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    host: &LocalProjectOwner<S, P>,
    input: &SelectionInput,
    scope: &OpaqueId,
    publications: &Publications,
) -> Result<RegisteredSelection, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    if input.graph.is_some()
        || input.binding.is_some()
        || input.scope.as_ref().is_some_and(|value| value != scope)
    {
        return Err(publications.error(ErrorCode::InvalidInput, "scope.selection"));
    }
    let call = &context.call;
    let mut environment = None;
    let target = if let Some(name) = &input.env {
        let reader = EnvironmentReader {
            project: stores.projects.as_ref(),
            artifacts: stores.artifacts.as_ref(),
            authorization: host.authorization(),
            registry,
        };
        let EnvironmentViewLookup::Found(view) = reader
            .lookup_view(context, stores.project_id(), name.clone())
            .await
            .map_err(|error| crate::environment_command::read_failure(publications, error))?
        else {
            return Err(publications.error(ErrorCode::NotFound, "scope.environment"));
        };
        let choices: BTreeSet<_> = view
            .bindings
            .iter()
            .filter_map(|binding| match binding {
                BindingView::Database {
                    target_ref,
                    scope_ref,
                    ..
                } if scope_ref == scope
                    && input
                        .target
                        .as_ref()
                        .is_none_or(|target| target == target_ref) =>
                {
                    Some(target_ref)
                }
                _ => None,
            })
            .collect();
        if choices.len() != 1 {
            return Err(publications.error(ErrorCode::InvalidInput, "scope.target-selection"));
        }
        environment = Some((view.id, view.revision));
        choices
            .into_iter()
            .next()
            .expect("one binding target")
            .clone()
    } else {
        input
            .target
            .clone()
            .ok_or_else(|| publications.error(ErrorCode::InvalidInput, "scope.target-selection"))?
    };
    let policy = RegisteredConnectionPolicy::load(
        host.roots().state().clone(),
        stores.project_id(),
        &w::raw_core::identity(&target).map_err(|_| conflict(publications))?,
        &w::raw_core::identity(scope).map_err(|_| conflict(publications))?,
        call,
    )
    .map_err(|code| publications.error(code, "scope.connection-policy"))?;
    // Registration lookup needs a known graph. The transition itself binds the
    // complete authorized graph set rather than this lookup graph.
    let graph = policy
        .document()
        .dispatch_graphs
        .first()
        .ok_or_else(|| publications.error(ErrorCode::Denied, "scope.graph-grant"))?;
    let mut selection = plan_selection::read(
        registry,
        stores,
        context,
        host.authorization(),
        &SelectionInput {
            target: Some(target),
            scope: Some(scope.clone()),
            graph: Some(graph.clone()),
            ..Default::default()
        },
        publications,
    )
    .await?;
    selection.selected.environment = environment;
    Ok(selection)
}

pub(crate) async fn create<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    input: &SelectionInput,
    intent: &PlanIntentInput,
    request: &c::RequestId,
    meaning: w::Digest,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<PlanCreateData, PortError>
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
    let PlanIntentInput::Scope {
        scope,
        to_scope_revision,
    } = intent
    else {
        return Err(publications.error(ErrorCode::InvalidInput, "scope.intent"));
    };
    let call = &context.call;
    let selected = registered(registry, stores, context, host, input, scope, publications).await?;
    if &selected.scope.revision != to_scope_revision {
        return Err(publications.error(ErrorCode::Conflict, "scope.registered-revision"));
    }
    let reader = crate::run_evidence::Reader {
        requested: input,
        registration: &selected,
    };
    crate::run_import::complete(command_project, reader, publications, progress).await?;
    let admitted = bootstrap_plan::admit(
        registry,
        stores,
        host.roots(),
        &selected,
        bootstrap_plan::BaselineMode::Observe,
        call,
        publications,
    )
    .await?;
    let SourceSelector::PostgresqlSchemas(schemas) = &selected.declaration.selector else {
        return Err(publications.error(ErrorCode::Unsupported, "scope.selector"));
    };
    let observed = plan_observation::observe(
        admitted.policy.clone(),
        host.shared_policy_source(),
        plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration: &selected,
            scope: admitted.scope.artifact(),
            profile: &admitted.profile,
        },
        None,
        plan_observation::ObservationExtent::Authority,
        call,
        publications,
    )
    .await?;
    if [
        &observed.inspection.identity,
        &observed.inspection.scope,
        &observed.inspection.profile_eligibility,
    ]
    .iter()
    .any(|check| !matches!(check, c::CheckResult::Satisfied { .. }))
    {
        return Err(conflict(publications));
    }
    let c::IdentityObservation::Observed { value, .. } = &observed.inspection.actual_identity
    else {
        return Err(conflict(publications));
    };
    let c::ObservedTargetIdentity::Database {
        physical_target_id,
        target_incarnation: Some(incarnation),
        authority_presence: c::AuthorityPresence::Present,
    } = value.as_ref()
    else {
        return Err(conflict(publications));
    };
    let authority = AuthorityIdentity {
        physical_target_id: physical_target_id.clone(),
        target_incarnation: incarnation.clone(),
    };
    check_pending(registry, stores, &authority, None, call, publications).await?;
    let project = OpaqueId(stores.project_id().as_str().into());
    let mut next = ScopeAdmission {
        project_id: project.clone(),
        scope_id: scope.clone(),
        revision: to_scope_revision.clone(),
        extent: admitted.scope.artifact().clone(),
        schemas: schemas.names.iter().map(|name| name.0.clone()).collect(),
        graphs: admitted.policy.document().dispatch_graphs.clone(),
    };
    let (mut probe, lease) = plan_observation::prepare(
        admitted.policy.clone(),
        host.shared_policy_source(),
        plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration: &selected,
            scope: admitted.scope.artifact(),
            profile: &admitted.profile,
        },
        vec![],
        plan_observation::Access::Observe,
        call,
        publications,
    )
    .await?;
    let Some(scope_context) = probe
        .registration
        .scope
        .as_mut()
        .and_then(|value| value.authority_context.as_mut())
    else {
        return Err(conflict(publications));
    };
    scope_context.graph_id = None;
    let error = |cause, _: &CallContext| {
        crate::apply_command::postgres_error(publications, cause, "scope.postgresql-observation")
    };
    let (mut session, deadline) = crate::apply_command::connect(&probe, lease, &error).await?;
    let target =
        crate::apply_command::scoped_target(&probe).ok_or_else(|| conflict(publications))?;
    let initial = session
        .inspect_scope_transition(target, &authority, &next, deadline)
        .await
        .map_err(|cause| error(cause, call))?
        .ok_or_else(|| conflict(publications))?;
    let mut checked = initial;
    if let Some(previous) = &checked.previous
        && next.graphs != previous.graphs
    {
        if previous
            .graphs
            .iter()
            .any(|graph| !next.graphs.contains(graph))
        {
            return Err(publications.error(ErrorCode::Denied, "scope.graph-grant"));
        }
        next.graphs = previous.graphs.clone();
        let target =
            crate::apply_command::scoped_target(&probe).ok_or_else(|| conflict(publications))?;
        checked = session
            .inspect_scope_transition(target, &authority, &next, deadline)
            .await
            .map_err(|cause| error(cause, call))?
            .ok_or_else(|| conflict(publications))?;
    }
    if !checked.eligible || Some(checked.authority_revision) != observed.authority_revision {
        return Err(conflict(publications));
    }
    probe.revalidate_observation(publications).await?;
    let predecessor = checked.previous.as_ref().map_or_else(
        || Revision("scope-unadmitted".into()),
        |prior| prior.revision.clone(),
    );
    let graphs = next
        .graphs
        .iter()
        .map(|graph| w::GraphRevision {
            graph_id: graph.clone(),
            graph_revision: Revision(format!("authority:{}", checked.authority_revision)),
        })
        .collect();
    let candidate = objects::freeze(
        registry,
        "migra.data",
        serde_json::json!({
            "kind":"migra.scope_transition", "version":1,
            "previous":checked.previous.into_iter().collect::<Vec<_>>(), "next":next,
        }),
        publications,
    )?;
    let plan_id = plan_publication::id(request);
    let operation = w::raw_core::identity(&plan_id).map_err(|_| conflict(publications))?;
    objects::publish(
        stores,
        registry,
        &operation,
        &candidate,
        call,
        publications,
        progress,
    )
    .await?;
    let intent = d::PlanIntent::Scope {
        to_scope_revision: to_scope_revision.clone(),
    };
    let recipe = d::RecipeIr {
        kind: d::RecipeKind::MigraIr,
        ir_version: 1,
        context: d::CandidateContext::Metadata {
            project_id: project.clone(),
            selection: Box::new(d::PlanSelection::ScopeTransition {
                registered_target_id: selected.selected.target.clone(),
                project_id: project,
                scope_id: scope.clone(),
                environment: input.env.clone().map(d::Name),
            }),
            intent: Box::new(intent.clone()),
        },
        change_id: OpaqueId("scope-transition".into()),
        resources: vec![],
        inputs: vec![],
        secrets: vec![],
        steps: vec![],
        obligations: vec![],
        reverse: vec![],
    };
    plan_publication::publish(
        registry,
        stores,
        plan_publication::ReadyPlan {
            request_id: request,
            meaning,
            requested: input,
            selected: &selected,
            candidate: candidate.artifact().clone(),
            recipe,
            operation: None,
            files: None,
            absent_column: None,
            reverse: None,
            adoption: None,
            bootstrap: None,
            metadata_intent: Some(intent),
            scope_identity: Some((predecessor, graphs)),
            restore_relation: None,
            lock: &admitted.lock.record,
            worktree_lock: crate::lock_command::worktree_key(host.roots()),
            runtime: admitted.runtime.requirement(),
            schema_bundle: admitted.runtime.schema_bundle(),
            profile: &admitted.profile,
            scope: &admitted.scope,
            observed: plan_publication::PlanObservation::Postgres(Box::new(observed)),
            pages: vec![],
            alias: None,
        },
        call,
        publications,
        progress,
    )
    .await
}

pub(crate) async fn check_pending<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    target: &AuthorityIdentity,
    exclude: Option<&OpaqueId>,
    call: &CallContext,
    publications: &Publications,
) -> Result<(), PortError> {
    let mut cursor = None;
    let mut generation = None;
    let mut remaining = crate::history_query::entry_budget(call);
    loop {
        if remaining == 0 {
            return Err(publications.error(ErrorCode::BudgetExceeded, "scope.history-limit"));
        }
        let page = crate::history_query::scan(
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
            .is_some_and(|prior| prior != &page.generation)
        {
            return Err(conflict(publications));
        }
        generation = Some(page.generation);
        remaining -= page.items.len() as u32;
        for row in page.items {
            let run = crate::run_store::read_row(registry, stores, row, call, publications).await?;
            if exclude == Some(&run.run.run_id) {
                continue;
            }
            if !crate::run_store::uncertain(&run.run.state)
                && !matches!(run.run.state, w::execution::RetainedRunState::Reserved {})
            {
                continue;
            }
            let (_, execution) = crate::squash_history::fixed_plan(
                registry,
                stores,
                &run.run.plan,
                call,
                publications,
            )
            .await?;
            let physical = match &execution.admission_target.identity {
                w::BindingIdentity::DatabaseGraph { history, .. } => &history.physical_target_id,
                w::BindingIdentity::DatabaseScope {
                    physical_target_id, ..
                } => physical_target_id,
                _ => continue,
            };
            if physical.0 == target.physical_target_id.as_str() {
                return Err(publications.error(ErrorCode::Unavailable, "scope.unresolved-effect"));
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(());
        }
    }
}

pub(crate) async fn fixed<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    candidate: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<(Option<ScopeAdmission>, ScopeAdmission), PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "scope.fixed-transition");
    let ArtifactDocument::Data(value) =
        objects::document(stores, registry, candidate, call, publications).await?
    else {
        return Err(invalid());
    };
    let value = serde_json::to_value(value).map_err(|_| invalid())?;
    if value["kind"] != "migra.scope_transition" || value["version"] != 1 {
        return Err(invalid());
    }
    let mut previous: Vec<ScopeAdmission> =
        serde_json::from_value(value["previous"].clone()).map_err(|_| invalid())?;
    if previous.len() > 1 {
        return Err(invalid());
    }
    let next: ScopeAdmission =
        serde_json::from_value(value["next"].clone()).map_err(|_| invalid())?;
    if next.project_id.0 != stores.project_id().as_str() {
        return Err(invalid());
    }
    Ok((previous.pop(), next))
}
