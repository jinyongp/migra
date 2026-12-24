//! The builtin logical restore profile installs one table from exact backup
//! bytes. Its admitted write policy requires an absent destination relation.
use crate::{
    bootstrap_plan, build_artifacts as objects, environment_outcome::Progress,
    initialization_command::Publications, plan_observation, plan_publication,
    plan_selection::RegisteredSelection,
};
use migra_adapter_postgres::{inspection::InspectionFailure, restore::TableRestore};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, ArtifactRef, OpaqueId,
    cli::{PlanCreateData, SelectionInput},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    documents::SourceSelector,
    domain as d, execution as x,
    registry::BuiltinRegistry,
};
use migra_core::{self as c, ErrorCode};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_store::management::LocalManagementStore;
use serde_json::json;

pub(crate) async fn admit<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    backup: &ArtifactRef,
    policy: &ArtifactRef,
    scope: &SourceSelector,
    call: &CallContext,
    publications: &Publications,
) -> Result<TableRestore, PortError> {
    let invalid = || publications.error(ErrorCode::InvalidInput, "restore.backup-format");
    let expected = objects::freeze(
        registry,
        "migra.data",
        json!({
            "kind":"migra.restore_absent_table","version":1
        }),
        publications,
    )?;
    if policy != expected.artifact() {
        return Err(publications.error(ErrorCode::Unsupported, "restore.new-writes-policy"));
    }
    let bytes = objects::read(stores, policy, call, publications).await?;
    if bytes != expected.bytes() {
        return Err(publications.error(ErrorCode::IntegrityFailed, "restore.policy-bytes"));
    }
    let ArtifactDocument::Data(envelope) =
        objects::document(stores, registry, backup, call, publications).await?
    else {
        return Err(invalid());
    };
    let mut value = serde_json::to_value(envelope).map_err(|_| invalid())?;
    let document = value.as_object_mut().ok_or_else(invalid)?;
    if document.remove("kind") != Some(json!("migra.postgres_table_backup"))
        || document.remove("version") != Some(json!(1))
    {
        return Err(invalid());
    }
    if document.remove("project_id") != Some(json!(stores.project_id().as_str())) {
        return Err(publications.error(ErrorCode::Conflict, "restore.backup-project"));
    }
    let table = serde_json::from_value(value).map_err(|_| invalid())?;
    let restore = TableRestore::admit(table).map_err(|cause| {
        publications.error(
            InspectionFailure::Driver(cause).code(),
            "restore.backup-values",
        )
    })?;
    let SourceSelector::PostgresqlSchemas(scope) = scope else {
        return Err(publications.error(ErrorCode::Unsupported, "restore.destination-profile"));
    };
    if !scope
        .names
        .iter()
        .any(|name| name.0 == restore.table().schema.as_str())
    {
        return Err(publications.error(ErrorCode::Conflict, "restore.outside-scope"));
    }
    Ok(restore)
}

pub(crate) struct RestoreSelection<'a> {
    pub requested: &'a SelectionInput,
    pub selected: &'a RegisteredSelection,
    pub backup: &'a ArtifactRef,
    pub policy: &'a ArtifactRef,
}

pub(crate) async fn create<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    restore: RestoreSelection<'_>,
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
    let RestoreSelection {
        requested,
        selected,
        backup,
        policy,
    } = restore;
    let call = &context.call;
    let restore = admit(
        registry,
        stores,
        backup,
        policy,
        &selected.declaration.selector,
        call,
        publications,
    )
    .await?;
    let runtime = bootstrap_plan::admit(
        registry,
        stores,
        host.roots(),
        selected,
        bootstrap_plan::BaselineMode::Observe,
        call,
        publications,
    )
    .await?;
    let table = restore.table();
    let relation = x::PostgresRelation {
        schema: table.schema.as_str().into(),
        name: table.name.as_str().into(),
    };
    let observed = plan_observation::observe(
        runtime.policy,
        host.shared_policy_source(),
        plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration: selected,
            scope: runtime.scope.artifact(),
            profile: &runtime.profile,
        },
        None,
        plan_observation::ObservationExtent::AbsentRelation {
            schema: relation.schema.clone(),
            table: relation.name.clone(),
        },
        call,
        publications,
    )
    .await?;
    for check in [
        &observed.inspection.identity,
        &observed.inspection.scope,
        &observed.inspection.profile_eligibility,
    ] {
        match check {
            c::CheckResult::Satisfied { .. } => {}
            c::CheckResult::Unsatisfied { .. } => {
                return Err(publications.error(ErrorCode::Conflict, "restore.destination"));
            }
            _ => return Err(publications.error(ErrorCode::Unavailable, "restore.destination")),
        }
    }
    if observed.authority_revision.is_none() {
        return Err(publications.error(ErrorCode::Conflict, "restore.authority-required"));
    }
    let intent = d::PlanIntent::Restore {
        source: backup.clone(),
        concurrent_write_policy: policy.clone(),
    };
    let selected_target = &selected.selected;
    let recipe = d::RecipeIr {
        kind: d::RecipeKind::MigraIr,
        ir_version: 1,
        context: d::CandidateContext::Metadata {
            project_id: OpaqueId(stores.project_id().as_str().into()),
            selection: Box::new(d::PlanSelection::Single {
                target: d::ScalarTargetSelection {
                    registered_target_id: selected_target.target.clone(),
                    scope_id: selected_target.scope.clone(),
                    graph_id: selected_target.graph.clone(),
                    environment: requested.env.clone().map(d::Name),
                    binding_id: selected_target.binding.as_ref().map(|(id, _)| id.clone()),
                },
            }),
            intent: Box::new(intent.clone()),
        },
        change_id: OpaqueId("restore-logical-table".into()),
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
            requested,
            selected,
            candidate: backup.clone(),
            recipe,
            operation: None,
            files: None,
            absent_column: None,
            reverse: None,
            adoption: None,
            bootstrap: None,
            metadata_intent: Some(intent),
            scope_identity: None,
            restore_relation: Some(relation),
            lock: &runtime.lock.record,
            worktree_lock: crate::lock_command::worktree_key(host.roots()),
            runtime: runtime.runtime.requirement(),
            schema_bundle: runtime.runtime.schema_bundle(),
            profile: &runtime.profile,
            scope: &runtime.scope,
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
