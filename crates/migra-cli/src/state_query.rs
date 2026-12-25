//! Explicit native observations and comparisons of fixed, typed state.
use crate::{
    build_artifacts as objects, environment_outcome::Progress,
    initialization_command::Publications, local_project::LocalProjectOwner, lock_command,
    plan_observation, plan_selection,
};
use migra_app::{
    foundation::{CallContext, PortError, UseCaseContext},
    storage::ProjectRecordRead,
};
use migra_contracts::{
    self as w, ArtifactRef, ConditionStatus, Nullable, OpaqueId,
    cli::{
        ArtifactInput, BoundSelectionView, CapabilityData, CapabilityInput, CheckResult, DiffData,
        DiffInput, GateResult, InspectData, InspectInput, LiveCapabilityView, MeaningChange,
        MeaningDiff, SelectionInput, SelectionResolved, StateRef, UncheckedLayer, VerifyData,
        VerifyInput,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{
    authorization::AuthorizationFault, connection_policy::RegisteredConnectionPolicy,
    local_authorization::LocalAuthorizationFault,
};
use migra_store::management::LocalManagementStore;
use serde_json::Value;
use std::{collections::BTreeSet, sync::Arc};
pub(crate) mod stdio;

const OBSERVATION: &str = "migra.target_observation";
pub(crate) const RELATION_COLUMNS: &str = "relations_and_columns";
/// Business schema evidence stored beside `RELATION_COLUMNS` when captured.
pub(crate) const CATALOG: &str = "catalog";

pub(crate) async fn verify<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    input: &VerifyInput,
    publications: &Publications,
) -> Result<VerifyData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let call = &context.call;
    let contract = match &input.contract_ref {
        ArtifactInput::Exact { artifact } => artifact.clone(),
        ArtifactInput::Registered {
            id,
            expected_revision,
        } => {
            let row = stores
                .projects
                .read(ProjectRecordRead {
                    project_id: stores.project_id().clone(),
                    key: crate::plan_command::key(&OpaqueId(id.clone())),
                    ctx: call.clone(),
                })
                .await?
                .ok_or_else(|| publications.error(ErrorCode::NotFound, "verify.contract"))?;
            if expected_revision
                .as_ref()
                .is_some_and(|revision| row.revision != *revision)
            {
                return Err(publications.error(ErrorCode::Conflict, "verify.contract-revision"));
            }
            let view = crate::plan_command::show_exact(
                registry,
                stores,
                call,
                &OpaqueId(id.clone()),
                Some(&row.payload),
                publications,
            )
            .await?;
            let Nullable::Value(summary) = view.summary else {
                return Err(publications.error(ErrorCode::InvalidInput, "verify.contract-kind"));
            };
            summary.r#ref
        }
    };
    let ArtifactDocument::Plan(plan) =
        objects::document(stores, registry, &contract, call, publications).await?
    else {
        return Err(publications.error(ErrorCode::InvalidInput, "verify.contract-kind"));
    };
    let [binding] = plan.bindings.as_slice() else {
        return Err(publications.error(ErrorCode::Unsupported, "verify.contract-extent"));
    };
    let w::BindingIdentity::DatabaseGraph {
        history,
        scope_revision,
        ..
    } = &binding.identity
    else {
        return Err(publications.error(ErrorCode::Unsupported, "verify.contract-binding"));
    };
    if plan.project_id.0 != stores.project_id().as_str() || history.project_id != plan.project_id {
        return Err(publications.error(ErrorCode::Conflict, "verify.contract-project"));
    }
    let predicates = input.predicates.iter().collect::<BTreeSet<_>>();
    if predicates.is_empty()
        || predicates.len() != input.predicates.len()
        || predicates.iter().any(|id| {
            !plan
                .observations
                .iter()
                .any(|check| check.id.0 == id.as_str())
        })
    {
        return Err(publications.error(ErrorCode::InvalidInput, "verify.predicate"));
    }
    let observed = inspect(
        registry,
        host,
        stores,
        context,
        &InspectInput {
            selection: input.selection.clone(),
            coverage: vec![],
            wrangler: None,
        },
        publications,
    )
    .await?;
    let BoundSelectionView::Database { selection } = &observed.selection else {
        return Err(publications.error(ErrorCode::Unsupported, "verify.observed-binding"));
    };
    let observation_bytes =
        objects::read(stores, &observed.observation_ref, call, publications).await?;
    let document = w::codec::parse_json(&observation_bytes, &objects::limits())
        .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "verify.observation"))?;
    let live_profile =
        serde_json::from_value::<w::domain::FixedRuntimeProfileRef>(document["profile"].clone())
            .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "verify.reader-profile"))?;
    let history_status = if selection.scope_id != history.scope_id
        || &selection.scope_revision != scope_revision
        || selection.graph_id != Nullable::Value(history.graph_id.clone())
        || live_profile != binding.profile
        || selection.resolved_extent != Nullable::Value(binding.selector.value.clone())
    {
        ConditionStatus::Unsatisfied
    } else {
        match (&selection.physical_target_id, &selection.target_incarnation) {
            (Nullable::Value(target), Nullable::Value(incarnation))
                if target == &history.physical_target_id
                    && incarnation == &history.target_incarnation =>
            {
                ConditionStatus::Satisfied
            }
            (Nullable::Value(_), _)
                if selection.physical_target_id
                    != Nullable::Value(history.physical_target_id.clone()) =>
            {
                ConditionStatus::Unsatisfied
            }
            (_, Nullable::Value(_)) => ConditionStatus::Unsatisfied,
            _ => ConditionStatus::Unknown,
        }
    };
    let state = condition(
        observed
            .gate
            .checks
            .iter()
            .map(|check| check.status)
            .chain([history_status]),
    );
    let checks = input
        .predicates
        .iter()
        .map(|id| CheckResult {
            code: id.clone(),
            status: match id.as_str() {
                "target.identity_scope_and_profile" => state,
                _ => ConditionStatus::Unknown,
            },
            subject_ref: contract.digest.0.clone(),
            evidence_refs: vec![contract.clone(), observed.observation_ref.clone()],
            diagnostics: vec![],
        })
        .collect::<Vec<_>>();
    let gate = GateResult {
        checked_layers: checks
            .iter()
            .filter(|check| check.status != ConditionStatus::Unknown)
            .map(|check| check.code.clone())
            .collect(),
        unchecked_layers: checks
            .iter()
            .filter(|check| check.status == ConditionStatus::Unknown)
            .map(|check| UncheckedLayer {
                layer: check.code.clone(),
                reason: "The current reader did not establish this contract predicate.".into(),
            })
            .collect(),
        checks,
    };
    Ok(VerifyData {
        selection: observed.selection,
        gate,
        observation_refs: vec![observed.observation_ref],
    })
}

pub(crate) fn condition(checks: impl IntoIterator<Item = ConditionStatus>) -> ConditionStatus {
    let mut result = ConditionStatus::Satisfied;
    for status in checks {
        match status {
            ConditionStatus::Unknown | ConditionStatus::NotChecked => {
                return ConditionStatus::Unknown;
            }
            ConditionStatus::Unsatisfied => result = ConditionStatus::Unsatisfied,
            ConditionStatus::Satisfied => {}
        }
    }
    result
}

pub(crate) async fn observe_postgres<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    selection: &SelectionInput,
    extent: plan_observation::ObservationExtent,
    publications: &Publications,
) -> Result<
    (
        plan_selection::RegisteredSelection,
        w::protocol::FrozenProtocolArtifact,
        w::domain::FixedRuntimeProfileRef,
        plan_observation::TargetObservation,
    ),
    PortError,
>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let registration = plan_selection::read(
        registry,
        stores,
        context,
        host.authorization(),
        selection,
        publications,
    )
    .await?;
    observe_registered_postgres(
        &crate::local_project_session::ProjectCommand {
            registry,
            stores,
            context,
            host,
        },
        registration,
        extent,
        publications,
    )
    .await
}

pub(crate) async fn observe_registered_postgres<E, S, P>(
    project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    registration: plan_selection::RegisteredSelection,
    extent: plan_observation::ObservationExtent,
    publications: &Publications,
) -> Result<
    (
        plan_selection::RegisteredSelection,
        w::protocol::FrozenProtocolArtifact,
        w::domain::FixedRuntimeProfileRef,
        plan_observation::TargetObservation,
    ),
    PortError,
>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let (policy, profile, scope) = admitted_postgres(project, &registration, publications).await?;
    let crate::local_project_session::ProjectCommand {
        stores,
        context,
        host,
        ..
    } = *project;
    let observation = plan_observation::observe(
        Arc::new(policy),
        host.shared_policy_source(),
        plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration: &registration,
            scope: scope.artifact(),
            profile: &profile,
        },
        None,
        extent,
        &context.call,
        publications,
    )
    .await?;
    Ok((registration, scope, profile, observation))
}

/// Read external history ledgers of a registered PostgreSQL selection. The
/// operator's external history policy admits tables outside the registered
/// schemas; its digest is returned so plans can fix it.
pub(crate) async fn observe_postgres_ledgers<E, S, P>(
    project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    registration: &plan_selection::RegisteredSelection,
    ledgers: Vec<migra_app::execution::LedgerObservationSpec>,
    publications: &Publications,
) -> Result<(Vec<migra_app::execution::ObservedLedger>, Option<w::Digest>), PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let (policy, profile, scope) = admitted_postgres(project, registration, publications).await?;
    let crate::local_project_session::ProjectCommand {
        stores,
        context,
        host,
        ..
    } = *project;
    let call = &context.call;
    let allowance = policy
        .external_history(&registration.selected.graph, call)
        .map_err(|code| publications.error(code, "adoption.history-policy"))?;
    let (allowed, digest) = match allowance {
        Some(allowance) => (
            allowance
                .tables
                .into_iter()
                .map(|table| migra_adapter_postgres::history::AllowedLedger {
                    schema: table.schema,
                    table: table.table,
                    columns: table.columns,
                })
                .collect(),
            Some(allowance.digest),
        ),
        None => (vec![], None),
    };
    let observed = plan_observation::observe_ledgers(
        Arc::new(policy),
        host.shared_policy_source(),
        plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration,
            scope: scope.artifact(),
            profile: &profile,
        },
        ledgers,
        allowed,
        call,
        publications,
    )
    .await?;
    Ok((observed, digest))
}

/// What the SQL file committed under authority revision `revision` left, if one
/// was committed there.
pub(crate) async fn observe_file_state<E, S, P>(
    project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    registration: &plan_selection::RegisteredSelection,
    revision: i64,
    publications: &Publications,
) -> Result<Option<Vec<u8>>, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let (policy, profile, scope) = admitted_postgres(project, registration, publications).await?;
    plan_observation::ledger_report(
        Arc::new(policy),
        project.host.shared_policy_source(),
        plan_observation::TargetBoundary {
            project: project.stores.project_id(),
            registration,
            scope: scope.artifact(),
            profile: &profile,
        },
        vec![],
        vec![],
        plan_observation::FileFacts {
            file_state: Some(revision),
            ..Default::default()
        },
        &project.context.call,
        publications,
    )
    .await
    .map(|report| report.file_state)
}

/// The registered connection policy, profile and scope artifact of a
/// PostgreSQL selection whose locked reader profile is installed.
async fn admitted_postgres<E, S, P>(
    project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    registration: &plan_selection::RegisteredSelection,
    publications: &Publications,
) -> Result<
    (
        RegisteredConnectionPolicy,
        w::domain::FixedRuntimeProfileRef,
        w::protocol::FrozenProtocolArtifact,
    ),
    PortError,
>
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
    } = *project;
    let call = &context.call;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "inspect.scope");
    let roots = host.roots();
    let target = w::raw_core::identity(&registration.selected.target).map_err(|_| invalid())?;
    let scope = w::raw_core::identity(&registration.selected.scope).map_err(|_| invalid())?;
    let policy = RegisteredConnectionPolicy::load(
        roots.state().clone(),
        stores.project_id(),
        &target,
        &scope,
        call,
    )
    .map_err(|code| publications.error(code, "inspect.connection-policy"))?;
    let profile = policy.document().target.profile.clone();
    let lock = lock_command::read_lock(registry, roots, stores, call, publications).await?;
    if !lock.document.profiles.contains(&profile) {
        return Err(publications.error(ErrorCode::Conflict, "inspect.locked-reader-profile"));
    }
    if lock_command::file_status(roots, &lock.record.payload, call, publications)?
        != ConditionStatus::Satisfied
    {
        return Err(publications.error(ErrorCode::Conflict, "inspect.locked-reader-profile"));
    }
    let installed =
        crate::adapter_command::inspect(registry, stores, roots, None, call, publications).await?;
    if !installed.admits_reader(&profile) {
        return Err(publications.error(ErrorCode::Denied, "inspect.signed-reader-profile"));
    }
    let ArtifactDocument::Adapter(descriptor) =
        objects::document(stores, registry, &profile.descriptor, call, publications).await?
    else {
        return Err(invalid());
    };
    if !descriptor.roles.contains(&w::execution::Role::Inspect) {
        return Err(publications.error(ErrorCode::Denied, "inspect.profile-role"));
    }
    let scope = objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(&registration.declaration.selector).map_err(|_| invalid())?,
        publications,
    )?;
    Ok((policy, profile, scope))
}

pub(crate) fn observation_checks(
    observed: &plan_observation::TargetObservation,
) -> [(&'static str, ConditionStatus); 3] {
    [
        ("identity", &observed.inspection.identity),
        ("profile", &observed.inspection.profile_eligibility),
        ("scope", &observed.inspection.scope),
    ]
    .map(|(name, check)| {
        (
            name,
            match check {
                c::CheckResult::Satisfied { .. } => ConditionStatus::Satisfied,
                c::CheckResult::Unsatisfied { .. } => ConditionStatus::Unsatisfied,
                c::CheckResult::Unknown { .. } | c::CheckResult::NotChecked { .. } => {
                    ConditionStatus::Unknown
                }
            },
        )
    })
}

pub(crate) async fn doctor<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    input: &w::cli::DoctorInput,
    publications: &Publications,
) -> Result<w::cli::DoctorData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    if !input.live && input.selection != SelectionInput::default() {
        return Err(publications.error(ErrorCode::InvalidInput, "doctor.live-selection"));
    }
    let local = lock_command::check(
        registry,
        host.roots(),
        stores,
        &context.call,
        &w::cli::LockSelector::All,
        publications,
    )
    .await?;
    let mut gate = local.gate;
    if input.live {
        let (registration, _, _, observation) = observe_postgres(
            registry,
            host,
            stores,
            context,
            &input.selection,
            plan_observation::ObservationExtent::RegisteredScope,
            publications,
        )
        .await?;
        let authority = match &observation.inspection.actual_identity {
            c::IdentityObservation::Observed { value, .. } => match value.as_ref() {
                c::ObservedTargetIdentity::Database {
                    authority_presence: c::AuthorityPresence::Present,
                    ..
                } => ConditionStatus::Satisfied,
                c::ObservedTargetIdentity::Database {
                    authority_presence: c::AuthorityPresence::Absent,
                    ..
                } => ConditionStatus::Unsatisfied,
                _ => ConditionStatus::Unknown,
            },
            _ => ConditionStatus::Unknown,
        };
        for (layer, status) in observation_checks(&observation)
            .into_iter()
            .chain([("authority", authority)])
        {
            let code = format!("target.{layer}");
            let check = CheckResult {
                code: code.clone(),
                status,
                subject_ref: registration.selected.target.0.clone(),
                evidence_refs: vec![],
                diagnostics: vec![],
            };
            if matches!(
                status,
                ConditionStatus::Unknown | ConditionStatus::NotChecked
            ) {
                gate.unchecked_layers.push(UncheckedLayer {
                    layer: code,
                    reason: "The authorized reader could not establish this target fact.".into(),
                });
            } else {
                gate.checked_layers.push(code);
            }
            gate.checks.push(check);
        }
    } else {
        gate.unchecked_layers.push(UncheckedLayer {
            layer: "target.live".into(),
            reason: "Live diagnostics require an explicit target selection.".into(),
        });
    }
    Ok(w::cli::DoctorData {
        gate,
        observations: local.locked_closure,
        repairs_performed: w::cli::AlwaysFalse(false),
    })
}

pub(crate) async fn inspect<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    input: &InspectInput,
    publications: &Publications,
) -> Result<InspectData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    inspect_with_profile(registry, host, stores, context, input, publications)
        .await
        .map(|(inspection, _)| inspection)
}

pub(crate) async fn capabilities<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    input: &CapabilityInput,
    publications: &Publications,
) -> Result<CapabilityData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    if !input.live || (input.selection.target.is_none() && input.selection.env.is_none()) {
        return Err(publications.error(ErrorCode::InvalidInput, "capabilities.explicit-target"));
    }
    let (inspection, profile) = inspect_with_profile(
        registry,
        host,
        stores,
        context,
        &InspectInput {
            selection: input.selection.clone(),
            coverage: vec!["proxy_mode".into(), "session_affinity".into()],
            wrangler: None,
        },
        publications,
    )
    .await?;
    Ok(CapabilityData {
        r#static: crate::discovery::declared_capabilities(registry),
        live: Nullable::Value(LiveCapabilityView {
            selection: inspection.selection,
            observed_at: inspection.observed_at,
            profile,
            checks: inspection.gate.checks,
            coverage_ref: inspection.observation_ref,
        }),
    })
}

async fn inspect_with_profile<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    input: &InspectInput,
    publications: &Publications,
) -> Result<(InspectData, w::release::ProfileRef), PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let call = &context.call;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "inspect.scope");
    let registration = plan_selection::read(
        registry,
        stores,
        context,
        host.authorization(),
        &input.selection,
        publications,
    )
    .await?;
    let project = crate::local_project_session::ProjectCommand {
        registry,
        stores,
        context,
        host,
    };
    let route = crate::execution_profile::route(&registration.connection);
    // A Wrangler binding names a D1 database; other profiles have none.
    if input.wrangler.is_some()
        && !matches!(route, crate::execution_profile::Route::Atomic(Some(entry))
            if entry.provider == crate::execution_profile::Provider::D1)
    {
        return Err(publications.error(ErrorCode::Unsupported, "inspect.wrangler-profile"));
    }
    match route {
        crate::execution_profile::Route::Atomic(_) => {
            return crate::atomic_target::read::inspect(
                &project,
                registration,
                input,
                publications,
            )
            .await;
        }
        crate::execution_profile::Route::Stdio => {
            return stdio::inspect(&project, registration, input, publications).await;
        }
        crate::execution_profile::Route::Postgres => {}
    }
    let (registration, scope, profile, observation) = observe_registered_postgres(
        &project,
        registration,
        if input.coverage.iter().any(|layer| layer == RELATION_COLUMNS) {
            plan_observation::ObservationExtent::RelationColumns
        } else {
            plan_observation::ObservationExtent::RegisteredScope
        },
        publications,
    )
    .await?;
    let observation_time = observation.inspection.stamp.observed_at.as_str();
    let (physical_target_id, target_incarnation, authority_presence) =
        match &observation.inspection.actual_identity {
            c::IdentityObservation::Observed { value, .. } => match value.as_ref() {
                c::ObservedTargetIdentity::Database {
                    physical_target_id,
                    target_incarnation,
                    authority_presence,
                } => (
                    Some(OpaqueId(physical_target_id.as_str().into())),
                    target_incarnation
                        .as_ref()
                        .map(|id| OpaqueId(id.as_str().into())),
                    match authority_presence {
                        c::AuthorityPresence::Present => "present",
                        c::AuthorityPresence::Absent => "absent",
                        c::AuthorityPresence::Unknown => "unknown",
                    },
                ),
                _ => return Err(invalid()),
            },
            _ => (None, None, "unknown"),
        };
    let statuses = observation_checks(&observation);
    let covered = statuses
        .into_iter()
        .chain(
            input
                .coverage
                .iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|label| !statuses.iter().any(|(covered, _)| label == covered))
                .map(|label| {
                    (
                        label.as_str(),
                        if label == RELATION_COLUMNS && observation.relation_columns.is_some() {
                            ConditionStatus::Satisfied
                        } else {
                            ConditionStatus::Unknown
                        },
                    )
                }),
        )
        .collect::<Vec<_>>();
    let state = {
        let mut state = serde_json::Map::new();
        state.insert(
            "authority_presence".into(),
            serde_json::json!(authority_presence),
        );
        if let Some(id) = &physical_target_id {
            state.insert("physical_target_id".into(), serde_json::json!(id));
        }
        if let Some(id) = &target_incarnation {
            state.insert("target_incarnation".into(), serde_json::json!(id));
        }
        if let Some(revision) = observation.authority_revision {
            state.insert(
                "authority_revision".into(),
                serde_json::json!(revision.to_string()),
            );
        }
        state.insert(
            "scope".into(),
            serde_json::to_value(&registration.declaration.selector).map_err(|_| invalid())?,
        );
        if let Some(relations) = observation.relation_columns {
            state.insert(RELATION_COLUMNS.into(), relations);
        }
        if let Some(catalog) = observation.catalog {
            state.insert(CATALOG.into(), catalog);
        }
        state.insert("facts".into(), Value::Object(observation.inspection.facts.iter().map(|fact| {
            let digest = w::semantic_json::digest(&fact.value.digest, "migra/blob/1/raw").map_err(|_| invalid())?;
            Ok((fact.name.as_str().into(), serde_json::json!({"digest":digest,"byte_length":fact.value.byte_length.to_string()})))
        }).collect::<Result<_, PortError>>()?));
        Value::Object(state)
    };
    let mut parts = vec![format!("/state/{RELATION_COLUMNS}")];
    parts.extend(crate::data_pages::postgres_catalog(&format!(
        "/state/{CATALOG}"
    )));
    let artifact = crate::data_pages::freeze(
        registry,
        serde_json::json!({
            "kind": OBSERVATION, "version": 1, "project_id": stores.project_id().as_str(), "observed_at": observation_time,
            "target_id": registration.selected.target, "target_revision": registration.target.revision,
            "scope_id": registration.selected.scope, "scope_revision": registration.scope.revision,
            "graph_id": registration.selected.graph, "profile": profile,
            "policy": observation.policy, "checks": covered, "state": state,
        }),
        &parts,
        publications,
    )?;
    let operation = StandardScalars
        .identity(format!("inspect:{}", call.correlation_id.as_str()))
        .map_err(|_| invalid())?;
    let mut progress = Progress::default();
    // Pages go before the document naming them.
    for item in std::iter::once(&scope)
        .chain(&artifact.pages)
        .chain([&artifact.parent])
    {
        objects::publish(
            stores,
            registry,
            &operation,
            item,
            call,
            publications,
            &mut progress,
        )
        .await?;
    }
    let checks = covered
        .into_iter()
        .map(|(label, status)| CheckResult {
            code: label.into(),
            status,
            subject_ref: registration.selected.target.0.clone(),
            evidence_refs: vec![artifact.artifact().clone()],
            diagnostics: vec![],
        })
        .collect::<Vec<_>>();
    let coverage = GateResult {
        checked_layers: checks
            .iter()
            .filter(|check| check.status != ConditionStatus::Unknown)
            .map(|check| check.code.clone())
            .collect(),
        unchecked_layers: checks
            .iter()
            .filter(|check| check.status == ConditionStatus::Unknown)
            .map(|check| UncheckedLayer {
                layer: check.code.clone(),
                reason: "The authorized reader did not establish this fact.".into(),
            })
            .collect(),
        checks,
    };
    let selection = selection_view(
        stores,
        registration,
        &profile,
        scope.artifact(),
        SelectionEvidence {
            requested: input.selection.clone(),
            physical_target_id,
            target_incarnation,
            observation_ref: Some(artifact.artifact().clone()),
        },
        publications,
    )?;
    Ok((
        InspectData {
            selection,
            observation_ref: artifact.artifact().clone(),
            observed_at: w::domain::Timestamp(observation_time.into()),
            gate: coverage,
            adoption_schema_ref: None,
        },
        w::release::ProfileRef {
            id: profile.profile_id,
            revision: profile.runtime_manifest.format_revision,
            digest: profile.runtime_manifest.digest,
        },
    ))
}

pub(crate) struct SelectionEvidence {
    pub requested: SelectionInput,
    pub physical_target_id: Option<OpaqueId>,
    pub target_incarnation: Option<OpaqueId>,
    pub observation_ref: Option<ArtifactRef>,
}

pub(crate) fn selection_view(
    stores: &LocalManagementStore,
    registration: plan_selection::RegisteredSelection,
    profile: &w::domain::FixedRuntimeProfileRef,
    scope: &ArtifactRef,
    evidence: SelectionEvidence,
    publications: &Publications,
) -> Result<BoundSelectionView, PortError> {
    let connection_revision = match &registration.target.record.state {
        w::cli::TargetState::Active {
            connection_revision,
            ..
        } => connection_revision.clone(),
        _ => return Err(publications.error(ErrorCode::IntegrityFailed, "inspect.target")),
    };
    let selected = registration.selected;
    let selection = SelectionResolved {
        requested: evidence.requested,
        sources: vec![],
        project_id: OpaqueId(stores.project_id().as_str().into()),
        environment_id: nullable(selected.environment.map(|(id, _)| id)),
        binding_id: nullable(selected.binding.as_ref().map(|(id, _)| id.clone())),
        binding_revision: nullable(selected.binding.map(|(_, revision)| revision)),
        goal_revision: Nullable::Null,
        target_ref: selected.target,
        target_binding_revision: registration.target.revision,
        adapter_id: profile.adapter_id.0.clone(),
        adapter_digest: profile.descriptor.digest.clone(),
        connection_revision,
        physical_target_id: nullable(evidence.physical_target_id),
        target_incarnation: nullable(evidence.target_incarnation),
        identity_evidence_ref: nullable(evidence.observation_ref),
        scope_id: selected.scope,
        scope_revision: registration.scope.revision,
        scope_digest: scope.digest.clone(),
        resolved_extent: Nullable::Value(scope.clone()),
        graph_id: Nullable::Value(selected.graph),
        graph_revision: Nullable::Null,
        graph_digest: Nullable::Null,
        goal_digest: nullable(selected.goal.as_ref().map(|item| item.digest.clone())),
        goal_ref: nullable(selected.goal),
    };
    Ok(BoundSelectionView::Database {
        selection: Box::new(selection),
    })
}

struct State {
    reference: ArtifactRef,
    document: Value,
    observation: bool,
}

pub(crate) fn live(input: &DiffInput) -> bool {
    matches!(input.left, StateRef::Live { .. }) || matches!(input.right, StateRef::Live { .. })
}

pub(crate) async fn diff<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    input: &DiffInput,
    publications: &Publications,
) -> Result<DiffData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let read = |state: StateRef| async move {
        let (reference, observation) = match state {
            StateRef::Artifact { r#ref } => (r#ref.clone(), false),
            StateRef::Observation { r#ref } => (r#ref.clone(), true),
            StateRef::Live {
                selection,
                coverage,
            } => (
                inspect(
                    registry,
                    host,
                    stores,
                    context,
                    &InspectInput {
                        selection: selection.clone(),
                        coverage: coverage.clone(),
                        wrangler: None,
                    },
                    publications,
                )
                .await?
                .observation_ref,
                true,
            ),
        };
        let bytes = objects::read(stores, &reference, &context.call, publications).await?;
        ProtocolCodec::new(registry)
            .verify_artifact(&reference, &bytes, objects::limits())
            .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "diff.state"))?;
        let document = w::codec::parse_json(&bytes, &objects::limits())
            .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "diff.state"))?;
        if observation
            && (document["kind"] != OBSERVATION
                || document["version"] != 1
                || document["project_id"] != stores.project_id().as_str())
        {
            return Err(publications.error(ErrorCode::Conflict, "diff.observation-scope"));
        }
        // The catalog is in pages; without them two observations look alike.
        let document = if observation {
            crate::data_pages::join(stores, registry, document, &context.call, publications)
                .await?
                .0
        } else {
            document
        };
        Ok(State {
            reference,
            document,
            observation,
        })
    };
    let left = read(input.left.clone()).await?;
    let right = read(input.right.clone()).await?;
    if left.observation != right.observation
        || left.reference.kind != right.reference.kind
        || left.reference.format_revision != right.reference.format_revision
    {
        return Err(publications.error(ErrorCode::InvalidInput, "diff.incomparable-state"));
    }
    let mut observations = Vec::new();
    let (before, after, complete) = if left.observation {
        if left.document["state"]["scope"] != right.document["state"]["scope"]
            || left.document["profile"] != right.document["profile"]
        {
            return Err(publications.error(ErrorCode::Conflict, "diff.observation-scope"));
        }
        observations.extend([left.reference.clone(), right.reference.clone()]);
        observations.dedup();
        let coverage = |state: &State| {
            let checks: Vec<(String, ConditionStatus)> =
                serde_json::from_value(state.document["checks"].clone()).ok()?;
            let mut covered = BTreeSet::new();
            for (name, status) in checks {
                if status != ConditionStatus::Satisfied || !covered.insert(name) {
                    return None;
                }
            }
            (!covered.is_empty()).then_some(covered)
        };
        let complete = coverage(&left).is_some_and(|before| coverage(&right) == Some(before));
        (&left.document["state"], &right.document["state"], complete)
    } else {
        (&left.document, &right.document, true)
    };
    let mut changes = Vec::new();
    if complete {
        compare(Some(before), Some(after), "", &mut changes)
            .map_err(|_| publications.error(ErrorCode::BudgetExceeded, "diff.change-count"))?;
    }
    let changes = changes
        .into_iter()
        .map(|(path, change)| MeaningDiff {
            path,
            change,
            before_ref: if change == MeaningChange::Added {
                Nullable::Null
            } else {
                Nullable::Value(left.reference.clone())
            },
            after_ref: if change == MeaningChange::Removed {
                Nullable::Null
            } else {
                Nullable::Value(right.reference.clone())
            },
            explanation: "Compared the corresponding field in the exact retained states.".into(),
        })
        .collect::<Vec<_>>();
    let coverage = GateResult {
        checks: vec![CheckResult {
            code: "comparable_coverage".into(),
            status: if complete {
                ConditionStatus::Satisfied
            } else {
                ConditionStatus::Unknown
            },
            subject_ref: left.reference.digest.0.clone(),
            evidence_refs: observations.clone(),
            diagnostics: vec![],
        }],
        checked_layers: vec!["fixed_state".into()],
        unchecked_layers: if complete {
            vec![]
        } else {
            vec![UncheckedLayer {
                layer: "target".into(),
                reason: "Some target facts remain unobserved.".into(),
            }]
        },
    };
    Ok(DiffData {
        left: input.left.clone(),
        right: input.right.clone(),
        observations,
        has_changes: !changes.is_empty(),
        changes,
        coverage,
    })
}

fn compare(
    before: Option<&Value>,
    after: Option<&Value>,
    path: &str,
    changes: &mut Vec<(String, MeaningChange)>,
) -> Result<(), ()> {
    if before == after {
        return Ok(());
    }
    if let (Some(Value::Object(before)), Some(Value::Object(after))) = (before, after) {
        let keys = before.keys().chain(after.keys()).collect::<BTreeSet<_>>();
        for key in keys {
            compare(
                before.get(key),
                after.get(key),
                &format!("{path}/{}", key.replace('~', "~0").replace('/', "~1")),
                changes,
            )?;
        }
        return Ok(());
    }
    if changes.len() >= 1024 {
        return Err(());
    }
    let change = match (before, after) {
        (None, Some(_)) => MeaningChange::Added,
        (Some(_), None) => MeaningChange::Removed,
        _ => MeaningChange::Replaced,
    };
    changes.push((path.into(), change));
    Ok(())
}

fn nullable<T>(value: Option<T>) -> Nullable<T> {
    value.map_or(Nullable::Null, Nullable::Value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_preserves_unobserved_predicates_alongside_a_mismatch() {
        assert_eq!(
            condition([ConditionStatus::Unsatisfied, ConditionStatus::NotChecked]),
            ConditionStatus::Unknown,
        );
        assert_eq!(
            condition([ConditionStatus::Satisfied, ConditionStatus::Unsatisfied]),
            ConditionStatus::Unsatisfied,
        );
    }

    #[test]
    fn diff_paths_are_sorted_escaped_and_bounded_without_exposing_values() {
        let before = serde_json::json!({"schema/one": {"removed": "private source text"}, "objects~": ["old"], "unchanged": true});
        let after = serde_json::json!({"schema/one": {"new": "private changed text"}, "objects~": ["new"], "unchanged": true});
        let mut changes = vec![];
        compare(Some(&before), Some(&after), "", &mut changes).unwrap();
        assert_eq!(
            changes,
            vec![
                ("/objects~0".into(), MeaningChange::Replaced),
                ("/schema~1one/new".into(), MeaningChange::Added),
                ("/schema~1one/removed".into(), MeaningChange::Removed)
            ]
        );
        let large = Value::Object(
            (0..1025)
                .map(|i| (i.to_string(), Value::Bool(true)))
                .collect(),
        );
        assert!(
            compare(
                Some(&serde_json::json!({})),
                Some(&large),
                "",
                &mut Vec::new()
            )
            .is_err()
        );
    }
}
