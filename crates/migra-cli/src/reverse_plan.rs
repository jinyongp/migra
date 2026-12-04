//! Pin the original effect and the exact backend witness before a reversal.
use crate::{
    build_artifacts as objects, history_query, initialization_command::Publications,
    plan_observation, plan_selection::RegisteredSelection, run_store,
};
use migra_adapter_postgres::ledger::{AuthorityIdentity, BootstrapFailure, ReverseWitness};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, ArtifactRef, OpaqueId,
    cli::{ArtifactInput, PlanIntentInput},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d, execution as x,
    protocol::FrozenProtocolArtifact,
    registry::BuiltinRegistry,
};
use migra_core::{self as c, ErrorCode};
use migra_host::{
    authorization::AuthorizationSource, connection_policy::RegisteredConnectionPolicy,
};
use migra_store::management::LocalManagementStore;
use std::sync::Arc;

pub(crate) struct Original {
    pub candidate: ArtifactRef,
    pub history: w::HistoryKey,
    pub run: run_store::StoredRun,
    pub receipt: ArtifactRef,
    pub authority_revision: u64,
    pub intent: d::PlanIntent,
}

pub(crate) struct ReadyReverse {
    pub intent: d::PlanIntent,
    pub guard: x::PostgresReverseTable,
    pub witness: FrozenProtocolArtifact,
    pub resource: d::Name,
    pub run_revision: w::Revision,
}

fn conflict(publications: &Publications) -> PortError {
    publications.error(ErrorCode::Conflict, "reverse.original-history")
}

struct Version {
    run: run_store::StoredRun,
    receipt: ArtifactRef,
    revision: u64,
    manifest: d::BoundPlanManifest,
    execution: x::ExecutionManifest,
}

pub(crate) async fn original<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    selected: &RegisteredSelection,
    intent: &PlanIntentInput,
    call: &CallContext,
    publications: &Publications,
) -> Result<Original, PortError> {
    let mut versions = versions(registry, stores, selected, call, publications).await?;
    let latest = versions
        .pop()
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "reverse.original-effect"))?;
    if !matches!(latest.manifest.intent, d::PlanIntent::Forward { .. })
        || latest.run.run.effect_id.is_none()
    {
        return Err(publications.error(ErrorCode::Unsupported, "reverse.original-effect"));
    }
    original_intent(
        registry,
        stores,
        intent,
        call,
        publications,
        versions,
        latest,
    )
    .await
}

async fn versions<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    selected: &RegisteredSelection,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<Version>, PortError> {
    let mut cursor = None;
    let mut generation = None;
    let mut versions = Vec::new();
    let mut observed = 0;
    let budget = history_query::entry_budget(call);
    loop {
        if observed >= budget {
            return Err(publications.error(ErrorCode::BudgetExceeded, "plan.history-budget"));
        }
        let page = history_query::scan(
            stores,
            call,
            "migra.retained_run",
            (budget - observed).min(128),
            cursor.as_ref(),
            publications,
        )
        .await?;
        if generation
            .as_ref()
            .is_some_and(|prior| prior != &page.generation)
        {
            return Err(publications.error(ErrorCode::Conflict, "plan.catalog-revision"));
        }
        observed += page.items.len() as u32;
        generation = Some(page.generation);
        for row in page.items {
            let run = run_store::read_row(registry, stores, row, call, publications).await?;
            let ArtifactDocument::Plan(plan) =
                objects::document(stores, registry, &run.run.plan, call, publications).await?
            else {
                return Err(conflict(publications));
            };
            let ArtifactDocument::ExecutionManifest(execution) =
                objects::document(stores, registry, &plan.execution, call, publications).await?
            else {
                return Err(conflict(publications));
            };
            let w::BindingIdentity::DatabaseGraph {
                history,
                scope_revision,
                ..
            } = &execution.admission_target.identity
            else {
                continue;
            };
            if history.scope_id != selected.selected.scope
                || history.graph_id != selected.selected.graph
                || *scope_revision != selected.scope.revision
                || execution.admission_target.binding != selected.target.payload
                || execution.admission_target.binding_revision != selected.target.revision
            {
                continue;
            }
            if plan.project_id.0 != stores.project_id().as_str()
                || execution.runtime_closure != run.run.runtime
            {
                return Err(conflict(publications));
            }
            if run_store::uncertain(&run.run.state)
                || matches!(run.run.state, x::RetainedRunState::Reserved {})
            {
                return Err(
                    publications.error(ErrorCode::Unavailable, "plan.original-effect-unresolved")
                );
            }
            let x::RetainedRunState::Committed { receipt } = &run.run.state else {
                continue;
            };
            let ArtifactDocument::PlanRunReceipt(result) =
                objects::document(stores, registry, receipt, call, publications).await?
            else {
                return Err(conflict(publications));
            };
            if !run_store::matches_receipt(&run.run, &result) {
                return Err(conflict(publications));
            }
            let Some(revision) = result
                .authority_revision
                .as_ref()
                .map(w::raw_core::unsigned)
                .transpose()
                .map_err(|_| conflict(publications))?
            else {
                continue;
            };
            let receipt = receipt.clone();
            versions.push(Version {
                run,
                receipt,
                revision,
                manifest: *plan,
                execution: *execution,
            });
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    versions.sort_by_key(|version| version.revision);
    if versions
        .windows(2)
        .any(|pair| pair[0].revision == pair[1].revision)
    {
        return Err(conflict(publications));
    }
    Ok(versions)
}

pub(crate) async fn retained_base<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    selected: &RegisteredSelection,
    observed: &plan_observation::TargetObservation,
    base: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<migra_adapter_postgres::ledger::ScopedEffectOrigin, PortError> {
    let versions = versions(registry, stores, selected, call, publications).await?;
    let c::IdentityObservation::Observed { value, .. } = &observed.inspection.actual_identity
    else {
        return Err(publications.error(ErrorCode::Unavailable, "plan.base-authority"));
    };
    let c::ObservedTargetIdentity::Database {
        physical_target_id,
        target_incarnation: Some(incarnation),
        authority_presence: c::AuthorityPresence::Present,
    } = value.as_ref()
    else {
        return Err(publications.error(ErrorCode::Unavailable, "plan.base-authority"));
    };
    let conflict = || publications.error(ErrorCode::Conflict, "plan.base-candidate-not-current");
    let latest = versions.last().filter(|latest| {
        latest.run.run.effect_id.is_some()
            && matches!(latest.manifest.intent, d::PlanIntent::Forward { .. } | d::PlanIntent::Adopt { .. })
            && matches!(&latest.execution.admission_target.identity, w::BindingIdentity::DatabaseGraph { history, .. }
                if history.project_id.0 == stores.project_id().as_str()
                    && history.physical_target_id.0 == physical_target_id.as_str()
                    && history.target_incarnation.0 == incarnation.as_str())
    }).ok_or_else(conflict)?;
    if latest.manifest.candidate != *base {
        let [package] = latest.manifest.guard_contracts.as_slice() else {
            return Err(conflict());
        };
        let ArtifactDocument::Candidate(candidate) = objects::document(
            stores,
            registry,
            &latest.manifest.candidate,
            call,
            publications,
        )
        .await?
        else {
            return Err(conflict());
        };
        let binding = crate::squash_bootstrap::binding(
            registry,
            stores,
            &latest.manifest.candidate,
            &candidate,
            true,
            call,
            publications,
        )
        .await?
        .ok_or_else(conflict)?;
        if &binding.package != package
            || &binding.original_candidate != base
            || binding.profile != latest.execution.admission_target.profile
            || latest.revision != 2
        {
            return Err(conflict());
        }
    }
    effect_origin(&latest.run.run, latest.revision).ok_or_else(conflict)
}

fn effect_origin(
    run: &x::RetainedRun,
    revision: u64,
) -> Option<migra_adapter_postgres::ledger::ScopedEffectOrigin> {
    Some(migra_adapter_postgres::ledger::ScopedEffectOrigin {
        request: w::raw_core::identity(&run.request_id).ok()?,
        run: w::raw_core::identity(&run.run_id).ok()?,
        effect: w::raw_core::identity(run.effect_id.as_ref()?).ok()?,
        revision: i64::try_from(revision).ok()?,
    })
}

async fn original_intent<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    intent: &PlanIntentInput,
    call: &CallContext,
    publications: &Publications,
    versions: Vec<Version>,
    latest: Version,
) -> Result<Original, PortError> {
    let intent = match intent {
        PlanIntentInput::Revert { change } => {
            if change != &latest.execution.recipe.change_id {
                return Err(conflict(publications));
            }
            d::PlanIntent::Revert {
                change_id: change.clone(),
            }
        }
        PlanIntentInput::Down { to } => {
            let exact = if let Some(requested) = to {
                let selected = match requested {
                    ArtifactInput::Registered {
                        id,
                        expected_revision: None,
                    } if id.starts_with("plan:") => {
                        crate::squash_history::endpoint(
                            registry,
                            stores,
                            requested,
                            call,
                            publications,
                        )
                        .await?
                    }
                    _ => {
                        crate::artifact_command::resolve(
                            registry,
                            stores,
                            requested,
                            call,
                            publications,
                        )
                        .await?
                        .0
                    }
                };
                let matches_previous = versions.last().is_some_and(|version| {
                    version.revision.checked_add(1) == Some(latest.revision)
                        && same_history(
                            &version.execution.admission_target.identity,
                            &latest.execution.admission_target.identity,
                        )
                        && (selected == version.run.run.plan
                            || selected == version.manifest.candidate)
                });
                if selected != latest.manifest.policy && !matches_previous {
                    return Err(conflict(publications));
                }
                selected
            } else {
                latest.manifest.policy.clone()
            };
            d::PlanIntent::Down {
                goal: d::GoalSelection::Artifact {
                    selector: d::ArtifactSelector::Exact { artifact: exact },
                },
            }
        }
        _ => return Err(conflict(publications)),
    };
    let w::BindingIdentity::DatabaseGraph { history, .. } =
        latest.execution.admission_target.identity
    else {
        return Err(conflict(publications));
    };
    Ok(Original {
        candidate: latest.manifest.candidate,
        history,
        run: latest.run,
        receipt: latest.receipt,
        authority_revision: latest.revision,
        intent,
    })
}

fn same_history(left: &w::BindingIdentity, right: &w::BindingIdentity) -> bool {
    matches!((left, right), (w::BindingIdentity::DatabaseGraph { history: left, scope_revision: left_scope, .. },
        w::BindingIdentity::DatabaseGraph { history: right, scope_revision: right_scope, .. }) if left == right && left_scope == right_scope)
}

pub(crate) struct ReverseObservation<'a> {
    pub registration: &'a RegisteredSelection,
    pub scope: &'a ArtifactRef,
    pub profile: &'a d::FixedRuntimeProfileRef,
    pub source: Original,
    pub operation: &'a crate::plan_lowering::TableOperation,
    pub observed: &'a plan_observation::TargetObservation,
}

pub(crate) async fn observe<E, S>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    policy: Arc<RegisteredConnectionPolicy>,
    identity: Arc<S>,
    selection: ReverseObservation<'_>,
    call: &CallContext,
    publications: &Publications,
) -> Result<ReadyReverse, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: AuthorizationSource + 'static,
{
    let ReverseObservation {
        registration,
        scope,
        profile,
        source,
        operation,
        observed,
    } = selection;
    let bad = || conflict(publications);
    let c::IdentityObservation::Observed { value, .. } = &observed.inspection.actual_identity
    else {
        return Err(bad());
    };
    let origin = effect_origin(&source.run.run, source.authority_revision).ok_or_else(bad)?;
    let observed_revision = observed.authority_revision.ok_or_else(bad)?;
    if !matches!(value.as_ref(), c::ObservedTargetIdentity::Database { physical_target_id, target_incarnation: Some(incarnation),
        authority_presence: c::AuthorityPresence::Present } if physical_target_id.as_str() == source.history.physical_target_id.0 && incarnation.as_str() == source.history.target_incarnation.0)
        || origin.revision <= 0
        || observed_revision < origin.revision
    {
        return Err(bad());
    }
    let effect = source.run.run.effect_id.as_ref().ok_or_else(bad)?;
    let authority = AuthorityIdentity {
        physical_target_id: w::raw_core::identity(&source.history.physical_target_id)
            .map_err(|_| bad())?,
        target_incarnation: w::raw_core::identity(&source.history.target_incarnation)
            .map_err(|_| bad())?,
    };
    let (prepared, lease) = plan_observation::prepare(
        policy,
        identity,
        plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration,
            scope,
            profile,
        },
        vec![],
        plan_observation::Access::Observe,
        call,
        publications,
    )
    .await?;
    let issue = |error, _: &CallContext| {
        publications.error(
            migra_adapter_postgres::inspection::InspectionFailure::Driver(error).code(),
            "reverse.postgresql-observation",
        )
    };
    let (mut session, deadline) = crate::apply_command::connect(&prepared, lease, &issue).await?;
    if origin.revision < observed_revision {
        let target = crate::apply_command::scoped_target(&prepared).ok_or_else(bad)?;
        if !session
            .scope_history_is_disjoint(
                &authority,
                target,
                &origin,
                observed_revision,
                history_query::entry_budget(call),
                deadline,
            )
            .await
            .map_err(|error| issue(error, call))?
        {
            return Err(bad());
        }
    }
    let witness = session
        .observe_reverse_witness(
            &authority,
            &origin.run,
            &origin.effect,
            operation.column.is_some(),
            deadline,
        )
        .await
        .map_err(|error| match error {
            BootstrapFailure::Driver(error) => issue(error, call),
            _ => publications.error(ErrorCode::Unavailable, "reverse.witness-observation"),
        })?
        .ok_or_else(|| {
            publications.error(ErrorCode::Unsupported, "reverse.original-witness-required")
        })?;
    if !matches_operation(&witness, operation)
        || !session
            .inspect_reverse(&witness, deadline)
            .await
            .map_err(|error| issue(error, call))?
    {
        return Err(publications.error(ErrorCode::Conflict, "reverse.changed-or-contains-data"));
    }
    prepared.revalidate_observation(publications).await?;
    let witness = objects::freeze(
        registry,
        "migra.data",
        match &witness {
            ReverseWitness::Table(witness) => serde_json::to_value(witness),
            ReverseWitness::Column(witness) => serde_json::to_value(witness),
        }
        .map_err(|_| bad())?,
        publications,
    )?;
    Ok(ReadyReverse {
        intent: source.intent,
        resource: operation.resource().clone(),
        run_revision: source.run.row.revision.clone(),
        guard: x::PostgresReverseTable {
            original_run: source.run.run.run_id,
            original_effect: effect.clone(),
            original_record: source.run.row.payload,
            original_receipt: source.receipt,
            witness: witness.artifact().clone(),
        },
        witness,
    })
}

pub(crate) struct ReverseExecution<'a> {
    pub target: &'a x::TargetBinding,
    pub operation: &'a crate::plan_lowering::TableOperation,
    pub authority_revision: &'a w::UInt64Decimal,
}

pub(crate) async fn execution_witness<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    guard: &x::PostgresReverseTable,
    execution: ReverseExecution<'_>,
    call: &CallContext,
    publications: &Publications,
) -> Result<
    (
        ReverseWitness,
        migra_adapter_postgres::ledger::ScopedEffectOrigin,
    ),
    PortError,
> {
    let ReverseExecution {
        target,
        operation,
        authority_revision,
    } = execution;
    let bad = || conflict(publications);
    let source = run_store::read(registry, stores, &guard.original_run, call, publications)
        .await?
        .ok_or_else(bad)?;
    let ArtifactDocument::PlanRunReceipt(receipt) = objects::document(
        stores,
        registry,
        &guard.original_receipt,
        call,
        publications,
    )
    .await?
    else {
        return Err(bad());
    };
    let frozen_revision = w::raw_core::unsigned(authority_revision).map_err(|_| bad())?;
    let original_revision = receipt
        .authority_revision
        .as_ref()
        .and_then(|revision| w::raw_core::unsigned(revision).ok())
        .filter(|revision| *revision > 0 && *revision <= frozen_revision)
        .ok_or_else(bad)?;
    if source.row.payload != guard.original_record
        || source.run.effect_id.as_ref() != Some(&guard.original_effect)
        || !run_store::matches_receipt(&source.run, &receipt)
        || !matches!(&source.run.state, x::RetainedRunState::Committed { receipt } if receipt == &guard.original_receipt)
    {
        return Err(bad());
    }
    let (manifest, execution) =
        crate::squash_history::fixed_plan(registry, stores, &source.run.plan, call, publications)
            .await?;
    if execution.admission_target != *target || manifest.bindings.len() != 1 {
        return Err(bad());
    }
    let ArtifactDocument::Data(witness) =
        objects::document(stores, registry, &guard.witness, call, publications).await?
    else {
        return Err(bad());
    };
    let witness = serde_json::to_value(witness).map_err(|_| bad())?;
    let witness = if operation.column.is_some() {
        serde_json::from_value(witness).map(ReverseWitness::Column)
    } else {
        serde_json::from_value(witness).map(ReverseWitness::Table)
    }
    .map_err(|_| bad())?;
    if !matches_operation(&witness, operation) {
        return Err(bad());
    }
    let origin = effect_origin(&source.run, original_revision).ok_or_else(bad)?;
    Ok((witness, origin))
}

fn matches_operation(
    witness: &ReverseWitness,
    operation: &crate::plan_lowering::TableOperation,
) -> bool {
    let (relation, column) = match witness {
        ReverseWitness::Table(relation) => (relation, None),
        ReverseWitness::Column(witness) => (&witness.relation, Some(&witness.column)),
    };
    relation.schema == operation.schema
        && relation.table == operation.name
        && column == operation.column.as_ref()
}

pub(crate) fn effect(plan_id: &OpaqueId) -> OpaqueId {
    OpaqueId(format!(
        "reverse:{}",
        &w::codec::sha256(plan_id.0.as_bytes()).0[7..]
    ))
}
