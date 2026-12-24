//! Durable project-side plan publication and original-request recovery.
use crate::{
    build_artifacts as objects, build_command, environment_outcome::Progress,
    initialization_command::Publications, plan_command, plan_observation::TargetObservation,
    plan_selection::RegisteredSelection,
};
use migra_app::{
    foundation::{CallContext, MutationOutcome, PortError},
    planning::{ProjectRequestResult, ProjectRequestState, ProjectRequestWorkflow},
    storage::{ProjectRecordBatch, ProjectRecordWrite, ProjectRequestEntry},
};
use migra_contracts::{
    self as w, Nullable, OpaqueId,
    cli::{
        BoundSelectionView, PlanCreateData, PlanRecord, PlanRecordKind, SelectionInput,
        SelectionOrigin, SelectionResolved, SelectionSource,
    },
    codec::CodecFailure,
    commands::CodecError,
    domain as d, execution as x,
    protocol::{FrozenProtocolArtifact, ProtocolCodec},
    registry::BuiltinRegistry,
    storage::{ExpectedRevision, ProjectReadCondition, ProjectRecordKey},
};
use migra_core::{self as c, ErrorCode};
use migra_store::management::LocalManagementStore;
#[cfg(all(test, feature = "bundled-sqlite"))]
pub(crate) mod tests;

macro_rules! wire {
    ($value:expr, $error:expr) => {
        serde_json::to_value($value).map_err(|_| $error())?
    };
}

pub(crate) const MEANING: &str = "migra/project_request_meaning/1/jcs-rfc8785-v1";

pub(crate) fn id(request: &c::RequestId) -> OpaqueId {
    OpaqueId(format!(
        "plan:{}",
        &w::codec::sha256(request.as_str().as_bytes()).0[7..]
    ))
}

pub(crate) struct ReadyPlan<'a> {
    pub request_id: &'a c::RequestId,
    pub meaning: w::Digest,
    pub requested: &'a SelectionInput,
    pub selected: &'a RegisteredSelection,
    pub candidate: w::ArtifactRef,
    pub recipe: d::RecipeIr,
    pub operation: Option<crate::plan_lowering::TableOperation>,
    /// The operation that runs an operator's PostgreSQL SQL files. Its payload
    /// is among `pages` and `metadata_intent` names it.
    pub files: Option<crate::atomic_target::plan::Lowered>,
    pub absent_column: Option<FrozenProtocolArtifact>,
    pub reverse: Option<crate::reverse_plan::ReadyReverse>,
    pub adoption: Option<crate::squash_adoption::Adoption>,
    pub bootstrap: Option<&'a w::ArtifactRef>,
    pub metadata_intent: Option<d::PlanIntent>,
    pub scope_identity: Option<(w::Revision, Vec<w::GraphRevision>)>,
    pub restore_relation: Option<x::PostgresRelation>,
    pub lock: &'a w::storage::ProjectRecord,
    pub worktree_lock: ProjectRecordKey,
    pub runtime: &'a w::storage::RuntimeRequirement,
    pub schema_bundle: &'a w::ArtifactRef,
    pub profile: &'a d::FixedRuntimeProfileRef,
    pub scope: &'a FrozenProtocolArtifact,
    pub observed: PlanObservation,
    /// Artifacts the candidate of a PostgreSQL plan names, and the candidate
    /// itself when only this plan has it.
    pub pages: Vec<FrozenProtocolArtifact>,
    pub alias: Option<ProjectReadCondition>,
}

pub(crate) enum PlanObservation {
    Postgres(Box<TargetObservation>),
    Sqlite(Box<crate::atomic_target::plan::Evidence>),
}

pub(crate) async fn publish<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    plan: ReadyPlan<'_>,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<PlanCreateData, PortError> {
    let corrupt = || publications.error(ErrorCode::IntegrityFailed, "plan.publication");
    if stores
        .observe_resource(
            &w::storage::ResourceSubject::RuntimeBytes {
                requirement: plan.runtime.clone(),
            },
            call,
        )?
        .is_none_or(|record| !matches!(record.state, w::storage::ResourceState::Available {}))
    {
        return Err(publications.error(ErrorCode::NotFound, "plan.retained-runtime"));
    }
    let freeze = |kind, value| objects::freeze(registry, kind, value, publications);
    let request_id = OpaqueId(plan.request_id.as_str().into());
    let plan_id = id(plan.request_id);
    let operation =
        w::raw_core::identity::<c::identity::Operation>(&plan_id).map_err(|_| corrupt())?;
    let project_id = OpaqueId(stores.project_id().as_str().into());
    let selected = &plan.selected.selected;
    let (physical, incarnation, observed_at) = match &plan.observed {
        PlanObservation::Postgres(observed) => {
            let c::IdentityObservation::Observed { value, .. } =
                &observed.inspection.actual_identity
            else {
                return Err(corrupt());
            };
            let c::ObservedTargetIdentity::Database {
                physical_target_id,
                target_incarnation: Some(incarnation),
                authority_presence: c::AuthorityPresence::Present,
            } = value.as_ref()
            else {
                return Err(corrupt());
            };
            (
                OpaqueId(physical_target_id.as_str().into()),
                OpaqueId(incarnation.as_str().into()),
                d::Timestamp(observed.inspection.stamp.observed_at.as_str().into()),
            )
        }
        PlanObservation::Sqlite(observed) => (
            OpaqueId(observed.owner.physical.clone()),
            OpaqueId(observed.owner.incarnation.clone()),
            observed.observed_at.clone(),
        ),
    };
    let graph_revision = w::Revision(plan.candidate.digest.0.clone());
    let target = x::TargetBinding {
        binding: plan.selected.target.payload.clone(),
        binding_revision: plan.selected.target.revision.clone(),
        resource_name: plan.operation.as_ref().map_or_else(
            || {
                plan.reverse.as_ref().map_or_else(
                    || match &plan.observed {
                        PlanObservation::Sqlite(observed) => {
                            observed.operation.as_ref().map_or_else(
                                || d::Name(selected.resource.clone()),
                                |unit| unit.resource().clone(),
                            )
                        }
                        PlanObservation::Postgres(_) => d::Name(selected.resource.clone()),
                    },
                    |reverse| reverse.resource.clone(),
                )
            },
            |operation| operation.resource().clone(),
        ),
        profile: plan.profile.clone(),
        identity: if let Some((scope_revision, graphs)) = &plan.scope_identity {
            w::BindingIdentity::DatabaseScope {
                physical_target_id: physical.clone(),
                incarnation: incarnation.clone(),
                project_id: project_id.clone(),
                scope_id: selected.scope.clone(),
                scope_revision: scope_revision.clone(),
                graphs: graphs.clone(),
            }
        } else {
            w::BindingIdentity::DatabaseGraph {
                history: w::HistoryKey {
                    physical_target_id: physical.clone(),
                    target_incarnation: incarnation.clone(),
                    project_id: project_id.clone(),
                    scope_id: selected.scope.clone(),
                    graph_id: selected.graph.clone(),
                },
                scope_revision: plan.selected.scope.revision.clone(),
                graph_revision: graph_revision.clone(),
            }
        },
    };
    let mut adopted = None;
    let mut payload_material = Vec::new();
    let (policy, scope_kind, schema_value, credential_value, sqlite_unit, initialization) =
        match plan.observed {
            PlanObservation::Postgres(observed) => {
                let authority_revision = observed
                    .authority_revision
                    .filter(|revision| *revision > 0)
                    .ok_or_else(|| {
                        publications.error(ErrorCode::Unavailable, "plan.authority-revision")
                    })?;
                let policy = freeze(
                    "migra.postgres_plan_observation",
                    wire!(
                        x::PostgresPlanObservation {
                            kind: x::PostgresPlanObservationKind::Observation,
                            format_revision: 1,
                            target: target.clone(),
                            management_scope: plan.scope.artifact().clone(),
                            authority_revision: w::UInt64Decimal(authority_revision.to_string()),
                            policy_digest: observed.policy.digest,
                            observed_at: observed_at.clone(),
                            absent_relation: plan
                                .operation
                                .as_ref()
                                .filter(|operation| operation.column.is_none())
                                .map(|operation| x::PostgresRelation {
                                    schema: operation.schema.clone(),
                                    name: operation.name.clone(),
                                })
                                .or(plan.restore_relation),
                            reverse_table: plan
                                .reverse
                                .as_ref()
                                .map(|reverse| reverse.guard.clone()),
                            absent_column: plan
                                .absent_column
                                .as_ref()
                                .map(|column| column.artifact().clone()),
                        },
                        corrupt
                    ),
                )?;
                (
                    policy,
                    "postgresql.schemas",
                    w::documents::postgresql_schemas_schema().map_err(|_| corrupt())?,
                    observed.credential_observation,
                    None,
                    false,
                )
            }
            PlanObservation::Sqlite(observed) => {
                adopted = observed.adoption;
                payload_material = observed.material;
                let policy = freeze(
                    "migra.sqlite_plan_observation",
                    wire!(
                        x::SqlitePlanObservation {
                            kind: x::SqlitePlanObservationKind::Observation,
                            format_revision: 1,
                            target: target.clone(),
                            management_scope: plan.scope.artifact().clone(),
                            schema_revision: w::UInt64Decimal(observed.schema_revision.to_string()),
                            initialize_authority: observed.initialize,
                            policy_digest: observed.policy_digest,
                            observed_at: observed_at.clone(),
                            witness: observed.witness,
                        },
                        corrupt
                    ),
                )?;
                let unit = observed
                    .operation
                    .map(|operation| {
                        operation.bind(
                            target.clone(),
                            policy.artifact().clone(),
                            &plan_id,
                            publications,
                        )
                    })
                    .transpose()?;
                (
                    policy,
                    migra_sqlite_schema::SCOPE,
                    crate::atomic_target::plan::scope_schema(),
                    serde_json::json!({"credential":"host_policy"}),
                    unit,
                    observed.initialize,
                )
            }
        };
    let has_changes = plan.operation.is_some()
        || plan.reverse.is_some()
        || plan.adoption.is_some()
        || plan.metadata_intent.is_some()
        || sqlite_unit.is_some();
    let files = plan
        .files
        .map(|files| {
            files.bind(
                target.clone(),
                policy.artifact().clone(),
                &plan_id,
                publications,
            )
        })
        .transpose()?;
    let units = plan
        .operation
        .map(|operation| {
            operation.bind(
                target.clone(),
                policy.artifact().clone(),
                &plan_id,
                publications,
            )
        })
        .transpose()?
        .into_iter()
        .chain(sqlite_unit)
        .chain(files)
        .collect();
    let credential = freeze("migra.data", credential_value)?;
    let scope_schema = freeze("migra.schema", schema_value)?;
    let selector = d::ObjectSelector {
        r#type: d::Name(scope_kind.into()),
        version: d::PositiveInt(1),
        schema: w::SchemaRef {
            id: scope_kind.into(),
            revision: 1,
            digest: scope_schema.artifact().digest.clone(),
        },
        value: plan.scope.artifact().clone(),
    };
    // The payload's artifacts go before the plan that names them.
    let mut bootstrap_material = payload_material;
    bootstrap_material.extend(plan.pages);
    let mut guard_contracts: Vec<_> = plan.bootstrap.cloned().into_iter().collect();
    if initialization {
        let schema_ref = registry
            .contract(&w::commands::ContractId {
                kind: "migra.authority_bootstrap".into(),
                revision: 1,
            })
            .map_err(|_| corrupt())?;
        let schema = freeze(
            "migra.schema",
            registry.schema_value(schema_ref).map_err(|_| corrupt())?,
        )?;
        let manifest = freeze(
            "migra.authority_bootstrap",
            wire!(
                x::AuthorityBootstrapManifest {
                    kind: x::BootstrapManifestKind::AuthorityBootstrap,
                    // Version 2 carries the adoption comparison premise.
                    bootstrap_version: if adopted.is_some() { 2 } else { 1 },
                    authority_namespace: d::Name("_migra".into()),
                    authority_format: schema_ref.clone(),
                    intended_incarnation: incarnation.clone(),
                    context: x::BootstrapContext {
                        project_id: project_id.clone(),
                        scope_id: selected.scope.clone(),
                        graph_id: Some(selected.graph.clone())
                    },
                    management_scope: plan.scope.artifact().clone(),
                    metadata_only: true,
                    adoption: adopted.as_ref().map(|adopted| adopted.premise.clone()),
                },
                corrupt
            ),
        )?;
        guard_contracts.push(manifest.artifact().clone());
        // Publish the adoption artifacts before the manifest that names them.
        bootstrap_material.extend(adopted.into_iter().flat_map(|adopted| adopted.material));
        bootstrap_material.extend([schema, manifest]);
    } else if adopted.is_some() {
        return Err(corrupt());
    }
    let runtime = freeze(
        "migra.runtime_closure",
        wire!(
            x::ExecutionRuntimeClosure {
                kind: x::ExecutionRuntimeClosureKind::Closure,
                format_revision: 1,
                requirement: plan.runtime.clone(),
                project_lock: plan.lock.payload.clone(),
                schema_bundle: plan.schema_bundle.clone(),
                providers: vec![
                    plan.profile.descriptor.clone(),
                    plan.profile.runtime_manifest.clone()
                ],
            },
            corrupt
        ),
    )?;
    let execution = freeze(
        "migra.execution",
        wire!(
            x::ExecutionManifest {
                kind: x::ExecutionManifestKind::Execution,
                execution_version: 1,
                candidate: plan.candidate.clone(),
                recipe: plan.recipe,
                admission_target: target.clone(),
                resources: has_changes.then(|| target.clone()).into_iter().collect(),
                units,
                preconditions: vec![],
                runtime_closure: runtime.artifact().clone(),
            },
            corrupt
        ),
    )?;
    let observed = d::NamedCondition {
        id: d::Name("target.identity_scope_and_profile".into()),
        condition: d::Condition::Satisfied {
            evidence: vec![d::Evidence {
                artifact: policy.artifact().clone(),
                observed_at: observed_at.clone(),
                coverage: d::ObjectCoverage {
                    selection: selector.clone(),
                    mode: d::CoverageMode::DeclaredSubset,
                    required_facets: vec![],
                },
                profile: plan.profile.clone(),
            }],
        },
    };
    let intent = if let Some(d::PlanIntent::Baseline { state, .. }) = &plan.metadata_intent
        && initialization
    {
        d::PlanIntent::Baseline {
            state: state.clone(),
            management_scope: selector.clone(),
            initialize_authority: true,
        }
    } else if let Some(intent) = plan.metadata_intent {
        intent
    } else if let Some(adoption) = &plan.adoption {
        d::PlanIntent::Adopt {
            squash: d::ArtifactSelector::Exact {
                artifact: adoption.package.clone(),
            },
        }
    } else if let Some(reverse) = &plan.reverse {
        reverse.intent.clone()
    } else {
        d::PlanIntent::Forward {
            goal: d::GoalSelection::Artifact {
                selector: d::ArtifactSelector::Exact {
                    artifact: plan.candidate.clone(),
                },
            },
        }
    };
    let binding = d::PlanBinding {
        resource: target.resource_name,
        identity: target.identity,
        binding_ref: target.binding.clone(),
        binding_revision: target.binding_revision.clone(),
        selector,
        profile: target.profile,
    };
    let mut retained = vec![
        scope_schema.artifact().clone(),
        credential.artifact().clone(),
    ];
    retained.extend(
        bootstrap_material
            .iter()
            .map(|item| item.artifact().clone()),
    );
    if let Some(adoption) = &plan.adoption {
        retained.push(adoption.package.clone());
    }
    let manifest = freeze(
        "migra.plan",
        wire!(
            d::BoundPlanManifest {
                kind: d::PlanKind::MigraPlan,
                plan_version: 1,
                candidate: plan.candidate.clone(),
                project_id: project_id.clone(),
                intent: intent.clone(),
                bindings: vec![binding.clone()],
                plan_inputs: vec![],
                semantic_secrets: vec![],
                observations: vec![d::PlanObservation {
                    id: observed.id.clone(),
                    condition: observed.condition.clone(),
                    recheck: d::RecheckRequirement::GuardRequired,
                }],
                guard_contracts: guard_contracts.clone(),
                policy: policy.artifact().clone(),
                execution: execution.artifact().clone(),
                obligations: vec![],
                recovery_link: None,
                retention: retained.clone(),
            },
            corrupt
        ),
    )?;
    let w::cli::TargetState::Active {
        connection_revision,
        ..
    } = &plan.selected.target.record.state
    else {
        return Err(corrupt());
    };
    let selection = BoundSelectionView::Database {
        selection: Box::new(SelectionResolved {
            requested: plan.requested.clone(),
            sources: vec![SelectionSource {
                field: "target".into(),
                origin: if selected.binding.is_some() {
                    SelectionOrigin::EnvironmentBinding
                } else {
                    SelectionOrigin::Input
                },
                source_ref: selected
                    .binding
                    .as_ref()
                    .map_or_else(|| selected.target.0.clone(), |(id, _)| id.0.clone()),
            }],
            project_id: project_id.clone(),
            environment_id: nullable(selected.environment.as_ref().map(|(id, _)| id.clone())),
            binding_id: nullable(selected.binding.as_ref().map(|(id, _)| id.clone())),
            binding_revision: nullable(
                selected
                    .binding
                    .as_ref()
                    .map(|(_, revision)| revision.clone()),
            ),
            goal_revision: Nullable::Null,
            target_ref: selected.target.clone(),
            target_binding_revision: plan.selected.target.revision.clone(),
            adapter_id: plan.profile.adapter_id.0.clone(),
            adapter_digest: plan.profile.descriptor.digest.clone(),
            connection_revision: connection_revision.clone(),
            physical_target_id: Nullable::Value(physical),
            target_incarnation: Nullable::Value(incarnation),
            identity_evidence_ref: Nullable::Value(policy.artifact().clone()),
            scope_id: selected.scope.clone(),
            scope_revision: plan.selected.scope.revision.clone(),
            scope_digest: plan.selected.scope.digest.clone(),
            resolved_extent: Nullable::Value(plan.scope.artifact().clone()),
            graph_id: nullable(
                plan.scope_identity
                    .is_none()
                    .then(|| selected.graph.clone()),
            ),
            graph_revision: nullable(plan.scope_identity.is_none().then_some(graph_revision)),
            graph_digest: nullable(
                plan.scope_identity
                    .is_none()
                    .then(|| plan.candidate.digest.clone()),
            ),
            goal_ref: Nullable::Value(plan.candidate.clone()),
            goal_digest: Nullable::Value(plan.candidate.digest.clone()),
        }),
    };
    let record = freeze(
        "migra.plan_record",
        wire!(
            PlanRecord {
                kind: PlanRecordKind::Record,
                format_revision: 1,
                project_id: project_id.clone(),
                request_id: request_id.clone(),
                id: plan_id.clone(),
                manifest: manifest.artifact().clone(),
                selection,
                required_permissions: has_changes
                    .then(|| w::PermissionSpec {
                        action: "plan.execute".into(),
                        scope: w::PermissionScope::Target,
                        resource_path: None,
                    })
                    .into_iter()
                    .collect(),
                diagnostics: vec![],
                ready_at_creation: true,
            },
            corrupt
        ),
    )?;
    let receipt = freeze(
        "migra.project_request",
        wire!(
            d::ProjectRequestRecord {
                kind: d::ProjectRequestKind::MigraProjectRequest,
                format_version: 1,
                request_id: request_id.clone(),
                meaning_digest: plan.meaning.clone(),
                workflow: d::ProjectRequestWorkflow::Plan {
                    intent: Box::new(intent.clone()),
                    selection: Box::new(if plan.scope_identity.is_some() {
                        d::PlanSelection::ScopeTransition {
                            registered_target_id: selected.target.clone(),
                            project_id,
                            scope_id: selected.scope.clone(),
                            environment: plan.requested.env.clone().map(d::Name),
                        }
                    } else {
                        d::PlanSelection::Single {
                            target: d::ScalarTargetSelection {
                                registered_target_id: selected.target.clone(),
                                scope_id: selected.scope.clone(),
                                graph_id: selected.graph.clone(),
                                environment: plan.requested.env.clone().map(d::Name),
                                binding_id: selected.binding.as_ref().map(|(id, _)| id.clone()),
                            },
                        }
                    }),
                },
                state: d::ProjectRequestState::Completed {
                    result: Box::new(d::ProjectRequestResult::Plan {
                        receipt: Box::new(d::PlanReceipt {
                            request_id: request_id.clone(),
                            meaning_digest: plan.meaning.clone(),
                            plan: manifest.artifact().clone(),
                            core: d::BoundPlanCore {
                                plan: manifest.artifact().clone(),
                                candidate: plan.candidate,
                                intent,
                                bindings: vec![binding],
                                plan_inputs: vec![],
                                semantic_secrets: vec![],
                                conditions: vec![observed],
                                guard_contracts,
                                policy: policy.artifact().clone(),
                                execution: execution.artifact().clone(),
                                obligations: vec![],
                                recovery_link: None,
                                retention: retained,
                            },
                            observation_refs: vec![policy.artifact().clone()],
                            receipt: record.artifact().clone(),
                        })
                    }),
                    observed_at,
                },
            },
            corrupt
        ),
    )?;
    if let Some(reverse) = &plan.reverse {
        objects::publish(
            stores,
            registry,
            &operation,
            &reverse.witness,
            call,
            publications,
            progress,
        )
        .await?;
    }
    if let Some(column) = &plan.absent_column {
        objects::publish(
            stores,
            registry,
            &operation,
            column,
            call,
            publications,
            progress,
        )
        .await?;
    }
    for artifact in bootstrap_material.iter().chain([
        &scope_schema,
        plan.scope,
        &policy,
        &credential,
        &runtime,
        &execution,
        &manifest,
        &record,
        &receipt,
    ]) {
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
    let mut conditions = vec![
        exact(plan.lock.key.clone(), plan.lock.revision.clone()),
        exact(
            ProjectRecordKey::Target {
                id: selected.target.clone(),
            },
            plan.selected.target.revision.clone(),
        ),
    ];
    if plan.lock.key != plan.worktree_lock {
        conditions.push(ProjectReadCondition {
            key: plan.worktree_lock,
            expected: ExpectedRevision::Absent {},
        });
    }
    if let Some((id, revision)) = &selected.environment {
        conditions.push(exact(
            ProjectRecordKey::Environment { id: id.clone() },
            revision.clone(),
        ));
    }
    if let Some((id, revision)) = &selected.binding {
        conditions.push(exact(
            ProjectRecordKey::Binding { id: id.clone() },
            revision.clone(),
        ));
    }
    conditions.extend(plan.alias);
    conditions.extend(plan.adoption.map(|adoption| adoption.fence));
    if let Some(reverse) = plan.reverse {
        conditions.push(exact(
            ProjectRecordKey::ArtifactNamedRef {
                name: format!("migra.run.{}", reverse.guard.original_run.0),
            },
            reverse.run_revision,
        ));
    }
    commit(
        registry,
        stores,
        plan.request_id,
        &plan.meaning,
        PlanPublication {
            manifest: &manifest,
            record: &record,
            receipt: &receipt,
        },
        conditions,
        progress.reporting(call, publications),
    )
    .await
}

pub(crate) struct PlanPublication<'a> {
    pub manifest: &'a FrozenProtocolArtifact,
    pub record: &'a FrozenProtocolArtifact,
    pub receipt: &'a FrozenProtocolArtifact,
}

pub(crate) async fn commit<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    request: &c::RequestId,
    meaning: &w::Digest,
    artifacts: PlanPublication<'_>,
    conditions: Vec<ProjectReadCondition>,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<PlanCreateData, PortError> {
    let PlanPublication {
        manifest,
        record,
        receipt,
    } = artifacts;
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let corrupt = || publications.error(ErrorCode::IntegrityFailed, "plan.publication");
    let plan_id = id(request);
    let operation =
        w::raw_core::identity::<c::identity::Operation>(&plan_id).map_err(|_| corrupt())?;
    let operation_id = objects::address(&operation, "plan-commit", &manifest.artifact().digest.0);
    let activation = crate::run_store::activation::document(
        registry,
        &OpaqueId(stores.project_id().as_str().into()),
        &plan_id,
        manifest.artifact(),
        None,
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        &operation,
        &activation,
        call,
        publications,
        progress,
    )
    .await?;
    let mut writes = vec![];
    for (key, frozen) in [
        (plan_command::key(&plan_id), record),
        (crate::run_store::activation::key(&plan_id), &activation),
        (
            ProjectRecordKey::RequestReceipt {
                id: OpaqueId(request.as_str().into()),
            },
            receipt,
        ),
    ] {
        let pin = build_command::retain(
            stores,
            &operation,
            frozen.artifact(),
            call,
            publications,
            progress,
        )
        .await?;
        writes.push(ProjectRecordWrite {
            operation_id: operation_id.clone(),
            project_id: stores.project_id().clone(),
            key,
            schema: w::raw_core::schema(frozen.schema()).map_err(|_| corrupt())?,
            payload: w::raw_core::artifact(frozen.artifact()).map_err(|_| corrupt())?,
            references: ProtocolCodec::new(registry)
                .artifact_references(frozen.artifact(), frozen.bytes(), objects::limits())
                .map_err(|_| corrupt())?,
            expected: c::ExpectedRevision::Absent,
            runtime_pin_ids: vec![pin],
            ctx: call.clone(),
        });
    }
    let mutation = stores
        .projects
        .compare_batch(ProjectRecordBatch {
            operation_id,
            project_id: stores.project_id().clone(),
            expected_generation: None,
            writes,
            read_conditions: conditions,
            ctx: call.clone(),
        })
        .await;
    if matches!(
        mutation,
        MutationOutcome::Committed { .. } | MutationOutcome::Unchanged { .. }
    ) {
        progress.effect = Some(w::EffectStatus::Complete);
    } else if !matches!(&mutation, MutationOutcome::Rejected { error } if error.code == ErrorCode::Conflict)
    {
        build_command::effect(mutation, publications, progress)?;
    }
    let previous = stores
        .projects
        .lookup_request(stores.project_id().clone(), request.clone(), call.clone())
        .await?
        .ok_or_else(|| publications.error(ErrorCode::Conflict, "plan.binding-revision"))?;
    if w::semantic_json::digest(&previous.record.meaning_digest, MEANING).map_err(|_| corrupt())?
        != *meaning
    {
        return Err(publications.error(ErrorCode::Conflict, "plan.request-meaning"));
    }
    recover(registry, stores, &previous, call, publications).await
}

fn nullable<T>(value: Option<T>) -> Nullable<T> {
    value.map_or(Nullable::Null, Nullable::Value)
}

pub(crate) fn exact(key: ProjectRecordKey, revision: w::Revision) -> ProjectReadCondition {
    ProjectReadCondition {
        key,
        expected: ExpectedRevision::Exact { revision },
    }
}

pub(crate) async fn recover<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    original: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<PlanCreateData, PortError> {
    let malformed = || publications.error(ErrorCode::IntegrityFailed, "plan.original-request");
    if !matches!(
        &original.record.workflow,
        ProjectRequestWorkflow::Plan { .. }
    ) {
        return Err(publications.error(ErrorCode::Conflict, "plan.request-identity"));
    }
    let ProjectRequestState::Completed { result, .. } = &original.record.state else {
        return Err(publications.error(ErrorCode::Unavailable, "plan.original-request"));
    };
    let ProjectRequestResult::Plan { receipt } = result.as_ref() else {
        return Err(malformed());
    };
    let record = w::semantic_json::artifact_ref(&receipt.receipt).map_err(|_| malformed())?;
    let view = plan_command::show_exact(
        registry,
        stores,
        call,
        &id(&original.record.request_id),
        Some(&record),
        publications,
    )
    .await?;
    let Nullable::Value(summary) = view.summary else {
        return Err(malformed());
    };
    if w::raw_core::artifact(&summary.r#ref).map_err(|_| malformed())? != receipt.plan {
        return Err(malformed());
    }
    Ok(PlanCreateData::Single { plan: summary })
}
