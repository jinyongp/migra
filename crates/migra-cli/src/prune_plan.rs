//! Issue storage deletion proposals after publishing their fixed inputs.
use crate::{
    build_artifacts as objects, initialization_command::Publications,
    local_project::LocalProjectOwner, lock_command, plan_publication,
};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, ArtifactRef, OpaqueId,
    cli::{
        ArtifactInput, BoundSelectionView, PlanCreateData, PlanCreateInput, PlanIntentInput,
        PlanRecord, PlanRecordKind, PlanSelectionInput, PruneObject, PruneScope,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d, execution as x,
    registry::BuiltinRegistry,
    storage::{PruneCandidate, PruneDecision, PruneProposal, ResourceState, ResourceSubject},
};
use migra_core::{self as c, ErrorCode};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_store::management::LocalManagementStore;
use serde_json::json;
use std::collections::BTreeSet;

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "prune.fixed-plan")
}

/// The names of a prune plan in the catalog all projects share.
pub(crate) struct Shared {
    pub(crate) plan: c::OperationId,
    pub(crate) preparation: c::OperationId,
}

impl Shared {
    fn new(plan: c::OperationId) -> Self {
        Self {
            preparation: objects::address(&plan, "prune-proposal", ""),
            plan,
        }
    }

    fn created(project: &c::ProjectId, plan: &OpaqueId) -> Option<Self> {
        let plan = w::raw_core::identity(plan).ok()?;
        Some(Self::new(objects::shared(project, &plan)))
    }

    /// The names a stored plan was made with, from its fixed inputs. Version
    /// 0.4.0 and earlier left the project out.
    pub(crate) fn recorded(
        project: &c::ProjectId,
        plan: &OpaqueId,
        fixed: &serde_json::Value,
    ) -> Option<Self> {
        [
            Self::created(project, plan)?,
            Self::new(w::raw_core::identity(plan).ok()?),
        ]
        .into_iter()
        .find(|names| fixed["preparation"] == names.preparation.as_str())
    }
}

pub(crate) async fn fixed_inputs<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    policy: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<serde_json::Value, PortError> {
    let ArtifactDocument::Data(fixed) =
        objects::document(stores, registry, policy, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    serde_json::to_value(fixed).map_err(|_| invalid(publications))
}

async fn candidates<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    scope: &PruneScope,
    call: &CallContext,
    publications: &Publications,
) -> Result<(Vec<ArtifactRef>, Vec<PruneCandidate>), PortError> {
    let PruneScope::Objects { objects: requested } = scope else {
        return Err(publications.error(ErrorCode::Unsupported, "prune.squash-hot-copies"));
    };
    if requested.is_empty() || requested.len() > 128 {
        return Err(publications.error(ErrorCode::InvalidInput, "prune.explicit-objects"));
    }
    let mut references = Vec::with_capacity(requested.len());
    let mut candidates = Vec::with_capacity(requested.len());
    let mut seen = BTreeSet::new();
    for object in requested {
        let artifact = match object {
            PruneObject::ArtifactCopy {
                artifact,
                location_id,
            } if location_id == "project.objects" => artifact,
            _ => return Err(publications.error(ErrorCode::Unsupported, "prune.object-profile")),
        };
        let identity = w::raw_core::artifact(artifact)
            .map_err(|_| publications.error(ErrorCode::InvalidInput, "prune.object"))?;
        if !seen.insert(identity) {
            return Err(publications.error(ErrorCode::InvalidInput, "prune.duplicate-object"));
        }
        let subject = ResourceSubject::Artifact {
            artifact: artifact.clone(),
        };
        let record = stores
            .observe_resource(&subject, call)?
            .filter(|record| matches!(record.state, ResourceState::Available {}))
            .ok_or_else(|| publications.error(ErrorCode::Conflict, "prune.object-availability"))?;
        objects::document(stores, registry, artifact, call, publications).await?;
        references.push(artifact.clone());
        candidates.push(PruneCandidate {
            subject,
            expected_resource_revision: record.revision,
        });
    }
    Ok((references, candidates))
}

pub(crate) async fn create<E, S, P>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    host: &LocalProjectOwner<S, P>,
    input: &PlanCreateInput,
    request: &c::RequestId,
    meaning: &w::Digest,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<PlanCreateData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let PlanIntentInput::Prune {
        scope,
        catalog_revision,
        retention_policy,
    } = &input.intent
    else {
        return Err(invalid(publications));
    };
    let PlanSelectionInput::Storage {
        store,
        expected_catalog_revision,
    } = &input.selection
    else {
        return Err(publications.error(ErrorCode::InvalidInput, "prune.storage-selection"));
    };
    if input.values.is_some() {
        return Err(publications.error(ErrorCode::InvalidInput, "prune.values"));
    }
    let revision = stores.runtime_revision(call)?;
    if [catalog_revision, expected_catalog_revision]
        .into_iter()
        .flatten()
        .any(|expected| expected != &revision)
    {
        return Err(publications.error(ErrorCode::Conflict, "prune.catalog-revision"));
    }
    let (references, candidates) = candidates(registry, stores, scope, call, publications).await?;
    let project = OpaqueId(stores.project_id().as_str().into());
    let plan_id = plan_publication::id(request);
    let operation = w::raw_core::identity(&plan_id).map_err(|_| invalid(publications))?;
    let freeze = |kind, value| objects::freeze(registry, kind, value, publications);
    let store_ref = freeze(
        "migra.data",
        json!({"kind":"migra.local_runtime_store","project_id":project}),
    )?;
    if let Some(store) = store {
        let matches = match store {
            ArtifactInput::Exact { artifact } => artifact == store_ref.artifact(),
            reference => {
                crate::artifact_command::resolve(registry, stores, reference, call, publications)
                    .await?
                    .0
                    == *store_ref.artifact()
            }
        };
        if !matches {
            return Err(publications.error(ErrorCode::Conflict, "prune.storage-authority"));
        }
    }
    let default_policy = freeze(
        "migra.data",
        json!({"kind":"migra.local_prune_policy", "version": 1,
        "retain_pins": true, "retain_references": true, "require_current_revision": true}),
    )?;
    if let Some(policy) = retention_policy {
        let supplied =
            crate::artifact_command::resolve(registry, stores, policy, call, publications)
                .await?
                .0;
        if supplied != *default_policy.artifact() {
            return Err(publications.error(ErrorCode::Unsupported, "prune.retention-policy"));
        }
    }
    let lock = lock_command::read_lock(registry, host.roots(), stores, call, publications).await?;
    if lock_command::file_status(host.roots(), &lock.record.payload, call, publications)?
        != w::ConditionStatus::Satisfied
    {
        return Err(publications.error(ErrorCode::Conflict, "prune.runtime-lock"));
    }
    let runtime = lock_command::active_runtime(host.roots(), &lock.document, call, publications)?;
    let profile = d::FixedRuntimeProfileRef {
        adapter_id: OpaqueId("migra.local_store".into()),
        descriptor: store_ref.artifact().clone(),
        profile_id: OpaqueId("migra.local_store.prune".into()),
        runtime_manifest: default_policy.artifact().clone(),
    };
    let intent = d::PlanIntent::Prune {
        objects: references,
        retention_scope: default_policy.artifact().clone(),
    };
    let names =
        Shared::created(stores.project_id(), &plan_id).ok_or_else(|| invalid(publications))?;
    let policy = freeze(
        "migra.data",
        json!({
            "kind":"migra.prune_preparation", "version":1, "project_id":project,
            "plan_id":plan_id,
            "preparation":names.preparation.as_str(),
            "catalog_revision":revision, "candidates": candidates,
        }),
    )?;
    let selection = d::PlanSelection::Storage {
        store: store_ref.artifact().clone(),
        expected_catalog_revision: revision.clone(),
    };
    let policy_schema = registry
        .contract(&w::commands::ContractId {
            kind: "migra.data".into(),
            revision: 1,
        })
        .and_then(|reference| registry.schema_value(reference))
        .map_err(|_| invalid(publications))?;
    let scope_schema = freeze("migra.schema", policy_schema)?;
    let resource = d::Name("local-object-store".into());
    let identity = w::BindingIdentity::Storage {
        authority: store_ref.artifact().clone(),
        namespace: "project.objects".into(),
        revision: revision.clone(),
    };
    let binding = d::PlanBinding {
        resource: resource.clone(),
        identity: identity.clone(),
        binding_ref: store_ref.artifact().clone(),
        binding_revision: revision.clone(),
        profile: profile.clone(),
        selector: d::ObjectSelector {
            r#type: d::Name("migra.local_store".into()),
            version: d::PositiveInt(1),
            schema: w::SchemaRef {
                id: "migra.data".into(),
                revision: 1,
                digest: scope_schema.artifact().digest.clone(),
            },
            value: policy.artifact().clone(),
        },
    };
    let execution_runtime = freeze(
        "migra.runtime_closure",
        json!(x::ExecutionRuntimeClosure {
            kind: x::ExecutionRuntimeClosureKind::Closure,
            format_revision: 1,
            requirement: runtime.requirement().clone(),
            project_lock: lock.record.payload.clone(),
            schema_bundle: runtime.schema_bundle().clone(),
            providers: vec![
                store_ref.artifact().clone(),
                default_policy.artifact().clone()
            ],
        }),
    )?;
    let target = x::TargetBinding {
        binding: store_ref.artifact().clone(),
        binding_revision: revision.clone(),
        resource_name: resource,
        identity,
        profile,
    };
    let execution = freeze(
        "migra.execution",
        json!(x::ExecutionManifest {
            kind: x::ExecutionManifestKind::Execution,
            execution_version: 1,
            candidate: policy.artifact().clone(),
            recipe: d::RecipeIr {
                kind: d::RecipeKind::MigraIr,
                ir_version: 1,
                context: d::CandidateContext::Metadata {
                    project_id: project.clone(),
                    selection: Box::new(selection.clone()),
                    intent: Box::new(intent.clone())
                },
                change_id: OpaqueId("prune-local-objects".into()),
                resources: vec![],
                inputs: vec![],
                secrets: vec![],
                steps: vec![],
                obligations: vec![],
                reverse: vec![]
            },
            admission_target: target.clone(),
            resources: vec![target],
            units: vec![],
            preconditions: vec![],
            runtime_closure: execution_runtime.artifact().clone(),
        }),
    )?;
    let retained = vec![
        scope_schema.artifact().clone(),
        store_ref.artifact().clone(),
        default_policy.artifact().clone(),
    ];
    let manifest = freeze(
        "migra.plan",
        json!(d::BoundPlanManifest {
            kind: d::PlanKind::MigraPlan,
            plan_version: 1,
            candidate: policy.artifact().clone(),
            project_id: project.clone(),
            intent: intent.clone(),
            bindings: vec![binding.clone()],
            plan_inputs: vec![],
            semantic_secrets: vec![],
            observations: vec![],
            guard_contracts: vec![],
            policy: policy.artifact().clone(),
            execution: execution.artifact().clone(),
            obligations: vec![],
            recovery_link: None,
            retention: retained.clone(),
        }),
    )?;
    let request_id = OpaqueId(request.as_str().into());
    let record = freeze(
        "migra.plan_record",
        json!(PlanRecord {
            kind: PlanRecordKind::Record,
            format_revision: 1,
            project_id: project,
            request_id: request_id.clone(),
            id: plan_id.clone(),
            manifest: manifest.artifact().clone(),
            selection: BoundSelectionView::Storage {
                store: store_ref.artifact().clone(),
                expected_catalog_revision: revision
            },
            required_permissions: vec![w::PermissionSpec {
                action: "storage.prune".into(),
                scope: w::PermissionScope::Project,
                resource_path: None
            }],
            diagnostics: vec![],
            ready_at_creation: true,
        }),
    )?;
    let observed_at = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "prune.clock"))?;
    let receipt = freeze(
        "migra.project_request",
        json!(d::ProjectRequestRecord {
            kind: d::ProjectRequestKind::MigraProjectRequest,
            format_version: 1,
            request_id: request_id.clone(),
            meaning_digest: meaning.clone(),
            workflow: d::ProjectRequestWorkflow::Plan {
                intent: Box::new(intent.clone()),
                selection: Box::new(selection)
            },
            state: d::ProjectRequestState::Completed {
                result: Box::new(d::ProjectRequestResult::Plan {
                    receipt: Box::new(d::PlanReceipt {
                        request_id,
                        meaning_digest: meaning.clone(),
                        plan: manifest.artifact().clone(),
                        observation_refs: vec![],
                        receipt: record.artifact().clone(),
                        core: d::BoundPlanCore {
                            plan: manifest.artifact().clone(),
                            candidate: policy.artifact().clone(),
                            intent,
                            bindings: vec![binding],
                            plan_inputs: vec![],
                            semantic_secrets: vec![],
                            conditions: vec![],
                            guard_contracts: vec![],
                            policy: policy.artifact().clone(),
                            execution: execution.artifact().clone(),
                            obligations: vec![],
                            recovery_link: None,
                            retention: retained,
                        },
                    })
                }),
                observed_at: d::Timestamp(observed_at.utc.as_str().into())
            },
        }),
    )?;
    for document in [
        &scope_schema,
        &store_ref,
        &default_policy,
        &policy,
        &execution_runtime,
        &execution,
        &manifest,
        &record,
        &receipt,
    ] {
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
    }
    let fences = vec![plan_publication::exact(
        lock.record.key,
        lock.record.revision,
    )];
    let data = plan_publication::commit(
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
    .await?;
    finish(registry, stores, data, call, publications).await
}

pub(crate) async fn finish<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    mut data: PlanCreateData,
    call: &CallContext,
    publications: &Publications,
) -> Result<PlanCreateData, PortError> {
    let PlanCreateData::Single { plan } = &mut data else {
        return Err(invalid(publications));
    };
    let ArtifactDocument::Plan(manifest) =
        objects::document(stores, registry, &plan.r#ref, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    let prepared = fixed_inputs(registry, stores, &manifest.policy, call, publications).await?;
    let operation_id = Shared::recorded(stores.project_id(), &plan.id, &prepared)
        .ok_or_else(|| invalid(publications))?
        .preparation;
    if prepared["kind"] != "migra.prune_preparation"
        || prepared["plan_id"] != plan.id.0
        || prepared["project_id"] != stores.project_id().as_str()
    {
        return Err(invalid(publications));
    }
    let candidates = serde_json::from_value(prepared["candidates"].clone())
        .map_err(|_| invalid(publications))?;
    let decision = stores
        .prune
        .prepare(migra_app::storage::PrunePrepare {
            operation_id,
            candidates,
            ctx: call.clone(),
        })
        .await?;
    match decision {
        PruneDecision::Eligible { proposal } => present(plan, Some(proposal), publications)?,
        PruneDecision::Blocked { diagnostics, .. } => {
            plan.ready = false;
            plan.diagnostics = diagnostics;
        }
    }
    Ok(data)
}

pub(crate) fn present(
    plan: &mut w::cli::PlanSummary,
    issued: Option<PruneProposal>,
    publications: &Publications,
) -> Result<(), PortError> {
    let BoundSelectionView::Storage {
        expected_catalog_revision,
        ..
    } = &mut plan.selection
    else {
        return Err(invalid(publications));
    };
    plan.ready = issued.is_some();
    if let Some(proposal) = issued {
        *expected_catalog_revision = proposal.catalog_generation;
    }
    Ok(())
}

pub(crate) async fn observe<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    plan: &mut w::cli::PlanSummary,
    policy: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<(), PortError> {
    let fixed = fixed_inputs(registry, stores, policy, call, publications).await?;
    let names = Shared::recorded(stores.project_id(), &plan.id, &fixed)
        .ok_or_else(|| invalid(publications))?;
    let issued = stores.prune.issued(names.preparation, call.clone()).await?;
    present(plan, issued, publications)
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_core::{ScalarSemantics, StandardScalars};

    #[test]
    fn a_plan_keeps_the_shared_names_it_was_made_with() {
        let project = |id: &str| StandardScalars.identity(id.into()).unwrap();
        let (one, two) = (project("one"), project("two"));
        let plan = OpaqueId("plan:one".into());
        let recorded = |project, preparation: &str| {
            Shared::recorded(project, &plan, &json!({"preparation": preparation}))
        };
        let created = Shared::created(&one, &plan).unwrap();
        let name = created.preparation.as_str();
        assert_eq!(recorded(&one, name).unwrap().plan, created.plan);
        assert!(recorded(&two, name).is_none());
        // The name 0.4.0 gave this plan, in any project.
        let earlier =
            "build:prune-proposal:1bfc1a0e3649978440a2bbc630c07f83721f1efa0b312895660480c0998386b6";
        for project in [&one, &two] {
            assert_eq!(recorded(project, earlier).unwrap().plan.as_str(), plan.0);
        }
        let record = ArtifactRef {
            kind: "migra.plan_record".into(),
            format_revision: 1,
            digest: w::Digest(format!("sha256:{}", "0".repeat(64))),
            byte_length: w::UInt64Decimal("1".into()),
        };
        let pin = |names: Shared| crate::build_command::completion_pin(&names.plan, &record);
        assert_eq!(
            pin(recorded(&one, earlier).unwrap()).unwrap().as_str(),
            "build:completion-pin:36ba3498a376aa9c498566beea3a5b0abcbad5f2a8bd933748a24231c7744dd2"
        );
    }
}
