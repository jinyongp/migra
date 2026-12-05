use super::*;
use crate::{
    build_artifacts as objects, environment_outcome::Progress,
    local_project_session::ProjectCommand, lock_command, plan_publication,
};
use migra_contracts::{
    cli::{PlanCreateData, PlanCreateInput, PlanIntentInput, SelectionInput},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    protocol::FrozenProtocolArtifact,
    registry::BuiltinRegistry,
    storage::{ResourceState, ResourceSubject},
};
use migra_host::{
    authorization::AuthorizationFault, cached_release::verify_cached_release,
    local_authorization::LocalAuthorizationFault,
};
use migra_store::management::LocalManagementStore;

pub(crate) struct Evidence {
    pub owner: Owner,
    pub observed_at: d::Timestamp,
    pub policy_digest: w::Digest,
    pub schema_revision: i64,
    pub operation: Option<Lowered>,
    pub witness: Option<migra_sqlite_schema::Witness>,
    pub initialize: bool,
}

pub(crate) struct Lowered {
    authored: d::Operation,
    digest: w::Digest,
    step: d::StepPath,
    ddl: Operation,
}

impl Lowered {
    pub fn resource(&self) -> &d::Name {
        &self.authored.resource
    }

    pub fn bind(
        self,
        target: x::TargetBinding,
        observation: w::ArtifactRef,
        plan_id: &OpaqueId,
        publications: &Publications,
    ) -> Result<x::PlannedUnit, PortError> {
        let operation = x::ValidatedOperation {
            operation: self.authored,
            operation_digest: self.digest,
            descriptor: target.profile.descriptor.clone(),
            profile: target.profile.clone(),
            validation_evidence: observation,
        };
        crate::plan_lowering::bind_fixed(
            target,
            self.step,
            x::ExecutionUnit::Single {
                operation: Box::new(operation),
            },
            plan_id,
            publications,
        )
    }
}

pub(crate) fn scope_schema() -> serde_json::Value {
    json!({"type":"object","properties":{"type":{"const":migra_sqlite_schema::SCOPE},
        "version":{"const":1},"payload":{"type":"object","properties":{"file":{"type":"string"},
        "bindings":{"type":"object","maxProperties":0}},"required":["file","bindings"],"additionalProperties":false}},
        "required":["type","version","payload"],"additionalProperties":false})
}

pub(super) fn extent<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    selected: &RegisteredSelection,
    publications: &Publications,
) -> Result<FrozenProtocolArtifact, PortError> {
    objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(&selected.declaration.selector).map_err(|_| corrupt(publications))?,
        publications,
    )
}

pub(super) struct Pinned {
    pub lock: lock_command::RegisteredLock,
    pub runtime: migra_release::RuntimeReleaseIdentity,
    pub descriptor: Box<x::AdapterDescriptor>,
}

pub(super) async fn pin<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    profile: &d::FixedRuntimeProfileRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Pinned, PortError> {
    let fail = |code| error(publications, code);
    let lock = lock_command::read_lock(registry, roots, stores, call, publications).await?;
    if !builtin(profile)
        || !lock.document.profiles.contains(profile)
        || lock_command::file_status(roots, &lock.record.payload, call, publications)?
            != w::ConditionStatus::Satisfied
    {
        return Err(fail(ErrorCode::Conflict));
    }
    let pin = lock
        .document
        .cli
        .as_ref()
        .ok_or_else(|| fail(ErrorCode::Conflict))?;
    let image = lock_command::running_image(call, publications)?;
    let actual = crate::version::build_identity(*image.sha256())
        .map_err(|_| fail(ErrorCode::Unsupported))?;
    let release = verify_cached_release(roots.state(), &pin.version, actual.target, call)
        .map_err(|failure| lock_command::cache_failure(publications, &failure))?;
    let runtime = release
        .runtime_identity(1)
        .map_err(|_| fail(ErrorCode::Unsupported))?;
    runtime
        .admit_running_image(&lock.document, &image)
        .map_err(|_| fail(ErrorCode::Conflict))?;
    if !release
        .manifest()
        .profiles
        .reader_profiles
        .iter()
        .any(|registered| {
            registered.id == profile.profile_id
                && registered.revision == profile.runtime_manifest.format_revision
                && registered.digest == profile.runtime_manifest.digest
        })
        || stores
            .observe_resource(
                &ResourceSubject::RuntimeBytes {
                    requirement: runtime.requirement().clone(),
                },
                call,
            )?
            .is_none_or(|record| !matches!(record.state, ResourceState::Available {}))
    {
        return Err(fail(ErrorCode::Denied));
    }
    let descriptor = read_descriptor(registry, stores, profile, call, publications).await?;
    Ok(Pinned {
        lock,
        runtime,
        descriptor,
    })
}

pub(super) async fn read_descriptor<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    profile: &d::FixedRuntimeProfileRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Box<x::AdapterDescriptor>, PortError> {
    let ArtifactDocument::Adapter(descriptor) =
        objects::document(stores, registry, &profile.descriptor, call, publications).await?
    else {
        return Err(corrupt(publications));
    };
    if descriptor.adapter_id != profile.adapter_id
        || !descriptor.roles.contains(&x::Role::Inspect)
        || !descriptor.profiles.iter().any(|entry| {
            entry.profile_id == profile.profile_id
                && entry.runtime_manifest == profile.runtime_manifest
        })
    {
        return Err(error(publications, ErrorCode::Denied));
    }
    Ok(descriptor)
}

pub(super) async fn payload<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    authored: &d::Operation,
    call: &CallContext,
    publications: &Publications,
) -> Result<Operation, PortError> {
    if authored.r#type.0 != migra_sqlite_schema::OPERATION
        || authored.version.0 != 1
        || authored.transaction != d::TransactionRequirement::Required
        || authored.completion != d::CompletionRequirement::EffectReceipt
        || authored.output.is_some()
        || !matches!(
            authored.recovery,
            d::RecoveryContract::TransactionReceipt { .. }
        )
        || !authored.payload.bindings.is_empty()
        || !authored.required_capabilities.is_empty()
    {
        return Err(error(publications, ErrorCode::Unsupported));
    }
    let ArtifactDocument::Data(data) = objects::document(
        stores,
        registry,
        &authored.payload.template,
        call,
        publications,
    )
    .await?
    else {
        return Err(corrupt(publications));
    };
    let operation: Operation = serde_json::from_value(json!(*data))
        .map_err(|_| error(publications, ErrorCode::InvalidInput))?;
    operation
        .statement()
        .ok_or_else(|| error(publications, ErrorCode::InvalidInput))?;
    Ok(operation)
}

async fn lower<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    recipe: &d::RecipeIr,
    pinned: &Pinned,
    profile: &d::FixedRuntimeProfileRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Lowered, PortError> {
    let unsupported = || error(publications, ErrorCode::Unsupported);
    let ([resource], [d::Step::Invoke(step)]) =
        (recipe.resources.as_slice(), recipe.steps.as_slice())
    else {
        return Err(unsupported());
    };
    let authored = &step.operation;
    let key = x::OperationKey {
        namespace: x::RegistryKey("sqlite.schema".into()),
        name: x::RegistryKey("transactional".into()),
        semantic_revision: d::PositiveInt(1),
    };
    if !recipe.inputs.is_empty()
        || !recipe.secrets.is_empty()
        || !recipe.obligations.is_empty()
        || !step.header.needs.is_empty()
        || authored.resource != resource.name
        || resource
            .adapter
            .as_ref()
            .is_some_and(|adapter| adapter != &profile.adapter_id)
        || !pinned.lock.document.operations.iter().any(|entry| {
            entry.r#type == authored.r#type
                && entry.version == authored.version
                && entry.schema == authored.schema
                && entry.payload_schema == authored.payload.schema
                && entry.profiles.contains(&profile.profile_id)
        })
        || !pinned.descriptor.roles.contains(&x::Role::Execute)
        || !pinned.descriptor.operations.iter().any(|operation| {
            operation.key == key
                && operation.payload_schema == authored.payload.schema
                && operation.roles.contains(&x::Role::Execute)
        })
        || !pinned.descriptor.profiles.iter().any(|entry| {
            entry.profile_id == profile.profile_id
                && entry.runtime_manifest == profile.runtime_manifest
                && entry.operations.contains(&key)
        })
    {
        return Err(unsupported());
    }
    let ddl = payload(registry, stores, authored, call, publications).await?;
    let digest = w::codec::canonical_json(c::OPERATION_DIGEST_DOMAIN, &json!(authored))
        .map_err(|_| corrupt(publications))?
        .digest;
    Ok(Lowered {
        authored: authored.clone(),
        digest,
        step: d::StepPath(vec![step.header.id.clone()]),
        ddl,
    })
}

pub(crate) struct Create<'a> {
    pub input: &'a PlanCreateInput,
    pub requested: &'a SelectionInput,
    pub selected: RegisteredSelection,
    pub request: &'a c::RequestId,
    pub meaning: w::Digest,
}

pub(crate) async fn create<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    create: Create<'_>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<PlanCreateData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let Create {
        input,
        requested,
        selected,
        request,
        meaning,
    } = create;
    let ProjectCommand {
        registry,
        stores,
        context,
        host,
    } = *project;
    let call = &context.call;
    let prepared = Prepared::load(
        host.roots(),
        stores.project_id(),
        &selected,
        host.shared_policy_source(),
        call,
        publications,
    )?;
    let auth = prepared.issue(context);
    prepared.authorize(call, &auth, &context.actor, false)?;
    let profile = &prepared.policy.profile;
    let pinned = pin(registry, stores, host.roots(), profile, call, publications).await?;
    let scope = extent(registry, &selected, publications)?;
    let expected = d::CandidateContext::Graph {
        project_id: OpaqueId(stores.project_id().as_str().into()),
        graph_id: selected.selected.graph.clone(),
    };
    let (candidate, recipe, operation, alias, intent) = match &input.intent {
        PlanIntentInput::Forward { to } => {
            let (candidate, alias) = if let Some(reference) = to {
                let (candidate, alias) = crate::artifact_command::resolve(
                    registry,
                    stores,
                    reference,
                    call,
                    publications,
                )
                .await?;
                (
                    candidate,
                    alias.map(|row| plan_publication::exact(row.key, row.revision)),
                )
            } else {
                (
                    selected
                        .selected
                        .goal
                        .clone()
                        .ok_or_else(|| error(publications, ErrorCode::InvalidInput))?,
                    None,
                )
            };
            let ArtifactDocument::Candidate(goal) =
                objects::document(stores, registry, &candidate, call, publications).await?
            else {
                return Err(error(publications, ErrorCode::Unsupported));
            };
            if goal.context != expected || goal.lock != pinned.lock.record.payload {
                return Err(error(publications, ErrorCode::Conflict));
            }
            let ArtifactDocument::Ir(recipe) =
                objects::document(stores, registry, &goal.ir, call, publications).await?
            else {
                return Err(corrupt(publications));
            };
            if recipe.context != expected {
                return Err(corrupt(publications));
            }
            let operation = lower(
                registry,
                stores,
                &recipe,
                &pinned,
                profile,
                call,
                publications,
            )
            .await?;
            (candidate, *recipe, Some(operation), alias, None)
        }
        PlanIntentInput::Baseline {
            state,
            management_scope,
            initialize_authority: true,
        } if prepared.policy.initialize && management_scope == scope.artifact() => {
            let role = read::marker(&prepared, &selected, scope.artifact());
            let ArtifactDocument::Data(saved) =
                objects::document(stores, registry, state, call, publications).await?
            else {
                return Err(corrupt(publications));
            };
            let saved = json!(*saved);
            if saved.get("target") != Some(&role)
                || saved["state"]["authority_presence"] != "absent"
                || saved["state"]["objects"]
                    .as_array()
                    .is_none_or(|items| !items.is_empty())
            {
                return Err(error(publications, ErrorCode::Conflict));
            }
            let intent = d::PlanIntent::Baseline {
                state: state.clone(),
                initialize_authority: true,
                management_scope: d::ObjectSelector {
                    r#type: d::Name(migra_sqlite_schema::SCOPE.into()),
                    version: d::PositiveInt(1),
                    schema: w::SchemaRef {
                        id: migra_sqlite_schema::SCOPE.into(),
                        revision: 1,
                        digest: objects::freeze(
                            registry,
                            "migra.schema",
                            scope_schema(),
                            publications,
                        )?
                        .artifact()
                        .digest
                        .clone(),
                    },
                    value: management_scope.clone(),
                },
            };
            let recipe = d::RecipeIr {
                kind: d::RecipeKind::MigraIr,
                ir_version: 1,
                context: expected,
                change_id: plan_publication::id(request),
                resources: vec![],
                inputs: vec![],
                secrets: vec![],
                steps: vec![],
                obligations: vec![],
                reverse: vec![],
            };
            (state.clone(), recipe, None, None, Some(intent))
        }
        _ => return Err(error(publications, ErrorCode::Unsupported)),
    };
    let known = read::known_authority(project, &prepared, publications).await?;
    let subject = CredentialTarget::Unresolved {
        target: read::target(&prepared, &selected, scope.artifact())?,
    };
    let snapshot = prepared
        .observe_snapshot(
            context,
            &auth,
            subject,
            operation.as_ref().map(|value| &value.ddl),
        )
        .await?;
    read::check_authority(known, snapshot.head.as_ref(), publications)?;
    let initialize = intent.is_some();
    let schema_revision = if initialize
        && snapshot.head.is_none()
        && prepared.user_objects(&snapshot.objects).next().is_none()
    {
        0
    } else if !initialize && snapshot.witness.is_some() {
        snapshot
            .head
            .as_ref()
            .and_then(Head::revisions)
            .ok_or_else(|| error(publications, ErrorCode::Conflict))?
            .schema
    } else {
        return Err(error(publications, ErrorCode::Conflict));
    };
    let observed = Evidence {
        owner: prepared.owner.clone(),
        observed_at: d::Timestamp(start_stamp(publications)?.observed_at.as_str().into()),
        policy_digest: prepared.reference.digest.clone(),
        schema_revision,
        operation,
        witness: snapshot.witness,
        initialize,
    };
    plan_publication::publish(
        registry,
        stores,
        plan_publication::ReadyPlan {
            request_id: request,
            meaning,
            requested,
            selected: &selected,
            candidate,
            recipe,
            operation: None,
            absent_column: None,
            reverse: None,
            adoption: None,
            bootstrap: None,
            metadata_intent: intent,
            scope_identity: None,
            restore_relation: None,
            lock: &pinned.lock.record,
            worktree_lock: lock_command::worktree_key(host.roots()),
            runtime: pinned.runtime.requirement(),
            schema_bundle: pinned.runtime.schema_bundle(),
            profile,
            scope: &scope,
            observed: plan_publication::PlanObservation::Sqlite(Box::new(observed)),
            alias,
        },
        call,
        publications,
        progress,
    )
    .await
}
