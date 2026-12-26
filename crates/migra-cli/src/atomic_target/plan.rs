use super::*;
use crate::{
    build_artifacts as objects, environment_outcome::Progress,
    local_project_session::ProjectCommand, lock_command, plan_publication,
};
use migra_contracts::{
    cli::{PlanCreateData, PlanIntentInput, SelectionInput},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    protocol::FrozenProtocolArtifact,
    registry::BuiltinRegistry,
    storage::{ResourceState, ResourceSubject},
};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_store::management::LocalManagementStore;

pub(crate) struct Evidence {
    pub owner: Owner,
    pub observed_at: d::Timestamp,
    pub policy_digest: w::Digest,
    pub schema_revision: i64,
    pub operation: Option<Lowered>,
    pub witness: Option<migra_sqlite_schema::Witness>,
    pub initialize: bool,
    /// Version 2 bootstrap premise and the artifacts it names.
    pub adoption: Option<Adopted>,
    /// Artifacts the operation payload names, published with the plan.
    pub material: Vec<FrozenProtocolArtifact>,
}

pub(crate) struct Adopted {
    pub premise: x::AdoptionPremise,
    pub material: Vec<FrozenProtocolArtifact>,
}

/// Inputs of `--adopt-existing`: the target observation proving absent
/// authority and the external history sources, if any.
pub(crate) struct Adoption<'a> {
    pub state: &'a w::ArtifactRef,
    pub sources: Vec<crate::history_input::PreparedSource>,
    /// Adopted ledger tables, kept out of the business schema.
    pub ledgers: Vec<String>,
    /// The Wrangler binding the D1 adoption continues with, if one was read.
    pub wrangler_binding: Option<serde_json::Value>,
}

/// The business schema fixed by an adoption plan.
pub(crate) fn adoption_schema(
    catalog: &migra_sqlite_schema::catalog::Catalog,
) -> serde_json::Value {
    json!({"kind":"migra.adoption_schema","version":1,"layer":"sqlite_schema","catalog":catalog})
}

pub(crate) struct Lowered {
    authored: d::Operation,
    digest: w::Digest,
    step: d::StepPath,
    /// The forward DDL; fixed migration files have none.
    ddl: Option<Operation>,
}

impl Lowered {
    /// A fixed operation with no recipe step behind it.
    pub(crate) fn fixed(
        authored: d::Operation,
        step: &str,
        publications: &Publications,
    ) -> Result<Self, PortError> {
        let digest = w::codec::canonical_json(c::OPERATION_DIGEST_DOMAIN, &json!(authored))
            .map_err(|_| corrupt(publications))?
            .digest;
        Ok(Self {
            authored,
            digest,
            step: d::StepPath(vec![d::Name(step.into())]),
            ddl: None,
        })
    }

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
    let locked = &lock.record.payload;
    crate::lock_file::check(registry, stores, roots, locked, call, publications)?;
    if !builtin(profile) || !lock.document.profiles.contains(profile) {
        return Err(conflict(publications, "lock.profile-identity"));
    }
    let runtime = lock_command::active_runtime(roots, &lock.document, call, publications)?;
    if !lock_command::supports_profile(&runtime.version().reader_profiles, profile)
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
        ddl: Some(ddl),
    })
}

pub(crate) struct Create<'a> {
    pub intent: &'a PlanIntentInput,
    pub requested: &'a SelectionInput,
    pub selected: &'a RegisteredSelection,
    pub request: &'a c::RequestId,
    pub meaning: w::Digest,
    pub adoption: Option<Adoption<'a>>,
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
        intent: requested_intent,
        requested,
        selected,
        request,
        meaning,
        adoption,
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
        selected,
        host.shared_policy_source(),
        call,
        publications,
    )?;
    let auth = prepared.issue(context);
    prepared.authorize(call, &auth, &context.actor, false)?;
    let profile = &prepared.policy.profile;
    let pinned = pin(registry, stores, host.roots(), profile, call, publications).await?;
    let scope = extent(registry, selected, publications)?;
    let expected = d::CandidateContext::Graph {
        project_id: OpaqueId(stores.project_id().as_str().into()),
        graph_id: selected.selected.graph.clone(),
    };
    let mut adopted = None;
    let mut material = vec![];
    let (candidate, recipe, operation, alias, intent) = match requested_intent {
        PlanIntentInput::WranglerForward {
            name,
            through,
            expected_sha256,
            mode,
            applied_manifest_path,
            allow_cascade,
        } => {
            let unsupported =
                || publications.error(ErrorCode::Unsupported, "plan.wrangler-profile");
            let key = x::OperationKey {
                namespace: x::RegistryKey("sqlite.migration".into()),
                name: x::RegistryKey("file".into()),
                semantic_revision: d::PositiveInt(1),
            };
            let registered = pinned
                .lock
                .document
                .operations
                .iter()
                .find(|entry| {
                    entry.r#type.0 == migra_sqlite_schema::external_file::OPERATION
                        && entry.version.0 == 1
                        && entry.profiles.contains(&profile.profile_id)
                })
                .ok_or_else(unsupported)?;
            let described = pinned
                .descriptor
                .operations
                .iter()
                .find(|operation| {
                    operation.key == key
                        && operation.payload_schema == registered.payload_schema
                        && operation.roles.contains(&x::Role::Execute)
                })
                .ok_or_else(unsupported)?;
            if !pinned.descriptor.profiles.iter().any(|entry| {
                entry.profile_id == profile.profile_id && entry.operations.contains(&key)
            }) {
                return Err(unsupported());
            }
            let planned = super::external_file::plan(
                project,
                &prepared,
                selected,
                &auth,
                scope.artifact(),
                registered.schema.clone(),
                described.recovery_schema.clone().ok_or_else(unsupported)?,
                registered.payload_schema.clone(),
                super::external_file::Input {
                    name: name.as_deref(),
                    through: through.as_deref(),
                    expected_sha256: expected_sha256.as_deref(),
                    mode: *mode,
                    manifest: applied_manifest_path.as_ref(),
                    allow_cascade,
                },
                publications,
            )
            .await?;
            let candidate = planned.payload.artifact().clone();
            let intent = d::PlanIntent::ExternalFile {
                binding: planned.binding,
                file: candidate.clone(),
            };
            let operation = Lowered::fixed(planned.authored, "wrangler", publications)?;
            material = planned.material;
            material.push(planned.payload);
            (
                candidate,
                empty_recipe(expected, request),
                Some(operation),
                None,
                Some(intent),
            )
        }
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
            if goal.context != expected {
                return Err(conflict(publications, "plan.candidate-graph"));
            }
            if goal.lock != pinned.lock.record.payload {
                return Err(conflict(publications, "plan.candidate-lock"));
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
            // An adopted live ledger belongs to its earlier tool.
            let owner = &prepared.owner;
            let ledgers = crate::history_input::adopted_ledgers(
                registry,
                stores,
                &w::HistoryKey {
                    physical_target_id: OpaqueId(owner.physical.clone()),
                    target_incarnation: OpaqueId(owner.incarnation.clone()),
                    project_id: OpaqueId(owner.project.clone()),
                    scope_id: OpaqueId(owner.scope.clone()),
                    graph_id: OpaqueId(owner.graph.clone()),
                },
                call,
                publications,
            )
            .await?;
            if let Some(ddl) = &operation.ddl {
                use migra_sqlite_schema::SchemaOperation;
                let table = ddl.table();
                if ledgers
                    .iter()
                    .any(|ledger| ledger.table.eq_ignore_ascii_case(table))
                {
                    return Err(publications.error(ErrorCode::Conflict, "plan.ledger-protected"));
                }
            }
            (candidate, *recipe, Some(operation), alias, None)
        }
        PlanIntentInput::Baseline {
            state,
            management_scope,
            initialize_authority: true,
        } if prepared.policy.initialize && management_scope == scope.artifact() => {
            let role = read::marker(&prepared, selected, scope.artifact());
            // The plan keeps the observation's pages with the observation.
            let (saved, pages) =
                crate::data_pages::read(stores, registry, state, call, publications).await?;
            material.extend(pages);
            if saved.get("target") != Some(&role) {
                return Err(conflict(publications, "target.registration-changed"));
            }
            if saved["state"]["authority_presence"] != "absent" {
                return Err(conflict(publications, "baseline.authority-present"));
            }
            if saved["state"]["objects"]
                .as_array()
                .is_none_or(|items| !items.is_empty())
            {
                return Err(conflict(publications, "target.not-empty"));
            }
            let intent = baseline(registry, state, management_scope, publications)?;
            (
                state.clone(),
                empty_recipe(expected, request),
                None,
                None,
                Some(intent),
            )
        }
        PlanIntentInput::AdoptExisting { .. } if prepared.policy.initialize => {
            let Some(Adoption {
                state,
                sources,
                ledgers: ledger_tables,
                wrangler_binding,
            }) = adoption
            else {
                return Err(error(publications, ErrorCode::InvalidInput));
            };
            let role = read::marker(&prepared, selected, scope.artifact());
            let (saved, observation_pages) =
                crate::data_pages::read(stores, registry, state, call, publications).await?;
            if saved.get("target") != Some(&role) {
                return Err(conflict(publications, "target.registration-changed"));
            }
            if saved["state"]["authority_presence"] != "absent" {
                return Err(conflict(publications, "adoption.authority-present"));
            }
            let catalog: migra_sqlite_schema::catalog::Catalog =
                serde_json::from_value(saved["state"][crate::state_query::CATALOG].clone())
                    .map_err(|_| {
                        publications.error(ErrorCode::Unavailable, "adoption.schema-coverage")
                    })?;
            if !catalog.unsupported.is_empty() {
                return Err(
                    publications.error(ErrorCode::Unsupported, "adoption.unsupported-object")
                );
            }
            // A plan whose guard cannot be sent would only fail at apply.
            // Adopted ledgers and their objects are fixed in the ledger evidence.
            let catalog = catalog.business(&ledger_tables);
            prepared.schema_guard(&catalog.objects, &ledger_tables)?;
            let freeze = |kind, value| objects::freeze(registry, kind, value, publications);
            let physical = OpaqueId(prepared.owner.physical.clone());
            let context = x::BootstrapContext {
                project_id: OpaqueId(stores.project_id().as_str().into()),
                scope_id: selected.selected.scope.clone(),
                graph_id: Some(selected.selected.graph.clone()),
            };
            let schema = crate::data_pages::freeze(
                registry,
                adoption_schema(&catalog),
                &crate::data_pages::catalog("/catalog"),
                publications,
            )?;
            let (sources, pages) = crate::history_input::split(sources);
            let ledgers = sources
                .iter()
                .filter_map(|source| source.ledger.clone())
                .collect();
            let history = if sources.is_empty() {
                None
            } else {
                Some(freeze(
                    "migra.external_history_evidence",
                    json!(x::ExternalHistoryEvidence {
                        kind: x::ExternalHistoryEvidenceKind::Evidence,
                        format_revision: 1,
                        physical_target_id: physical.clone(),
                        context: context.clone(),
                        management_scope: scope.artifact().clone(),
                        sources,
                        history_policy_digest: None,
                    }),
                )?)
            };
            let binding = wrangler_binding
                .map(|binding| freeze("migra.data", binding))
                .transpose()?;
            let evidence = freeze(
                crate::bootstrap_plan::ADOPTION,
                json!(x::AdoptionEvidence {
                    kind: x::AdoptionEvidenceKind::Evidence,
                    format_revision: 1,
                    target: x::InspectionTarget {
                        registered_target_id: selected.selected.target.clone(),
                        binding: selected.target.payload.clone(),
                        binding_revision: selected.target.revision.clone(),
                        profile: prepared.policy.profile.clone(),
                        expected_identity: None,
                        requested_scope: Some(scope.artifact().clone()),
                    },
                    physical_target_id: physical,
                    intended_incarnation: prepared.policy.incarnation.clone(),
                    context,
                    profile: prepared.policy.profile.clone(),
                    policy_digest: prepared.reference.digest.clone(),
                    authority_absence: state.clone(),
                    schema: schema.artifact().clone(),
                    management_scope: scope.artifact().clone(),
                    observed_at: d::Timestamp(
                        start_stamp(publications)?.observed_at.as_str().into()
                    ),
                    external_history_ref: history.as_ref().map(|item| item.artifact().clone()),
                    wrangler_binding_ref: binding.as_ref().map(|item| item.artifact().clone()),
                }),
            )?;
            let intent = baseline(
                registry,
                evidence.artifact(),
                scope.artifact(),
                publications,
            )?;
            adopted = Some((
                (catalog, ledger_tables),
                Adopted {
                    premise: x::AdoptionPremise {
                        evidence: evidence.artifact().clone(),
                        schema: schema.artifact().clone(),
                        ledgers,
                    },
                    // Pages first: the history evidence, the observation and
                    // the schema name them.
                    material: pages
                        .into_iter()
                        .chain(observation_pages)
                        .chain(schema.into_material())
                        .chain([history, binding, Some(evidence)].into_iter().flatten())
                        .collect(),
                },
            ));
            (
                state.clone(),
                empty_recipe(expected, request),
                None,
                None,
                Some(intent),
            )
        }
        _ => return Err(error(publications, ErrorCode::Unsupported)),
    };
    let known = read::known_authority(project, &prepared, publications).await?;
    let subject = CredentialTarget::Unresolved {
        target: read::target(&prepared, selected, scope.artifact())?,
    };
    let snapshot = prepared
        .observe_snapshot(
            context,
            &auth,
            subject.clone(),
            operation.as_ref().and_then(|value| value.ddl.as_ref()),
        )
        .await?;
    read::check_authority(known, snapshot.head.as_ref(), publications)?;
    // The schema must still be the one the evidence fixed.
    if let Some(((catalog, ledgers), _)) = &adopted
        && (snapshot.head.is_some()
            || prepared
                .observe_catalog(context, &auth, subject)
                .await?
                .business(ledgers)
                != *catalog)
    {
        return Err(publications.error(ErrorCode::Conflict, "adoption.schema-drift"));
    }
    let initialize = matches!(intent, Some(d::PlanIntent::Baseline { .. }));
    // A fixed file has no witness; its batch compares the whole schema.
    let external_file = matches!(intent, Some(d::PlanIntent::ExternalFile { .. }));
    let schema_revision = if initialize
        && snapshot.head.is_none()
        && (adopted.is_some() || prepared.user_objects(&snapshot.objects).next().is_none())
    {
        0
    } else if !initialize && (snapshot.witness.is_some() || external_file) {
        snapshot
            .head
            .as_ref()
            .and_then(Head::revisions)
            .ok_or_else(|| conflict(publications, "plan.authority-initialization-required"))?
            .schema
    } else {
        return Err(conflict(
            publications,
            match (initialize, &snapshot.head) {
                (true, Some(_)) => "baseline.authority-present",
                (true, None) => "target.not-empty",
                (false, None) => "plan.authority-initialization-required",
                // The schema does not allow the operation as it was built.
                (false, Some(_)) => "plan.schema-precondition",
            },
        ));
    };
    let observed = Evidence {
        owner: prepared.owner.clone(),
        observed_at: d::Timestamp(start_stamp(publications)?.observed_at.as_str().into()),
        policy_digest: prepared.reference.digest.clone(),
        schema_revision,
        operation,
        witness: snapshot.witness,
        initialize,
        adoption: adopted.map(|(_, adopted)| adopted),
        material,
    };
    plan_publication::publish(
        registry,
        stores,
        plan_publication::ReadyPlan {
            request_id: request,
            meaning,
            requested,
            selected,
            candidate,
            recipe,
            operation: None,
            files: None,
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
            pages: vec![],
            alias,
        },
        call,
        publications,
        progress,
    )
    .await
}

fn baseline<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    state: &w::ArtifactRef,
    management_scope: &w::ArtifactRef,
    publications: &Publications,
) -> Result<d::PlanIntent, PortError> {
    Ok(d::PlanIntent::Baseline {
        state: state.clone(),
        initialize_authority: true,
        management_scope: d::ObjectSelector {
            r#type: d::Name(migra_sqlite_schema::SCOPE.into()),
            version: d::PositiveInt(1),
            schema: w::SchemaRef {
                id: migra_sqlite_schema::SCOPE.into(),
                revision: 1,
                digest: objects::freeze(registry, "migra.schema", scope_schema(), publications)?
                    .artifact()
                    .digest
                    .clone(),
            },
            value: management_scope.clone(),
        },
    })
}

/// The recipe of a plan whose fixed operation has no recipe step.
pub(crate) fn empty_recipe(context: d::CandidateContext, request: &c::RequestId) -> d::RecipeIr {
    d::RecipeIr {
        kind: d::RecipeKind::MigraIr,
        ir_version: 1,
        context,
        change_id: plan_publication::id(request),
        resources: vec![],
        inputs: vec![],
        secrets: vec![],
        steps: vec![],
        obligations: vec![],
        reverse: vec![],
    }
}
