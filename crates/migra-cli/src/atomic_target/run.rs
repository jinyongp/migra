use super::{
    adapter::{self, Adapter, Fixed},
    *,
};
use crate::{
    build_artifacts as objects, environment_outcome::Progress,
    local_project_session::ProjectCommand, lock_command, plan_publication, plan_selection,
    run_store,
};
use migra_contracts::{
    EffectStatus, Nullable,
    cli::{BoundSelectionView, PlanSummary, RunData, SelectionInput},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    storage::ProjectRecordKey,
};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};

pub(crate) struct Apply<'a> {
    pub summary: &'a PlanSummary,
    pub core: &'a d::BoundPlanCore,
    pub request_id: &'a OpaqueId,
    pub meaning: &'a w::Digest,
    pub original: Option<&'a run_store::StoredRun>,
}

struct Bound {
    prepared: Prepared,
    selected: RegisteredSelection,
    observation: Box<x::SqlitePlanObservation>,
    manifest: Box<x::ExecutionManifest>,
    scope: w::ArtifactRef,
    bootstrap: Option<w::ArtifactRef>,
    adoption: Option<Box<adapter::Adoption>>,
    operation: Option<Operation>,
    external_file: Option<Box<super::external_file::Loaded>>,
    unit: Option<PlannedUnit>,
    lock: Option<w::storage::ProjectRecord>,
    known_authority: Option<i64>,
}

impl Bound {
    fn adapter<'a>(&'a self, input: &'a Apply<'a>, run: &'a x::RetainedRun) -> Adapter<'a> {
        Adapter {
            prepared: &self.prepared,
            fixed: Some(Fixed {
                observation: &self.observation,
                reference: &input.core.policy,
                candidate: &input.core.candidate,
                run,
                operation: self.operation.as_ref(),
                bootstrap: self.bootstrap.as_ref(),
                adoption: self.adoption.as_deref(),
                known_authority: self.known_authority,
                external_file: self.external_file.as_deref(),
                evidence: vec![],
                absence: match &input.core.intent {
                    d::PlanIntent::Baseline { state, .. } => Some(state),
                    _ => None,
                },
            }),
        }
    }

    fn target(&self, publications: &Publications) -> Result<TargetBinding, PortError> {
        crate::apply_command::target_binding(&self.manifest.admission_target, publications)
    }

    fn fences(&self) -> Vec<w::storage::ProjectReadCondition> {
        let mut result = vec![plan_publication::exact(
            ProjectRecordKey::Target {
                id: self.selected.selected.target.clone(),
            },
            self.selected.target.revision.clone(),
        )];
        if let Some(lock) = &self.lock {
            result.push(plan_publication::exact(
                lock.key.clone(),
                lock.revision.clone(),
            ));
        }
        if let Some((id, revision)) = &self.selected.selected.binding {
            result.push(plan_publication::exact(
                ProjectRecordKey::Binding { id: id.clone() },
                revision.clone(),
            ));
        }
        if let Some((id, revision)) = &self.selected.selected.environment {
            result.push(plan_publication::exact(
                ProjectRecordKey::Environment { id: id.clone() },
                revision.clone(),
            ));
        }
        result
    }
}

async fn load<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    input: &Apply<'_>,
    recovering: bool,
    publications: &Publications,
) -> Result<Bound, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let ProjectCommand {
        registry,
        stores,
        context,
        host,
    } = *project;
    let call = &context.call;
    let core = input.core;
    let invalid = || corrupt(publications);
    let BoundSelectionView::Database { selection } = &input.summary.selection else {
        return Err(invalid());
    };
    let ArtifactDocument::SqlitePlanObservation(observation) =
        objects::document(stores, registry, &core.policy, call, publications).await?
    else {
        return Err(invalid());
    };
    let ArtifactDocument::ExecutionManifest(manifest) =
        objects::document(stores, registry, &core.execution, call, publications).await?
    else {
        return Err(invalid());
    };
    let ArtifactDocument::ExecutionRuntimeClosure(runtime) = objects::document(
        stores,
        registry,
        &manifest.runtime_closure,
        call,
        publications,
    )
    .await?
    else {
        return Err(invalid());
    };
    if !input.summary.ready
        || observation.target != manifest.admission_target
        || manifest.candidate != core.candidate
        || !builtin(&observation.target.profile)
        || observation.initialize_authority
            != matches!(
                &core.intent,
                d::PlanIntent::Baseline {
                    initialize_authority: true,
                    ..
                }
            )
        || !observation.initialize_authority
            && !matches!(
                &core.intent,
                d::PlanIntent::Forward { .. } | d::PlanIntent::ExternalFile { .. }
            )
    {
        return Err(invalid());
    }
    let source = if recovering {
        SelectionInput {
            target: Some(selection.target_ref.clone()),
            scope: Some(selection.scope_id.clone()),
            graph: match &selection.graph_id {
                Nullable::Value(value) => Some(value.clone()),
                Nullable::Null => None,
            },
            ..Default::default()
        }
    } else {
        selection.requested.clone()
    };
    let selected = plan_selection::read(
        registry,
        stores,
        context,
        host.authorization(),
        &source,
        publications,
    )
    .await?;
    if selected.selected.target != selection.target_ref
        || selected.scope.revision != selection.scope_revision
        || selected.scope.id != selection.scope_id
        || selection.graph_id != Nullable::Value(selected.selected.graph.clone())
        || selected.target.payload != observation.target.binding
        || selected.target.revision != observation.target.binding_revision
        || !recovering
            && (selection.binding_id
                != match &selected.selected.binding {
                    Some((id, _)) => Nullable::Value(id.clone()),
                    None => Nullable::Null,
                }
                || selection.binding_revision
                    != match &selected.selected.binding {
                        Some((_, key)) => Nullable::Value(key.clone()),
                        None => Nullable::Null,
                    })
    {
        return Err(conflict(publications, "apply.binding-revision"));
    }
    let scope = plan::extent(registry, &selected, publications)?
        .artifact()
        .clone();
    let prepared = Prepared::load(
        host.roots(),
        stores.project_id(),
        &selected,
        host.shared_policy_source(),
        call,
        publications,
    )?;
    if scope != observation.management_scope
        || !recovering && prepared.reference.digest != observation.policy_digest
        || prepared.policy.profile != observation.target.profile
    {
        return Err(conflict(publications, "target.registration-changed"));
    }
    let profile = &observation.target.profile;
    let (lock, descriptor) = if recovering {
        let original = lock_command::original_lock(
            registry,
            stores,
            &runtime.project_lock,
            call,
            publications,
        )
        .await?;
        let release = lock_command::recovery_runtime(
            stores,
            host.roots(),
            &original,
            &runtime,
            call,
            publications,
        )
        .await?;
        if !original.profiles.contains(profile)
            || !lock_command::supports_profile(&release.version().reader_profiles, profile)
        {
            return Err(conflict(publications, "run.original-runtime"));
        }
        (
            None,
            plan::read_descriptor(registry, stores, profile, call, publications).await?,
        )
    } else {
        let pinned = plan::pin(registry, stores, host.roots(), profile, call, publications).await?;
        if runtime.project_lock != pinned.lock.record.payload {
            return Err(conflict(publications, "apply.original-runtime"));
        }
        lock_command::verify_execution_runtime(&pinned.runtime, &runtime, publications)?;
        (Some(pinned.lock.record), pinned.descriptor)
    };
    if !runtime
        .providers
        .contains(&observation.target.profile.descriptor)
        || !runtime
            .providers
            .contains(&observation.target.profile.runtime_manifest)
    {
        return Err(conflict(publications, "apply.original-runtime"));
    }
    let target = crate::apply_command::target_binding(&observation.target, publications)?;
    prepared.validate_target(&target)?;
    let mut adoption = None;
    let bootstrap = if observation.initialize_authority {
        let [reference] = core.guard_contracts.as_slice() else {
            return Err(invalid());
        };
        let ArtifactDocument::AuthorityBootstrap(bootstrap) =
            objects::document(stores, registry, reference, call, publications).await?
        else {
            return Err(invalid());
        };
        if bootstrap.management_scope != scope
            || bootstrap.intended_incarnation != prepared.policy.incarnation
            || bootstrap.context.project_id.0 != prepared.owner.project
            || bootstrap.context.scope_id.0 != prepared.owner.scope
            || bootstrap.context.graph_id.as_ref() != Some(&selected.selected.graph)
            || !descriptor.roles.contains(&x::Role::Bootstrap)
            || bootstrap.bootstrap_version != if bootstrap.adoption.is_some() { 2 } else { 1 }
        {
            return Err(invalid());
        }
        if let Some(premise) = &bootstrap.adoption {
            adoption = Some(Box::new(
                adopted(
                    registry,
                    stores,
                    premise,
                    core,
                    &prepared,
                    &scope,
                    call,
                    publications,
                )
                .await?,
            ));
        }
        Some(reference.clone())
    } else {
        None
    };
    let intent_file = match &core.intent {
        d::PlanIntent::ExternalFile { file, .. } => Some(file),
        _ => None,
    };
    let (operation, external_file, unit) = match manifest.units.as_slice() {
        [] if observation.initialize_authority && observation.witness.is_none() => {
            (None, None, None)
        }
        [unit]
            if !observation.initialize_authority
                && observation.witness.is_some() != intent_file.is_some()
                && unit.target == observation.target =>
        {
            let x::UnitTemplate::Fixed {
                unit: x::ExecutionUnit::Single { operation },
                effect_id,
            } = &unit.template
            else {
                return Err(invalid());
            };
            let (ddl, external_file, key) = match (intent_file, &core.intent) {
                (Some(file), d::PlanIntent::ExternalFile { binding, .. }) => {
                    let loaded = super::external_file::loaded(
                        registry,
                        stores,
                        &operation.operation,
                        file,
                        call,
                        publications,
                    )
                    .await?;
                    if *file != core.candidate || loaded.payload.binding != *binding {
                        return Err(invalid());
                    }
                    (None, Some(Box::new(loaded)), ("sqlite.migration", "file"))
                }
                _ => (
                    Some(
                        plan::payload(registry, stores, &operation.operation, call, publications)
                            .await?,
                    ),
                    None,
                    ("sqlite.schema", "transactional"),
                ),
            };
            if operation.profile != observation.target.profile
                || operation.validation_evidence != core.policy
                || operation.descriptor != observation.target.profile.descriptor
                || !unit.needs.is_empty()
            {
                return Err(invalid());
            }
            let validated = validate_single(operation, &descriptor, &target, key, publications)?;
            let recalculated = crate::plan_lowering::bind_fixed(
                unit.target.clone(),
                unit.step.clone(),
                x::ExecutionUnit::Single {
                    operation: operation.clone(),
                },
                &input.summary.id,
                publications,
            )?;
            if *unit != recalculated {
                return Err(invalid());
            }
            let planned = PlannedUnit {
                step: adapter::step(&unit.step).ok_or_else(invalid)?,
                needs: vec![],
                target,
                template: UnitTemplate::Fixed {
                    unit: ExecutionUnit::Single {
                        operation: Box::new(validated),
                    },
                    effect_id: w::raw_core::identity(effect_id).map_err(|_| invalid())?,
                },
                template_digest: w::raw_core::digest(&unit.template_digest, UNIT)
                    .map_err(|_| invalid())?,
            };
            (ddl, external_file, Some(planned))
        }
        _ => return Err(invalid()),
    };
    Ok(Bound {
        prepared,
        selected,
        observation,
        manifest,
        scope,
        bootstrap,
        adoption,
        operation,
        external_file,
        unit,
        lock,
        known_authority: None,
    })
}

/// The fixed adoption baseline named by a version 2 bootstrap manifest.
#[allow(clippy::too_many_arguments)]
async fn adopted<E: Fn(CodecFailure) -> CodecError>(
    registry: &migra_contracts::registry::BuiltinRegistry<E>,
    stores: &migra_store::management::LocalManagementStore,
    premise: &x::AdoptionPremise,
    core: &d::BoundPlanCore,
    prepared: &Prepared,
    scope: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<adapter::Adoption, PortError> {
    let invalid = || corrupt(publications);
    let d::PlanIntent::Baseline { state, .. } = &core.intent else {
        return Err(invalid());
    };
    let ArtifactDocument::AdoptionEvidence(evidence) =
        objects::document(stores, registry, &premise.evidence, call, publications).await?
    else {
        return Err(invalid());
    };
    if *state != premise.evidence
        || evidence.schema != premise.schema
        || evidence.authority_absence != core.candidate
        || evidence.physical_target_id.0 != prepared.owner.physical
        || evidence.intended_incarnation != prepared.policy.incarnation
        || evidence.profile != prepared.policy.profile
        || evidence.management_scope != *scope
    {
        return Err(publications.error(ErrorCode::Conflict, "adoption.original-evidence"));
    }
    // Live ledgers are compared again inside the bootstrap transaction.
    let (frozen, policy) =
        crate::history_input::frozen_ledgers(registry, stores, &evidence, call, publications)
            .await?;
    if policy.is_some()
        || frozen
            .iter()
            .map(|ledger| &ledger.reference)
            .ne(premise.ledgers.iter())
    {
        return Err(invalid());
    }
    let ledgers = frozen
        .iter()
        .map(|ledger| {
            Some(adapter::FixedLedger {
                create: serde_json::from_value(ledger.definition["create"].clone()).ok()?,
                spec: crate::history_table::sqlite_spec(&ledger.spec)?,
                objects: serde_json::from_value(ledger.definition["objects"].clone()).ok()?,
                rows: ledger
                    .rows
                    .iter()
                    .map(|row| row["canonical"].as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()?,
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)?;
    let (schema, _) =
        crate::data_pages::read(stores, registry, &premise.schema, call, publications).await?;
    let catalog: migra_sqlite_schema::catalog::Catalog =
        serde_json::from_value(schema["catalog"].clone()).map_err(|_| invalid())?;
    if schema != plan::adoption_schema(&catalog) {
        return Err(invalid());
    }
    Ok(adapter::Adoption {
        evidence: premise.evidence.clone(),
        catalog,
        ledgers,
    })
}

fn validate_single(
    wire: &x::ValidatedOperation,
    descriptor: &x::AdapterDescriptor,
    target: &TargetBinding,
    (namespace, name): (&str, &str),
    publications: &Publications,
) -> Result<ValidatedOperation, PortError> {
    let invalid = || corrupt(publications);
    let decoded = w::raw_core::operation(
        &wire.operation,
        &mut w::raw_core::ValueBudget {
            nodes: 4096,
            max_depth: 32,
            string_bytes: 512 * 1024,
        },
    )
    .map_err(|_| invalid())?;
    let op_digest = w::codec::canonical_json(c::OPERATION_DIGEST_DOMAIN, &json!(wire.operation))
        .map_err(|_| invalid())?
        .digest;
    if op_digest != wire.operation_digest || decoded.resource != target.resource_name {
        return Err(invalid());
    }
    let op_key = || -> Result<c::OperationKey, PortError> {
        Ok(c::OperationKey {
            namespace: StandardScalars
                .name(namespace.into())
                .map_err(|_| invalid())?,
            name: StandardScalars.name(name.into()).map_err(|_| invalid())?,
            semantic_revision: StandardScalars.positive_int(1).map_err(|_| invalid())?,
        })
    };
    let key = x::OperationKey {
        namespace: x::RegistryKey(namespace.into()),
        name: x::RegistryKey(name.into()),
        semantic_revision: d::PositiveInt(1),
    };
    let active = descriptor
        .profiles
        .iter()
        .find(|entry| {
            entry.profile_id == wire.profile.profile_id
                && entry.runtime_manifest == wire.profile.runtime_manifest
                && entry.operations.contains(&key)
        })
        .ok_or_else(invalid)?;
    let declared = descriptor
        .operations
        .iter()
        .find(|entry| {
            entry.key == key
                && entry.roles.contains(&x::Role::Execute)
                && entry.payload_schema == wire.operation.payload.schema
                && entry.output_schema.is_none()
        })
        .ok_or_else(invalid)?;
    if !descriptor.roles.contains(&x::Role::Execute) {
        return Err(invalid());
    }
    let selected = c::AdapterDescriptor {
        adapter_id: w::raw_core::identity(&descriptor.adapter_id).map_err(|_| invalid())?,
        provider_id: w::raw_core::identity(&descriptor.provider_id).map_err(|_| invalid())?,
        package: w::raw_core::artifact(&descriptor.package).map_err(|_| invalid())?,
        roles: vec![c::Role::Inspect, c::Role::Execute],
        operations: vec![c::OperationDescriptor {
            key: op_key()?,
            payload_schema: w::raw_core::schema(&declared.payload_schema).map_err(|_| invalid())?,
            roles: vec![c::Role::Execute],
            output_schema: None,
            supports_atomic_group: false,
            supports_batch_chunk: false,
            supports_state_satisfaction: false,
            recovery_schema: declared
                .recovery_schema
                .as_ref()
                .map(w::raw_core::schema)
                .transpose()
                .map_err(|_| invalid())?,
        }],
        profiles: vec![c::ProfileDescriptor {
            profile_id: w::raw_core::identity(&active.profile_id).map_err(|_| invalid())?,
            runtime_manifest: w::raw_core::artifact(&active.runtime_manifest)
                .map_err(|_| invalid())?,
            operations: vec![op_key()?],
            capabilities: vec![],
            requirements: w::raw_core::artifact(&active.requirements).map_err(|_| invalid())?,
        }],
    };
    let evidence = w::raw_core::artifact(&wire.validation_evidence).map_err(|_| invalid())?;
    let verified = OperationEvidence {
        evidence: evidence.clone(),
        digest: w::raw_core::digest(&op_digest, c::OPERATION_DIGEST_DOMAIN)
            .map_err(|_| invalid())?,
    };
    let semantics = c::StandardExecutionSemantics::new(
        verified,
        c::ExecutionLimits {
            max_program_entries: 0,
            max_program_bytes: 0,
            max_descriptor_entries: 32,
            max_payload_nodes: 4096,
            max_payload_depth: 32,
            max_payload_bytes: 512 * 1024,
            max_manifest_entries: 0,
            reports: c::execution_reports::ReportLimits {
                max_coverage_entries: 0,
                max_evidence: 0,
                max_diagnostics: 0,
            },
        },
    );
    semantics
        .validate_operation(decoded, &selected, &target.profile, evidence)
        .map_err(|_| invalid())
}

struct OperationEvidence {
    digest: c::Digest,
    evidence: c::ArtifactRef,
}

impl c::execution_reports::ReportEvidenceVerifier for OperationEvidence {
    fn dispatch(
        &self,
        _: &c::execution_reports::ReportContext,
        _: &DispatchReport,
    ) -> Result<(), c::Diagnostics> {
        Err(vec![])
    }
    fn observation(
        &self,
        _: &c::execution_reports::ReportContext,
        _: &EffectObservation,
    ) -> Result<(), c::Diagnostics> {
        Err(vec![])
    }
}
impl ExecutionEvidenceVerifier for OperationEvidence {
    fn operation(
        &self,
        _: &c::Operation,
        _: &c::AdapterDescriptor,
        _: &RuntimeProfileRef,
        evidence: &c::ArtifactRef,
    ) -> Result<c::Digest, c::Diagnostics> {
        if evidence != &self.evidence {
            return Err(vec![]);
        }
        Ok(self.digest.clone())
    }
    fn program(&self, _: &TrustedProgram) -> Result<(), c::Diagnostics> {
        Err(vec![])
    }
    fn manifest(&self, _: &ExecutionManifest) -> Result<(), c::Diagnostics> {
        Err(vec![])
    }
    fn original_attempt(
        &self,
        _: &AttemptRef,
    ) -> Result<c::execution_reports::ReportContext, c::Diagnostics> {
        Err(vec![])
    }
    fn secret_metadata(&self, _: &SecretMetadata) -> Result<(), c::Diagnostics> {
        Err(vec![])
    }
}

fn uncertain(publications: &Publications) -> PortError {
    let mut result = error(publications, ErrorCode::Unavailable);
    result.retry = c::Retry::ReconcileFirst;
    result
}

pub(crate) async fn apply<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    input: Apply<'_>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<RunData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let mut bound = load(project, &input, false, publications).await?;
    let ProjectCommand {
        registry,
        stores,
        context,
        ..
    } = *project;
    let ctx = &context.call;
    let invalid = || corrupt(publications);
    let auth = bound.prepared.issue(context);
    bound.prepared.authorize(ctx, &auth, &context.actor, true)?;
    let mut run = if let Some(original) = input.original {
        original.run.clone()
    } else {
        let effect_id = match bound.unit.as_ref().map(|unit| &unit.template) {
            Some(UnitTemplate::Fixed { effect_id, .. }) => OpaqueId(effect_id.as_str().into()),
            None if bound.observation.initialize_authority => {
                OpaqueId(format!("effect:bootstrap:{}", &input.summary.id.0[5..]))
            }
            _ => return Err(invalid()),
        };
        let at = now(publications)?;
        let run_id = run_store::run_id(input.request_id, &input.summary.r#ref);
        x::RetainedRun {
            kind: x::RetainedRunKind::Run,
            format_revision: 1,
            project_id: OpaqueId(stores.project_id().as_str().into()),
            request_id: input.request_id.clone(),
            meaning_digest: input.meaning.clone(),
            plan_id: input.summary.id.clone(),
            plan: input.summary.r#ref.clone(),
            runtime: bound.manifest.runtime_closure.clone(),
            run_id: run_id.clone(),
            attempt_id: OpaqueId(format!("attempt:{}", &run_id.0[4..])),
            accepted_at: at.clone(),
            updated_at: at,
            state: x::RetainedRunState::Reserved {},
            effect_id: Some(effect_id),
            previous: None,
        }
    };
    if run.runtime != bound.manifest.runtime_closure
        || run.plan != input.summary.r#ref
        || run.request_id != *input.request_id
        || run.meaning_digest != *input.meaning
    {
        return Err(invalid());
    }
    let alias = if input.original.is_none() {
        run_store::activation::original(
            registry,
            stores,
            &input.summary.id,
            &input.summary.r#ref,
            ctx,
            publications,
        )
        .await?
    } else {
        None
    };
    bound.known_authority = read::known_authority(project, &bound.prepared, publications).await?;
    if alias.is_none() && bound.known_authority.is_some() {
        let subject = CredentialTarget::Resolved {
            target: bound.target(publications)?,
        };
        let snapshot = bound
            .prepared
            .observe_snapshot(context, &auth, subject, None)
            .await?;
        read::check_authority(bound.known_authority, snapshot.head.as_ref(), publications)?;
    }
    // Refuse a changed schema before any run exists; the bootstrap guard
    // repeats the comparison inside its transaction.
    if let Some(adoption) = &bound.adoption
        && alias.is_none()
        && input.original.is_none()
    {
        let subject = CredentialTarget::Unresolved {
            target: read::target(&bound.prepared, &bound.selected, &bound.scope)?,
        };
        let snapshot = bound
            .prepared
            .observe_snapshot(context, &auth, subject.clone(), None)
            .await?;
        let ledgers: Vec<_> = adoption
            .ledgers
            .iter()
            .map(|ledger| ledger.spec.table.clone())
            .collect();
        let drifted = if snapshot.head.is_some() {
            false
        } else {
            let catalog = bound
                .prepared
                .observe_catalog(context, &auth, subject.clone())
                .await?;
            // Each fixed ledger: its objects and its rows.
            let specs: Vec<_> = adoption
                .ledgers
                .iter()
                .map(|ledger| ledger.spec.clone())
                .collect();
            let observed = if specs.is_empty() {
                vec![]
            } else {
                bound
                    .prepared
                    .observe_ledgers(context, &auth, subject, &specs)
                    .await?
            };
            catalog.business(&ledgers) != adoption.catalog
                || adoption.ledgers.iter().zip(&observed).any(|(fixed, live)| {
                    use migra_sqlite_schema::ledger::Refusal;
                    if fixed.create.is_some() && matches!(live, Err(Refusal::Missing)) {
                        return false;
                    }
                    let objects: Vec<_> = catalog
                        .objects
                        .iter()
                        .filter(|entry| entry.table.eq_ignore_ascii_case(&fixed.spec.table))
                        .cloned()
                        .collect();
                    objects != fixed.objects
                        || live
                            .as_ref()
                            .map_or(true, |live| live.canonical != fixed.rows)
                })
        };
        if drifted {
            return Err(publications.error(ErrorCode::Conflict, "adoption.schema-drift"));
        }
    }
    let (reserved, replay) = if let Some(alias) = alias {
        (alias, true)
    } else if let Some(original) = input.original {
        if !matches!(original.run.state, x::RetainedRunState::Reserved {}) {
            return Err(invalid());
        }
        (
            run_store::StoredRun {
                run: original.run.clone(),
                row: original.row.clone(),
            },
            false,
        )
    } else {
        match run_store::reserve(
            registry,
            stores,
            &run,
            bound.fences(),
            ctx,
            publications,
            progress,
        )
        .await
        {
            Ok(record) => (record, false),
            Err(failure) if failure.code == ErrorCode::Conflict => {
                let Some(winner) = run_store::activation::original(
                    registry,
                    stores,
                    &input.summary.id,
                    &input.summary.r#ref,
                    ctx,
                    publications,
                )
                .await?
                else {
                    return Err(failure);
                };
                (winner, true)
            }
            Err(failure) => return Err(failure),
        }
    };
    if replay {
        if reserved.run.meaning_digest != run.meaning_digest {
            return Err(conflict(publications, "apply.request-meaning"));
        }
        if reserved.run.request_id != run.request_id {
            if !bound.observation.initialize_authority {
                let adapter = bound.adapter(&input, &run);
                let subject = CredentialTarget::Resolved {
                    target: bound.target(publications)?,
                };
                let mut credential = bound
                    .prepared
                    .credentials(context, &auth, subject.clone(), Access::Observe)
                    .await?;
                let mut reader = bound.prepared.connect(
                    call(context, &auth, credential.take()),
                    subject,
                    Access::Observe,
                )?;
                let (_, recorded) = adapter
                    .one(journal::Lookup::Plan(&run.plan.digest.0), &mut reader)
                    .await?;
                let in_target = match (&reserved.run.state, recorded) {
                    (_, Some(record)) if record.id == reserved.run.run_id.0 => true,
                    (x::RetainedRunState::Reserved {}, None) => {
                        // The original local activation may still be obtaining its
                        // target admission. Admit the same request before attaching
                        // the alias, without reserving or dispatching its effect.
                        let original = bound.adapter(&input, &reserved.run);
                        let (admitted, ..) =
                            admit(&bound, &original, &auth, context, publications).await?;
                        if admitted.run_id.as_str() != reserved.run.run_id.0 {
                            return Err(invalid());
                        }
                        true
                    }
                    (x::RetainedRunState::Rejected { .. }, None) => false,
                    _ => return Err(conflict(publications, "run.original-authority")),
                };
                if in_target {
                    let (admitted, ..) =
                        admit(&bound, &adapter, &auth, context, publications).await?;
                    if admitted.run_id.as_str() != reserved.run.run_id.0 {
                        return Err(invalid());
                    }
                }
            }
            run_store::activation::record_alias(
                registry,
                stores,
                &w::raw_core::identity(input.request_id).map_err(|_| invalid())?,
                input.meaning,
                &reserved,
                progress.reporting(ctx, publications),
            )
            .await?;
        }
        return crate::apply_command::original_result(
            registry,
            stores,
            &reserved,
            true,
            ctx,
            publications,
            progress,
        )
        .await;
    }
    #[cfg(all(feature = "atomic-test-fixtures", debug_assertions))]
    if std::env::var_os("MIGRA_ATOMIC_FIXTURE_WAIT_ADMISSION").is_some() {
        tokio::task::spawn_blocking(fixture_gate)
            .await
            .map_err(|_| uncertain(publications))?
            .map_err(|_| uncertain(publications))?;
    }
    let adapter = bound.adapter(&input, &run);
    let ticket = if let Some(unit) = &bound.unit {
        let setup = async {
            evidence::keep(
                project,
                &bound.prepared,
                &auth,
                bound.target(publications)?,
                &run,
                bound.known_authority,
            )
            .await?;
            reserve(&bound, &adapter, &auth, context, &run, unit, publications).await
        };
        match setup.await {
            Ok(value) => Some(value),
            Err(error) if error.retry == c::Retry::ReconcileFirst => return Err(error),
            Err(error) => {
                let failed = fail(&run, &error, publications)?;
                let stored = run_store::store(
                    registry,
                    stores,
                    &failed,
                    Some(&reserved),
                    vec![],
                    progress.reporting(ctx, publications),
                )
                .await?;
                return crate::apply_command::original_result(
                    registry,
                    stores,
                    &stored,
                    false,
                    ctx,
                    publications,
                    progress,
                )
                .await;
            }
        }
    } else {
        None
    };
    let first = if bound.unit.is_none() {
        evidence::first(project, &run, publications).await?
    } else {
        vec![]
    };
    let (subject, access) = match &bound.unit {
        Some(unit) => (
            CredentialTarget::Resolved {
                target: unit.target.clone(),
            },
            Access::Dispatch,
        ),
        None => (
            CredentialTarget::Unresolved {
                target: read::target(&bound.prepared, &bound.selected, &bound.scope)?,
            },
            Access::Initialize,
        ),
    };
    let mut credential = bound
        .prepared
        .credentials(context, &auth, subject, access)
        .await?;
    run = reserved.run.clone();
    run.state = x::RetainedRunState::Dispatching {};
    run.updated_at = now(publications)?;
    let original = match run_store::store(
        registry,
        stores,
        &run,
        Some(&reserved),
        bound.fences(),
        progress.reporting(ctx, publications),
    )
    .await
    {
        Ok(original) => original,
        Err(error) if error.code == ErrorCode::Conflict => {
            if let Some(winner) =
                run_store::read(registry, stores, &run.run_id, ctx, publications).await?
                && winner.row.revision != reserved.row.revision
            {
                return crate::apply_command::original_result(
                    registry,
                    stores,
                    &winner,
                    true,
                    ctx,
                    publications,
                    progress,
                )
                .await;
            }
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    progress.effect = Some(EffectStatus::Unknown);
    let mut adapter = bound.adapter(&input, &run);
    if let Some(fixed) = &mut adapter.fixed {
        fixed.evidence = first;
    }
    let result = if let (Some(unit), Some(ticket)) = (&bound.unit, &ticket) {
        let observation = w::raw_core::artifact(&input.core.policy).map_err(|_| invalid())?;
        match adapter
            .dispatch_atomic(AtomicDispatchRequest {
                call: call(context, &auth, credential.take()),
                ticket,
                unit,
                observation: &observation,
            })
            .await
        {
            AtomicDispatchOutcome::Committed { original, .. } => Terminal::Commit(original),
            AtomicDispatchOutcome::Rejected(AtomicDispatchRejection::NoEffect(receipt)) => {
                Terminal::Reject(receipt.error)
            }
            AtomicDispatchOutcome::Rejected(AtomicDispatchRejection::BeforeDispatch(error)) => {
                Terminal::Reject(error)
            }
            AtomicDispatchOutcome::Unknown { .. } => Terminal::Unknown,
        }
    } else {
        let binding = bootstrap_binding(&bound, &input, &run, publications)?;
        let d::PlanIntent::Baseline { state, .. } = &input.core.intent else {
            return Err(invalid());
        };
        match adapter
            .initialize_authority(AuthorityBootstrapRequest {
                ctx,
                auth: &auth,
                actor: &context.actor,
                binding,
                bootstrap_manifest: w::raw_core::artifact(
                    bound.bootstrap.as_ref().ok_or_else(invalid)?,
                )
                .map_err(|_| invalid())?,
                expected_authority: c::ExpectedRevision::Absent,
                expected_absence_evidence: w::raw_core::artifact(state).map_err(|_| invalid())?,
                creation_effect_id: w::raw_core::identity(
                    run.effect_id.as_ref().ok_or_else(invalid)?,
                )
                .map_err(|_| invalid())?,
                credential: credential.take(),
                adoption: bound
                    .adoption
                    .as_ref()
                    .map(|adoption| w::raw_core::artifact(&adoption.evidence))
                    .transpose()
                    .map_err(|_| invalid())?,
            })
            .await
        {
            BootstrapReport::Confirmed { record, .. }
            | BootstrapReport::Existing { record, .. } => Terminal::Bootstrap(Box::new(record)),
            BootstrapReport::Rejected { error } => Terminal::Reject(error),
            BootstrapReport::Unknown { .. } => Terminal::Unknown,
        }
    };
    let stored = settle(project, &bound, &original, result, publications, progress).await?;
    crate::apply_command::original_result(
        registry,
        stores,
        &stored,
        false,
        ctx,
        publications,
        progress,
    )
    .await
}

async fn admit(
    bound: &Bound,
    adapter: &Adapter<'_>,
    auth: &AuthHandle,
    context: &UseCaseContext,
    publications: &Publications,
) -> Result<(AdmissionRecord, c::Revision, c::Revision), PortError> {
    let invalid = || corrupt(publications);
    let fixed = adapter.fixed.as_ref().ok_or_else(invalid)?;
    let run = fixed.run;
    let binding = ExecutionBinding {
        target: bound.target(publications)?,
        candidate: w::raw_core::artifact(fixed.candidate).map_err(|_| invalid())?,
        plan: w::raw_core::artifact(&run.plan).map_err(|_| invalid())?,
        request_id: w::raw_core::identity(&run.request_id).map_err(|_| invalid())?,
        meaning_digest: w::raw_core::digest(&run.meaning_digest, MEANING).map_err(|_| invalid())?,
    };
    let subject = CredentialTarget::Resolved {
        target: binding.target.clone(),
    };
    let head = bound
        .prepared
        .observe_snapshot(context, auth, subject.clone(), None)
        .await?
        .head
        .and_then(|head| head.revisions())
        .ok_or_else(|| conflict(publications, "plan.authority-initialization-required"))?;
    let run_id = w::raw_core::identity(&run.run_id).map_err(|_| invalid())?;
    let activation_id = StandardScalars
        .identity(format!("activation:{}", &run.run_id.0[4..]))
        .map_err(|_| invalid())?;
    let mut credential = bound
        .prepared
        .credentials(context, auth, subject, Access::Admit)
        .await?;
    let report = adapter
        .admit(AtomicAdmissionRequest {
            call: call(context, auth, credential.take()),
            binding: &binding,
            expected_authority_revision: revision(head.authority),
            action: AtomicAdmissionAction::New {
                run_id,
                activation_id,
            },
        })
        .await;
    let record = acceptance(report, publications)?;
    let AtomicAdmissionRecord::Run {
        admission,
        run_revision,
    } = record.original
    else {
        return Err(invalid());
    };
    Ok((
        *admission,
        run_revision,
        record.observed_revisions.authority,
    ))
}

fn acceptance(
    result: AtomicAdmissionOutcome,
    publications: &Publications,
) -> Result<AtomicAdmissionSnapshot, PortError> {
    match result {
        AtomicAdmissionOutcome::New(value) | AtomicAdmissionOutcome::Existing(value) => Ok(value),
        AtomicAdmissionOutcome::Rejected(error) => Err(error),
        AtomicAdmissionOutcome::Unknown { .. } => Err(uncertain(publications)),
    }
}

async fn reserve(
    bound: &Bound,
    adapter: &Adapter<'_>,
    auth: &AuthHandle,
    context: &UseCaseContext,
    run: &x::RetainedRun,
    unit: &PlannedUnit,
    publications: &Publications,
) -> Result<AtomicEffectTicket, PortError> {
    let invalid = || corrupt(publications);
    let (admission, run_revision, authority) =
        admit(bound, adapter, auth, context, publications).await?;
    if admission.run_id.as_str() != run.run_id.0 {
        return Err(conflict(publications, "apply.plan-already-activated"));
    }
    let attempt = AtomicAttempt {
        run_id: admission.run_id.clone(),
        activation_id: admission.activation_id.clone(),
        attempt_id: w::raw_core::identity(&run.attempt_id).map_err(|_| invalid())?,
        effect_id: w::raw_core::identity(run.effect_id.as_ref().ok_or_else(invalid)?)
            .map_err(|_| invalid())?,
    };
    let intent = AtomicEffectIntent {
        attempt,
        qualified_step: unit.step.clone(),
        unit_digest: unit.template_digest.clone(),
    };
    let request = OpaqueId(format!("reservation:{}", &run.run_id.0[4..]));
    let digest = w::codec::canonical_json(
        MEANING,
        &json!({"plan":run.plan,"apply":run.meaning_digest,"attempt":run.attempt_id,
        "unit":w::semantic_json::digest(&unit.template_digest, UNIT).map_err(|_| invalid())?}),
    )
    .map_err(|_| invalid())?
    .digest;
    let subject = CredentialTarget::Resolved {
        target: admission.binding.target.clone(),
    };
    let mut credential = bound
        .prepared
        .credentials(context, auth, subject, Access::Admit)
        .await?;
    let record = acceptance(
        adapter
            .admit(AtomicAdmissionRequest {
                call: call(context, auth, credential.take()),
                binding: &admission.binding,
                expected_authority_revision: authority,
                action: AtomicAdmissionAction::ReserveEffect {
                    expected_run_revision: run_revision,
                    reservation_request_id: w::raw_core::identity(&request)
                        .map_err(|_| invalid())?,
                    reservation_meaning_digest: w::raw_core::digest(&digest, MEANING)
                        .map_err(|_| invalid())?,
                    intent: Box::new(intent),
                },
            })
            .await,
        publications,
    )?;
    let AtomicAdmissionRecord::Reservation(ticket) = record.original else {
        return Err(invalid());
    };
    Ok(*ticket)
}

fn bootstrap_binding(
    bound: &Bound,
    input: &Apply<'_>,
    run: &x::RetainedRun,
    publications: &Publications,
) -> Result<BootstrapBinding, PortError> {
    let invalid = || corrupt(publications);
    let owner = &bound.prepared.owner;
    Ok(BootstrapBinding {
        target: read::target(&bound.prepared, &bound.selected, &bound.scope)?,
        observed_physical_target_id: StandardScalars
            .identity(owner.physical.clone())
            .map_err(|_| invalid())?,
        intended_incarnation: StandardScalars
            .identity(owner.incarnation.clone())
            .map_err(|_| invalid())?,
        context: BootstrapContext {
            project_id: w::raw_core::identity(&run.project_id).map_err(|_| invalid())?,
            scope_id: w::raw_core::identity(&bound.selected.selected.scope)
                .map_err(|_| invalid())?,
            graph_id: Some(
                w::raw_core::identity(&bound.selected.selected.graph).map_err(|_| invalid())?,
            ),
        },
        candidate: w::raw_core::artifact(&input.core.candidate).map_err(|_| invalid())?,
        plan: w::raw_core::artifact(&run.plan).map_err(|_| invalid())?,
        request_id: w::raw_core::identity(&run.request_id).map_err(|_| invalid())?,
        meaning_digest: w::raw_core::digest(&run.meaning_digest, MEANING).map_err(|_| invalid())?,
    })
}

enum Terminal {
    Commit(Box<AtomicCommitReceipt>),
    Bootstrap(Box<BootstrapRecord>),
    Reject(PortError),
    Unknown,
}

fn now(publications: &Publications) -> Result<d::Timestamp, PortError> {
    Ok(d::Timestamp(
        start_stamp(publications)?.observed_at.as_str().into(),
    ))
}

fn fail(
    run: &x::RetainedRun,
    error: &PortError,
    publications: &Publications,
) -> Result<x::RetainedRun, PortError> {
    let mut run = run.clone();
    run.updated_at = now(publications)?;
    run.state = x::RetainedRunState::Rejected {
        error: Box::new(migra_app::project_requests::retain_port_error(
            error,
            publications.wire(error),
        )),
    };
    Ok(run)
}

async fn settle<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    bound: &Bound,
    original: &run_store::StoredRun,
    result: Terminal,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<run_store::StoredRun, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
{
    let ctx = &project.context.call;
    let invalid = || corrupt(publications);
    let mut run = original.run.clone();
    let receipt = match result {
        Terminal::Commit(committed) => {
            check_attempt(&run, &committed.attempt, publications)?;
            let revision = committed
                .revisions
                .authority
                .as_str()
                .parse()
                .map_err(|_| invalid())?;
            // The same receipt the batch committed, with its authority.
            Some((adapter::receipt(&run, revision, None), committed.receipt))
        }
        Terminal::Bootstrap(record) => {
            if record.run_id.as_str() != run.run_id.0 {
                return Err(invalid());
            }
            Some((
                adapter::receipt(&run, 1, Some(bound.bootstrap.clone().ok_or_else(invalid)?)),
                record.creation_receipt,
            ))
        }
        Terminal::Reject(error) => {
            run = fail(&run, &error, publications)?;
            None
        }
        Terminal::Unknown => {
            if !matches!(run.state, x::RetainedRunState::Dispatching {}) {
                return Ok(run_store::StoredRun {
                    row: original.row.clone(),
                    run,
                });
            }
            run.state = x::RetainedRunState::Unknown {
                diagnostics: publications.wire(&uncertain(publications)),
            };
            None
        }
    };
    if let Some((receipt, expected)) = receipt {
        let artifact = objects::freeze(
            project.registry,
            "migra.plan_run_receipt",
            json!(receipt),
            publications,
        )?;
        if w::raw_core::artifact(artifact.artifact()).map_err(|_| invalid())? != expected {
            return Err(invalid());
        }
        let operation = w::raw_core::identity(&run.run_id).map_err(|_| invalid())?;
        objects::publish(
            project.stores,
            project.registry,
            &operation,
            &artifact,
            ctx,
            publications,
            progress,
        )
        .await?;
        run.state = x::RetainedRunState::Committed {
            receipt: artifact.artifact().clone(),
        };
    }
    run.updated_at = now(publications)?;
    let result = run_store::store(
        project.registry,
        project.stores,
        &run,
        Some(original),
        vec![],
        progress.reporting(ctx, publications),
    )
    .await;
    if let Err(error) = &result
        && error.code == ErrorCode::Conflict
        && let Some(winner) = run_store::read(
            project.registry,
            project.stores,
            &run.run_id,
            ctx,
            publications,
        )
        .await?
        && run_store::same_attempt(&winner.run, &run)
        && (winner.run.state == run.state
            || matches!(&run.state, x::RetainedRunState::Unknown { .. }))
    {
        return Ok(winner);
    }
    result
}

fn check_attempt(
    run: &x::RetainedRun,
    attempt: &AtomicAttempt,
    publications: &Publications,
) -> Result<(), PortError> {
    if run.run_id.0 != attempt.run_id.as_str()
        || run.attempt_id.0 != attempt.attempt_id.as_str()
        || run.effect_id.as_ref().map(|id| id.0.as_str()) != Some(attempt.effect_id.as_str())
        || format!("activation:{}", &run.run_id.0[4..]) != attempt.activation_id.as_str()
    {
        return Err(corrupt(publications));
    }
    Ok(())
}

pub(crate) async fn reconcile<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    input: Apply<'_>,
    original: &run_store::StoredRun,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<RunData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let run = &original.run;
    let ctx = &project.context.call;
    let bound = load(project, &input, true, publications).await?;
    let invalid = || corrupt(publications);
    if run.runtime != bound.manifest.runtime_closure {
        return Err(invalid());
    }
    let auth = bound.prepared.issue(project.context);
    let adapter = bound.adapter(&input, run);
    let target = if bound.observation.initialize_authority {
        let binding = bootstrap_binding(&bound, &input, run, publications)?;
        AuthorityLookupTarget::Bootstrap {
            recovery: Box::new(BootstrapRecoveryKey {
                target: binding.target,
                physical_target_id: binding.observed_physical_target_id,
                intended_incarnation: binding.intended_incarnation,
                request_id: binding.request_id,
                meaning_digest: binding.meaning_digest,
                plan: binding.plan,
            }),
        }
    } else {
        AuthorityLookupTarget::Resolved {
            target: Box::new(bound.target(publications)?),
        }
    };
    let lookup = AuthorityLookup::Effect {
        run_id: w::raw_core::identity(&run.run_id).map_err(|_| invalid())?,
        effect_id: w::raw_core::identity(run.effect_id.as_ref().ok_or_else(invalid)?)
            .map_err(|_| invalid())?,
    };
    let mut credential = bound
        .prepared
        .credentials(
            project.context,
            &auth,
            observation_target(&target),
            Access::Observe,
        )
        .await?;
    // D1 answers a failed statement of a fixed file like a lost request.
    // A run without a result is fenced as no effect before it is read.
    if bound.external_file.is_some() {
        let target = bound.target(publications)?;
        let mut dispatch = bound
            .prepared
            .credentials(
                project.context,
                &auth,
                CredentialTarget::Resolved {
                    target: target.clone(),
                },
                Access::Dispatch,
            )
            .await?;
        adapter
            .fence_absent(
                call(project.context, &auth, dispatch.take()),
                target,
                &run.run_id.0,
            )
            .await?;
    }
    let mut terminal = Terminal::Unknown;
    if let AtomicAuthorityObservation::Found { items, .. } = adapter
        .observe(AtomicAuthorityQuery {
            call: call(project.context, &auth, credential.take()),
            target,
            lookup,
        })
        .await?
    {
        for item in items {
            match item {
                AtomicAuthorityItem::Committed(receipt) => terminal = Terminal::Commit(receipt),
                AtomicAuthorityItem::Bootstrap(record) => terminal = Terminal::Bootstrap(record),
                AtomicAuthorityItem::Rejected(receipt) => {
                    check_attempt(run, &receipt.attempt, publications)?;
                    terminal = Terminal::Reject(receipt.error);
                }
                _ => {}
            }
        }
    }
    let present = !matches!(terminal, Terminal::Unknown);
    let settled = if present {
        settle(project, &bound, original, terminal, publications, progress).await?
    } else {
        run_store::read(
            project.registry,
            project.stores,
            &run.run_id,
            ctx,
            publications,
        )
        .await?
        .ok_or_else(invalid)?
    };
    let result = run_store::project(
        project.registry,
        project.stores,
        &settled,
        present,
        ctx,
        publications,
    )
    .await?;
    progress.completed = present;
    progress.replayed = present;
    progress.effect = Some(EffectStatus::None);
    Ok(result)
}
