//! CLI composition for independently registered, read-only stdio targets.
use super::*;
use crate::{adapter_command, local_project_session::ProjectCommand};
use migra_app::execution::{AuthorizationDecision, AuthorizationPort, AuthorizationQuery};
use migra_host::{
    authorization::PolicyAuthorization,
    trusted_program::{
        AdapterInspectOutcome, LocalProgramJournal, ProgramAuthorization, ProgramLaunch,
        RegisteredProgram,
    },
};
use w::{documents::CredentialReference, execution as x};

/// stdio v1 `InspectParams` carries only requested facts, so a ledger
/// observation request is refused before any program launch or transport.
pub(crate) fn observe_ledgers(
    ledgers: &[migra_app::execution::LedgerObservationSpec],
    publications: &Publications,
) -> Result<(), PortError> {
    if ledgers.is_empty() {
        return Ok(());
    }
    Err(publications.error(ErrorCode::Unsupported, "adoption.stdio-ledger"))
}

pub(super) async fn inspect<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    registration: plan_selection::RegisteredSelection,
    input: &InspectInput,
    publications: &Publications,
) -> Result<(InspectData, w::release::ProfileRef), PortError>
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
    let roots = host.roots();
    let error = |code| publications.error(code, "inspect.stdio-adapter");
    let invalid = || error(ErrorCode::IntegrityFailed);
    if registration.connection.credential != CredentialReference::None {
        return Err(error(ErrorCode::Unsupported));
    }
    let lock = lock_command::read_lock(registry, roots, stores, call, publications).await?;
    let mut profiles = lock.document.profiles.iter().filter(|profile| {
        profile.adapter_id.0 == registration.connection.adapter.0
            && match &registration.connection.endpoint {
                w::documents::ConnectionEndpoint::Registered { profile_ref, .. }
                | w::documents::ConnectionEndpoint::LocalDatabase { profile_ref, .. } => {
                    profile.profile_id.0 == profile_ref.0
                }
                _ => true,
            }
    });
    let profile = profiles.next().ok_or_else(|| error(ErrorCode::NotFound))?;
    if profiles.next().is_some() {
        return Err(error(ErrorCode::Conflict));
    }
    let inventory =
        adapter_command::inspect(registry, stores, roots, None, call, publications).await?;
    inventory.check_native_lock(registry, stores, roots, call, publications)?;
    if !inventory.admits_stdio(profile) {
        return Err(error(ErrorCode::Denied));
    }
    let ArtifactDocument::Adapter(descriptor) =
        objects::document(stores, registry, &profile.descriptor, call, publications).await?
    else {
        return Err(invalid());
    };
    if !descriptor.roles.contains(&x::Role::Inspect) {
        return Err(error(ErrorCode::Unsupported));
    }
    let ArtifactDocument::StdioAdapterPackage(package) =
        objects::document(stores, registry, &descriptor.package, call, publications).await?
    else {
        return Err(invalid());
    };
    let empty = adapter_command::empty_working_directory(registry, publications)?;
    if &package.program.cwd_snapshot != empty.artifact() {
        return Err(error(ErrorCode::Unsupported));
    }
    let program = w::raw_core::trusted_program(&package.program).map_err(|_| invalid())?;
    let registered = Arc::new(
        RegisteredProgram::admit_adapter_package(roots.state(), &package, call).map_err(error)?,
    );
    let issue = |code, _: &CallContext| error(code);
    let source = ProgramAuthorization::adapter(
        host.shared_policy_source(),
        registered.clone(),
        call.clone(),
        issue,
    )
    .map_err(error)?;
    let policy = PolicyAuthorization::new(
        Arc::new(source),
        c::AuthorizationLimits {
            max_rules: 8,
            max_actions: 2,
            max_evidence: 8,
        },
        |fault: AuthorizationFault, _: &CallContext| error(fault.code),
    );
    let identity = policy.authenticate_current(call).await?;
    let AuthorizationDecision::Allowed {
        handle, snapshot, ..
    } = policy
        .authorize(AuthorizationQuery {
            ctx: call,
            identity: &identity,
            scope: c::AuthorizationScope::Program { program },
            actions: vec![c::AuthorizationAction::Dispatch],
        })
        .await?
    else {
        return Err(error(ErrorCode::Denied));
    };

    let operation = StandardScalars
        .identity(format!("inspect:{}", call.correlation_id.as_str()))
        .map_err(|_| invalid())?;
    let selector = registration.declaration.selector.clone();
    let scope = objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(&selector).map_err(|_| invalid())?,
        publications,
    )?;
    let request = x::InspectRpcRequest {
        jsonrpc: x::JsonRpcVersion::V2,
        id: OpaqueId("inspect".into()),
        method: x::InspectMethod::Method,
        params: x::InspectParams {
            target: x::InspectionTarget {
                registered_target_id: registration.selected.target.clone(),
                binding: registration.target.payload.clone(),
                binding_revision: registration.target.revision.clone(),
                profile: profile.clone(),
                expected_identity: None,
                requested_scope: Some(scope.artifact().clone()),
            },
            endpoint: registration.connection.endpoint.clone(),
            selector,
            requested_facts: input
                .coverage
                .iter()
                .map(|label| w::domain::Name(label.clone()))
                .collect(),
            include_scope: true,
        },
    };
    let initialize = adapter_command::initialize_message(
        profile.clone(),
        x::Role::Inspect,
        x::STDIO_INSPECT_MINOR,
        call,
    )
    .map_err(|_| invalid())?;
    let bytes = objects::read(stores, &profile.descriptor, call, publications).await?;
    let descriptor = ProtocolCodec::new(registry)
        .freeze_artifact(&profile.descriptor, &bytes, objects::limits())
        .map_err(|_| invalid())?;
    let journal = LocalProgramJournal::new(roots.state().clone(), issue);
    let cwd = crate::writer_command::materialize(roots, None, call, publications)?;
    let observation = match registered
        .inspect_adapter(
            ProgramLaunch {
                call,
                operation: &operation,
                actor: &snapshot.actor,
                authorization: &policy,
                auth: &handle,
                journal: &journal,
                working_directory: cwd,
                message: &initialize,
            },
            &descriptor,
            &request,
            &issue,
        )
        .await
    {
        AdapterInspectOutcome::Completed { response, .. } => response,
        AdapterInspectOutcome::Rejected { error } => return Err(error),
        AdapterInspectOutcome::Unknown { code, .. } => return Err(error(code)),
    };
    if observation.coverage.requested != request.params.requested_facts {
        return Err(invalid());
    }
    let mut reported = BTreeSet::new();
    for name in observation
        .coverage
        .checked
        .iter()
        .chain(&observation.coverage.excluded)
        .chain(&observation.coverage.unsupported)
    {
        if !request.params.requested_facts.contains(name) || !reported.insert(&name.0) {
            return Err(invalid());
        }
    }
    let mut covered = vec![
        ("identity", condition_of(&observation.identity)),
        ("profile", condition_of(&observation.profile_eligibility)),
        ("scope", condition_of(&observation.scope)),
    ];
    for label in input
        .coverage
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
    {
        if !covered.iter().any(|(name, _)| name == &label) {
            let status = if observation
                .coverage
                .checked
                .iter()
                .any(|name| name.0 == label)
            {
                ConditionStatus::Satisfied
            } else {
                ConditionStatus::Unknown
            };
            covered.push((label, status));
        }
    }
    let mut facts = serde_json::Map::new();
    for fact in observation.facts {
        if !observation.coverage.checked.contains(&fact.name)
            || w::raw_core::name(&fact.name).is_err()
            || w::raw_core::schema(&fact.schema).is_err()
            || w::raw_core::blob(&fact.value).is_err()
            || facts
                .insert(
                    fact.name.0,
                    serde_json::to_value(fact.value).map_err(|_| invalid())?,
                )
                .is_some()
        {
            return Err(invalid());
        }
    }
    let (physical, incarnation, presence) = match observation.actual_identity {
        x::IdentityObservation::Observed { value, .. } => match *value {
            x::ObservedTargetIdentity::Database {
                physical_target_id,
                target_incarnation,
                authority_presence,
            } => (
                Some(physical_target_id),
                target_incarnation,
                authority_presence,
            ),
            _ => return Err(error(ErrorCode::Unsupported)),
        },
        _ => (None, None, x::AuthorityPresence::Unknown),
    };
    if let Some(physical) = &physical {
        w::raw_core::identity::<c::identity::PhysicalTarget>(physical).map_err(|_| invalid())?;
    }
    if let Some(incarnation) = &incarnation {
        w::raw_core::identity::<c::identity::Incarnation>(incarnation).map_err(|_| invalid())?;
    }
    let time = migra_host::clock::observe()
        .map_err(|_| error(ErrorCode::Unavailable))?
        .utc;
    let mut state = serde_json::Map::new();
    state.insert("authority_presence".into(), serde_json::json!(presence));
    state.insert(
        "scope".into(),
        serde_json::to_value(&registration.declaration.selector).map_err(|_| invalid())?,
    );
    state.insert("facts".into(), Value::Object(facts));
    if let Some(id) = &physical {
        state.insert("physical_target_id".into(), serde_json::json!(id));
    }
    if let Some(id) = &incarnation {
        state.insert("target_incarnation".into(), serde_json::json!(id));
    }
    let artifact = objects::freeze(
        registry,
        "migra.data",
        serde_json::json!({
            "kind": OBSERVATION, "version": 1, "project_id": stores.project_id().as_str(), "observed_at": time.as_str(),
            "target_id": registration.selected.target, "target_revision": registration.target.revision,
            "scope_id": registration.selected.scope, "scope_revision": registration.scope.revision,
            "graph_id": registration.selected.graph, "profile": profile, "checks": covered,
            "state": state,
            "policy": package.program.policy,
        }),
        publications,
    )?;
    let mut progress = Progress::default();
    for item in [&scope, &artifact] {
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
    let mut gate = GateResult {
        checks: vec![],
        checked_layers: vec![],
        unchecked_layers: vec![],
    };
    for (label, status) in covered {
        gate.checks.push(CheckResult {
            code: label.into(),
            status,
            subject_ref: registration.selected.target.0.clone(),
            evidence_refs: vec![artifact.artifact().clone()],
            diagnostics: vec![],
        });
        if status == ConditionStatus::Unknown {
            gate.unchecked_layers.push(UncheckedLayer {
                layer: label.into(),
                reason: "The authorized reader did not establish this fact.".into(),
            });
        } else {
            gate.checked_layers.push(label.into());
        }
    }
    let selection = selection_view(
        stores,
        registration,
        profile,
        scope.artifact(),
        SelectionEvidence {
            requested: input.selection.clone(),
            physical_target_id: physical,
            target_incarnation: incarnation,
            observation_ref: Some(artifact.artifact().clone()),
        },
        publications,
    )?;
    Ok((
        InspectData {
            selection,
            observation_ref: artifact.artifact().clone(),
            observed_at: w::domain::Timestamp(time.as_str().into()),
            gate,
            adoption_schema_ref: None,
        },
        w::release::ProfileRef {
            id: profile.profile_id.clone(),
            revision: profile.runtime_manifest.format_revision,
            digest: profile.runtime_manifest.digest.clone(),
        },
    ))
}

fn condition_of(check: &x::CheckResult) -> ConditionStatus {
    match check {
        x::CheckResult::Satisfied { .. } => ConditionStatus::Satisfied,
        x::CheckResult::Unsatisfied { .. } => ConditionStatus::Unsatisfied,
        _ => ConditionStatus::Unknown,
    }
}
