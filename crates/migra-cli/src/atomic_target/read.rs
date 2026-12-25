use super::{adapter::Adapter, *};
use crate::{
    build_artifacts as objects,
    environment_outcome::Progress,
    local_project_session::ProjectCommand,
    state_query::{self, SelectionEvidence},
};
use migra_contracts::{
    ConditionStatus,
    cli::{CheckResult as ViewCheck, GateResult, InspectData, InspectInput, UncheckedLayer},
    codec::CodecFailure,
    commands::CodecError,
    release::ProfileRef,
};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};

pub(super) async fn known_authority<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    prepared: &Prepared,
    publications: &Publications,
) -> Result<Option<i64>, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
{
    let owner = &prepared.owner;
    crate::live_status::last_committed_authority(
        project.registry,
        project.stores,
        &project.context.call,
        &w::HistoryKey {
            physical_target_id: OpaqueId(owner.physical.clone()),
            target_incarnation: OpaqueId(owner.incarnation.clone()),
            project_id: OpaqueId(owner.project.clone()),
            scope_id: OpaqueId(owner.scope.clone()),
            graph_id: OpaqueId(owner.graph.clone()),
        },
        publications,
    )
    .await
}

pub(super) fn check_authority(
    known: Option<i64>,
    head: Option<&Head>,
    publications: &Publications,
) -> Result<(), PortError> {
    if let Some(known) = known
        && head
            .and_then(Head::revisions)
            .is_none_or(|current| current.authority < known)
    {
        return Err(publications.error(ErrorCode::Conflict, "atomic.history-regressed"));
    }
    Ok(())
}

pub(crate) fn policy_check<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    selected: &RegisteredSelection,
    observation: &x::SqlitePlanObservation,
    manifest: &w::ArtifactRef,
    observation_ref: &w::ArtifactRef,
    publications: &Publications,
) -> Result<w::cli::PolicyData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    use w::cli::PolicyDecision;
    let key =
        policy_key(project.stores.project_id(), selected).map_err(|_| corrupt(publications))?;
    let extent = plan::extent(project.registry, selected, publications)?;
    let evidence = vec![manifest.clone(), observation_ref.clone()];
    let action = if observation.initialize_authority {
        "initialize_authority"
    } else {
        "dispatch"
    };
    let bytes = read_policy_asset(
        project.host.roots().state(),
        &key,
        "atomic-policy.json",
        &project.context.call,
        65_536,
    );
    let (reference, decision) = match bytes {
        Ok(bytes) => {
            let reference = policy_reference(&bytes).map_err(|_| corrupt(publications))?;
            let policy: Policy =
                serde_json::from_slice(&bytes).map_err(|_| corrupt(publications))?;
            let decision = if policy.format_revision == 1
                && valid_until(&policy.valid_until)
                && policy.target_binding == selected.target.payload
                && policy.target_revision == selected.target.revision
                && observation.target.binding == selected.target.payload
                && observation.target.binding_revision == selected.target.revision
                && observation.target.profile == policy.profile
                && observation.policy_digest == reference.digest
                && &observation.management_scope == extent.artifact()
                && policy.graph_id == selected.selected.graph
                && policy.write
                && (!observation.initialize_authority || policy.initialize)
            {
                PolicyDecision::Allow
            } else {
                PolicyDecision::Deny
            };
            (reference, decision)
        }
        Err(_) => (observation_ref.clone(), PolicyDecision::Unknown),
    };
    Ok(crate::policy_command::result(
        reference.clone(),
        w::Revision(reference.digest.0),
        &manifest.digest.0,
        [(action, decision, evidence)],
        publications,
    ))
}

pub(super) fn marker(
    prepared: &Prepared,
    selected: &RegisteredSelection,
    extent: &w::ArtifactRef,
) -> serde_json::Value {
    json!({"kind":"sqlite.database","project":prepared.owner.project,"target":selected.selected.target,
        "binding":selected.target.payload,"binding_revision":selected.target.revision,"profile":prepared.policy.profile,
        "scope":selected.selected.scope,"scope_revision":selected.scope.revision,"extent":extent,
        "graph":selected.selected.graph,"physical":prepared.owner.physical,"policy":prepared.reference})
}

pub(super) fn target(
    prepared: &Prepared,
    selected: &RegisteredSelection,
    scope: &w::ArtifactRef,
) -> Result<InspectionTarget, PortError> {
    let invalid = || corrupt(&prepared.publications);
    Ok(InspectionTarget {
        registered_target_id: w::raw_core::identity(&selected.selected.target)
            .map_err(|_| invalid())?,
        binding: w::raw_core::artifact(&selected.target.payload).map_err(|_| invalid())?,
        binding_revision: w::raw_core::revision(&selected.target.revision)
            .map_err(|_| invalid())?,
        profile: w::raw_core::runtime_profile(&prepared.policy.profile).map_err(|_| invalid())?,
        expected_identity: None,
        requested_scope: Some(w::raw_core::artifact(scope).map_err(|_| invalid())?),
    })
}

pub(crate) async fn observe<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    selected: &RegisteredSelection,
    publications: &Publications,
) -> Result<
    (
        w::protocol::FrozenProtocolArtifact,
        d::FixedRuntimeProfileRef,
        crate::plan_observation::TargetObservation,
    ),
    PortError,
>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let context = project.context;
    let call = &context.call;
    let prepared = Prepared::load(
        project.host.roots(),
        project.stores.project_id(),
        selected,
        project.host.shared_policy_source(),
        call,
        publications,
    )?;
    let pin = plan::pin(
        project.registry,
        project.stores,
        project.host.roots(),
        &prepared.policy.profile,
        call,
        publications,
    )
    .await?;
    drop(pin);
    let scope = plan::extent(project.registry, selected, publications)?;
    let auth = prepared.issue(context);
    let adapter = Adapter {
        prepared: &prepared,
        fixed: None,
    };
    let target = target(&prepared, selected, scope.artifact())?;
    let subject = CredentialTarget::Unresolved {
        target: target.clone(),
    };
    let mut credential = prepared
        .credentials(context, &auth, subject.clone(), Access::Observe)
        .await?;
    let observation = adapter
        .inspect(InspectRequest {
            ctx: call,
            auth: &auth,
            actor: &context.actor,
            target,
            requested_facts: vec![],
            include_scope: true,
            credential: credential.take(),
        })
        .await?;
    let snapshot = prepared
        .observe_snapshot(context, &auth, subject.clone(), None)
        .await?;
    let catalog = if prepared.adopts() {
        Some(prepared.observe_catalog(context, &auth, subject).await?)
    } else {
        None
    };
    let mut state = json!({
        "authority_presence":if snapshot.head.is_some() {"present"} else {"absent"},
        "physical_target_id":prepared.owner.physical,
        "objects":prepared.user_objects(&snapshot.objects).collect::<Vec<_>>(),
    });
    if let Some(head) = &snapshot.head {
        state["authority_revision"] = json!(head.authority);
        state["schema_revision"] = json!(head.schema_version);
    }
    if let Some(catalog) = &catalog {
        state[crate::state_query::CATALOG] = json!(catalog);
    }
    let presence = match &observation.actual_identity {
        IdentityObservation::Observed { value, .. } => matches!(
            value.as_ref(),
            ObservedTargetIdentity::Database {
                authority_presence: AuthorityPresence::Present,
                ..
            }
        ),
        _ => return Err(corrupt(publications)),
    };
    if presence != snapshot.head.is_some() {
        return Err(conflict(publications, "inspect.authority-changed"));
    }
    let document = json!({"kind":"sqlite_observation","version":1,
        "target":marker(&prepared, selected, scope.artifact()), "state":state,
        "observed_at":observation.stamp.observed_at.as_str()});
    Ok((
        scope,
        prepared.policy.profile.clone(),
        crate::plan_observation::TargetObservation {
            inspection: observation,
            authority_revision: snapshot
                .head
                .as_ref()
                .and_then(Head::revisions)
                .map(|head| head.authority),
            policy: prepared.reference,
            credential_observation: document,
            relation_columns: None,
            catalog: None,
        },
    ))
}

/// The arrays of a `sqlite_observation` stored in pages: the journal user
/// objects and the schema catalog.
pub(crate) fn observation_pages() -> Vec<String> {
    let mut arrays = vec!["/state/objects".to_owned()];
    arrays.extend(crate::data_pages::catalog(&format!(
        "/state/{}",
        state_query::CATALOG
    )));
    arrays
}

/// Read external history ledgers of an atomic selection.
pub(crate) async fn observe_ledgers<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    selected: &RegisteredSelection,
    specs: &[migra_sqlite_schema::ledger::Spec],
    publications: &Publications,
) -> Result<
    Vec<Result<migra_sqlite_schema::ledger::Observed, migra_sqlite_schema::ledger::Refusal>>,
    PortError,
>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let context = project.context;
    let call = &context.call;
    let prepared = Prepared::load(
        project.host.roots(),
        project.stores.project_id(),
        selected,
        project.host.shared_policy_source(),
        call,
        publications,
    )?;
    let scope = plan::extent(project.registry, selected, publications)?;
    let auth = prepared.issue(context);
    let target = target(&prepared, selected, scope.artifact())?;
    prepared
        .observe_ledgers(
            context,
            &auth,
            CredentialTarget::Unresolved { target },
            specs,
        )
        .await
}

/// The D1 database the selected target's connection policy names, if it is
/// a D1 target.
pub(crate) fn d1_database<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    selected: &RegisteredSelection,
    publications: &Publications,
) -> Result<Option<migra_adapter_d1::Database>, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let prepared = Prepared::load(
        project.host.roots(),
        project.stores.project_id(),
        selected,
        project.host.shared_policy_source(),
        &project.context.call,
        publications,
    )?;
    Ok(match &prepared.policy.endpoint {
        super::Endpoint::D1 { database, .. } => Some(database.clone()),
        super::Endpoint::Sqlite { .. } => None,
    })
}

/// Read the Wrangler binding, its files and its ledger next to an
/// inspection, and build the schema snapshot of the applied run.
async fn wrangler_snapshot<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    registration: &RegisteredSelection,
    input: &w::cli::WranglerHistoryInput,
    observation: &serde_json::Value,
    identity: &IdentityObservation,
    publications: &Publications,
) -> Result<serde_json::Value, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    use crate::history_wrangler as h;
    const BASE: &str = "/body/wrangler";
    let call = &project.context.call;
    if input.applied_manifest_path.is_some() {
        return Err(
            publications.history_input("/body/wrangler/applied_manifest_path", "manifest-unused")
        );
    }
    let database = d1_database(project, registration, publications)?
        .ok_or_else(|| publications.error(ErrorCode::Unsupported, "inspect.wrangler-profile"))?;
    let registered = h::Registered {
        account_id: database.account_id,
        database_id: database.database_id,
    };
    let roots = project.host.roots();
    let resolved = h::resolve_at(BASE, roots, input, &registered, call, publications)?;
    let files = resolved
        .found
        .iter()
        .enumerate()
        .map(|(index, file)| {
            h::read_input(
                roots,
                &file.path,
                &h::file_at(BASE, index),
                call,
                publications,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let spec = crate::history_table::sqlite_spec(&h::spec(&resolved.selected.table))
        .ok_or_else(|| corrupt(publications))?;
    let ledger = observe_ledgers(project, registration, &[spec], publications)
        .await?
        .pop()
        .ok_or_else(|| corrupt(publications))?
        .map_err(|_| publications.error(ErrorCode::Conflict, "adoption.ledger-shape"))?;
    let catalog: migra_sqlite_schema::catalog::Catalog =
        serde_json::from_value(observation["state"][state_query::CATALOG].clone())
            .map_err(|_| publications.error(ErrorCode::Unavailable, "adoption.schema-coverage"))?;
    let IdentityObservation::Observed { value, .. } = identity else {
        return Err(corrupt(publications));
    };
    let ObservedTargetIdentity::Database {
        physical_target_id, ..
    } = value.as_ref()
    else {
        return Err(corrupt(publications));
    };
    h::inspected(
        BASE,
        &resolved,
        &files,
        &ledger,
        &catalog,
        physical_target_id.as_str(),
        &registration.selected.scope.0,
        publications,
    )
}

pub(crate) async fn inspect<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    registration: RegisteredSelection,
    input: &InspectInput,
    publications: &Publications,
) -> Result<(InspectData, ProfileRef), PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let (scope, profile, observed) = observe(project, &registration, publications).await?;
    let call = &project.context.call;
    let [target_check, scope_check, profile_check] = [
        ("identity", &observed.inspection.identity),
        ("scope", &observed.inspection.scope),
        ("profile", &observed.inspection.profile_eligibility),
    ];
    let mut checks = vec![target_check, scope_check, profile_check]
        .into_iter()
        .map(|(code, result)| {
            (
                code.to_owned(),
                if matches!(result, CheckResult::Satisfied { .. }) {
                    ConditionStatus::Satisfied
                } else {
                    ConditionStatus::Unknown
                },
            )
        })
        .collect::<Vec<_>>();
    for layer in &input.coverage {
        if !checks.iter().any(|(existing, _)| existing == layer) {
            checks.push((
                layer.clone(),
                if layer == "sqlite_schema" {
                    ConditionStatus::Satisfied
                } else {
                    ConditionStatus::Unknown
                },
            ));
        }
    }
    let invalid = || corrupt(publications);
    // A Wrangler binding keeps the business schema of its applied run, for a
    // deploy manifest to name as its schema_ref.
    let schema_snapshot = match &input.wrangler {
        Some(wrangler) => Some(crate::data_pages::freeze(
            project.registry,
            wrangler_snapshot(
                project,
                &registration,
                wrangler,
                &observed.credential_observation,
                &observed.inspection.actual_identity,
                publications,
            )
            .await?,
            &crate::data_pages::catalog("/catalog"),
            publications,
        )?),
        None => None,
    };
    let artifact = crate::data_pages::freeze(
        project.registry,
        observed.credential_observation,
        &observation_pages(),
        publications,
    )?;
    let operation = StandardScalars
        .identity(format!("inspect:{}", call.correlation_id.as_str()))
        .map_err(|_| invalid())?;
    let mut progress = Progress::default();
    let snapshot_ref = schema_snapshot.as_ref().map(|item| item.artifact().clone());
    let artifact_ref = artifact.artifact().clone();
    // Pages go before the documents naming them.
    let material = artifact
        .into_material()
        .chain(
            schema_snapshot
                .into_iter()
                .flat_map(|item| item.into_material()),
        )
        .collect::<Vec<_>>();
    for item in std::iter::once(&scope).chain(&material) {
        objects::publish(
            project.stores,
            project.registry,
            &operation,
            item,
            call,
            publications,
            &mut progress,
        )
        .await?;
    }
    let IdentityObservation::Observed { value, .. } = &observed.inspection.actual_identity else {
        return Err(invalid());
    };
    let ObservedTargetIdentity::Database {
        physical_target_id,
        target_incarnation,
        ..
    } = value.as_ref()
    else {
        return Err(invalid());
    };
    let target = registration.selected.target.clone();
    let selection = state_query::selection_view(
        project.stores,
        registration,
        &profile,
        scope.artifact(),
        SelectionEvidence {
            requested: input.selection.clone(),
            physical_target_id: Some(OpaqueId(physical_target_id.as_str().into())),
            target_incarnation: target_incarnation
                .as_ref()
                .map(|id| OpaqueId(id.as_str().into())),
            observation_ref: Some(artifact_ref.clone()),
        },
        publications,
    )?;
    let coverage = GateResult {
        checked_layers: checks
            .iter()
            .filter(|(_, status)| *status != ConditionStatus::Unknown)
            .map(|(name, _)| name.clone())
            .collect(),
        unchecked_layers: checks
            .iter()
            .filter(|(_, status)| *status == ConditionStatus::Unknown)
            .map(|(name, _)| UncheckedLayer {
                layer: name.clone(),
                reason: "The selected profile could not establish this fact.".into(),
            })
            .collect(),
        checks: checks
            .into_iter()
            .map(|(name, status)| ViewCheck {
                code: name,
                status,
                subject_ref: target.0.clone(),
                evidence_refs: vec![artifact_ref.clone()],
                diagnostics: vec![],
            })
            .collect(),
    };
    Ok((
        InspectData {
            selection,
            observation_ref: artifact_ref,
            observed_at: d::Timestamp(observed.inspection.stamp.observed_at.as_str().into()),
            gate: coverage,
            adoption_schema_ref: snapshot_ref,
        },
        ProfileRef {
            id: profile.profile_id,
            revision: profile.runtime_manifest.format_revision,
            digest: profile.runtime_manifest.digest,
        },
    ))
}

pub(crate) async fn confirms_frontier<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    selected: &RegisteredSelection,
    authority: Option<i64>,
    receipt: &w::ArtifactRef,
    publications: &Publications,
) -> Result<bool, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let context = project.context;
    let prepared = Prepared::load(
        project.host.roots(),
        project.stores.project_id(),
        selected,
        project.host.shared_policy_source(),
        &context.call,
        publications,
    )?;
    let auth = prepared.issue(context);
    let scope = plan::extent(project.registry, selected, publications)?;
    let subject = CredentialTarget::Unresolved {
        target: target(&prepared, selected, scope.artifact())?,
    };
    let mut credential = prepared
        .credentials(context, &auth, subject.clone(), Access::Observe)
        .await?;
    let mut connection = prepared.connect(
        call(context, &auth, credential.take()),
        subject,
        Access::Observe,
    )?;
    let adapter = Adapter {
        prepared: &prepared,
        fixed: None,
    };
    let (head, row) = adapter
        .one(journal::Lookup::LatestCommit, &mut connection)
        .await?;
    if head.revisions().map(|head| head.authority) != authority {
        return Ok(false);
    }
    let Some(row) = row else {
        return Ok(false);
    };
    let terminal = adapter.terminal(&row)?;
    Ok(match terminal {
        Some(AtomicAuthorityItem::Committed(effect)) => {
            w::raw_core::artifact(receipt).map_err(|_| corrupt(publications))? == effect.receipt
        }
        _ => false,
    })
}
