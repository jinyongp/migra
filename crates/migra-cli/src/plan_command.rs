//! Admit a fixed planning input and read the original result through its index.
use crate::{
    build_artifacts, environment_outcome::Progress, initialization_command::Publications,
    lock_command, plan_publication, plan_selection,
};
use migra_app::{
    foundation::{CallContext, PortError},
    management::{AllocatedIdentity, IdentityPurpose, IdentitySourcePort},
    storage::ProjectRecordRead,
};
use migra_contracts::{
    self as w, Nullable, OpaqueId,
    cli::{
        ArtifactInput, BoundSelectionView, PlanCreateData, PlanCreateInput, PlanIntentInput,
        PlanSelectionInput, PlanShowData, PlanSummary,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    documents::{ConnectionEndpoint, SourceSelector, TlsPolicy},
    domain::{BoundPlanCore, CandidateContext, NamedCondition, PlanIntent},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::{ProjectRecordKey, ResourceState, ResourceSubject},
};
use migra_core::{self as c, ErrorCode};
use migra_host::{
    authorization::AuthorizationFault, connection_policy::RegisteredConnectionPolicy,
    local_authorization::LocalAuthorizationFault,
};
use migra_store::management::LocalManagementStore;
use std::sync::Arc;

pub(crate) async fn export<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    plan: &OpaqueId,
    destination: &std::path::Path,
    request_id: &mut Option<OpaqueId>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<w::cli::FileResult, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let crate::local_project_session::ProjectCommand {
        registry,
        stores,
        context,
        host,
    } = *command_project;
    let call = &context.call;
    let row = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: key(plan),
            ctx: call.clone(),
        })
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "plan.id"))?;
    show_exact(
        registry,
        stores,
        call,
        plan,
        Some(&row.payload),
        publications,
    )
    .await?;
    let operation =
        crate::artifact_command::operation(stores, "plan-export", request_id, call, publications)?;
    let bytes =
        crate::archive_file::capture(registry, stores, &row.payload, call, publications).await?;
    crate::report_command::write_output(
        host,
        stores,
        context,
        crate::report_command::ExplicitOutput {
            destination,
            operation,
            kind: "migra.export_bundle",
            subject_ref: &row.payload,
            bytes: &bytes,
        },
        publications,
        progress,
    )
    .await
}

pub(crate) async fn plan_from_file<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    bytes: &[u8],
    call: &CallContext,
    publications: &Publications,
) -> Result<OpaqueId, PortError> {
    let bundle = crate::archive_file::read(registry, bytes, publications)?;
    if bundle.manifest.root.kind != "migra.plan_record" {
        return Err(publications.error(ErrorCode::InvalidInput, "apply.single-plan-required"));
    }
    let record = bundle
        .artifacts
        .last()
        .filter(|doc| doc.artifact() == &bundle.manifest.root)
        .ok_or_else(|| publications.error(ErrorCode::IntegrityFailed, "apply.plan-file"))?;
    let decoded = ProtocolCodec::new(registry)
        .verify_artifact(record.artifact(), record.bytes(), build_artifacts::limits())
        .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "apply.plan-file"))?;
    let ArtifactDocument::PlanRecord(plan) = decoded.value else {
        return Err(publications.error(ErrorCode::IntegrityFailed, "apply.plan-file"));
    };
    if plan.project_id.0 != stores.project_id().as_str() {
        return Err(publications.error(ErrorCode::Conflict, "apply.plan-project"));
    }
    let view = show_exact(
        registry,
        stores,
        call,
        &plan.id,
        Some(record.artifact()),
        publications,
    )
    .await?;
    if !matches!(view.summary, Nullable::Value(_)) {
        return Err(publications.error(ErrorCode::InvalidInput, "apply.single-plan-required"));
    }
    Ok(plan.id.clone())
}

pub(crate) fn key(id: &OpaqueId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!("migra.plan.{}", id.0),
    }
}

pub(crate) async fn create<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    input: &PlanCreateInput,
    request_id: &mut Option<OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<PlanCreateData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    create_with_history(
        command_project,
        input,
        None,
        request_id,
        publications,
        progress,
    )
    .await
}

pub(crate) async fn create_with_history<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    input: &PlanCreateInput,
    frozen_history: Option<Option<&w::HistoryKey>>,
    request_id: &mut Option<OpaqueId>,
    publications: &mut Publications,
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
    let call = &context.call;
    let roots = host.roots();
    if request_id.is_none() {
        let diagnostics = |fault: migra_platform::PlatformError, _: &CallContext| {
            publications.error(crate::local_errors::native(&fault.code), "plan.request-id")
        };
        let AllocatedIdentity::Request(id) =
            (migra_host::identities::RandomIdentities { diagnostics })
                .allocate(call, IdentityPurpose::Request)?
        else {
            return Err(publications.error(ErrorCode::Internal, "plan.request-id"));
        };
        *request_id = Some(OpaqueId(id.as_str().into()));
    }
    let id: c::RequestId =
        w::raw_core::identity(request_id.as_ref().expect("allocated request identity"))
            .map_err(|_| publications.error(ErrorCode::InvalidInput, "plan.request-id"))?;
    crate::environment_mutation::link(publications, &id, None, None);
    let writer = crate::plan_set::writer_address(stores, id.as_str(), publications)?;
    let _guard = roots
        .state()
        .acquire_resource_writer(&writer.0[7..], &crate::local_initialization::native(call))
        .map_err(|error| {
            publications.error(
                crate::local_errors::native(&error.code),
                "plan.request-writer",
            )
        })?;
    if crate::plan_set::reserves(
        registry,
        stores,
        call,
        &OpaqueId(id.as_str().into()),
        publications,
    )
    .await?
    {
        return Err(publications.error(ErrorCode::Conflict, "plan.request-identity"));
    }
    let meaning = w::codec::canonical_json(
        plan_publication::MEANING,
        &serde_json::json!({
            "command": "plan_create", "project_id": stores.project_id().as_str(),
            "worktree_id": roots.worktree_id().as_str(), "body": input,
        }),
    )
    .map_err(|_| publications.error(ErrorCode::InvalidInput, "plan.request-meaning"))?
    .digest;
    if let Some(original) = stores
        .projects
        .lookup_request(stores.project_id().clone(), id.clone(), call.clone())
        .await?
    {
        let original_meaning =
            w::semantic_json::digest(&original.record.meaning_digest, plan_publication::MEANING)
                .map_err(|_| {
                    publications.error(ErrorCode::IntegrityFailed, "plan.original-request")
                })?;
        if original_meaning != meaning {
            return Err(publications.error(ErrorCode::Conflict, "plan.request-meaning"));
        }
        let mut data =
            plan_publication::recover(registry, stores, &original, call, publications).await?;
        if matches!(input.intent, PlanIntentInput::Prune { .. }) {
            data = crate::prune_plan::finish(registry, stores, data, call, publications).await?;
        }
        progress.effect = Some(w::EffectStatus::None);
        progress.replayed = true;
        return Ok(data);
    }
    let errors = publications.clone();
    use migra_store::initialization::supersession::InitializationRequestObservation as Init;
    match host
        .initialization_request(&id, move |authority, call| errors.store(authority, call))
        .await
        .map_err(|error| crate::local_project_session::failure(publications, error))?
    {
        Init::NotRecorded => {}
        Init::Recorded { .. } => {
            return Err(publications.error(ErrorCode::Conflict, "plan.request-identity"));
        }
        Init::Unresolved { .. } => {
            return Err(publications.error(ErrorCode::Unavailable, "plan.request-history"));
        }
    }
    if matches!(input.intent, PlanIntentInput::Prune { .. }) {
        publications.error_phase = w::Phase::Materialization;
        return crate::prune_plan::create(
            registry,
            stores,
            host,
            input,
            &id,
            &meaning,
            progress.reporting(call, publications),
        )
        .await;
    }
    let PlanSelectionInput::Scalar { selection } = &input.selection else {
        return Err(publications.error(ErrorCode::Unsupported, "plan.selection-type"));
    };
    if input.values.is_some() {
        return Err(publications.error(ErrorCode::Unsupported, "plan.values"));
    }
    if matches!(input.intent, PlanIntentInput::Scope { .. }) {
        return crate::scope_plan::create(
            command_project,
            selection,
            &input.intent,
            &id,
            meaning,
            publications,
            progress,
        )
        .await;
    }
    let admitted = plan_selection::read(
        registry,
        stores,
        context,
        host.authorization(),
        selection,
        publications,
    )
    .await?;
    let reader = crate::run_evidence::Reader {
        requested: selection,
        registration: &admitted,
    };
    let database =
        crate::run_import::complete(command_project, reader, publications, progress).await?;
    let route = crate::execution_profile::route(&admitted.connection);
    if let PlanIntentInput::AdoptExisting {
        history_manifests,
        history_table_maps,
        sqlx,
        wrangler,
    } = &input.intent
    {
        if frozen_history.is_some() {
            return Err(publications.error(ErrorCode::Unsupported, "adoption.profile"));
        }
        // Built-in SQLite and D1 profiles adopt only when they declare it.
        if let crate::execution_profile::Route::Atomic(entry) = route {
            let capabilities = entry.map(|entry| entry.adoption()).unwrap_or_default();
            crate::execution_profile::require(
                &capabilities,
                migra_app::adoption::AdoptionUse::Plan,
            )
            .map_err(|_| publications.error(ErrorCode::Unsupported, "adoption.profile"))?;
            if sqlx.is_some()
                && !entry.is_some_and(|entry| {
                    entry
                        .history_sources()
                        .contains(&migra_contracts::external_history::SQLX)
                })
            {
                return Err(publications.error(ErrorCode::Unsupported, "adoption.sqlx-profile"));
            }
        }
        let wrangler = match wrangler {
            Some(input) => {
                let d1 = match route {
                    crate::execution_profile::Route::Atomic(Some(entry))
                        if entry
                            .history_sources()
                            .contains(&migra_contracts::external_history::WRANGLER_D1) =>
                    {
                        crate::atomic_target::read::d1_database(
                            command_project,
                            &admitted,
                            publications,
                        )?
                    }
                    _ => None,
                };
                let database = d1.ok_or_else(|| {
                    publications.error(ErrorCode::Unsupported, "adoption.wrangler-profile")
                })?;
                let registered = crate::history_wrangler::Registered {
                    account_id: database.account_id,
                    database_id: database.database_id,
                };
                let resolved = crate::history_wrangler::resolve(
                    command_project.host.roots(),
                    input,
                    &registered,
                    &context.call,
                    publications,
                )?;
                Some((registered, resolved))
            }
            None => None,
        };
        // SQLx files are found before capture; capture then fixes their bytes.
        let sqlx_files = match sqlx.as_ref().and_then(|sqlx| sqlx.migrations_dir.as_ref()) {
            Some(dir) => Some(crate::history_sqlx::discover(
                command_project.host.roots(),
                dir,
                &context.call,
                publications,
            )?),
            None => None,
        };
        let sqlx_count = sqlx_files.as_ref().map_or(0, Vec::len);
        let wrangler_count = wrangler.as_ref().map_or(0, |(_, it)| it.found.len());
        for (pointer, count) in [
            (crate::history_sqlx::DIR, sqlx_count),
            (crate::history_wrangler::FILES, wrangler_count),
        ] {
            if count > crate::history_input::MAX_FILES {
                return Err(publications.history_input(pointer, "files-limit"));
            }
        }
        // Inputs are captured once; the plan uses only the captured bytes.
        let inputs = crate::history_input::read(
            command_project.stores,
            command_project.host.roots(),
            &context.call,
            &id,
            history_manifests,
            history_table_maps,
            sqlx_files
                .as_deref()
                .map(crate::history_sqlx::requests)
                .unwrap_or_default()
                .into_iter()
                .chain(
                    wrangler
                        .as_ref()
                        .map(|(_, resolved)| {
                            crate::history_wrangler::requests(
                                &resolved.config,
                                resolved.manifest_path.as_ref(),
                                &resolved.found,
                            )
                        })
                        .unwrap_or_default(),
                )
                .collect(),
            publications,
            progress,
        )
        .await?;
        return crate::bootstrap_plan::adopt(
            command_project,
            &id,
            &meaning,
            crate::bootstrap_plan::AdoptionSelection {
                requested: selection,
                selected: &admitted,
                sources: vec![],
                ledgers: vec![],
                inputs,
                sqlx: sqlx.as_ref().map(|sqlx| (sqlx, sqlx_files)),
                wrangler,
            },
            publications,
            progress,
        )
        .await;
    }
    if let PlanIntentInput::WranglerForward {
        name,
        through,
        expected_sha256,
        mode,
        ..
    } = &input.intent
    {
        if name.is_none() && through.is_none() {
            return Err(publications.error(ErrorCode::InvalidInput, "plan.wrangler-start"));
        }
        // The hash and the mode are approved together, or neither is, and
        // they are those of one file.
        if expected_sha256.is_some() != mode.is_some() || through.is_some() && mode.is_some() {
            return Err(publications.error(ErrorCode::InvalidInput, "plan.wrangler-approval"));
        }
        // Only a profile that declares the Wrangler format runs its files.
        let declared = match route {
            crate::execution_profile::Route::Atomic(Some(entry))
                if entry.external_file == Some(migra_contracts::external_history::WRANGLER_D1) =>
            {
                crate::execution_profile::require(
                    &entry.adoption(),
                    migra_app::adoption::AdoptionUse::ExternalFile,
                )
                .is_ok()
            }
            _ => false,
        };
        if !declared || frozen_history.is_some() {
            return Err(publications.error(ErrorCode::Unsupported, "plan.wrangler-profile"));
        }
    }
    if route.is_atomic() {
        if frozen_history.is_some() {
            return Err(publications.error(ErrorCode::Unsupported, "plan.selection-type"));
        }
        return crate::atomic_target::plan::create(
            command_project,
            crate::atomic_target::plan::Create {
                intent: &input.intent,
                requested: selection,
                selected: &admitted,
                request: &id,
                meaning,
                adoption: None,
            },
            publications,
            progress,
        )
        .await;
    }
    if let PlanIntentInput::SqlFiles {
        source_path,
        file_name,
        baseline,
        down_to,
        through_name,
        timeout_seconds,
    } = &input.intent
    {
        use crate::sql_file_plan::Start;
        if route != crate::execution_profile::Route::Postgres || frozen_history.is_some() {
            return Err(publications.error(ErrorCode::Unsupported, "plan.sql-profile"));
        }
        let start = match (file_name, baseline, down_to, through_name) {
            (None, true, None, None) => Start::Baseline,
            (None, false, Some(version), None) => Start::Down { to: *version },
            (file, false, None, through) if file.is_some() || through.is_some() => Start::Next {
                file: file.as_deref(),
                through: through.as_deref(),
            },
            _ => return Err(publications.error(ErrorCode::InvalidInput, "plan.sql-start")),
        };
        return crate::sql_file_plan::create(
            command_project,
            crate::sql_file_plan::Create {
                source_path,
                start,
                timeout_seconds: *timeout_seconds,
                requested: selection,
                selected: &admitted,
                request: &id,
                meaning,
            },
            publications,
            progress,
        )
        .await;
    }
    let scope = build_artifacts::freeze(
        registry,
        "migra.data",
        serde_json::to_value(&admitted.declaration.selector)
            .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "plan.scope"))?,
        publications,
    )?;
    let history = |physical_target_id, target_incarnation| w::HistoryKey {
        physical_target_id,
        target_incarnation,
        project_id: w::OpaqueId(stores.project_id().as_str().into()),
        scope_id: admitted.selected.scope.clone(),
        graph_id: admitted.selected.graph.clone(),
    };
    let (to, original, adoption) = match &input.intent {
        PlanIntentInput::Forward { to } => (to.clone(), None, None),
        intent @ (PlanIntentInput::Down { .. } | PlanIntentInput::Revert { .. }) => {
            let database = database.ok_or_else(|| {
                publications.error(ErrorCode::NotFound, "reverse.original-effect")
            })?;
            let key = history(
                w::OpaqueId(database.observed_physical_target_id.as_str().into()),
                w::OpaqueId(database.intended_incarnation.as_str().into()),
            );
            let original = crate::reverse_plan::original(
                registry,
                stores,
                (&key, scope.artifact()),
                intent,
                call,
                publications,
            )
            .await?;
            (
                Some(ArtifactInput::Exact {
                    artifact: original.candidate.clone(),
                }),
                Some(original),
                None,
            )
        }
        PlanIntentInput::Adopt { squash } => {
            let adoption =
                crate::squash_adoption::read(registry, stores, squash, call, publications).await?;
            (
                Some(ArtifactInput::Exact {
                    artifact: adoption.candidate.clone(),
                }),
                None,
                Some(adoption),
            )
        }
        PlanIntentInput::Recover { from_run } => {
            return crate::recovery_plan::create(
                registry,
                stores,
                &id,
                &meaning,
                crate::recovery_plan::RecoverySelection {
                    selection,
                    current: &admitted,
                    from_run,
                    correction: None,
                },
                progress.reporting(call, publications),
            )
            .await;
        }
        PlanIntentInput::Repair {
            from_run,
            correction_evidence,
        } => {
            let [evidence] = correction_evidence.as_slice() else {
                return Err(publications.error(ErrorCode::Unsupported, "repair.correction-profile"));
            };
            return crate::recovery_plan::create(
                registry,
                stores,
                &id,
                &meaning,
                crate::recovery_plan::RecoverySelection {
                    selection,
                    current: &admitted,
                    from_run,
                    correction: Some(evidence),
                },
                progress.reporting(call, publications),
            )
            .await;
        }
        PlanIntentInput::Baseline {
            state,
            management_scope,
            initialize_authority,
        } => {
            return crate::bootstrap_plan::create(
                command_project,
                &id,
                &meaning,
                crate::bootstrap_plan::BaselineSelection {
                    requested: selection,
                    selected: &admitted,
                    state,
                    management_scope,
                    initialize: *initialize_authority,
                    adoption: None,
                    history_policy: None,
                },
                publications,
                progress,
            )
            .await;
        }
        PlanIntentInput::Restore {
            backup,
            new_writes_policy,
        } => {
            return crate::restore_plan::create(
                command_project,
                crate::restore_plan::RestoreSelection {
                    requested: selection,
                    selected: &admitted,
                    backup,
                    policy: new_writes_policy,
                },
                &id,
                meaning,
                publications,
                progress,
            )
            .await;
        }
        _ => return Err(publications.error(ErrorCode::Unsupported, "plan.intent")),
    };
    let (candidate_ref, alias) = match &to {
        Some(ArtifactInput::Exact { artifact }) => (artifact.clone(), None),
        Some(ArtifactInput::Registered {
            id,
            expected_revision,
        }) if matches!(input.intent, PlanIntentInput::Forward { .. })
            && id.starts_with("squash:") =>
        {
            let squash = crate::squash_command::show(
                registry,
                stores,
                &OpaqueId(id.clone()),
                call,
                publications,
            )
            .await?;
            if expected_revision.as_ref().is_some_and(|revision| {
                squash.catalog_revision != w::Nullable::Value(revision.clone())
            }) {
                return Err(publications.error(ErrorCode::Conflict, "squash.catalog-revision"));
            }
            (squash.manifest, None)
        }
        Some(reference @ ArtifactInput::Registered { .. }) => {
            let (artifact, observed) =
                crate::artifact_command::resolve(registry, stores, reference, call, publications)
                    .await?;
            (
                artifact,
                observed.map(|row| plan_publication::exact(row.key, row.revision)),
            )
        }
        None => (
            admitted.selected.goal.clone().ok_or_else(|| {
                publications.error(ErrorCode::InvalidInput, "plan.candidate-required")
            })?,
            None,
        ),
    };
    let package = if matches!(input.intent, PlanIntentInput::Forward { .. })
        && candidate_ref.kind == "migra.squash"
    {
        let ArtifactDocument::Squash(manifest) =
            build_artifacts::document(stores, registry, &candidate_ref, call, publications).await?
        else {
            return Err(publications.error(ErrorCode::IntegrityFailed, "squash.bootstrap-closure"));
        };
        Some((
            candidate_ref.clone(),
            crate::squash_bootstrap::route_candidate(&manifest)
                .cloned()
                .ok_or_else(|| {
                    publications.error(ErrorCode::Unsupported, "squash.rewrite-profile")
                })?,
        ))
    } else {
        None
    };
    let candidate_ref = package
        .as_ref()
        .map_or(candidate_ref, |(_, candidate)| candidate.clone());
    let ArtifactDocument::Candidate(candidate) =
        build_artifacts::document(stores, registry, &candidate_ref, call, publications).await?
    else {
        return Err(publications.error(ErrorCode::InvalidInput, "plan.candidate-kind"));
    };
    let expected = CandidateContext::Graph {
        project_id: OpaqueId(stores.project_id().as_str().into()),
        graph_id: admitted.selected.graph.clone(),
    };
    if candidate.context != expected {
        return Err(publications.error(ErrorCode::Conflict, "plan.candidate-graph"));
    }
    let ArtifactDocument::Ir(recipe) =
        build_artifacts::document(stores, registry, &candidate.ir, call, publications).await?
    else {
        return Err(publications.error(ErrorCode::IntegrityFailed, "plan.candidate-recipe"));
    };
    if recipe.context != expected {
        return Err(publications.error(ErrorCode::IntegrityFailed, "plan.recipe-graph"));
    }
    let bootstrap = if matches!(input.intent, PlanIntentInput::Forward { .. }) {
        crate::squash_bootstrap::binding(
            registry,
            stores,
            &candidate_ref,
            &candidate,
            false,
            call,
            publications,
        )
        .await?
    } else {
        None
    };
    if let Some((expected, _)) = &package
        && bootstrap
            .as_ref()
            .is_none_or(|binding| &binding.package != expected)
    {
        return Err(publications.error(ErrorCode::IntegrityFailed, "squash.bootstrap-closure"));
    }
    let lock = lock_command::read_lock(registry, roots, stores, call, publications).await?;
    let locked = &lock.record.payload;
    crate::lock_file::check(registry, stores, roots, locked, call, publications)?;
    if candidate.lock != *locked {
        return Err(publications.error(ErrorCode::Conflict, "plan.candidate-lock"));
    }
    let runtime = lock_command::active_runtime(roots, &lock.document, call, publications)?;
    if stores
        .observe_resource(
            &ResourceSubject::RuntimeBytes {
                requirement: runtime.requirement().clone(),
            },
            call,
        )?
        .is_none_or(|record| !matches!(record.state, ResourceState::Available {}))
    {
        return Err(publications.error(ErrorCode::NotFound, "plan.retained-runtime"));
    }
    if route != crate::execution_profile::Route::Postgres
        || !matches!(
            admitted.declaration.selector,
            SourceSelector::PostgresqlSchemas(_)
        )
        || !matches!(
            admitted.connection.endpoint,
            ConnectionEndpoint::TcpDatabase {
                tls: TlsPolicy::VerifyFull { .. } | TlsPolicy::Disabled { .. },
                ..
            }
        )
    {
        return Err(publications.error(ErrorCode::Unsupported, "plan.connection-profile"));
    }
    let target_id = w::raw_core::identity(&admitted.selected.target)
        .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "plan.target-selection"))?;
    let scope_id = w::raw_core::identity(&admitted.selected.scope)
        .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "plan.target-selection"))?;
    let target_policy = Arc::new(
        RegisteredConnectionPolicy::load(
            Arc::clone(roots.state()),
            stores.project_id(),
            &target_id,
            &scope_id,
            call,
        )
        .map_err(|error| publications.error(error, "plan.connection-policy"))?,
    );
    let profile = lock
        .document
        .profiles
        .iter()
        .find(|profile| {
            *profile == &target_policy.document().target.profile
                && profile.adapter_id.0
                    == migra_adapter_postgres::PLANNED_POSTGRES_PROFILE.adapter_id
        })
        .ok_or_else(|| publications.error(ErrorCode::Unsupported, "plan.adapter-profile"))?;
    let ArtifactDocument::Adapter(descriptor) =
        build_artifacts::document(stores, registry, &profile.descriptor, call, publications)
            .await?
    else {
        return Err(publications.error(ErrorCode::IntegrityFailed, "plan.adapter-descriptor"));
    };
    if descriptor.adapter_id != profile.adapter_id
        || !descriptor.roles.contains(&w::execution::Role::Inspect)
        || !descriptor.profiles.iter().any(|registered| {
            registered.profile_id == profile.profile_id
                && registered.runtime_manifest == profile.runtime_manifest
        })
        || !lock_command::supports_profile(&runtime.version().reader_profiles, profile)
    {
        return Err(publications.error(ErrorCode::Denied, "plan.adapter-admission"));
    }
    if admitted.target.record.id != admitted.selected.target
        || admitted.scope.id != admitted.selected.scope
    {
        return Err(publications.error(ErrorCode::IntegrityFailed, "plan.target-selection"));
    }
    let operation = crate::plan_lowering::lower(
        registry,
        stores,
        &recipe,
        crate::plan_lowering::LoweringTarget {
            lock: &lock.document,
            adapter: &descriptor,
            profile,
            scope: &admitted.declaration.selector,
        },
        call,
        publications,
    )
    .await?;
    let observed = crate::plan_observation::observe(
        target_policy.clone(),
        host.shared_policy_source(),
        crate::plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration: &admitted,
            scope: scope.artifact(),
            profile,
        },
        operation
            .as_ref()
            .filter(|_| original.is_none() && adoption.is_none()),
        if bootstrap.is_some() {
            crate::plan_observation::ObservationExtent::PrivateBootstrap
        } else {
            crate::plan_observation::ObservationExtent::RegisteredScope
        },
        call,
        publications,
    )
    .await?;
    let (physical_target_id, target_incarnation) =
        crate::plan_observation::identity(&observed, publications)?;
    let key = history(physical_target_id, target_incarnation);
    // An adopted live ledger belongs to its earlier tool, never to a forward
    // operation.
    if let (Some(operation), None, None) = (&operation, &original, &adoption) {
        let ledgers =
            crate::history_input::adopted_ledgers(registry, stores, &key, call, publications)
                .await?;
        if ledgers.iter().any(|ledger| {
            ledger.schema.as_deref() == Some(operation.schema.as_str())
                && ledger.table == operation.name
        }) {
            return Err(publications.error(ErrorCode::Conflict, "plan.ledger-protected"));
        }
    }
    if let Some(binding) = &bootstrap {
        if &binding.profile != profile || &binding.extent != scope.artifact() {
            return Err(publications.error(ErrorCode::Conflict, "squash.bootstrap-target"));
        }
        crate::squash_bootstrap::require_settled(registry, stores, &key, None, call, publications)
            .await?;
    }
    if matches!(&input.intent, PlanIntentInput::Forward { .. })
        && let Some(base) = &candidate.base_candidate
    {
        let base = crate::reverse_plan::retained_base(
            registry,
            stores,
            (&key, scope.artifact()),
            base,
            call,
            publications,
        )
        .await?;
        crate::plan_observation::verify_disjoint_history(
            target_policy.clone(),
            host.shared_policy_source(),
            crate::plan_observation::TargetBoundary {
                project: stores.project_id(),
                registration: &admitted,
                scope: scope.artifact(),
                profile,
            },
            &observed,
            &base,
            call,
            publications,
        )
        .await?;
    }
    let reverse = if let Some(original) = original {
        Some(
            crate::reverse_plan::observe(
                registry,
                stores,
                target_policy.clone(),
                host.shared_policy_source(),
                crate::reverse_plan::ReverseObservation {
                    registration: &admitted,
                    scope: scope.artifact(),
                    profile,
                    source: original,
                    operation: operation.as_ref().ok_or_else(|| {
                        publications.error(ErrorCode::Unsupported, "reverse.original-operation")
                    })?,
                    observed: &observed,
                },
                call,
                publications,
            )
            .await?,
        )
    } else {
        None
    };
    if let Some(adoption) = &adoption {
        crate::squash_adoption::observe(
            stores,
            adoption,
            target_policy.clone(),
            host.shared_policy_source(),
            crate::squash_adoption::AdoptionObservation {
                selected: &admitted,
                extent: scope.artifact(),
                profile,
                observed: &observed,
            },
            call,
            publications,
        )
        .await?;
    }
    let absent_column = if let Some(operation) = operation
        .as_ref()
        .filter(|operation| operation.column.is_some() && reverse.is_none() && adoption.is_none())
    {
        let witness = crate::plan_observation::observe_absent_column(
            target_policy,
            host.shared_policy_source(),
            crate::plan_observation::TargetBoundary {
                project: stores.project_id(),
                registration: &admitted,
                scope: scope.artifact(),
                profile,
            },
            operation,
            &observed,
            call,
            publications,
        )
        .await?;
        let value = serde_json::to_value(witness).map_err(|_| {
            publications.error(ErrorCode::IntegrityFailed, "plan.column-observation")
        })?;
        Some(build_artifacts::freeze(
            registry,
            "migra.data",
            value,
            publications,
        )?)
    } else {
        None
    };
    if frozen_history.is_some_and(|history| history != Some(&key)) {
        return Err(publications.error(ErrorCode::Conflict, "plan.set-history-changed"));
    }
    publications.error_phase = w::Phase::Materialization;
    plan_publication::publish(
        registry,
        stores,
        plan_publication::ReadyPlan {
            request_id: &id,
            meaning,
            requested: selection,
            selected: &admitted,
            candidate: candidate_ref,
            recipe: *recipe,
            operation: operation.filter(|_| reverse.is_none() && adoption.is_none()),
            reverse,
            adoption,
            bootstrap: bootstrap.as_ref().map(|binding| &binding.package),
            metadata_intent: None,
            scope_identity: None,
            restore_relation: None,
            files: None,
            absent_column,
            lock: &lock.record,
            worktree_lock: lock_command::worktree_key(roots),
            runtime: runtime.requirement(),
            schema_bundle: runtime.schema_bundle(),
            profile,
            scope: &scope,
            observed: plan_publication::PlanObservation::Postgres(Box::new(observed)),
            pages: vec![],
            alias,
        },
        call,
        publications,
        progress,
    )
    .await
}

pub async fn show<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    id: &OpaqueId,
    publications: &Publications,
) -> Result<PlanShowData, PortError> {
    show_exact(registry, stores, call, id, None, publications).await
}

pub(crate) async fn show_exact<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    id: &OpaqueId,
    expected_record: Option<&w::ArtifactRef>,
    publications: &Publications,
) -> Result<PlanShowData, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "plan.retained-record");
    w::raw_core::identity::<migra_core::PlanId>(id)
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "plan.id"))?;
    if expected_record.is_none()
        && id.0.starts_with("sha256:")
        && let Some(set) = crate::plan_set::show(registry, stores, call, id, publications).await?
    {
        return Ok(set);
    }
    let index = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: key(id),
            ctx: call.clone(),
        })
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "plan.id"))?;
    if expected_record.is_some_and(|expected| &index.payload != expected) {
        return Err(invalid());
    }
    let bytes = build_artifacts::read(stores, &index.payload, call, publications).await?;
    let decoded = ProtocolCodec::new(registry)
        .verify_artifact(&index.payload, &bytes, build_artifacts::limits())
        .map_err(|_| invalid())?;
    let ArtifactDocument::PlanRecord(record) = decoded.value else {
        return Err(invalid());
    };
    let request = w::raw_core::identity(&record.request_id).map_err(|_| invalid())?;
    if decoded.contract != index.schema
        || &record.id != id
        || &plan_publication::id(&request) != id
        || record.project_id.0 != stores.project_id().as_str()
    {
        return Err(invalid());
    }
    let ArtifactDocument::Plan(manifest) =
        build_artifacts::document(stores, registry, &record.manifest, call, publications).await?
    else {
        return Err(invalid());
    };
    let ArtifactDocument::ExecutionManifest(execution) =
        build_artifacts::document(stores, registry, &manifest.execution, call, publications)
            .await?
    else {
        return Err(invalid());
    };
    if manifest.project_id != record.project_id
        || manifest.candidate != execution.candidate
        || !manifest.bindings.iter().any(|binding| {
            let admission = &execution.admission_target;
            binding.binding_ref == admission.binding
                && binding.binding_revision == admission.binding_revision
                && binding.identity == admission.identity
                && binding.resource == admission.resource_name
                && binding.profile == admission.profile
        })
    {
        return Err(invalid());
    }
    // The profile says whose files an external file plan runs.
    let sql_files = match (&manifest.intent, manifest.bindings.as_slice()) {
        (PlanIntent::ExternalFile { file, .. }, [binding])
            if binding.profile.adapter_id.0
                == migra_adapter_postgres::PLANNED_POSTGRES_PROFILE.adapter_id =>
        {
            let payload =
                crate::sql_file_plan::load(registry, stores, file, call, publications).await?;
            Some(crate::sql_file_plan::view(file, payload).ok_or_else(invalid)?)
        }
        _ => None,
    };
    let mut summary = PlanSummary {
        id: record.id,
        r#ref: record.manifest.clone(),
        intent: match sql_files.as_ref().map(|files| files.direction) {
            Some(w::postgres::Direction::Up) => "sql_forward".into(),
            Some(w::postgres::Direction::Baseline) => "sql_baseline".into(),
            Some(w::postgres::Direction::Down) => "sql_down".into(),
            None => intent(&manifest.intent).into(),
        },
        has_changes: matches!(
            manifest.intent,
            PlanIntent::Baseline { .. }
                | PlanIntent::Down { .. }
                | PlanIntent::Revert { .. }
                | PlanIntent::Adopt { .. }
                | PlanIntent::Prune { .. }
                | PlanIntent::Scope { .. }
                | PlanIntent::Restore { .. }
        ) || !execution.units.is_empty()
            && crate::recovery_plan::original_run(&manifest.intent).is_none(),
        selection: record.selection,
        ready: record.ready_at_creation,
        required_permissions: record.required_permissions,
        diagnostics: record.diagnostics,
    };
    if matches!(manifest.intent, PlanIntent::Prune { .. }) {
        crate::prune_plan::observe(
            registry,
            stores,
            &mut summary,
            &manifest.policy,
            call,
            publications,
        )
        .await?;
    }
    // Plan-time values: the baseline schema and ledgers as observed.
    let planned = |_: &str, provenance: &w::execution::ExternalHistoryProvenance| match provenance {
        w::execution::ExternalHistoryProvenance::OperatorManifest => {
            w::cli::HistorySourceState::Archived
        }
        w::execution::ExternalHistoryProvenance::LiveLedger => w::cli::HistorySourceState::Current,
    };
    let (adoption, external_history) = match &manifest.intent {
        PlanIntent::Baseline { state, .. } if state.kind == crate::bootstrap_plan::ADOPTION => {
            let wrangler = crate::atomic_target::external_file::continued(
                registry,
                stores,
                state,
                None,
                call,
                publications,
            )
            .await?
            .map(|continued| continued.source);
            (
                Some(
                    crate::bootstrap_plan::adoption_view(
                        registry,
                        stores,
                        state,
                        call,
                        publications,
                    )
                    .await?,
                ),
                crate::history_input::view(
                    registry,
                    stores,
                    state,
                    w::cli::HistorySchemaState::Current,
                    planned,
                    wrangler,
                    call,
                    publications,
                )
                .await?,
            )
        }
        // A baseline finds no history.
        PlanIntent::ExternalFile { binding, file } if sql_files.is_some() && binding == file => {
            (None, None)
        }
        // SQL files name the origin of the history they continue. A schema
        // that changed since is not the adopted one.
        PlanIntent::ExternalFile { binding, .. } if sql_files.is_some() => (
            None,
            crate::history_input::view(
                registry,
                stores,
                binding,
                match sql_files.as_ref().map(|files| files.schema_basis) {
                    Some(w::postgres::SchemaBasis::Observed) => w::cli::HistorySchemaState::Unknown,
                    _ => w::cli::HistorySchemaState::Current,
                },
                planned,
                None,
                call,
                publications,
            )
            .await?,
        ),
        // A fixed Wrangler file names the file it runs on the adoption's source.
        PlanIntent::ExternalFile { file, .. } => {
            let [binding] = manifest.bindings.as_slice() else {
                return Err(invalid());
            };
            let w::BindingIdentity::DatabaseGraph { history, .. } = &binding.identity else {
                return Err(invalid());
            };
            let adoption =
                crate::live_status::origin_ref(registry, stores, call, history, publications)
                    .await?
                    .ok_or_else(invalid)?;
            let source = crate::atomic_target::external_file::planned_source(
                registry,
                stores,
                file,
                call,
                publications,
            )
            .await?;
            (
                None,
                crate::history_input::view(
                    registry,
                    stores,
                    &adoption,
                    w::cli::HistorySchemaState::Current,
                    planned,
                    Some(source),
                    call,
                    publications,
                )
                .await?,
            )
        }
        _ => (None, None),
    };
    let external_file = match &manifest.intent {
        PlanIntent::ExternalFile { file, .. } if sql_files.is_none() => Some(
            crate::atomic_target::external_file::view(registry, stores, file, call, publications)
                .await?,
        ),
        _ => None,
    };
    let core = BoundPlanCore {
        plan: record.manifest,
        candidate: manifest.candidate,
        intent: manifest.intent,
        bindings: manifest.bindings,
        plan_inputs: manifest.plan_inputs,
        semantic_secrets: manifest.semantic_secrets,
        conditions: manifest
            .observations
            .into_iter()
            .map(|entry| NamedCondition {
                id: entry.id,
                condition: entry.condition,
            })
            .collect(),
        guard_contracts: manifest.guard_contracts,
        policy: manifest.policy,
        execution: manifest.execution.clone(),
        obligations: manifest.obligations,
        recovery_link: manifest.recovery_link,
        retention: manifest.retention,
    };
    Ok(PlanShowData {
        summary: Nullable::Value(summary),
        core: Nullable::Value(core),
        execution_manifest: Nullable::Value(manifest.execution),
        set: Nullable::Null,
        adoption,
        external_history,
        external_file,
        sql_files,
    })
}

fn intent(value: &PlanIntent) -> &'static str {
    match value {
        PlanIntent::Forward { .. } => "forward",
        PlanIntent::Down { .. } => "down",
        PlanIntent::Revert { .. } => "revert",
        PlanIntent::Recover { .. } => "recover",
        PlanIntent::Adopt { .. } => "adopt",
        // Adoption is stored as a baseline whose state is its fixed evidence.
        PlanIntent::Baseline { state, .. } if state.kind == crate::bootstrap_plan::ADOPTION => {
            "adopt_existing"
        }
        PlanIntent::Baseline { .. } => "baseline",
        PlanIntent::Repair { .. } => "repair",
        PlanIntent::Scope { .. } => "scope",
        PlanIntent::Restore { .. } => "restore",
        PlanIntent::Prune { .. } => "prune",
        PlanIntent::ExternalFile { .. } => "wrangler_forward",
    }
}

pub fn text_lines(view: &PlanShowData) -> Vec<crate::text::Detail> {
    let Nullable::Value(summary) = &view.summary else {
        return Vec::new();
    };
    let mut lines = summary_lines(summary);
    if let Some(adoption) = &view.adoption {
        use crate::text::Detail;
        lines.push(Detail::exact(
            "Physical target",
            adoption.physical_target_id.0.clone(),
        ));
        lines.push(Detail::exact(
            "Baseline schema",
            adoption.schema_ref.digest.0.clone(),
        ));
        if (adoption.wrangler.as_ref()).is_some_and(|wrangler| wrangler.creates_table) {
            lines.push(Detail::Required(
                "The database is empty. Applying creates Wrangler's history table in it.".into(),
            ));
        }
        if adoption.sources.is_empty() {
            lines.push(Detail::Required(
                "No external history. The observed schema is the baseline.".into(),
            ));
        }
        for source in &adoption.sources {
            lines.push(Detail::exact(
                "History source",
                format!(
                    "{} ({} v{}, {})",
                    source.source_id,
                    source.source_type,
                    source.source_format_revision,
                    match source.provenance {
                        w::execution::ExternalHistoryProvenance::OperatorManifest =>
                            "operator manifest",
                        w::execution::ExternalHistoryProvenance::LiveLedger => "live ledger",
                    }
                ),
            ));
        }
    }
    if let Some(files) = &view.external_file {
        wrangler_file_lines(files, &mut lines);
    }
    if let Some(files) = &view.sql_files {
        sql_file_lines(files, &mut lines);
    }
    lines
}

/// The Wrangler files a plan runs, in order.
fn wrangler_file_lines(view: &w::cli::ExternalFileView, lines: &mut Vec<crate::text::Detail>) {
    use crate::text::Detail;
    use w::cli::CascadeAction;
    for file in &view.files {
        lines.push(Detail::exact("Wrangler file", file.name.clone()));
        lines.push(Detail::exact("SHA-256", file.sha256.clone()));
        lines.push(Detail::exact("Statements", file.statement_count.0.clone()));
        lines.push(Detail::exact("History row", file.ledger_id.0.clone()));
        for pair in &file.cascades {
            let action = match pair.action {
                CascadeAction::Cascade => "deletes rows of",
                CascadeAction::SetNull | CascadeAction::SetDefault => "clears references in",
            };
            let (parent, child) = (&pair.parent, &pair.child);
            lines.push(Detail::Required(if pair.allowed {
                format!("Dropping {parent} {action} {child}, which this plan allows.")
            } else {
                format!("Dropping {parent} must not change {child}, or nothing is applied.")
            }));
        }
    }
}

/// The files a plan runs and the whole text it sends.
fn sql_file_lines(view: &w::cli::SqlFilesView, lines: &mut Vec<crate::text::Detail>) {
    use crate::text::Detail;
    use w::postgres::SchemaBasis;
    let table = &view.table;
    lines.push(Detail::exact("History source", view.source_id.clone()));
    lines.push(Detail::exact(
        "History table",
        table.schema.as_ref().map_or_else(
            || table.table.clone(),
            |schema| format!("{schema}.{}", table.table),
        ),
    ));
    for table in &view.version_tables {
        let name = format!("{}.{}.{}", table.schema, table.table, table.column);
        lines.push(Detail::exact("Version table", name));
    }
    lines.push(Detail::exact("Search path", view.search_path.join(", ")));
    if let Some(lock) = &view.lock {
        lines.push(Detail::exact("Advisory lock", lock.clone()));
    }
    lines.push(Detail::exact(
        "Time limit",
        format!("{} seconds", view.timeout_seconds),
    ));
    lines.push(Detail::Required(
        match view.schema_basis {
            SchemaBasis::Adopted => "The schema matches the adopted one.",
            SchemaBasis::AdoptedWithoutPrivileges => {
                "The schema matches the adopted one. The adoption recorded no owners or \
                 privileges, so this plan fixes the current ones."
            }
            SchemaBasis::LastFile => "The schema is the one the last SQL file left.",
            SchemaBasis::Observed => {
                "Migra last changed this database in another way, so this plan fixes the \
                 current schema."
            }
            SchemaBasis::Empty => {
                "The schema is empty. The file is the baseline and stands for every version \
                 up to its own."
            }
        }
        .into(),
    ));
    if view.direction == w::postgres::Direction::Down {
        lines.push(Detail::Required(
            "This plan undoes SQL files. Migra does not check what their SQL deletes, and \
             deleted data does not come back. Applying it needs --allow-data-loss."
                .into(),
        ));
    }
    for file in &view.files {
        lines.push(Detail::exact("SQL file", file.name.clone()));
        if let Some(reverts) = &file.reverts {
            lines.push(Detail::exact("Applied by run", reverts.run_id.0.clone()));
            lines.push(Detail::exact(
                "Version after undoing it",
                reverts.version.clone(),
            ));
        }
        lines.push(Detail::exact("SHA-256", file.sha256.clone()));
        lines.push(Detail::exact("Statements", file.statement_count.0.clone()));
        lines.push(Detail::Required(format!(
            "SQL from line {} of the file:",
            file.line.0
        )));
        // JSON output keeps every character.
        lines.extend(
            file.sql
                .lines()
                .map(|line| Detail::exact("", line.replace('\t', "    "))),
        );
        for check in &file.checks {
            sql_check_lines(check, lines);
        }
    }
}

fn sql_check_lines(check: &w::postgres::MigrationCheck, lines: &mut Vec<crate::text::Detail>) {
    use crate::text::Detail;
    use w::{
        postgres::{CheckOutcome, DeferredReason},
        sql_source::CheckPhase,
    };
    let when = match check.when {
        CheckPhase::Before => "before",
        CheckPhase::After => "after",
    };
    let name = &check.name;
    lines.push(Detail::exact(
        "Check",
        format!("{name}, {when} the file runs"),
    ));
    lines.push(Detail::Required(match &check.planned {
        CheckOutcome::Passed {} => "It passed when planned. Applying asks it again.".into(),
        CheckOutcome::Failed {} => {
            "It failed when planned. The plan cannot be applied while it does.".into()
        }
        CheckOutcome::Error { reason } => {
            format!("It gave no answer when planned: {reason}. Without one nothing is applied.")
        }
        CheckOutcome::Deferred { reason } => match reason {
            DeferredReason::AfterEffect => "Not asked yet: it looks at what the file does.",
            DeferredReason::LaterFile => {
                "Not asked yet: it looks at what the files before this one do."
            }
            DeferredReason::TimeLimit => {
                "Not answered when planned: there was not enough time. Applying asks it again."
            }
        }
        .into(),
    }));
    lines.extend((check.sql.lines()).map(|line| Detail::exact("", line.replace('\t', "    "))));
}

pub(crate) fn summary_lines(summary: &PlanSummary) -> Vec<crate::text::Detail> {
    use crate::text::Detail;
    let mut lines = Vec::new();
    if let BoundSelectionView::Database { selection } = &summary.selection {
        if let Some(environment) = &selection.requested.env {
            lines.push(Detail::exact("Environment", environment.clone()));
        }
        lines.push(Detail::exact("Target", selection.target_ref.0.clone()));
        lines.push(Detail::exact("Scope", selection.scope_id.0.clone()));
    }
    lines.push(Detail::exact("Plan", summary.id.0.clone()));
    lines.push(Detail::Required(
        match (summary.ready, summary.has_changes) {
            (false, _) => "Blocked when planned",
            (true, true) => "Ready when planned. Changes pending.",
            (true, false) => "Ready when planned. No changes.",
        }
        .into(),
    ));
    lines
}
