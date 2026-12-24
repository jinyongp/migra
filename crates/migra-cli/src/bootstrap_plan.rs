//! PostgreSQL authority creation is a fixed, metadata-only operation.
use crate::{
    build_artifacts as objects, environment_outcome::Progress,
    initialization_command::Publications, lock_command, plan_observation, plan_publication,
    plan_selection::RegisteredSelection,
};
use migra_adapter_postgres::{catalog, history::AdoptionExpectation};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, ArtifactRef, Nullable, OpaqueId,
    cli::{
        BoundSelectionView, PlanCreateData, PlanRecord, PlanRecordKind, SelectionInput,
        SelectionResolved, TargetState,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, ContractId},
    domain as d, execution as x,
    protocol::FrozenProtocolArtifact,
    registry::BuiltinRegistry,
    storage::{ProjectRecordKey, ResourceState, ResourceSubject},
};
use migra_core::{self as c, ErrorCode};
use migra_host::{
    authorization::AuthorizationFault, connection_policy::RegisteredConnectionPolicy,
    local_authorization::LocalAuthorizationFault, local_roots::RegisteredLocalRoots,
};
use migra_store::management::LocalManagementStore;
use serde_json::{Value, json};
use std::sync::Arc;

pub(crate) struct Admission {
    pub lock: lock_command::RegisteredLock,
    pub policy: Arc<RegisteredConnectionPolicy>,
    pub profile: d::FixedRuntimeProfileRef,
    pub runtime: migra_release::RuntimeReleaseIdentity,
    pub scope: FrozenProtocolArtifact,
}

pub(crate) struct BootstrapExecution<'a> {
    pub summary: &'a w::cli::PlanSummary,
    pub plan: &'a d::BoundPlanCore,
    pub request_id: &'a OpaqueId,
    pub meaning: &'a w::Digest,
    pub original: Option<&'a crate::run_store::StoredRun>,
    pub recovering: bool,
}

pub(crate) async fn apply<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    original_run: BootstrapExecution<'_>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<w::cli::RunData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let crate::local_project_session::ProjectCommand {
        registry,
        stores,
        context: ctx,
        host,
    } = *command_project;
    let BootstrapExecution {
        summary,
        plan,
        request_id,
        meaning,
        original,
        recovering,
    } = original_run;
    use crate::run_store;
    use migra_adapter_postgres::{
        inspection::{BootstrapPreparation, PostgresBootstrapper, PostgresInspector},
        ledger::BootstrapMode,
    };
    use migra_app::execution::{
        AuthorityBootstrapRequest, AuthorityBootstrapper, BootstrapReport, CredentialLease,
    };
    use x::RetainedRunState as State;
    let call = &ctx.call;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "baseline.original-plan");
    let now = || {
        migra_host::clock::observe()
            .map(|stamp| d::Timestamp(stamp.utc.as_str().into()))
            .map_err(|_| publications.error(ErrorCode::Unavailable, "baseline.clock"))
    };
    let BoundSelectionView::Database { selection } = &summary.selection else {
        return Err(invalid());
    };
    let d::PlanIntent::Baseline {
        state,
        management_scope,
        initialize_authority: true,
    } = &plan.intent
    else {
        return Err(invalid());
    };
    let current = crate::plan_selection::read(
        registry,
        stores,
        ctx,
        host.authorization(),
        &selection.requested,
        publications,
    )
    .await?;
    let ArtifactDocument::ExecutionManifest(execution) =
        objects::document(stores, registry, &plan.execution, call, publications).await?
    else {
        return Err(invalid());
    };
    let ArtifactDocument::ExecutionRuntimeClosure(runtime) = objects::document(
        stores,
        registry,
        &execution.runtime_closure,
        call,
        publications,
    )
    .await?
    else {
        return Err(invalid());
    };
    let admitted = admit(
        registry,
        stores,
        host.roots(),
        &current,
        if recovering {
            BaselineMode::Recover(&runtime)
        } else {
            BaselineMode::Initialize
        },
        call,
        publications,
    )
    .await?;
    let protocol = w::protocol::ProtocolCodec::new(registry);
    let manifest_bytes = objects::read(stores, &plan.policy, call, publications).await?;
    let ArtifactDocument::AuthorityBootstrap(manifest) = protocol
        .verify_artifact(&plan.policy, &manifest_bytes, objects::limits())
        .map_err(|_| invalid())?
        .value
    else {
        return Err(invalid());
    };
    let policy = admitted.policy.document();
    let Some(grant) = &policy.bootstrap else {
        return Err(invalid());
    };
    let Some(x::ObservedTargetIdentity::Database {
        physical_target_id,
        target_incarnation: None,
        authority_presence: x::AuthorityPresence::Absent,
    }) = &policy.target.expected_identity
    else {
        return Err(invalid());
    };
    // Version 2 fixes adoption evidence as `state`; the bootstrap candidate and
    // absence proof stay the original target observation named by it.
    let (candidate, adopted) = match &manifest.adoption {
        None if manifest.bootstrap_version == 1 => (state.clone(), None),
        Some(premise) if manifest.bootstrap_version == 2 && &premise.evidence == state => {
            let ArtifactDocument::AdoptionEvidence(adopted) =
                objects::document(stores, registry, state, call, publications).await?
            else {
                return Err(invalid());
            };
            if &adopted.physical_target_id != physical_target_id
                || adopted.intended_incarnation != manifest.intended_incarnation
                || adopted.context != manifest.context
                || adopted.management_scope != manifest.management_scope
                || adopted.schema != premise.schema
                || adopted.profile != admitted.profile
                || adopted.target != policy.target
                || (adopted.external_history_ref.is_none() && !premise.ledgers.is_empty())
            {
                return Err(publications.error(ErrorCode::Conflict, "adoption.original-evidence"));
            }
            (adopted.authority_absence.clone(), Some(adopted))
        }
        _ => return Err(invalid()),
    };
    if &manifest.management_scope != admitted.scope.artifact()
        || manifest.management_scope != management_scope.value
        || manifest.intended_incarnation != grant.incarnation
        || manifest.context.project_id.0 != stores.project_id().as_str()
        || manifest.context.scope_id != current.selected.scope
        || manifest.context.graph_id.as_ref() != Some(&current.selected.graph)
        || policy.target.binding != current.target.payload
        || policy.target.binding_revision != current.target.revision
        || selection.target_binding_revision != current.target.revision
        || selection.scope_revision != current.scope.revision
        || selection.binding_id
            != current
                .selected
                .binding
                .as_ref()
                .map_or(Nullable::Null, |(id, _)| Nullable::Value(id.clone()))
        || selection.binding_revision
            != current
                .selected
                .binding
                .as_ref()
                .map_or(Nullable::Null, |(_, revision)| {
                    Nullable::Value(revision.clone())
                })
        || runtime.project_lock != admitted.lock.record.payload
        || &runtime.requirement != admitted.runtime.requirement()
        || &runtime.schema_bundle != admitted.runtime.schema_bundle()
        || runtime.providers
            != [
                admitted.profile.descriptor.clone(),
                admitted.profile.runtime_manifest.clone(),
            ]
        || execution.admission_target.profile != admitted.profile
        || execution.candidate != candidate
        || !execution.units.is_empty()
    {
        return Err(publications.error(ErrorCode::Conflict, "baseline.original-binding"));
    }
    // The adopted business schema. The bootstrapper compares it again inside
    // its transaction; the early check below only avoids starting a run.
    let adoption_schema = match &adopted {
        Some(adopted) => {
            // The schema keeps its catalog in pages.
            let (schema, _) =
                crate::data_pages::read(stores, registry, &adopted.schema, call, publications)
                    .await?;
            if !schema["catalog"].is_object() {
                return Err(invalid());
            }
            Some(schema)
        }
        None => None,
    };
    // Fixed ledgers are compared again inside the bootstrap transaction. A
    // ledger outside the registered schemas needs the same policy file.
    let (ledgers, allowed) = match &adopted {
        Some(adopted) => {
            let (frozen, digest) =
                crate::history_input::frozen_ledgers(registry, stores, adopted, call, publications)
                    .await?;
            let allowed = match &digest {
                Some(digest) => match admitted
                    .policy
                    .external_history(&current.selected.graph, call)
                    .map_err(|code| publications.error(code, "adoption.history-policy"))?
                {
                    Some(allowance) if &allowance.digest == digest => allowance
                        .tables
                        .into_iter()
                        .map(|table| migra_adapter_postgres::history::AllowedLedger {
                            schema: table.schema,
                            table: table.table,
                            columns: table.columns,
                        })
                        .collect(),
                    _ => {
                        return Err(
                            publications.error(ErrorCode::Conflict, "adoption.history-policy")
                        );
                    }
                },
                None => vec![],
            };
            let ledgers = frozen
                .into_iter()
                .map(|ledger| {
                    let definition = &ledger.definition;
                    let observed = migra_app::execution::ObservedLedger {
                        source_id: ledger.spec.source_id.clone(),
                        definition: migra_app::execution::LedgerDefinition {
                            schema: definition["schema"].as_str().map(str::to_owned),
                            table: definition["table"].as_str()?.to_owned(),
                            columns: definition["columns"]
                                .as_array()?
                                .iter()
                                .map(|column| {
                                    Some(migra_app::execution::ObservedLedgerColumn {
                                        name: column["name"].as_str()?.to_owned(),
                                        declared_type: column["declared_type"].as_str()?.to_owned(),
                                        not_null: column["not_null"].as_bool()?,
                                    })
                                })
                                .collect::<Option<_>>()?,
                            key: serde_json::from_value(definition["key"].clone()).ok()?,
                            attributes: serde_json::from_value(definition["attributes"].clone())
                                .ok()?,
                        },
                        rows: crate::history_input::cells(&ledger.rows)?,
                    };
                    Some((ledger.spec, observed))
                })
                .collect::<Option<Vec<_>>>()
                .ok_or_else(invalid)?;
            (ledgers, allowed)
        }
        None => (vec![], vec![]),
    };
    if let Some(schema) = &adoption_schema
        && !recovering
    {
        // A changed ledger is refused before a run exists, like the schema.
        if !ledgers.is_empty() {
            let observed = plan_observation::observe_ledgers(
                admitted.policy.clone(),
                host.shared_policy_source(),
                plan_observation::TargetBoundary {
                    project: stores.project_id(),
                    registration: &current,
                    scope: &manifest.management_scope,
                    profile: &admitted.profile,
                },
                ledgers.iter().map(|(spec, _)| spec.clone()).collect(),
                allowed.clone(),
                call,
                publications,
            )
            .await;
            let same = match observed {
                Ok(observed) => observed
                    .iter()
                    .eq(ledgers.iter().map(|(_, expected)| expected)),
                // A missing table or changed column type refuses the read.
                Err(error) if error.code == ErrorCode::Conflict => false,
                Err(error) => return Err(error),
            };
            if !same {
                return Err(publications.error(ErrorCode::Conflict, "adoption.schema-drift"));
            }
        }
        let observed = plan_observation::observe(
            admitted.policy.clone(),
            host.shared_policy_source(),
            plan_observation::TargetBoundary {
                project: stores.project_id(),
                registration: &current,
                scope: &manifest.management_scope,
                profile: &admitted.profile,
            },
            None,
            plan_observation::ObservationExtent::RelationColumns,
            call,
            publications,
        )
        .await?;
        // Present authority is left to the bootstrapper, which returns the
        // original record or a conflict.
        if matches!(
            &observed.inspection.actual_identity,
            c::IdentityObservation::Observed { value, .. } if matches!(
                value.as_ref(),
                c::ObservedTargetIdentity::Database {
                    authority_presence: c::AuthorityPresence::Absent,
                    ..
                }
            )
        ) && (observed.relation_columns.as_ref() != Some(&schema["schemas"])
            || !observed
                .catalog
                .as_ref()
                .is_some_and(|live| catalog::same_schema(live, &schema["catalog"])))
        {
            return Err(publications.error(ErrorCode::Conflict, "adoption.schema-drift"));
        }
    }
    let physical = physical_target_id.clone();
    let inspected_target = policy.target.clone();
    let run_id = run_store::run_id(request_id);
    let operation = w::raw_core::identity(&run_id).map_err(|_| invalid())?;
    let mut run = if let Some(original) = original {
        if original.run.plan != plan.plan
            || original.run.runtime != execution.runtime_closure
            || &original.run.request_id != request_id
            || &original.run.meaning_digest != meaning
            || original.run.run_id != run_id
            || if recovering {
                !run_store::uncertain(&original.run.state)
            } else {
                !matches!(original.run.state, State::Reserved {})
            }
        {
            return Err(publications.error(ErrorCode::Conflict, "baseline.original-run"));
        }
        original.run.clone()
    } else {
        if recovering {
            return Err(invalid());
        }
        let time = now()?;
        let effect = w::codec::sha256(plan.plan.digest.0.as_bytes());
        x::RetainedRun {
            kind: x::RetainedRunKind::Run,
            format_revision: 1,
            project_id: manifest.context.project_id.clone(),
            run_id: run_id.clone(),
            request_id: request_id.clone(),
            meaning_digest: meaning.clone(),
            plan_id: summary.id.clone(),
            plan: plan.plan.clone(),
            runtime: execution.runtime_closure,
            attempt_id: OpaqueId(format!(
                "bootstrap:{}",
                &w::codec::sha256(run_id.0.as_bytes()).0[7..]
            )),
            effect_id: Some(OpaqueId(format!("initialize-authority:{}", &effect.0[7..]))),
            accepted_at: time.clone(),
            updated_at: time,
            state: State::Reserved {},
            previous: None,
        }
    };
    let receipt = objects::freeze(
        registry,
        "migra.plan_run_receipt",
        json!(x::PlanRunReceipt {
            kind: x::PlanRunReceiptKind::Receipt,
            format_revision: 1,
            request_id: run.request_id.clone(),
            meaning_digest: run.meaning_digest.clone(),
            plan: run.plan.clone(),
            runtime: run.runtime.clone(),
            run_id: run.run_id.clone(),
            attempt_id: run.attempt_id.clone(),
            effect_id: run.effect_id.clone(),
            authority_revision: Some(w::UInt64Decimal("1".into())),
            authority_bootstrap: Some(plan.policy.clone()),
        }),
        publications,
    )?;
    let bootstrap_record = w::raw_core::bootstrap_record(
        &x::BootstrapRecord {
            binding: x::BootstrapBinding {
                target: inspected_target,
                observed_physical_target_id: physical.clone(),
                intended_incarnation: manifest.intended_incarnation.clone(),
                context: manifest.context.clone(),
                candidate: candidate.clone(),
                plan: plan.plan.clone(),
                request_id: run.request_id.clone(),
                meaning_digest: run.meaning_digest.clone(),
            },
            physical_target_id: physical,
            target_incarnation: manifest.intended_incarnation.clone(),
            run_id: run_id.clone(),
            creation_receipt: receipt.artifact().clone(),
            authority_revision: w::Revision("1".into()),
            created_at: run.accepted_at.clone(),
        },
        "migra/execution_request_meaning/1/jcs-rfc8785-v1",
        &mut w::raw_core::ValueBudget {
            nodes: 4096,
            max_depth: 32,
            string_bytes: 65_536,
        },
    )
    .map_err(|_| invalid())?;
    let binding = bootstrap_record.binding.clone();
    let effect = w::raw_core::identity(run.effect_id.as_ref().ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    let authority_manifest = w::raw_core::artifact(&plan.policy).map_err(|_| invalid())?;
    let absence = w::raw_core::artifact(&candidate).map_err(|_| invalid())?;
    let adoption = adopted
        .is_some()
        .then(|| w::raw_core::artifact(state))
        .transpose()
        .map_err(|_| invalid())?;
    let (prepared, lease) = plan_observation::prepare(
        admitted.policy,
        host.shared_policy_source(),
        plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration: &current,
            scope: &manifest.management_scope,
            profile: &admitted.profile,
        },
        vec![],
        plan_observation::Access::Bootstrap(&binding),
        call,
        publications,
    )
    .await?;
    let time = |_: &CallContext| {
        migra_host::clock::observe()
            .map(|stamp| stamp.utc)
            .map_err(|_| invalid())
    };
    let issue = |failure: migra_adapter_postgres::inspection::InspectionFailure,
                 _: &CallContext| {
        let detail = match failure {
            migra_adapter_postgres::inspection::InspectionFailure::AdoptionDrift => {
                "adoption.schema-drift"
            }
            _ => "baseline.postgresql",
        };
        publications.error(failure.code(), detail)
    };
    let inspector = PostgresInspector::new(
        prepared.registration,
        &*prepared.authority,
        &prepared.codec,
        &time,
        &issue,
    )
    .map_err(|error| issue(error, call))?;
    let bootstrapper = PostgresBootstrapper::new(
        &inspector,
        BootstrapPreparation {
            original: bootstrap_record.clone(),
            manifest: authority_manifest.clone(),
            expected_absence_evidence: absence.clone(),
            creation_effect_id: effect.clone(),
            authority_format: w::raw_core::schema(&manifest.authority_format)
                .map_err(|_| invalid())?,
            mode: if recovering {
                BootstrapMode::Recover
            } else {
                BootstrapMode::Create
            },
            adoption: adoption_schema.map(|schema| AdoptionExpectation {
                catalog: schema["catalog"].clone(),
                ledgers,
                allowed,
                others: vec![],
            }),
        },
        &protocol,
        &manifest_bytes,
        objects::limits(),
    )
    .map_err(|error| issue(error, call))?;
    let mut fences = vec![
        plan_publication::exact(
            admitted.lock.record.key.clone(),
            admitted.lock.record.revision,
        ),
        plan_publication::exact(
            ProjectRecordKey::Target {
                id: current.selected.target.clone(),
            },
            current.target.revision.clone(),
        ),
    ];
    let worktree_lock = lock_command::worktree_key(host.roots());
    if worktree_lock != admitted.lock.record.key {
        fences.push(w::storage::ProjectReadCondition {
            key: worktree_lock,
            expected: w::storage::ExpectedRevision::Absent {},
        });
    }
    if let Some((id, revision)) = &current.selected.environment {
        fences.push(plan_publication::exact(
            ProjectRecordKey::Environment { id: id.clone() },
            revision.clone(),
        ));
    }
    if let Some((id, revision)) = &current.selected.binding {
        fences.push(plan_publication::exact(
            ProjectRecordKey::Binding { id: id.clone() },
            revision.clone(),
        ));
    }
    let dispatched;
    let source = if recovering {
        original.ok_or_else(invalid)?
    } else {
        objects::publish(
            stores,
            registry,
            &operation,
            &receipt,
            call,
            publications,
            progress,
        )
        .await?;
        let reserved;
        let started = if let Some(original) = original {
            original
        } else {
            reserved = run_store::reserve(
                registry,
                stores,
                &run,
                fences.clone(),
                call,
                publications,
                progress,
            )
            .await?;
            &reserved
        };
        run.state = State::Dispatching {};
        run.updated_at = now()?;
        dispatched = run_store::store(
            registry,
            stores,
            &run,
            Some(started),
            fences,
            progress.reporting(call, publications),
        )
        .await?;
        &dispatched
    };
    progress.effect = Some(w::EffectStatus::Unknown);
    match bootstrapper
        .initialize_authority(AuthorityBootstrapRequest {
            ctx: &prepared.call,
            auth: &prepared.auth,
            actor: &prepared.actor,
            binding,
            bootstrap_manifest: authority_manifest,
            expected_authority: c::ExpectedRevision::Absent,
            expected_absence_evidence: absence,
            creation_effect_id: effect,
            credential: Some(CredentialLease {
                auth: &prepared.secret_auth,
                lease,
            }),
            adoption,
        })
        .await
    {
        BootstrapReport::Confirmed { record, .. } | BootstrapReport::Existing { record, .. }
            if record == bootstrap_record =>
        {
            run.state = State::Committed {
                receipt: receipt.artifact().clone(),
            };
            run.updated_at = now()?;
            let result = run_store::store(
                registry,
                stores,
                &run,
                Some(source),
                vec![],
                progress.reporting(call, publications),
            )
            .await;
            let stored = match result {
                Ok(stored) => stored,
                Err(error) if error.code == ErrorCode::Conflict => {
                    run_store::read(registry, stores, &run_id, call, publications)
                        .await?
                        .filter(|winner| {
                            run_store::same_attempt(&winner.run, &run)
                                && winner.run.state == run.state
                        })
                        .ok_or(error)?
                }
                Err(error) => return Err(error),
            };
            progress.completed = true;
            progress.effect = Some(w::EffectStatus::Complete);
            run_store::project(registry, stores, &stored, recovering, call, publications).await
        }
        BootstrapReport::Rejected { error }
            if !recovering
                && matches!(
                    error.code,
                    ErrorCode::Denied
                        | ErrorCode::Conflict
                        | ErrorCode::InvalidInput
                        | ErrorCode::Unsupported
                ) =>
        {
            run.state = State::Rejected {
                error: Box::new(migra_app::project_requests::retain_port_error(
                    &error,
                    publications.wire(&error),
                )),
            };
            run.updated_at = now()?;
            run_store::store(
                registry,
                stores,
                &run,
                Some(source),
                vec![],
                progress.reporting(call, publications),
            )
            .await?;
            progress.effect = Some(w::EffectStatus::None);
            Err(error)
        }
        BootstrapReport::Rejected { error } => Err(PortError {
            retry: c::Retry::ReconcileFirst,
            ..error
        }),
        _ => Err(PortError {
            retry: c::Retry::ReconcileFirst,
            ..publications.error(ErrorCode::Unavailable, "baseline.original-outcome")
        }),
    }
}

pub(crate) enum BaselineMode<'a> {
    Observe,
    Initialize,
    Recover(&'a x::ExecutionRuntimeClosure),
}

pub(crate) async fn admit<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    selection: &RegisteredSelection,
    mode: BaselineMode<'_>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Admission, PortError> {
    let initialize = !matches!(mode, BaselineMode::Observe);
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "baseline.original-scope");
    let target = w::raw_core::identity(&selection.selected.target).map_err(|_| invalid())?;
    let scope = w::raw_core::identity(&selection.selected.scope).map_err(|_| invalid())?;
    let policy = Arc::new(
        RegisteredConnectionPolicy::load(
            roots.state().clone(),
            stores.project_id(),
            &target,
            &scope,
            call,
        )
        .map_err(|code| publications.error(code, "baseline.connection-policy"))?,
    );
    if initialize
        && !policy
            .document()
            .bootstrap
            .as_ref()
            .is_some_and(|grant| grant.graph_id == selection.selected.graph)
    {
        return Err(publications.error(ErrorCode::Denied, "baseline.authority-grant"));
    }
    let profile = policy.document().target.profile.clone();
    let scope = objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(&selection.declaration.selector).map_err(|_| invalid())?,
        publications,
    )?;
    let lock = lock_command::read_lock(registry, roots, stores, call, publications).await?;
    if !lock.document.profiles.contains(&profile)
        || lock_command::file_status(roots, &lock.record.payload, call, publications)?
            != w::ConditionStatus::Satisfied
    {
        return Err(publications.error(ErrorCode::Conflict, "baseline.locked-profile"));
    }
    let runtime = match mode {
        BaselineMode::Recover(closure) => {
            lock_command::recovery_runtime(
                stores,
                roots,
                &lock.document,
                closure,
                call,
                publications,
            )
            .await?
        }
        _ => lock_command::active_runtime(roots, &lock.document, call, publications)?,
    };
    let ArtifactDocument::Adapter(adapter) =
        objects::document(stores, registry, &profile.descriptor, call, publications).await?
    else {
        return Err(invalid());
    };
    if adapter.adapter_id != profile.adapter_id
        || profile.adapter_id.0 != migra_adapter_postgres::PLANNED_POSTGRES_PROFILE.adapter_id
        || if initialize {
            !adapter.roles.contains(&x::Role::Bootstrap)
        } else {
            !adapter.roles.contains(&x::Role::Inspect) || !adapter.roles.contains(&x::Role::Execute)
        }
        || !adapter.profiles.iter().any(|registered| {
            registered.profile_id == profile.profile_id
                && registered.runtime_manifest == profile.runtime_manifest
        })
        || !lock_command::supports_profile(&runtime.version().reader_profiles, &profile)
    {
        return Err(publications.error(ErrorCode::Denied, "baseline.profile-admission"));
    }
    if !stores
        .observe_resource(
            &ResourceSubject::RuntimeBytes {
                requirement: runtime.requirement().clone(),
            },
            call,
        )?
        .is_some_and(|entry| matches!(entry.state, ResourceState::Available {}))
    {
        return Err(publications.error(ErrorCode::NotFound, "baseline.retained-runtime"));
    }
    Ok(Admission {
        lock,
        policy,
        profile,
        runtime,
        scope,
    })
}

pub(crate) struct BaselineSelection<'a> {
    pub requested: &'a SelectionInput,
    pub selected: &'a RegisteredSelection,
    pub state: &'a ArtifactRef,
    pub management_scope: &'a ArtifactRef,
    pub initialize: bool,
    /// External history sources of an adoption; `None` for a plain baseline.
    pub adoption: Option<Vec<crate::history_input::PreparedSource>>,
    /// Digest of the external history policy that admitted live ledgers.
    pub history_policy: Option<w::Digest>,
}

pub(crate) const ADOPTION: &str = "migra.adoption_evidence";

/// Establish the business schema the applied Wrangler run left: replay the
/// applied files on an empty shadow, or load the schema snapshot the deploy
/// manifest names. Either way it must be the live business schema.
#[allow(clippy::too_many_arguments)]
async fn wrangler_schema<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    (physical, scope): (Option<&str>, &str),
    resolved: &crate::history_wrangler::Resolved<'_>,
    prepared: &crate::history_wrangler::Prepared,
    observed: &crate::history_wrangler::Observed,
    files: &[crate::history_input::Captured<Vec<u8>>],
    (business, ledgers): (&migra_sqlite_schema::catalog::Catalog, &[String]),
    publications: &Publications,
) -> Result<crate::history_wrangler::SchemaBasis, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    use crate::history_wrangler as h;
    let drift = || publications.error(ErrorCode::Conflict, "adoption.wrangler-schema");
    let applied = &prepared.files[..observed.applied];
    let reference = prepared
        .manifest
        .as_ref()
        .and_then(|(manifest, _)| manifest.schema_ref.clone());
    if let Some(reference) = reference {
        let invalid = || publications.history_input(h::SCHEMA_REF, "schema-ref");
        let ArtifactDocument::Data(saved) = objects::document(
            command_project.stores,
            command_project.registry,
            &reference,
            &command_project.context.call,
            publications,
        )
        .await?
        else {
            return Err(invalid());
        };
        let (saved, _) = crate::data_pages::join(
            command_project.stores,
            command_project.registry,
            serde_json::json!(*saved),
            &command_project.context.call,
            publications,
        )
        .await?;
        let snapshot = h::snapshot(&saved).ok_or_else(invalid)?;
        // The snapshot must be of this target, scope, ledger and run.
        if Some(snapshot.physical_target_id.as_str()) != physical
            || snapshot.scope_id != scope
            || !snapshot
                .table
                .eq_ignore_ascii_case(&resolved.selected.table)
            || snapshot.applied != applied
        {
            return Err(publications.history_input(h::SCHEMA_REF, "schema-ref-mismatch"));
        }
        // `inspect` leaves out only the Wrangler ledger; ledgers this adoption
        // maps leave the snapshot too.
        if !h::same_schema(&snapshot.catalog.business(ledgers), business) {
            return Err(drift());
        }
        return Ok(h::SchemaBasis::Snapshot(reference));
    }
    let bytes = h::applied_bytes(files, observed.applied).ok_or_else(|| {
        publications.error(ErrorCode::IntegrityFailed, "adoption.history-capture")
    })?;
    let replayed = h::replay(&bytes, &resolved.selected.table, publications)?;
    if !h::same_schema(&replayed, business) {
        return Err(drift());
    }
    Ok(h::SchemaBasis::Replayed)
}

pub(crate) struct AdoptionSelection<'a> {
    pub requested: &'a SelectionInput,
    pub selected: &'a RegisteredSelection,
    /// Readers add sources; with no source or input the baseline adopts schema only.
    pub sources: Vec<crate::history_input::PreparedSource>,
    /// Ledger locations, columns and scalar types requested by registered readers.
    pub ledgers: Vec<migra_app::execution::LedgerObservationSpec>,
    /// Captured operator manifests, table maps and SQLx files.
    pub inputs: crate::history_input::HistoryInputs,
    /// The SQLx ledger request and the forward files found for it, if a
    /// migrations directory was given.
    pub sqlx: Option<(
        &'a w::cli::SqlxHistoryInput,
        Option<Vec<crate::history_sqlx::Found>>,
    )>,
    /// The registered D1 database and the Wrangler binding resolved for it.
    pub wrangler: Option<(
        crate::history_wrangler::Registered,
        crate::history_wrangler::Resolved<'a>,
    )>,
}

/// Observe one existing target with read access and fix it as a baseline.
/// The only writes are local artifacts and the plan record.
pub(crate) async fn adopt<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    request: &c::RequestId,
    meaning: &w::Digest,
    selection: AdoptionSelection<'_>,
    publications: &Publications,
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
        context: ctx,
        host,
    } = *command_project;
    let AdoptionSelection {
        requested,
        selected,
        mut sources,
        ledgers,
        inputs,
        sqlx,
        wrangler,
    } = selection;
    let call = &ctx.call;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "adoption.evidence");
    let atomic = match crate::execution_profile::route(&selected.connection) {
        crate::execution_profile::Route::Postgres => false,
        crate::execution_profile::Route::Stdio => {
            crate::state_query::stdio::observe_ledgers(&ledgers, publications)?;
            return Err(publications.error(ErrorCode::Unsupported, "adoption.profile"));
        }
        // The caller admitted only profiles that declare adoption.
        crate::execution_profile::Route::Atomic(_) => true,
    };
    // No built-in provider registers ledger observation for this profile yet.
    if !ledgers.is_empty() {
        return Err(publications.error(ErrorCode::Unsupported, "adoption.ledger-observation"));
    }
    let layer = if atomic {
        "sqlite_schema"
    } else {
        crate::state_query::RELATION_COLUMNS
    };
    let inspected = crate::state_query::inspect(
        registry,
        host,
        stores,
        ctx,
        &w::cli::InspectInput {
            selection: requested.clone(),
            coverage: vec![layer.into()],
            wrangler: None,
        },
        publications,
    )
    .await?;
    let BoundSelectionView::Database { selection: view } = &inspected.selection else {
        return Err(invalid());
    };
    let Nullable::Value(extent) = &view.resolved_extent else {
        return Err(invalid());
    };
    // The observation keeps its catalog in pages.
    let (snapshot, _) = crate::data_pages::read(
        stores,
        registry,
        &inspected.observation_ref,
        call,
        publications,
    )
    .await?;
    match snapshot["state"]["authority_presence"].as_str() {
        Some("absent") => {}
        // Existing Migra history continues through scope, restore or squash plans.
        Some("present") => {
            return Err(publications.error(ErrorCode::Conflict, "adoption.authority-present"));
        }
        _ => return Err(publications.error(ErrorCode::Unavailable, "adoption.authority-unknown")),
    }
    let mut history_policy = None;
    let mut ledger_tables = vec![];
    let engine = if atomic {
        crate::history_table::Engine::Sqlite
    } else {
        crate::history_table::Engine::Postgres
    };
    let wrangler_prepared = match &wrangler {
        Some((_, resolved)) => Some(crate::history_wrangler::prepare(
            resolved,
            &inputs.files,
            publications,
        )?),
        None => None,
    };
    let wrangler_observed = std::sync::Mutex::new(crate::history_wrangler::Observed::default());
    // Built-in readers first, then table maps, as their inputs are ordered.
    let mut live_requests = vec![];
    if let Some((input, found)) = &sqlx {
        let files =
            match found {
                Some(found) => Some(crate::history_sqlx::hashed(found, &inputs.files).map_err(
                    |refused| publications.history_input(&refused.pointer, refused.rule),
                )?),
                None => None,
            };
        let digest = found
            .as_deref()
            .and_then(|found| crate::history_sqlx::files_digest(found, &inputs.files));
        live_requests.push(crate::history_sqlx::request(
            input,
            engine,
            files,
            digest,
            publications,
        ));
    }
    if let (Some((registered, resolved)), Some(prepared)) = (&wrangler, &wrangler_prepared) {
        live_requests.push(crate::history_wrangler::request(
            resolved,
            prepared,
            registered,
            &wrangler_observed,
            publications,
        ));
    }
    for map in &inputs.maps {
        live_requests.push(crate::history_table::mapped(map, engine, publications)?);
    }
    let mut wrangler_binding = None;
    if !live_requests.is_empty() {
        if atomic {
            let catalog: migra_sqlite_schema::catalog::Catalog =
                serde_json::from_value(snapshot["state"][crate::state_query::CATALOG].clone())
                    .map_err(|_| {
                        publications.error(ErrorCode::Unavailable, "adoption.schema-coverage")
                    })?;
            let (live, tables) = crate::history_table::atomic(
                command_project,
                selected,
                live_requests,
                &catalog,
                publications,
            )
            .await?;
            sources.extend(live);
            ledger_tables = tables;
            if let (Some((registered, resolved)), Some(prepared)) = (&wrangler, &wrangler_prepared)
            {
                let observed = std::mem::take(
                    &mut *wrangler_observed
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                let business = catalog.business(&ledger_tables);
                let physical = match &view.physical_target_id {
                    Nullable::Value(id) => Some(id.0.as_str()),
                    Nullable::Null => None,
                };
                let basis = wrangler_schema(
                    command_project,
                    (physical, &view.scope_id.0),
                    resolved,
                    prepared,
                    &observed,
                    &inputs.files,
                    (&business, &ledger_tables),
                    publications,
                )
                .await?;
                let digest = crate::history_wrangler::files_digest(&resolved.found, &inputs.files)
                    .ok_or_else(invalid)?;
                wrangler_binding = Some(crate::history_wrangler::binding(
                    resolved, prepared, registered, &observed, &basis, &digest,
                ));
            }
        } else {
            let (live, digest) = crate::history_table::postgres(
                command_project,
                selected,
                live_requests,
                publications,
            )
            .await?;
            sources.extend(live);
            history_policy = digest;
        }
    }
    if !inputs.manifests.is_empty() {
        let (Nullable::Value(physical), Nullable::Value(graph)) =
            (&view.physical_target_id, &view.graph_id)
        else {
            return Err(publications.error(ErrorCode::Unavailable, "adoption.physical-identity"));
        };
        sources.extend(crate::history_input::operator_sources(
            registry,
            &inputs.manifests,
            &crate::history_input::ManifestScope {
                project_id: &view.project_id.0,
                physical_target_id: &physical.0,
                scope_id: &view.scope_id.0,
                graph_id: &graph.0,
            },
            publications,
        )?);
    }
    // Sources from readers, manifests and table maps share one ID space.
    let mut seen = std::collections::BTreeSet::new();
    if let Some(repeated) = sources
        .iter()
        .find(|source| !seen.insert(&source.source.source_id))
    {
        return Err(publications.history_input(&repeated.pointer, "source-id-repeated"));
    }
    if atomic {
        // SQLite keeps the whole schema, unsupported objects included, in one catalog.
        let catalog = &snapshot["state"][crate::state_query::CATALOG];
        match catalog["unsupported"].as_array() {
            Some(unsupported) if unsupported.is_empty() => {}
            Some(_) => {
                return Err(
                    publications.error(ErrorCode::Unsupported, "adoption.unsupported-object")
                );
            }
            None => {
                return Err(publications.error(ErrorCode::Unavailable, "adoption.schema-coverage"));
            }
        }
        if catalog["objects"]
            .as_array()
            .is_none_or(|objects| objects.is_empty())
        {
            return Err(publications.error(ErrorCode::InvalidInput, "adoption.empty-target"));
        }
        return crate::atomic_target::plan::create(
            command_project,
            crate::atomic_target::plan::Create {
                intent: &w::cli::PlanIntentInput::AdoptExisting {
                    history_manifests: vec![],
                    history_table_maps: vec![],
                    sqlx: None,
                    wrangler: None,
                },
                requested,
                selected,
                request,
                meaning: meaning.clone(),
                adoption: Some(crate::atomic_target::plan::Adoption {
                    state: &inspected.observation_ref,
                    sources,
                    ledgers: ledger_tables,
                    wrangler_binding,
                }),
            },
            publications,
            progress,
        )
        .await;
    }
    let Some(schemas) = snapshot["state"][layer].as_object() else {
        return Err(publications.error(ErrorCode::Unavailable, "adoption.schema-coverage"));
    };
    // Nothing to adopt: an empty database uses the plain baseline initialization.
    if schemas
        .values()
        .all(|relations| relations.as_object().is_some_and(|items| items.is_empty()))
    {
        return Err(publications.error(ErrorCode::InvalidInput, "adoption.empty-target"));
    }
    // A baseline that silently omits objects could not detect their drift.
    // The observation artifact lists them under `state.catalog.unsupported`.
    match snapshot["state"][crate::state_query::CATALOG]["unsupported"].as_array() {
        Some(unsupported) if unsupported.is_empty() => {}
        Some(_) => {
            return Err(publications.error(ErrorCode::Unsupported, "adoption.unsupported-object"));
        }
        None => return Err(publications.error(ErrorCode::Unavailable, "adoption.schema-coverage")),
    }
    create(
        command_project,
        request,
        meaning,
        BaselineSelection {
            requested,
            selected,
            state: &inspected.observation_ref,
            management_scope: extent,
            initialize: true,
            adoption: Some(sources),
            history_policy,
        },
        publications,
        progress,
    )
    .await
}

/// Present the fixed adoption baseline of one stored plan.
pub(crate) async fn adoption_view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    evidence: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<w::cli::AdoptionView, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "adoption.evidence");
    let ArtifactDocument::AdoptionEvidence(adopted) =
        objects::document(stores, registry, evidence, call, publications).await?
    else {
        return Err(invalid());
    };
    let sources = match &adopted.external_history_ref {
        Some(history) => {
            let ArtifactDocument::ExternalHistoryEvidence(history) =
                objects::document(stores, registry, history, call, publications).await?
            else {
                return Err(invalid());
            };
            history.sources
        }
        None => vec![],
    };
    let wrangler = match &adopted.wrangler_binding_ref {
        Some(reference) => {
            let ArtifactDocument::Data(binding) =
                objects::document(stores, registry, reference, call, publications).await?
            else {
                return Err(invalid());
            };
            Some(
                crate::history_wrangler::view(reference, &serde_json::json!(*binding))
                    .ok_or_else(invalid)?,
            )
        }
        None => None,
    };
    Ok(w::cli::AdoptionView {
        evidence_ref: evidence.clone(),
        physical_target_id: adopted.physical_target_id,
        intended_incarnation: adopted.intended_incarnation,
        schema_ref: adopted.schema,
        management_scope: adopted.management_scope,
        sources: sources
            .into_iter()
            .map(|source| w::cli::AdoptionSourceView {
                source_id: source.source_id.0,
                source_type: source.source_type.0,
                source_format_revision: source.source_format_revision.0,
                normalization_revision: source.normalization_revision.0,
                provenance: source.provenance,
                normalized_ref: source.normalized,
            })
            .collect(),
        external_history_ref: adopted.external_history_ref,
        wrangler,
    })
}

pub(crate) async fn create<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    request: &c::RequestId,
    meaning: &w::Digest,
    selection: BaselineSelection<'_>,
    publications: &Publications,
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
        context: ctx,
        host,
    } = *command_project;
    let BaselineSelection {
        requested,
        selected,
        state,
        management_scope,
        initialize,
        adoption,
        history_policy,
    } = selection;
    let call = &ctx.call;
    let roots = host.roots();
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "baseline.evidence");
    let admitted = admit(
        registry,
        stores,
        roots,
        selected,
        if initialize {
            BaselineMode::Initialize
        } else {
            BaselineMode::Observe
        },
        call,
        publications,
    )
    .await?;
    if management_scope != admitted.scope.artifact() {
        return Err(publications.error(ErrorCode::Conflict, "baseline.management-scope"));
    }
    let ArtifactDocument::Data(snapshot) =
        objects::document(stores, registry, state, call, publications).await?
    else {
        return Err(publications.error(ErrorCode::InvalidInput, "baseline.state-format"));
    };
    // The plan keeps the observation's pages with the observation.
    let (snapshot, pages) = crate::data_pages::join(
        stores,
        registry,
        serde_json::to_value(snapshot).map_err(|_| invalid())?,
        call,
        publications,
    )
    .await?;
    let observed = plan_observation::observe(
        admitted.policy.clone(),
        host.shared_policy_source(),
        plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration: selected,
            scope: management_scope,
            profile: &admitted.profile,
        },
        None,
        if initialize && adoption.is_none() {
            plan_observation::ObservationExtent::RegisteredScope
        } else {
            plan_observation::ObservationExtent::RelationColumns
        },
        call,
        publications,
    )
    .await?;
    for result in [
        &observed.inspection.identity,
        &observed.inspection.scope,
        &observed.inspection.profile_eligibility,
    ] {
        match result {
            c::CheckResult::Satisfied { .. } => {}
            c::CheckResult::Unsatisfied { .. } => {
                return Err(publications.error(ErrorCode::Conflict, "baseline.current-authority"));
            }
            _ => {
                return Err(
                    publications.error(ErrorCode::Unavailable, "baseline.current-authority")
                );
            }
        }
    }
    let c::IdentityObservation::Observed { value, .. } = &observed.inspection.actual_identity
    else {
        return Err(invalid());
    };
    if !initialize {
        let c::ObservedTargetIdentity::Database {
            physical_target_id,
            target_incarnation: Some(incarnation),
            authority_presence: c::AuthorityPresence::Present,
        } = value.as_ref()
        else {
            return Err(publications.error(ErrorCode::Conflict, "baseline.authority-required"));
        };
        let revision = observed.authority_revision.ok_or_else(invalid)?;
        let selected_target = &selected.selected;
        let expected = [
            ("/project_id", json!(stores.project_id().as_str())),
            ("/target_id", json!(selected_target.target)),
            ("/target_revision", json!(selected.target.revision)),
            ("/scope_id", json!(selected_target.scope)),
            ("/scope_revision", json!(selected.scope.revision)),
            ("/graph_id", json!(selected_target.graph)),
            ("/profile", json!(admitted.profile)),
            ("/policy", json!(observed.policy)),
            (
                "/state/physical_target_id",
                json!(physical_target_id.as_str()),
            ),
            ("/state/target_incarnation", json!(incarnation.as_str())),
            ("/state/authority_revision", json!(revision.to_string())),
            ("/state/scope", json!(selected.declaration.selector)),
        ];
        let columns = baseline_columns(&snapshot, &expected, publications)?;
        if observed.relation_columns.as_ref() != Some(&columns) {
            return Err(publications.error(ErrorCode::Conflict, "baseline.state-changed"));
        }
        let scope_schema = objects::freeze(
            registry,
            "migra.schema",
            w::documents::postgresql_schemas_schema().map_err(|_| invalid())?,
            publications,
        )?;
        let intent = d::PlanIntent::Baseline {
            state: state.clone(),
            management_scope: d::ObjectSelector {
                r#type: d::Name("postgresql.schemas".into()),
                version: d::PositiveInt(1),
                schema: w::SchemaRef {
                    id: "postgresql.schemas".into(),
                    revision: 1,
                    digest: scope_schema.artifact().digest.clone(),
                },
                value: management_scope.clone(),
            },
            initialize_authority: false,
        };
        let recipe = d::RecipeIr {
            kind: d::RecipeKind::MigraIr,
            ir_version: 1,
            context: d::CandidateContext::Metadata {
                project_id: OpaqueId(stores.project_id().as_str().into()),
                selection: Box::new(d::PlanSelection::Single {
                    target: d::ScalarTargetSelection {
                        registered_target_id: selected_target.target.clone(),
                        scope_id: selected_target.scope.clone(),
                        graph_id: selected_target.graph.clone(),
                        environment: requested.env.clone().map(d::Name),
                        binding_id: selected_target.binding.as_ref().map(|(id, _)| id.clone()),
                    },
                }),
                intent: Box::new(intent.clone()),
            },
            change_id: OpaqueId("observe-existing-state".into()),
            resources: vec![],
            inputs: vec![],
            secrets: vec![],
            steps: vec![],
            obligations: vec![],
            reverse: vec![],
        };
        return plan_publication::publish(
            registry,
            stores,
            plan_publication::ReadyPlan {
                request_id: request,
                meaning: meaning.clone(),
                requested,
                selected,
                candidate: state.clone(),
                recipe,
                operation: None,
                files: None,
                absent_column: None,
                reverse: None,
                adoption: None,
                bootstrap: None,
                metadata_intent: Some(intent),
                scope_identity: None,
                restore_relation: None,
                lock: &admitted.lock.record,
                worktree_lock: lock_command::worktree_key(roots),
                runtime: admitted.runtime.requirement(),
                schema_bundle: admitted.runtime.schema_bundle(),
                profile: &admitted.profile,
                scope: &admitted.scope,
                observed: plan_publication::PlanObservation::Postgres(Box::new(observed)),
                pages,
                alias: None,
            },
            call,
            publications,
            progress,
        )
        .await;
    }
    let c::ObservedTargetIdentity::Database {
        physical_target_id,
        target_incarnation: None,
        authority_presence: c::AuthorityPresence::Absent,
    } = value.as_ref()
    else {
        return Err(publications.error(ErrorCode::Conflict, "baseline.authority-present"));
    };
    let selection = &selected.selected;
    let grant = admitted
        .policy
        .document()
        .bootstrap
        .as_ref()
        .ok_or_else(invalid)?;
    let project_id = OpaqueId(stores.project_id().as_str().into());
    let physical = OpaqueId(physical_target_id.as_str().into());
    let expected = [
        (
            &snapshot["kind"],
            Value::String("migra.target_observation".into()),
        ),
        (&snapshot["project_id"], json!(project_id)),
        (&snapshot["target_id"], json!(selection.target)),
        (
            &snapshot["target_revision"],
            json!(selected.target.revision),
        ),
        (&snapshot["scope_id"], json!(selection.scope)),
        (&snapshot["scope_revision"], json!(selected.scope.revision)),
        (&snapshot["graph_id"], json!(selection.graph)),
        (&snapshot["profile"], json!(admitted.profile)),
        (&snapshot["policy"], json!(observed.policy)),
        (&snapshot["state"]["physical_target_id"], json!(physical)),
        (&snapshot["state"]["authority_presence"], json!("absent")),
        (
            &snapshot["state"]["scope"],
            json!(selected.declaration.selector),
        ),
    ];
    if expected
        .into_iter()
        .any(|(actual, expected)| actual != &expected)
        || observed.authority_revision.is_some()
        || adoption.is_some()
            && observed.relation_columns.as_ref()
                != Some(&snapshot["state"][crate::state_query::RELATION_COLUMNS])
    {
        return Err(publications.error(ErrorCode::Conflict, "baseline.state-changed"));
    }
    let freeze = |kind, value| objects::freeze(registry, kind, value, publications);
    let scope_schema = freeze(
        "migra.schema",
        w::documents::postgresql_schemas_schema().map_err(|_| invalid())?,
    )?;
    let authority_schema = freeze(
        "migra.schema",
        registry
            .contract(&ContractId {
                kind: "migra.authority_bootstrap".into(),
                revision: 1,
            })
            .and_then(|schema| registry.schema_value(schema))
            .map_err(|_| invalid())?,
    )?;
    let plan_id = plan_publication::id(request);
    let operation = w::raw_core::identity(&plan_id).map_err(|_| invalid())?;
    let request_id = OpaqueId(request.as_str().into());
    let selector = d::ObjectSelector {
        r#type: d::Name("postgresql.schemas".into()),
        version: d::PositiveInt(1),
        schema: w::SchemaRef {
            id: "postgresql.schemas".into(),
            revision: 1,
            digest: scope_schema.artifact().digest.clone(),
        },
        value: management_scope.clone(),
    };
    let context = x::BootstrapContext {
        project_id: project_id.clone(),
        scope_id: selection.scope.clone(),
        graph_id: Some(selection.graph.clone()),
    };
    let now = d::Timestamp(observed.inspection.stamp.observed_at.as_str().into());
    // The observation's pages, then the adoption artifacts: baseline schema,
    // optional external history, evidence.
    let mut adopted = pages;
    let premise = match adoption {
        Some(sources) => {
            let schema = crate::data_pages::freeze(
                registry,
                json!({
                    "kind": "migra.adoption_schema", "version": 1,
                    "layer": crate::state_query::RELATION_COLUMNS,
                    "schemas": snapshot["state"][crate::state_query::RELATION_COLUMNS],
                    "catalog": snapshot["state"][crate::state_query::CATALOG],
                }),
                &crate::data_pages::postgres_catalog(&format!("/{}", crate::state_query::CATALOG)),
                publications,
            )?;
            let (sources, pages) = crate::history_input::split(sources);
            // Pages first: the history evidence names them.
            adopted.extend(pages);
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
                        management_scope: management_scope.clone(),
                        sources,
                        history_policy_digest: history_policy,
                    }),
                )?)
            };
            let evidence = freeze(
                ADOPTION,
                json!(x::AdoptionEvidence {
                    kind: x::AdoptionEvidenceKind::Evidence,
                    format_revision: 1,
                    target: admitted.policy.document().target.clone(),
                    physical_target_id: physical.clone(),
                    intended_incarnation: grant.incarnation.clone(),
                    context: context.clone(),
                    profile: admitted.profile.clone(),
                    policy_digest: observed.policy.digest.clone(),
                    authority_absence: state.clone(),
                    schema: schema.artifact().clone(),
                    management_scope: management_scope.clone(),
                    observed_at: now.clone(),
                    external_history_ref: history.as_ref().map(|item| item.artifact().clone()),
                    wrangler_binding_ref: None,
                }),
            )?;
            let premise = x::AdoptionPremise {
                evidence: evidence.artifact().clone(),
                schema: schema.artifact().clone(),
                ledgers,
            };
            adopted.extend(schema.into_material().chain(history).chain([evidence]));
            Some(premise)
        }
        None => None,
    };
    let intent = d::PlanIntent::Baseline {
        state: premise
            .as_ref()
            .map_or_else(|| state.clone(), |premise| premise.evidence.clone()),
        management_scope: selector.clone(),
        initialize_authority: true,
    };
    let bootstrap = x::AuthorityBootstrapManifest {
        kind: x::BootstrapManifestKind::AuthorityBootstrap,
        bootstrap_version: if premise.is_some() { 2 } else { 1 },
        authority_namespace: d::Name("_migra".into()),
        authority_format: w::SchemaRef {
            id: "migra.authority_bootstrap".into(),
            revision: 1,
            digest: authority_schema.artifact().digest.clone(),
        },
        intended_incarnation: grant.incarnation.clone(),
        context,
        management_scope: management_scope.clone(),
        metadata_only: true,
        adoption: premise,
    };
    let bootstrap = freeze("migra.authority_bootstrap", json!(bootstrap))?;
    let source_selection = d::PlanSelection::Single {
        target: d::ScalarTargetSelection {
            registered_target_id: selection.target.clone(),
            scope_id: selection.scope.clone(),
            graph_id: selection.graph.clone(),
            environment: requested.env.clone().map(d::Name),
            binding_id: selection.binding.as_ref().map(|(id, _)| id.clone()),
        },
    };
    let target = x::TargetBinding {
        binding: selected.target.payload.clone(),
        binding_revision: selected.target.revision.clone(),
        resource_name: d::Name(selection.resource.clone()),
        profile: admitted.profile.clone(),
        identity: w::BindingIdentity::DatabaseGraph {
            history: w::HistoryKey {
                physical_target_id: physical.clone(),
                target_incarnation: grant.incarnation.clone(),
                project_id: project_id.clone(),
                scope_id: selection.scope.clone(),
                graph_id: selection.graph.clone(),
            },
            scope_revision: selected.scope.revision.clone(),
            graph_revision: w::Revision(state.digest.0.clone()),
        },
    };
    let closure = freeze(
        "migra.runtime_closure",
        json!(x::ExecutionRuntimeClosure {
            kind: x::ExecutionRuntimeClosureKind::Closure,
            format_revision: 1,
            requirement: admitted.runtime.requirement().clone(),
            project_lock: admitted.lock.record.payload.clone(),
            schema_bundle: admitted.runtime.schema_bundle().clone(),
            providers: vec![
                admitted.profile.descriptor.clone(),
                admitted.profile.runtime_manifest.clone()
            ]
        }),
    )?;
    let execution = freeze(
        "migra.execution",
        json!(x::ExecutionManifest {
            kind: x::ExecutionManifestKind::Execution,
            execution_version: 1,
            candidate: state.clone(),
            recipe: d::RecipeIr {
                kind: d::RecipeKind::MigraIr,
                ir_version: 1,
                context: d::CandidateContext::Metadata {
                    project_id: project_id.clone(),
                    selection: Box::new(source_selection.clone()),
                    intent: Box::new(intent.clone())
                },
                change_id: OpaqueId("initialize-authority".into()),
                resources: vec![],
                inputs: vec![],
                secrets: vec![],
                steps: vec![],
                obligations: vec![],
                reverse: vec![],
            },
            admission_target: target.clone(),
            resources: vec![],
            units: vec![],
            preconditions: vec![],
            runtime_closure: closure.artifact().clone(),
        }),
    )?;
    let condition = d::Condition::Satisfied {
        evidence: vec![d::Evidence {
            artifact: state.clone(),
            observed_at: now.clone(),
            coverage: d::ObjectCoverage {
                selection: selector.clone(),
                mode: d::CoverageMode::DeclaredSubset,
                required_facets: vec![],
            },
            profile: admitted.profile.clone(),
        }],
    };
    let predicate = d::Name("target.authority_absent".into());
    let binding = d::PlanBinding {
        resource: target.resource_name,
        identity: target.identity,
        binding_ref: target.binding,
        binding_revision: target.binding_revision,
        selector,
        profile: admitted.profile.clone(),
    };
    let retention = [
        scope_schema.artifact().clone(),
        authority_schema.artifact().clone(),
        state.clone(),
    ]
    .into_iter()
    .chain(adopted.iter().map(|item| item.artifact().clone()))
    .collect::<Vec<_>>();
    let manifest = freeze(
        "migra.plan",
        json!(d::BoundPlanManifest {
            kind: d::PlanKind::MigraPlan,
            plan_version: 1,
            candidate: state.clone(),
            project_id: project_id.clone(),
            intent: intent.clone(),
            bindings: vec![binding.clone()],
            plan_inputs: vec![],
            semantic_secrets: vec![],
            observations: vec![d::PlanObservation {
                id: predicate.clone(),
                condition: condition.clone(),
                recheck: d::RecheckRequirement::GuardRequired
            }],
            guard_contracts: vec![],
            policy: bootstrap.artifact().clone(),
            execution: execution.artifact().clone(),
            obligations: vec![],
            recovery_link: None,
            retention: retention.clone(),
        }),
    )?;
    let TargetState::Active {
        connection_revision,
        ..
    } = &selected.target.record.state
    else {
        return Err(invalid());
    };
    let nullable = |value: Option<OpaqueId>| value.map_or(Nullable::Null, Nullable::Value);
    let record = freeze(
        "migra.plan_record",
        json!(PlanRecord {
            kind: PlanRecordKind::Record,
            format_revision: 1,
            id: plan_id,
            project_id: project_id.clone(),
            request_id: request_id.clone(),
            manifest: manifest.artifact().clone(),
            selection: BoundSelectionView::Database {
                selection: Box::new(SelectionResolved {
                    requested: requested.clone(),
                    sources: vec![],
                    project_id,
                    environment_id: nullable(
                        selection.environment.as_ref().map(|(id, _)| id.clone())
                    ),
                    binding_id: nullable(selection.binding.as_ref().map(|(id, _)| id.clone())),
                    binding_revision: selection
                        .binding
                        .as_ref()
                        .map_or(Nullable::Null, |(_, rev)| Nullable::Value(rev.clone())),
                    goal_revision: Nullable::Null,
                    adapter_id: admitted.profile.adapter_id.0.clone(),
                    adapter_digest: admitted.profile.descriptor.digest.clone(),
                    connection_revision: connection_revision.clone(),
                    target_ref: selection.target.clone(),
                    target_binding_revision: selected.target.revision.clone(),
                    physical_target_id: Nullable::Value(physical),
                    target_incarnation: Nullable::Null,
                    identity_evidence_ref: Nullable::Value(state.clone()),
                    scope_id: selection.scope.clone(),
                    scope_revision: selected.scope.revision.clone(),
                    scope_digest: selected.scope.digest.clone(),
                    resolved_extent: Nullable::Value(management_scope.clone()),
                    graph_id: Nullable::Value(selection.graph.clone()),
                    graph_revision: Nullable::Value(w::Revision(state.digest.0.clone())),
                    graph_digest: Nullable::Value(state.digest.clone()),
                    goal_ref: Nullable::Null,
                    goal_digest: Nullable::Null,
                })
            },
            required_permissions: vec![w::PermissionSpec {
                action: "authority.initialize".into(),
                scope: w::PermissionScope::Target,
                resource_path: None
            }],
            diagnostics: vec![],
            ready_at_creation: true
        }),
    )?;
    let receipt = freeze(
        "migra.project_request",
        json!(d::ProjectRequestRecord {
            kind: d::ProjectRequestKind::MigraProjectRequest,
            format_version: 1,
            request_id: request_id.clone(),
            meaning_digest: meaning.clone(),
            workflow: d::ProjectRequestWorkflow::Plan {
                intent: Box::new(intent.clone()),
                selection: Box::new(source_selection)
            },
            state: d::ProjectRequestState::Completed {
                result: Box::new(d::ProjectRequestResult::Plan {
                    receipt: Box::new(d::PlanReceipt {
                        request_id,
                        meaning_digest: meaning.clone(),
                        plan: manifest.artifact().clone(),
                        observation_refs: vec![state.clone()],
                        receipt: record.artifact().clone(),
                        core: d::BoundPlanCore {
                            plan: manifest.artifact().clone(),
                            candidate: state.clone(),
                            intent,
                            bindings: vec![binding],
                            plan_inputs: vec![],
                            semantic_secrets: vec![],
                            conditions: vec![d::NamedCondition {
                                id: predicate,
                                condition
                            }],
                            guard_contracts: vec![],
                            policy: bootstrap.artifact().clone(),
                            execution: execution.artifact().clone(),
                            obligations: vec![],
                            recovery_link: None,
                            retention
                        },
                    })
                }),
                observed_at: now
            },
        }),
    )?;
    // Children first: adoption evidence names the scope, and the bootstrap
    // manifest names the adoption evidence.
    for item in [&scope_schema, &authority_schema, &admitted.scope]
        .into_iter()
        .chain(&adopted)
        .chain([
            &bootstrap, &closure, &execution, &manifest, &record, &receipt,
        ])
    {
        objects::publish(
            stores,
            registry,
            &operation,
            item,
            call,
            publications,
            progress,
        )
        .await?;
    }
    let mut fences = vec![
        plan_publication::exact(
            admitted.lock.record.key.clone(),
            admitted.lock.record.revision,
        ),
        plan_publication::exact(
            ProjectRecordKey::Target {
                id: selection.target.clone(),
            },
            selected.target.revision.clone(),
        ),
    ];
    let worktree_lock = lock_command::worktree_key(roots);
    if worktree_lock != admitted.lock.record.key {
        fences.push(w::storage::ProjectReadCondition {
            key: worktree_lock,
            expected: w::storage::ExpectedRevision::Absent {},
        });
    }
    for fence in [
        selection
            .environment
            .as_ref()
            .map(|(id, rev)| (ProjectRecordKey::Environment { id: id.clone() }, rev)),
        selection
            .binding
            .as_ref()
            .map(|(id, rev)| (ProjectRecordKey::Binding { id: id.clone() }, rev)),
    ]
    .into_iter()
    .flatten()
    {
        fences.push(plan_publication::exact(fence.0, fence.1.clone()));
    }
    plan_publication::commit(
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
    .await
}

pub(crate) fn baseline_columns(
    snapshot: &Value,
    expected: &[(&str, Value)],
    publications: &Publications,
) -> Result<Value, PortError> {
    if snapshot["kind"] != "migra.target_observation"
        || snapshot["version"] != 1
        || snapshot["state"]["authority_presence"] != "present"
        || expected
            .iter()
            .any(|(path, expected)| snapshot.pointer(path) != Some(expected))
    {
        return Err(publications.error(ErrorCode::Conflict, "baseline.state-changed"));
    }
    let layer = crate::state_query::RELATION_COLUMNS;
    let columns = &snapshot["state"][layer];
    let checked = snapshot["checks"].as_array().is_some_and(|checks| {
        ["identity", "profile", "scope", layer].iter().all(|layer| {
            checks
                .iter()
                .any(|check| check[0] == *layer && check[1] == "satisfied")
        })
    });
    if !checked || !columns.is_object() {
        return Err(publications.error(ErrorCode::Unavailable, "baseline.relation-coverage"));
    }
    Ok(columns.clone())
}
