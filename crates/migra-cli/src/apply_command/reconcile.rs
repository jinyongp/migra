//! Reconcile the original foreground attempt using the authoritative journal.
use super::*;
use migra_adapter_postgres::ledger::OriginalLedgerObservation;
use migra_contracts::cli::SelectionInput;

pub(crate) async fn execute<E, S, P>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    host: &LocalProjectOwner<S, P>,
    run_id: &OpaqueId,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<RunData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let call = &context.call;
    let original = run_store::read(registry, stores, run_id, call, publications)
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "run.id"))?;
    let run = &original.run;
    if !run_store::uncertain(&run.state) {
        return run_store::project(registry, stores, &original, true, call, publications).await;
    }
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.original-plan");
    let view = plan_command::show(registry, stores, call, &run.plan_id, publications).await?;
    let (Nullable::Value(summary), Nullable::Value(core)) = (view.summary, view.core) else {
        return Err(invalid());
    };
    if summary.r#ref != run.plan || !summary.ready {
        return Err(invalid());
    }
    if core.policy.kind == crate::atomic_target::OBSERVATION {
        return crate::atomic_target::run::reconcile(
            &crate::local_project_session::ProjectCommand {
                registry,
                stores,
                context,
                host,
            },
            crate::atomic_target::run::Apply {
                summary: &summary,
                core: &core,
                request_id: &run.request_id,
                meaning: &run.meaning_digest,
                original: Some(&original),
            },
            &original,
            publications,
            progress,
        )
        .await;
    }
    if matches!(
        core.intent,
        d::PlanIntent::Baseline {
            initialize_authority: true,
            ..
        }
    ) {
        return crate::bootstrap_plan::apply(
            &crate::local_project_session::ProjectCommand {
                registry,
                stores,
                context,
                host,
            },
            crate::bootstrap_plan::BootstrapExecution {
                summary: &summary,
                plan: &core,
                request_id: &run.request_id,
                meaning: &run.meaning_digest,
                original: Some(&original),
                recovering: true,
            },
            publications,
            progress,
        )
        .await;
    }
    let ArtifactDocument::ExecutionManifest(execution) =
        objects::document(stores, registry, &core.execution, call, publications).await?
    else {
        return Err(invalid());
    };
    if execution.runtime_closure != run.runtime {
        return Err(invalid());
    }
    let receipt = match (&run.effect_id, execution.units.as_slice()) {
        (None, []) => freeze_receipt(registry, run, None, publications)?,
        (Some(effect), units)
            if match units {
                [unit] => {
                    matches!(&unit.template, x::UnitTemplate::Fixed { effect_id, .. } if effect_id == effect)
                }
                [] => {
                    (matches!(
                        core.intent,
                        d::PlanIntent::Down { .. } | d::PlanIntent::Revert { .. }
                    ) && effect == &crate::reverse_plan::effect(&run.plan_id))
                        || (matches!(core.intent, d::PlanIntent::Adopt { .. })
                            && effect == &crate::squash_adoption::effect(&run.plan_id))
                        || (matches!(core.intent, d::PlanIntent::Scope { .. })
                            && effect.0 == format!("effect:scope:{}", &run.plan_id.0[5..]))
                        || (matches!(core.intent, d::PlanIntent::Restore { .. })
                            && effect.0 == format!("effect:restore:{}", &run.plan_id.0[5..]))
                        || (matches!(
                            core.intent,
                            d::PlanIntent::Baseline {
                                initialize_authority: false,
                                ..
                            }
                        ) && effect.0 == format!("effect:baseline:{}", &run.plan_id.0[5..]))
                }
                _ => false,
            } =>
        {
            let BoundSelectionView::Database { selection } = summary.selection else {
                return Err(invalid());
            };
            let scoping = matches!(core.intent, d::PlanIntent::Scope { .. });
            let ArtifactDocument::PostgresPlanObservation(observed) =
                objects::document(stores, registry, &core.policy, call, publications).await?
            else {
                return Err(invalid());
            };
            if observed.target != execution.admission_target {
                return Err(invalid());
            }
            // Recover the original physical selection by ID. A renamed or removed
            // environment cannot redirect observation to a different database.
            let requested = SelectionInput {
                target: Some(selection.target_ref),
                scope: Some(selection.scope_id.clone()),
                graph: match selection.graph_id {
                    Nullable::Value(graph) => Some(graph),
                    Nullable::Null => None,
                },
                ..Default::default()
            };
            let current = if scoping {
                crate::scope_plan::registered(
                    registry,
                    stores,
                    context,
                    host,
                    &requested,
                    &selection.scope_id,
                    publications,
                )
                .await?
            } else {
                plan_selection::read(
                    registry,
                    stores,
                    context,
                    host.authorization(),
                    &requested,
                    publications,
                )
                .await?
            };
            let extent = objects::freeze(
                registry,
                "migra.data",
                serde_json::to_value(&current.declaration.selector).map_err(|_| invalid())?,
                publications,
            )?;
            if current.target.payload != observed.target.binding
                || current.target.revision != observed.target.binding_revision
                || current.scope.revision != selection.scope_revision
                || extent.artifact() != &observed.management_scope
            {
                return Err(publications.error(ErrorCode::Conflict, "run.original-target"));
            }
            let target = w::raw_core::identity(&current.selected.target).map_err(|_| invalid())?;
            let scope = w::raw_core::identity(&current.selected.scope).map_err(|_| invalid())?;
            let policy = RegisteredConnectionPolicy::load(
                Arc::clone(host.roots().state()),
                stores.project_id(),
                &target,
                &scope,
                call,
            )
            .map_err(|code| publications.error(code, "run.connection-policy"))?;
            let (mut prepared, lease) = plan_observation::prepare(
                Arc::new(policy),
                host.shared_policy_source(),
                plan_observation::TargetBoundary {
                    project: stores.project_id(),
                    registration: &current,
                    scope: &observed.management_scope,
                    profile: &observed.target.profile,
                },
                vec![],
                plan_observation::Access::Observe,
                call,
                publications,
            )
            .await?;
            if scoping
                && let Some(scope) = prepared.registration.scope.as_mut()
                && let Some(context) = scope.authority_context.as_mut()
            {
                context.graph_id = None;
            }
            let revision = observed
                .authority_revision
                .0
                .parse::<i64>()
                .ok()
                .filter(|value| (1..i64::MAX).contains(value))
                .ok_or_else(invalid)?;
            let receipt = freeze_receipt(registry, run, Some(revision + 1), publications)?;
            let mutation = original_mutation(
                &target_binding(&observed.target, publications)?,
                run,
                &receipt,
                revision,
                w::raw_core::identity(&run.request_id).map_err(|_| invalid())?,
                effect,
                publications,
            )?;
            match observe((prepared, lease), &mutation, publications).await? {
                Outcome::Committed => receipt,
                Outcome::NeverCommits => {
                    return without_effect(
                        registry,
                        stores,
                        &original,
                        call,
                        publications,
                        progress,
                    )
                    .await;
                }
                Outcome::Unconfirmed => {
                    let latest = run_store::read(registry, stores, run_id, call, publications)
                        .await?
                        .ok_or_else(invalid)?;
                    return run_store::project(
                        registry,
                        stores,
                        &latest,
                        false,
                        call,
                        publications,
                    )
                    .await;
                }
            }
        }
        _ => return Err(invalid()),
    };
    let operation = w::raw_core::identity(run_id).map_err(|_| invalid())?;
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
    let mut reconciled = run.clone();
    reconciled.updated_at = clock(publications)?;
    reconciled.state = x::RetainedRunState::Committed {
        receipt: receipt.artifact().clone(),
    };
    let result = run_store::store(
        registry,
        stores,
        &reconciled,
        Some(&original),
        vec![],
        progress.reporting(call, publications),
    )
    .await;
    let stored = match result {
        Ok(stored) => stored,
        Err(error) if error.code == ErrorCode::Conflict => {
            let winner = run_store::read(registry, stores, run_id, call, publications)
                .await?
                .ok_or_else(invalid)?;
            if winner.run.state == reconciled.state {
                winner
            } else if matches!(winner.run.state, x::RetainedRunState::CancelRequested {}) {
                run_store::store(
                    registry,
                    stores,
                    &reconciled,
                    Some(&winner),
                    vec![],
                    progress.reporting(call, publications),
                )
                .await?
            } else {
                return Err(error);
            }
        }
        Err(error) => return Err(error),
    };
    progress.completed = true;
    progress.effect = Some(EffectStatus::Complete);
    run_store::project(registry, stores, &stored, false, call, publications).await
}

/// Keep that `original` left nothing in the database.
async fn without_effect<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    original: &run_store::StoredRun,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<RunData, PortError> {
    let error = publications.error(ErrorCode::Conflict, "run.superseded");
    let mut settled = original.run.clone();
    settled.updated_at = clock(publications)?;
    settled.state = if matches!(settled.state, x::RetainedRunState::CancelRequested {}) {
        x::RetainedRunState::Cancelled {}
    } else {
        x::RetainedRunState::Rejected {
            error: Box::new(migra_app::project_requests::retain_port_error(
                &error,
                publications.wire(&error),
            )),
        }
    };
    let stored = run_store::store(
        registry,
        stores,
        &settled,
        Some(original),
        vec![],
        progress.reporting(call, publications),
    )
    .await;
    let stored = match stored {
        Err(error) if error.code == ErrorCode::Conflict => {
            // The attempt itself may have kept its result meanwhile.
            run_store::read(registry, stores, &settled.run_id, call, publications)
                .await?
                .filter(|winner| !run_store::uncertain(&winner.run.state))
                .ok_or(error)?
        }
        stored => stored?,
    };
    progress.completed = true;
    progress.effect = Some(EffectStatus::None);
    run_store::project(registry, stores, &stored, false, call, publications).await
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    Committed,
    /// The database moved on without the original, which can only fail now.
    NeverCommits,
    Unconfirmed,
}

pub(super) async fn observe(
    (prepared, lease): (plan_observation::PreparedPostgres, Box<dyn SecretLease>),
    original: &LedgerMutation,
    publications: &Publications,
) -> Result<Outcome, PortError> {
    let error = |failure, _: &CallContext| postgres_error(publications, failure, "run.postgresql");
    let (mut session, deadline) = connect(&prepared, lease, &error).await?;
    prepared.revalidate_observation(publications).await?;
    let target = scoped_target(&prepared)
        .ok_or_else(|| publications.error(ErrorCode::IntegrityFailed, "run.original-scope"))?;
    let observation = session
        .read_scoped_original(original, target, deadline)
        .await
        .map_err(|failure| match failure {
            BootstrapFailure::Driver(failure) => error(failure, &prepared.call),
            BootstrapFailure::Finalization(_) => {
                publications.error(ErrorCode::Unavailable, "run.postgresql-observation")
            }
        })?;
    match observation {
        OriginalLedgerObservation::Committed(receipt)
            if receipt.key == original.key
                && receipt.record == original.record
                && receipt.authority_revision == original.expected_authority_revision + 1 =>
        {
            Ok(Outcome::Committed)
        }
        OriginalLedgerObservation::Superseded => Ok(Outcome::NeverCommits),
        OriginalLedgerObservation::Unconfirmed => Ok(Outcome::Unconfirmed),
        OriginalLedgerObservation::DifferentAuthority => {
            Err(publications.error(ErrorCode::Conflict, "run.original-authority"))
        }
        _ => Err(publications.error(ErrorCode::IntegrityFailed, "run.original-receipt")),
    }
}
