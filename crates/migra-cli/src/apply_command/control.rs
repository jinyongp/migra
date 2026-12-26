//! Controls for retained foreground attempts. Only a reserved attempt can
//! acquire dispatch, and cancellation races against that same durable row.
use super::*;
use migra_contracts::cli::{DurationInput, RunCancelData, RunStatus};
use migra_host::{authorization::PolicyAuthorization, connection_policy::ConnectionAuthorization};
use std::time::Duration;

pub(crate) async fn resume<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    run_id: &OpaqueId,
    runner: Option<&OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<RunData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let crate::local_project_session::ProjectCommand {
        registry,
        stores,
        context,
        ..
    } = *command_project;
    if runner.is_some() {
        return Err(publications.error(ErrorCode::Unsupported, "run.foreground-runner"));
    }
    let original = lookup(registry, stores, run_id, &context.call, publications).await?;
    if run_store::uncertain(&original.run.state) {
        return original_result(
            registry,
            stores,
            &original,
            true,
            &context.call,
            publications,
            progress,
        )
        .await;
    }
    if !matches!(original.run.state, x::RetainedRunState::Reserved {}) {
        return original_result(
            registry,
            stores,
            &original,
            true,
            &context.call,
            publications,
            progress,
        )
        .await;
    }
    let assignment = crate::worker_command::original_assignment(
        registry,
        stores,
        run_id,
        &context.call,
        publications,
    );
    if assignment.await?.is_some() {
        return Err(publications.error(ErrorCode::Conflict, "run.queued-for-runner"));
    }
    let request = ApplyInput {
        plan: PlanRefInput::Stored {
            plan_id: original.run.plan_id,
        },
        detach: false,
        runner: None,
        allow_data_loss: None,
    };
    execute(
        command_project,
        &request,
        &mut Some(original.run.request_id),
        publications,
        progress,
    )
    .await
}

pub(crate) async fn wait<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run_id: &OpaqueId,
    call: &CallContext,
    timeout: Option<&DurationInput>,
    publications: &Publications,
) -> Result<RunData, PortError> {
    let limit = wait_limit(timeout)
        .ok_or_else(|| publications.error(ErrorCode::InvalidInput, "run.wait-timeout"))?;
    let now = Instant::now();
    let deadline = call
        .deadline
        .map_or(now + limit, |deadline| deadline.min(now + limit));
    loop {
        let original = lookup(registry, stores, run_id, call, publications).await?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if matches!(
            original.run.state,
            x::RetainedRunState::Committed { .. }
                | x::RetainedRunState::Rejected { .. }
                | x::RetainedRunState::Cancelled {}
                | x::RetainedRunState::Unknown { .. }
        ) || remaining <= Duration::from_millis(20)
        {
            return run_store::project(registry, stores, &original, false, call, publications)
                .await;
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(250)) - Duration::from_millis(10))
            .await;
    }
}

fn wait_limit(input: Option<&DurationInput>) -> Option<Duration> {
    let Some(input) = input else {
        return Some(Duration::from_secs(30));
    };
    duration(input).map(|limit| limit.min(Duration::from_secs(59)))
}

/// A positive whole number of `ms`, `s`, `m`, `h` or `d`.
pub(crate) fn duration(input: &DurationInput) -> Option<Duration> {
    let split = input
        .0
        .find(|character: char| !character.is_ascii_digit())?;
    let (amount, unit) = input.0.split_at(split);
    let scale = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    let millis = amount.parse::<u64>().ok()?.checked_mul(scale)?;
    (millis > 0).then(|| Duration::from_millis(millis))
}

pub(crate) async fn cancel<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    run_id: &OpaqueId,
    confirm: bool,
    timeout: Option<&DurationInput>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<RunCancelData, PortError>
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
    if confirm && wait_limit(timeout).is_none() {
        return Err(publications.error(ErrorCode::InvalidInput, "run.wait-timeout"));
    }
    let call = &context.call;
    let mut original = lookup(registry, stores, run_id, call, publications).await?;
    let mut requested = false;
    for _ in 0..3 {
        let new_state = match original.run.state {
            x::RetainedRunState::Reserved {} => x::RetainedRunState::Cancelled {},
            x::RetainedRunState::Dispatching {} | x::RetainedRunState::Unknown { .. } => {
                x::RetainedRunState::CancelRequested {}
            }
            x::RetainedRunState::CancelRequested {} | x::RetainedRunState::Cancelled {} => {
                requested = true;
                break;
            }
            _ => break,
        };
        authorize_cancel(registry, stores, host, &original.run, call, publications).await?;
        let mut replacement = original.run.clone();
        replacement.updated_at = clock(publications)?;
        replacement.state = new_state;
        match run_store::store(
            registry,
            stores,
            &replacement,
            Some(&original),
            vec![],
            progress.reporting(call, publications),
        )
        .await
        {
            Ok(stored) => {
                original = stored;
                requested = true;
                break;
            }
            Err(error) if error.code == ErrorCode::Conflict => {
                let latest = lookup(registry, stores, run_id, call, publications).await?;
                if latest.row.revision == original.row.revision {
                    return Err(error);
                }
                original = latest;
            }
            Err(error) => return Err(error),
        }
    }
    if !requested
        && matches!(
            original.run.state,
            x::RetainedRunState::Reserved {}
                | x::RetainedRunState::Dispatching {}
                | x::RetainedRunState::Unknown { .. }
        )
    {
        return Err(publications.error(ErrorCode::Conflict, "run.cancel-race"));
    }
    let view = if confirm && matches!(original.run.state, x::RetainedRunState::CancelRequested {}) {
        wait(registry, stores, run_id, call, timeout, publications).await?
    } else {
        run_store::project(registry, stores, &original, false, call, publications).await?
    };
    let Nullable::Value(run) = view.run else {
        return Err(publications.error(ErrorCode::IntegrityFailed, "run.cancel-result"));
    };
    let terminal = matches!(
        run.status,
        RunStatus::Cancelled | RunStatus::Succeeded | RunStatus::Failed
    );
    Ok(RunCancelData {
        run,
        requested,
        confirmed_terminal: terminal,
        further_dispatch_blocked: true,
        original_effects: original.run.effect_id.into_iter().collect(),
        evidence_refs: match view.receipt_ref {
            Nullable::Value(receipt) => vec![receipt],
            Nullable::Null => vec![],
        },
    })
}

async fn authorize_cancel<E, S, P>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    host: &LocalProjectOwner<S, P>,
    run: &x::RetainedRun,
    call: &CallContext,
    publications: &Publications,
) -> Result<(), PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.cancel-target");
    let view = plan_command::show(registry, stores, call, &run.plan_id, publications).await?;
    let (Nullable::Value(summary), Nullable::Value(core)) = (view.summary, view.core) else {
        return Err(invalid());
    };
    let BoundSelectionView::Database { selection } = summary.selection else {
        return Err(invalid());
    };
    if summary.r#ref != run.plan {
        return Err(invalid());
    }
    if core.policy.kind == crate::atomic_target::OBSERVATION {
        return Err(publications.error(ErrorCode::Unsupported, "run.cancel-target"));
    }
    if matches!(
        core.intent,
        d::PlanIntent::Baseline {
            initialize_authority: true,
            ..
        }
    ) {
        return Err(publications.error(ErrorCode::Unsupported, "baseline.cancel"));
    }
    let ArtifactDocument::PostgresPlanObservation(observed) =
        objects::document(stores, registry, &core.policy, call, publications).await?
    else {
        return Err(invalid());
    };
    let target = w::raw_core::identity(&selection.target_ref).map_err(|_| invalid())?;
    let scope = w::raw_core::identity(&selection.scope_id).map_err(|_| invalid())?;
    let policy = Arc::new(
        RegisteredConnectionPolicy::load(
            Arc::clone(host.roots().state()),
            stores.project_id(),
            &target,
            &scope,
            call,
        )
        .map_err(|code| publications.error(code, "run.cancel-authority"))?,
    );
    let inspection = w::raw_core::inspection_target(
        &policy.document().target,
        &mut w::raw_core::ValueBudget {
            nodes: 256,
            max_depth: 12,
            string_bytes: 32_768,
        },
    )
    .map_err(|_| invalid())?;
    if policy.document().target.requested_scope.as_ref() != Some(&observed.management_scope) {
        return Err(invalid());
    }
    let errors = publications.clone();
    let source = ConnectionAuthorization::new(
        host.shared_policy_source(),
        policy,
        inspection,
        call.clone(),
        move |code, _: &CallContext| errors.error(code, "run.cancel-authority"),
    )
    .map_err(|code| publications.error(code, "run.cancel-authority"))?;
    let authority = PolicyAuthorization::new(
        Arc::new(source),
        AuthorizationLimits {
            max_rules: 1,
            max_actions: 4,
            max_evidence: 4,
        },
        |failure: AuthorizationFault, _: &CallContext| {
            publications.error(failure.code, "run.cancel-authority")
        },
    );
    let identity = authority.authenticate_current(call).await?;
    let result = authority
        .authorize(AuthorizationQuery {
            ctx: call,
            identity: &identity,
            scope: AuthorizationScope::Target {
                binding: target_binding(&observed.target, publications)?,
            },
            actions: vec![AuthorizationAction::Cancel],
        })
        .await?;
    match result {
        AuthorizationDecision::Allowed { .. } => Ok(()),
        AuthorizationDecision::Denied {
            verdict: DeniedVerdict::Unknown { .. },
            ..
        } => Err(publications.error(ErrorCode::Unavailable, "run.cancel-authority")),
        _ => Err(publications.error(ErrorCode::Denied, "run.cancel-authority")),
    }
}

async fn lookup<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run_id: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<run_store::StoredRun, PortError> {
    run_store::read(registry, stores, run_id, call, publications)
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "run.id"))
}
