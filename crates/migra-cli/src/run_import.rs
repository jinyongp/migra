//! Runs and their documents between this Migra home and the database that they
//! changed, so that every home plans on the whole history.
use crate::{
    apply_command,
    environment_outcome::Progress,
    execution_profile::Route,
    initialization_command::Publications,
    local_project_session::ProjectCommand,
    plan_observation,
    run_evidence::{self, Reader},
    state_query,
};
use migra_adapter_postgres::{
    driver::TransactionEndFailure as End,
    ledger::{AuthorityMetadata, BootstrapFailure, BootstrapMetadata, RunEvidence},
    record_codec::PostgresRecordCodec,
};
use migra_app::{
    execution::BootstrapRecord,
    foundation::{CallContext, PortError},
};
use migra_contracts::{
    self as w, OpaqueId, codec::CodecFailure, commands::CodecError, execution as x,
    registry::BuiltinRegistry,
};
use migra_core::{BootstrapBinding, ErrorCode};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_store::management::LocalManagementStore;
use std::{collections::HashSet, sync::Arc, time::Instant};

const SITE: &str = "history.postgresql";

/// How much of earlier runs one transaction adds beside its own change. A slow
/// connection has to send it before the change times out.
const EARLIER_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn failed(failure: BootstrapFailure, publications: &Publications) -> PortError {
    let failure = match failure {
        BootstrapFailure::Driver(failure)
        | BootstrapFailure::Finalization(
            End::NotSent { failure, .. }
            | End::Rejected { failure, .. }
            | End::Unknown { failure, .. },
        ) => failure,
    };
    apply_command::postgres_error(publications, failure, SITE)
}

/// What the run that creates the authority leaves in a PostgreSQL database.
pub(crate) async fn first<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &x::RetainedRun,
    call: &CallContext,
    publications: &Publications,
) -> Result<RunEvidence, PortError> {
    let mut evidence = run_evidence::Evidence::default();
    run_evidence::add(registry, stores, run, &mut evidence, call, publications).await?;
    Ok(RunEvidence {
        runs: evidence.runs,
        documents: evidence.documents,
    })
}

/// What the run that created the authority recorded in it.
pub(crate) fn created(
    codec: &PostgresRecordCodec,
    metadata: &BootstrapMetadata,
) -> Option<BootstrapRecord> {
    let metadata = AuthorityMetadata {
        revision: 1,
        bootstrap: metadata.clone(),
    };
    codec.restore_bootstrap(&metadata).ok()
}

/// What `run` leaves in a PostgreSQL database that already has runs. `earlier`
/// runs without a record there use at most half of the time that is left.
pub(crate) async fn gather<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &x::RetainedRun,
    (earlier, kept): (Vec<String>, HashSet<String>),
    deadline: Instant,
    call: &CallContext,
    publications: &Publications,
) -> Result<RunEvidence, PortError> {
    let mut evidence = run_evidence::Evidence::beside(kept);
    let left = deadline.saturating_duration_since(Instant::now());
    run_evidence::add(registry, stores, run, &mut evidence, call, publications).await?;
    run_evidence::add_earlier(
        registry,
        stores,
        earlier,
        &mut evidence,
        (EARLIER_BYTES, Instant::now() + left / 2),
        call,
        publications,
    )
    .await?;
    Ok(RunEvidence {
        runs: evidence.runs,
        documents: evidence.documents,
    })
}

/// What a database says about its runs.
#[derive(Default)]
pub(crate) struct Pulled {
    /// The managed database, if it belongs to this project.
    pub database: Option<BootstrapBinding>,
    /// The runs that this home cannot import, because an older Migra left no
    /// record of them there.
    pub missing: Vec<OpaqueId>,
}

/// Imports every run that this home does not know from the selected database.
pub(crate) async fn pull<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    reader: Reader<'_>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<Pulled, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    match crate::execution_profile::route(&reader.registration.connection) {
        Route::Postgres => postgres(project, reader, publications, progress).await,
        Route::Atomic(_) => {
            crate::atomic_target::evidence::pull(project, reader, publications, progress).await
        }
        Route::Stdio => Ok(Pulled::default()),
    }
}

/// [`pull`] for a command that plans on the history of the database it returns.
pub(crate) async fn complete<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    reader: Reader<'_>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<Option<BootstrapBinding>, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let pulled = pull(project, reader, publications, progress).await?;
    if pulled.missing.is_empty() {
        Ok(pulled.database)
    } else {
        Err(publications.error(ErrorCode::Conflict, "history.runs-missing"))
    }
}

async fn postgres<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    reader: Reader<'_>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<Pulled, PortError>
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
    let registration = reader.registration;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, SITE);
    let (policy, profile, scope) =
        state_query::admitted_postgres(project, registration, publications).await?;
    let (prepared, lease) = plan_observation::prepare(
        Arc::new(policy),
        host.shared_policy_source(),
        plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration,
            scope: scope.artifact(),
            profile: &profile,
        },
        vec![],
        plan_observation::Access::Observe,
        call,
        publications,
    )
    .await?;
    let error =
        |failure, _: &CallContext| apply_command::postgres_error(publications, failure, SITE);
    let failed = |failure| failed(failure, publications);
    let (mut session, deadline) = apply_command::connect(&prepared, lease, &error).await?;
    let Some(committed) = (session)
        .committed_runs(&prepared.registration.endpoint, deadline)
        .await
        .map_err(failed)?
    else {
        return Ok(Pulled::default());
    };
    let created = created(&prepared.codec, &committed.created).ok_or_else(invalid)?;
    if created.binding.context.project_id != *stores.project_id() {
        return Ok(Pulled::default());
    }
    let created_run = created.run_id.as_str();
    let (wanted, missing) = run_evidence::unknown(
        registry,
        stores,
        std::iter::once(created_run.to_owned()).chain(committed.effects),
        &committed.recorded,
        &created.binding,
        call,
        publications,
    )
    .await?;
    // The whole command can take the time that a long first import needs.
    let deadline = prepared.call.deadline.unwrap_or(deadline).max(deadline);
    for page in wanted.chunks(7) {
        let records = session
            .recorded_runs(page, deadline)
            .await
            .map_err(failed)?;
        if records.len() != page.len() {
            return Err(invalid());
        }
        let mut runs = Vec::with_capacity(records.len());
        for record in records {
            let created_here = record.run == created_run;
            let (revision, receipt) = if created_here {
                let receipt = w::semantic_json::artifact_ref(&created.creation_receipt)
                    .map_err(|_| invalid())?;
                (1, receipt.digest)
            } else {
                let effect = run_evidence::effect(&record.record, publications)?;
                let (_, bytes) = (record.effects.into_iter())
                    .find(|(id, _)| effect.as_ref().is_some_and(|effect| effect.0 == *id))
                    .ok_or_else(invalid)?;
                let receipt: x::PlanRunReceipt =
                    serde_json::from_slice(&bytes).map_err(|_| invalid())?;
                let revision = (receipt.authority_revision)
                    .and_then(|revision| revision.0.parse().ok())
                    .ok_or_else(invalid)?;
                let digest =
                    w::codec::domain_digest("migra/plan_run_receipt/1/jcs-rfc8785-v1", &bytes)
                        .map_err(|_| invalid())?;
                (revision, digest)
            };
            runs.push(run_evidence::Committed {
                run: record.run,
                record: record.record,
                revision,
                created: created_here,
                receipt,
            });
        }
        run_evidence::import(
            registry,
            stores,
            reader,
            (&created.binding, &runs),
            &mut async |names: Vec<String>| {
                session
                    .kept_documents(&names, deadline)
                    .await
                    .map_err(failed)
            },
            progress.reporting(call, publications),
        )
        .await?;
    }
    Ok(Pulled {
        database: Some(created.binding),
        missing,
    })
}
