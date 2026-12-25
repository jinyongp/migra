//! Observe one explicit authority without publishing artifacts or mutating its ledger.
use crate::{
    build_artifacts as objects, history_query, history_table::Continuation,
    initialization_command::Publications, local_project_session::ProjectCommand, plan_observation,
    run_store, state_query,
};
use migra_adapter_postgres::ledger::ScopedEffectOrigin;
use migra_app::{
    execution::LedgerValue,
    foundation::{CallContext, PortError},
};
use migra_contracts::{
    self as w, ArtifactRef, ConditionStatus, HistoryKey, Nullable, OpaqueId, Revision,
    cli::{AuthorityState, CheckResult, FilterInput, Page, ReadConsistency, ReadScope, StatusRow},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain::BoundPlanManifest,
    execution::{RetainedRun, RetainedRunState},
    registry::BuiltinRegistry,
};
use migra_core::{self as c, ErrorCode};
use migra_host::{
    authorization::AuthorizationFault, connection_policy::RegisteredConnectionPolicy,
    local_authorization::LocalAuthorizationFault,
};
use migra_store::management::LocalManagementStore;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

struct Head {
    origin: ScopedEffectOrigin,
    receipt: ArtifactRef,
    frontier: Option<ArtifactRef>,
}

#[derive(Default)]
struct History {
    head: Option<Head>,
    active: Vec<OpaqueId>,
    reserved: bool,
    unresolved: BTreeSet<String>,
    /// For each run whose outcome is unknown, the PostgreSQL authority revision
    /// its plan starts from.
    uncertain: Vec<Option<i64>>,
    failed: Vec<CheckResult>,
    adoption: Option<ArtifactRef>,
    adoption_run: Option<OpaqueId>,
    /// The payload of the SQL baseline an empty schema started from.
    baseline: Option<ArtifactRef>,
    /// Something other than a baseline of Migra's own was committed.
    changed: bool,
    /// The authority revision of the latest run committed for the same schemas
    /// but outside this history: a change of the scope or of another graph.
    beside: Option<u64>,
    /// The committed runs of external files by authority revision, with the
    /// payload each plan fixed.
    external_files: BTreeMap<u64, (OpaqueId, ArtifactRef)>,
}

impl History {
    /// The latest external file and its authority revision.
    fn external_file(&self) -> Option<(u64, &ArtifactRef)> {
        (self.external_files.last_key_value()).map(|(revision, (_, file))| (*revision, file))
    }

    /// The latest run, unless something beside it may have changed the schemas
    /// since.
    fn last(&self) -> Option<&Head> {
        (self.head.as_ref()).filter(|head| {
            u64::try_from(head.origin.revision).is_ok_and(|revision| Some(revision) > self.beside)
        })
    }

    /// Where the external history comes from.
    fn origin(&self) -> Option<ArtifactRef> {
        self.adoption.clone().or_else(|| self.baseline.clone())
    }
}

pub(crate) async fn read<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    filter: &FilterInput,
    publications: &Publications,
) -> Result<Page<StatusRow>, PortError>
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
    history_query::limit(&filter.page, call, publications)?;
    if filter.page.cursor.is_some() {
        return Err(publications.error(ErrorCode::InvalidInput, "status.live-cursor"));
    }
    let registered = crate::plan_selection::read(
        registry,
        stores,
        context,
        host.authorization(),
        &filter.selection,
        publications,
    )
    .await?;
    let atomic = crate::execution_profile::route(&registered.connection).is_atomic();
    let (registered, extent, profile, observed) = if atomic {
        let (extent, profile, observed) =
            crate::atomic_target::read::observe(project, &registered, publications).await?;
        (registered, extent, profile, observed)
    } else {
        let extent = plan_observation::ObservationExtent::RegisteredScope;
        state_query::observe_registered_postgres(project, registered, extent, publications).await?
    };
    let (physical, incarnation, authority) = match &observed.inspection.actual_identity {
        c::IdentityObservation::Observed { value, .. } => match value.as_ref() {
            c::ObservedTargetIdentity::Database {
                physical_target_id,
                target_incarnation,
                authority_presence,
            } => (
                Some(OpaqueId(physical_target_id.as_str().into())),
                target_incarnation
                    .as_ref()
                    .map(|value| OpaqueId(value.as_str().into())),
                match authority_presence {
                    c::AuthorityPresence::Present => AuthorityState::Initialized,
                    c::AuthorityPresence::Absent => AuthorityState::Uninitialized,
                    c::AuthorityPresence::Unknown => AuthorityState::Unknown,
                },
            ),
            _ => (None, None, AuthorityState::Unknown),
        },
        c::IdentityObservation::NotChecked { .. } => (None, None, AuthorityState::Unavailable),
        _ => (None, None, AuthorityState::Unknown),
    };
    let project_id = OpaqueId(stores.project_id().as_str().into());
    let target = registered.selected.target.clone();
    let key = physical
        .as_ref()
        .zip(incarnation.as_ref())
        .map(|(physical, incarnation)| HistoryKey {
            physical_target_id: physical.clone(),
            target_incarnation: incarnation.clone(),
            project_id: project_id.clone(),
            scope_id: registered.selected.scope.clone(),
            graph_id: registered.selected.graph.clone(),
        });
    let mut history = match &key {
        Some(key) => {
            read_history(
                registry,
                stores,
                call,
                key,
                Some(&registered.scope.revision),
                publications,
            )
            .await?
        }
        None => History::default(),
    };
    let checks = state_query::observation_checks(&observed);
    // A complete observation with a settled head either proves the recorded
    // schema (current) or shows it changed (drift). An adoption baseline
    // records no frontier; its fixed schema is compared directly.
    let settled = history.uncertain.is_empty()
        && checks
            .iter()
            .all(|(_, status)| *status == ConditionStatus::Satisfied);
    let head_frontier = history.head.as_ref().map(|head| head.frontier.is_some());
    let changed_beside = history.head.is_some() && history.last().is_none();
    // A committed external file at the head left the schema: a Wrangler plan
    // fixed it, and an SQL file marked it in the database.
    let file_head = matches!(
        (history.head.as_ref(), history.external_file()),
        (Some(head), Some((revision, _)))
            if head.frontier.is_none() && u64::try_from(head.origin.revision) == Ok(revision)
    );
    let frontier = match history.head.take() {
        Some(head)
            if atomic
                && history.uncertain.is_empty()
                && head.frontier.is_some()
                && checks
                    .iter()
                    .all(|(_, status)| *status == ConditionStatus::Satisfied) =>
        {
            let proven = crate::atomic_target::read::confirms_frontier(
                project,
                &registered,
                observed.authority_revision,
                &head.receipt,
                publications,
            )
            .await?;
            proven.then(|| (head.frontier.expect("checked frontier"), head.receipt))
        }
        Some(head)
            if history.uncertain.is_empty()
                && head.frontier.is_some()
                && checks
                    .iter()
                    .all(|(_, status)| *status == ConditionStatus::Satisfied) =>
        {
            let invalid =
                || publications.error(ErrorCode::IntegrityFailed, "status.live-selection");
            let target_id = w::raw_core::identity(&target).map_err(|_| invalid())?;
            let scope_id =
                w::raw_core::identity(&registered.selected.scope).map_err(|_| invalid())?;
            let policy = RegisteredConnectionPolicy::load(
                host.roots().state().clone(),
                stores.project_id(),
                &target_id,
                &scope_id,
                call,
            )
            .map_err(|code| publications.error(code, "status.connection-policy"))?;
            if policy.document().target.profile != profile {
                return Err(publications.error(ErrorCode::Conflict, "status.reader-profile"));
            }
            let proven = plan_observation::scope_history_matches(
                Arc::new(policy),
                host.shared_policy_source(),
                plan_observation::TargetBoundary {
                    project: stores.project_id(),
                    registration: &registered,
                    scope: extent.artifact(),
                    profile: &profile,
                },
                &observed,
                &head.origin,
                call,
                publications,
            )
            .await?;
            proven.then(|| (head.frontier.expect("checked frontier"), head.receipt))
        }
        _ => None,
    };
    let mut coverage = checks
        .into_iter()
        .map(|(name, status)| CheckResult {
            code: format!("target.{name}"),
            status,
            subject_ref: target.0.clone(),
            evidence_refs: vec![],
            diagnostics: vec![],
        })
        .collect::<Vec<_>>();
    coverage.push(CheckResult {
        code: "target_frontier".into(),
        status: if frontier.is_some() {
            ConditionStatus::Satisfied
        } else {
            ConditionStatus::Unknown
        },
        subject_ref: target.0.clone(),
        evidence_refs: frontier
            .iter()
            .map(|(_, receipt)| receipt.clone())
            .collect(),
        diagnostics: vec![],
    });
    coverage.append(&mut history.failed);
    // The current catalog, read only when an adoption baseline is the head.
    let mut live_catalog = None;
    let origin = history.origin();
    let registered = if origin.is_some() && settled && head_frontier == Some(false) {
        if atomic {
            live_catalog =
                Some(observed.credential_observation["state"][state_query::CATALOG].clone())
                    .filter(|catalog| !catalog.is_null());
            registered
        } else {
            let extent = plan_observation::ObservationExtent::Catalog;
            let (registered, _, _, observation) =
                state_query::observe_registered_postgres(project, registered, extent, publications)
                    .await?;
            live_catalog = observation.catalog;
            registered
        }
    } else {
        registered
    };
    let external_history = match &origin {
        Some(origin) => {
            use w::cli::HistorySchemaState as Schema;
            // The Wrangler rows and schema the latest committed file left.
            let continued = match &history.adoption {
                Some(adoption) => {
                    crate::atomic_target::external_file::continued(
                        registry,
                        stores,
                        adoption,
                        history.external_file().map(|(_, file)| file),
                        call,
                        publications,
                    )
                    .await?
                }
                None => None,
            };
            let file_schema = continued
                .as_ref()
                .filter(|_| file_head)
                .map(|continued| continued.schema.clone());
            let sql_file = match history.external_file() {
                Some((revision, file)) if !atomic => Some((
                    revision,
                    crate::sql_file_plan::load(registry, stores, file, call, publications).await?,
                )),
                _ => None,
            };
            let schema_state = match (settled, head_frontier, frontier.is_some()) {
                (true, Some(true), true) => Schema::Current,
                (true, Some(true), false) => Schema::Drift,
                (true, Some(false), _) if let Some((revision, _)) = &sql_file => {
                    match live_catalog.filter(|_| file_head) {
                        Some(live) => {
                            sql_file_schema(
                                project,
                                &registered,
                                origin,
                                *revision,
                                &live,
                                publications,
                            )
                            .await?
                        }
                        // Another kind of change after the file says nothing
                        // about the schema.
                        None => Schema::Unknown,
                    }
                }
                (true, Some(false), _) => match live_catalog {
                    Some(live) => {
                        if crate::history_input::schema_unchanged(
                            registry,
                            stores,
                            origin,
                            file_schema.as_ref(),
                            &live,
                            atomic,
                            call,
                            publications,
                        )
                        .await?
                        {
                            Schema::Current
                        } else {
                            Schema::Drift
                        }
                    }
                    None => Schema::Unknown,
                },
                _ => Schema::Unknown,
            };
            let schema_state = match schema_state {
                Schema::Drift if head_frontier == Some(false) && changed_beside => Schema::Unknown,
                state => state,
            };
            // After a committed file, its prefix is the fixed run.
            let wrangler_rows = history
                .external_file()
                .and(continued.as_ref())
                .map(|continued| continued.rows.as_slice());
            let wrangler = |_: &serde_json::Value, rows: &[Vec<LedgerValue>]| {
                Some(crate::history_table::continuation_state(
                    wrangler_rows?,
                    rows,
                ))
            };
            let recorded = |definition: &serde_json::Value, rows: &[Vec<LedgerValue>]| {
                crate::sql_file_run::history_state(&sql_file.as_ref()?.1, definition, rows)
            };
            // Live ledgers are read again only from a complete observation.
            let ledgers = if settled {
                crate::history_table::source_states(
                    project,
                    &registered,
                    origin,
                    atomic,
                    match (&sql_file, wrangler_rows) {
                        (Some((_, file)), _) => {
                            Some((file.source.source_id.as_str(), &recorded as Continuation))
                        }
                        (None, Some(_)) => Some((
                            crate::history_wrangler::SOURCE_ID,
                            &wrangler as Continuation,
                        )),
                        (None, None) => None,
                    },
                    publications,
                )
                .await?
            } else {
                Default::default()
            };
            crate::history_input::view(
                registry,
                stores,
                origin,
                schema_state,
                |source, provenance| match provenance {
                    w::execution::ExternalHistoryProvenance::OperatorManifest => {
                        w::cli::HistorySourceState::Archived
                    }
                    w::execution::ExternalHistoryProvenance::LiveLedger => ledgers
                        .get(source)
                        .copied()
                        .unwrap_or(w::cli::HistorySourceState::Unknown),
                },
                continued.map(|continued| continued.source),
                call,
                publications,
            )
            .await?
        }
        None => None,
    };
    let goal = registered.selected.goal.clone();
    let selection = state_query::selection_view(
        stores,
        registered,
        &profile,
        extent.artifact(),
        state_query::SelectionEvidence {
            requested: filter.selection.clone(),
            physical_target_id: physical,
            target_incarnation: incarnation,
            observation_ref: None,
        },
        publications,
    )?;
    Ok(Page {
        items: vec![StatusRow {
            selection,
            history_key: key.map_or(Nullable::Null, Nullable::Value),
            authority_state: authority,
            frontier: frontier
                .into_iter()
                .map(|(candidate, _)| candidate)
                .collect(),
            coverage,
            unresolved_effects: history.unresolved.into_iter().map(OpaqueId).collect(),
            active_runs: history.active,
            goal: goal.map_or(Nullable::Null, Nullable::Value),
            adoption_ref: history.adoption,
            external_history,
        }],
        observed_at: w::domain::Timestamp(observed.inspection.stamp.observed_at.as_str().into()),
        scope: ReadScope {
            project_id: Nullable::Value(project_id),
            target_ids: vec![target],
            complete_for_requested_scope: true,
            omitted: vec![],
        },
        next_cursor: Nullable::Null,
        consistency: ReadConsistency::Live {
            generation: Revision(observed.authority_revision.map_or_else(
                || call.correlation_id.as_str().into(),
                |value| value.to_string(),
            )),
        },
        ordering: "explicit_selection".into(),
    })
}

/// Whether `live` is still the schema that the SQL file committed under
/// authority revision `revision` left.
async fn sql_file_schema<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    registered: &crate::plan_selection::RegisteredSelection,
    origin: &ArtifactRef,
    revision: u64,
    live: &serde_json::Value,
    publications: &Publications,
) -> Result<w::cli::HistorySchemaState, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "status.sql-file");
    let histories: Vec<_> = crate::history_input::ledger_locations(
        project.registry,
        project.stores,
        origin,
        &project.context.call,
        publications,
    )
    .await?
    .into_iter()
    .filter_map(|location| Some((location.schema?, location.table)))
    .collect();
    let state = state_query::observe_file_state(
        project,
        registered,
        i64::try_from(revision).map_err(|_| invalid())?,
        publications,
    )
    .await?
    .ok_or_else(invalid)?;
    let business = migra_adapter_postgres::catalog::exclude(live, &histories);
    crate::sql_file_run::schema_state(&state, &business).ok_or_else(invalid)
}

pub(crate) async fn last_committed_authority<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    key: &HistoryKey,
    publications: &Publications,
) -> Result<Option<i64>, PortError> {
    Ok(
        read_history(registry, stores, call, key, None, publications)
            .await?
            .head
            .map(|head| head.origin.revision),
    )
}

/// Where the external history of `key` comes from, if it has one: the evidence
/// of the committed adoption, or the payload of the SQL baseline.
pub(crate) async fn origin_ref<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    key: &HistoryKey,
    publications: &Publications,
) -> Result<Option<w::ArtifactRef>, PortError> {
    Ok(
        read_history(registry, stores, call, key, None, publications)
            .await?
            .origin(),
    )
}

/// What a plan for the next external file of a history continues.
pub(crate) struct FileHistory {
    /// The adoption, or the SQL baseline an empty schema started from.
    pub origin: Option<ArtifactRef>,
    /// Nothing but a baseline of Migra's own was committed.
    pub fresh: bool,
    /// The runs of external files committed after the adoption, or since the
    /// baseline and with it, and the payload of each. The latest is last.
    pub files: Vec<(OpaqueId, ArtifactRef)>,
    /// The authority revision of the latest of `files` when nothing was
    /// committed after it.
    pub file_last: Option<i64>,
    /// Nothing was committed after the adoption.
    pub adopted_last: bool,
    /// A run waits to start.
    pub reserved: bool,
    /// For each run whose outcome is unknown, the PostgreSQL authority revision
    /// its plan starts from. It can only commit from there.
    pub uncertain: Vec<Option<i64>>,
}

pub(crate) async fn external_file_history<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    key: &HistoryKey,
    publications: &Publications,
) -> Result<FileHistory, PortError> {
    let history = read_history(registry, stores, call, key, None, publications).await?;
    let last = history.last();
    Ok(FileHistory {
        adopted_last: last.is_some_and(|head| {
            history
                .adoption_run
                .as_ref()
                .is_some_and(|run| run.0 == head.origin.run.as_str())
        }),
        file_last: last.map(|head| head.origin.revision).filter(|head| {
            (history.external_file())
                .is_some_and(|(revision, _)| u64::try_from(*head) == Ok(revision))
        }),
        origin: history.origin(),
        fresh: history.adoption.is_none() && !history.changed,
        files: history.external_files.into_values().collect(),
        reserved: history.reserved,
        uncertain: history.uncertain,
    })
}

async fn read_history<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    key: &HistoryKey,
    scope_revision: Option<&Revision>,
    publications: &Publications,
) -> Result<History, PortError> {
    let mut result = History::default();
    let mut remaining = history_query::entry_budget(call);
    let mut cursor = None;
    let mut generation = None;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "status.live-plan");
    loop {
        if remaining == 0 {
            return Err(publications.error(ErrorCode::BudgetExceeded, "status.live-history"));
        }
        let page = history_query::scan(
            stores,
            call,
            "migra.retained_run",
            remaining.min(128),
            cursor.as_ref(),
            publications,
        )
        .await?;
        if generation
            .as_ref()
            .is_some_and(|prior| prior != &page.generation)
        {
            return Err(publications.error(ErrorCode::Conflict, "status.live-catalog-revision"));
        }
        generation = Some(page.generation);
        remaining -= page.items.len() as u32;
        for row in page.items {
            let stored = run_store::read_row(registry, stores, row, call, publications).await?;
            let run = &stored.run;
            let ArtifactDocument::Plan(plan) =
                objects::document(stores, registry, &run.plan, call, publications).await?
            else {
                return Err(invalid());
            };
            let [binding] = plan.bindings.as_slice() else {
                return Err(invalid());
            };
            let historical_scope = match &binding.identity {
                w::BindingIdentity::DatabaseGraph {
                    history,
                    scope_revision,
                    ..
                } if history == key => scope_revision,
                identity => {
                    // A baseline changes nothing.
                    if let RetainedRunState::Committed { receipt } = &run.state
                        && !matches!(plan.intent, w::domain::PlanIntent::Baseline { .. })
                        && same_schemas(identity, key)
                    {
                        let revision =
                            committed_revision(registry, stores, call, run, receipt, publications)
                                .await?;
                        result.beside = result.beside.max(revision);
                    }
                    continue;
                }
            };
            // The committed baseline of an adopted incarnation names its evidence.
            if let (
                RetainedRunState::Committed { .. },
                w::domain::PlanIntent::Baseline {
                    state,
                    initialize_authority: true,
                    ..
                },
            ) = (&run.state, &plan.intent)
                && state.kind == crate::bootstrap_plan::ADOPTION
            {
                result.adoption = Some(state.clone());
                result.adoption_run = Some(run.run_id.clone());
            }
            result.changed |= matches!(run.state, RetainedRunState::Committed { .. })
                && !matches!(plan.intent, w::domain::PlanIntent::Baseline { .. });
            // Committed external files carry the external ledger on.
            if let (
                RetainedRunState::Committed { receipt },
                w::domain::PlanIntent::ExternalFile { binding, file },
            ) = (&run.state, &plan.intent)
            {
                // A SQL baseline continues nothing but itself.
                if binding == file {
                    result.baseline = Some(file.clone());
                }
                let revision =
                    committed_revision(registry, stores, call, run, receipt, publications)
                        .await?
                        .ok_or_else(invalid)?;
                let committed = (run.run_id.clone(), file.clone());
                if (result.external_files.insert(revision, committed)).is_some() {
                    return Err(
                        publications.error(ErrorCode::Conflict, "status.live-duplicate-revision")
                    );
                }
            }
            if run_store::uncertain(&run.state) {
                let observed =
                    objects::document(stores, registry, &plan.policy, call, publications).await?;
                result.uncertain.push(match observed {
                    ArtifactDocument::PostgresPlanObservation(observed) => {
                        observed.authority_revision.0.parse().ok()
                    }
                    _ => None,
                });
                result
                    .unresolved
                    .extend(run.effect_id.iter().map(|id| id.0.clone()));
            }
            result.reserved |= matches!(run.state, RetainedRunState::Reserved {});
            match &run.state {
                RetainedRunState::Reserved {} | RetainedRunState::CancelRequested {} => {
                    result.active.push(run.run_id.clone());
                }
                RetainedRunState::Rejected { .. } => result.failed.push(CheckResult {
                    code: "run.failed".into(),
                    status: ConditionStatus::Unsatisfied,
                    subject_ref: run.run_id.0.clone(),
                    evidence_refs: vec![stored.row.payload],
                    diagnostics: vec![],
                }),
                RetainedRunState::Committed { receipt }
                    if scope_revision.is_none_or(|expected| historical_scope == expected) =>
                {
                    if let Some(head) =
                        read_head(registry, stores, call, run, &plan, receipt, publications).await?
                    {
                        if result.head.as_ref().is_some_and(|current| {
                            current.origin.revision == head.origin.revision
                                && current.receipt != head.receipt
                        }) {
                            return Err(publications
                                .error(ErrorCode::Conflict, "status.live-duplicate-revision"));
                        }
                        if result
                            .head
                            .as_ref()
                            .is_none_or(|current| current.origin.revision < head.origin.revision)
                        {
                            result.head = Some(head);
                        }
                    }
                }
                _ => {}
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    Ok(result)
}

/// Whether a plan bound to `identity` works on the schemas of `key`.
fn same_schemas(identity: &w::BindingIdentity, key: &HistoryKey) -> bool {
    let (physical, incarnation, project, scope) = match identity {
        w::BindingIdentity::DatabaseGraph { history, .. } => (
            &history.physical_target_id,
            &history.target_incarnation,
            &history.project_id,
            &history.scope_id,
        ),
        w::BindingIdentity::DatabaseScope {
            physical_target_id,
            incarnation,
            project_id,
            scope_id,
            ..
        } => (physical_target_id, incarnation, project_id, scope_id),
        _ => return false,
    };
    (physical, incarnation, project, scope)
        == (
            &key.physical_target_id,
            &key.target_incarnation,
            &key.project_id,
            &key.scope_id,
        )
}

/// The authority revision a committed run left, if it changed anything.
async fn committed_revision<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    run: &RetainedRun,
    receipt: &ArtifactRef,
    publications: &Publications,
) -> Result<Option<u64>, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "status.live-plan");
    let ArtifactDocument::PlanRunReceipt(receipt) =
        objects::document(stores, registry, receipt, call, publications).await?
    else {
        return Err(invalid());
    };
    if !run_store::matches_receipt(run, &receipt) {
        return Err(invalid());
    }
    (receipt.authority_revision.as_ref())
        .map(|value| value.0.parse().map_err(|_| invalid()))
        .transpose()
}

async fn read_head<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    run: &RetainedRun,
    plan: &BoundPlanManifest,
    receipt: &ArtifactRef,
    publications: &Publications,
) -> Result<Option<Head>, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "status.live-receipt");
    let ArtifactDocument::PlanRunReceipt(result) =
        objects::document(stores, registry, receipt, call, publications).await?
    else {
        return Err(invalid());
    };
    if !run_store::matches_receipt(run, &result) {
        return Err(invalid());
    }
    let (Some(revision), Some(effect)) = (&result.authority_revision, &result.effect_id) else {
        return Ok(None);
    };
    let frontier = match &plan.intent {
        w::domain::PlanIntent::Forward { .. } | w::domain::PlanIntent::Adopt { .. } => {
            Some(plan.candidate.clone())
        }
        w::domain::PlanIntent::Down {
            goal:
                w::domain::GoalSelection::Artifact {
                    selector: w::domain::ArtifactSelector::Exact { artifact },
                },
        } if artifact.kind == "migra.candidate" => Some(artifact.clone()),
        _ => None,
    };
    Ok(Some(Head {
        origin: ScopedEffectOrigin {
            request: w::raw_core::identity(&run.request_id).map_err(|_| invalid())?,
            run: w::raw_core::identity(&run.run_id).map_err(|_| invalid())?,
            effect: w::raw_core::identity(effect).map_err(|_| invalid())?,
            revision: revision.0.parse().map_err(|_| invalid())?,
        },
        frontier,
        receipt: receipt.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_and_all_its_graphs_share_schemas() {
        let key = |scope: &str, graph: &str| HistoryKey {
            physical_target_id: OpaqueId("database".into()),
            target_incarnation: OpaqueId("first".into()),
            project_id: OpaqueId("project".into()),
            scope_id: OpaqueId(scope.into()),
            graph_id: OpaqueId(graph.into()),
        };
        let revision = || Revision("1".into());
        let graph = |scope, graph| w::BindingIdentity::DatabaseGraph {
            history: key(scope, graph),
            scope_revision: revision(),
            graph_revision: revision(),
        };
        let whole = |scope: &str, incarnation: &str| w::BindingIdentity::DatabaseScope {
            physical_target_id: OpaqueId("database".into()),
            incarnation: OpaqueId(incarnation.into()),
            project_id: OpaqueId("project".into()),
            scope_id: OpaqueId(scope.into()),
            scope_revision: revision(),
            graphs: vec![],
        };
        for (identity, shared) in [
            (graph("orders", "other"), true),
            (whole("orders", "first"), true),
            (graph("billing", "main"), false),
            (whole("billing", "first"), false),
            (whole("orders", "second"), false),
        ] {
            let found = same_schemas(&identity, &key("orders", "main"));
            assert_eq!(found, shared, "{identity:?}");
        }
    }
}
