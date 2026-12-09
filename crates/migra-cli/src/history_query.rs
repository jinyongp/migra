//! Bounded native catalog reads of original plans, runs and known histories.
use crate::{initialization_command::Publications, plan_command, run_store};
use migra_app::{
    foundation::{CallContext, PortError},
    storage::ProjectRecordScan,
};
use migra_contracts::{
    self as w, ConditionStatus, Nullable, OpaqueId, Revision,
    cli::{
        AuthorityState, BoundSelectionView, CheckResult, FilterInput, Page, PageInput, PlanSummary,
        ReadConsistency, ReadScope, RunStatus, RunSummary, SelectionResolved, StatusRow,
    },
    codec::CodecFailure,
    commands::CodecError,
    registry::BuiltinRegistry,
    storage::{ProjectRecord, ProjectRecordFilter, ProjectRecordKey, ProjectRecordNamespace},
};
use migra_core::ErrorCode;
use migra_store::management::LocalManagementStore;
use std::collections::BTreeMap;

const RUN: &str = "migra.retained_run";
const PLAN: &str = "migra.plan_record";

pub(crate) async fn plans<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    paging: &PageInput,
    publications: &Publications,
) -> Result<Page<PlanSummary>, PortError> {
    let limit = limit(paging, call, publications)?;
    let listed = scan(
        stores,
        call,
        PLAN,
        limit,
        paging.cursor.as_ref(),
        publications,
    )
    .await?;
    let mut items = Vec::with_capacity(listed.items.len());
    for row in listed.items {
        let ProjectRecordKey::ArtifactNamedRef { name } = row.key else {
            return Err(invalid(publications));
        };
        let id = name
            .strip_prefix("migra.plan.")
            .ok_or_else(|| invalid(publications))?;
        let view = plan_command::show_exact(
            registry,
            stores,
            call,
            &OpaqueId(id.into()),
            Some(&row.payload),
            publications,
        )
        .await?;
        let Nullable::Value(summary) = view.summary else {
            return Err(invalid(publications));
        };
        items.push(summary);
    }
    page(
        stores,
        items,
        listed.generation,
        listed.next_cursor,
        "plan_key",
        publications,
    )
}

pub(crate) async fn runs<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    filter: &FilterInput,
    publications: &Publications,
) -> Result<Page<RunSummary>, PortError> {
    let limit = limit(&filter.page, call, publications)?;
    let meaning = filter_meaning(stores, "run_list", filter, limit, publications)?;
    let cursor = filter
        .page
        .cursor
        .as_ref()
        .map(|cursor| unwrap_run_cursor(cursor, &meaning, publications))
        .transpose()?;
    let listed = scan(stores, call, RUN, limit, cursor.as_ref(), publications).await?;
    let mut items = Vec::new();
    for row in listed.items {
        let (run, selected, _, _) = run_and_plan(registry, stores, row, call, publications).await?;
        if matches_filter(&selected, filter) {
            items.push(run);
        }
    }
    let next = listed.next_cursor.map(|cursor| {
        OpaqueId(
            serde_json::json!({
                "scope": meaning, "native_cursor": cursor,
            })
            .to_string(),
        )
    });
    page(
        stores,
        items,
        listed.generation,
        next,
        "run_key",
        publications,
    )
}

pub(crate) async fn status<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    filter: &FilterInput,
    publications: &Publications,
) -> Result<Page<StatusRow>, PortError> {
    let output_limit = limit(&filter.page, call, publications)?;
    let meaning = filter_meaning(stores, "status", filter, output_limit, publications)?;
    let page_size = 128;
    let mut cursor = None;
    let mut generation = None;
    let mut histories = BTreeMap::<[String; 8], StatusRow>::new();
    let max_pages = entry_budget(call).div_ceil(page_size);
    for index in 0..max_pages {
        let list = scan(stores, call, RUN, page_size, cursor.as_ref(), publications).await?;
        if generation
            .as_ref()
            .is_some_and(|prior| prior != &list.generation)
        {
            return Err(publications.error(ErrorCode::Conflict, "status.generation"));
        }
        generation = Some(list.generation);
        for row in list.items {
            let (run, selection, history, evidence) =
                run_and_plan(registry, stores, row, call, publications).await?;
            let Some(history) = history else { continue };
            if !matches_filter(&selection, filter) {
                continue;
            }
            let key = [
                history.physical_target_id.0.clone(),
                history.target_incarnation.0.clone(),
                history.project_id.0.clone(),
                history.scope_id.0.clone(),
                history.graph_id.0.clone(),
                selection.target_ref.0.clone(),
                optional_id(&selection.environment_id),
                optional_id(&selection.binding_id),
            ];
            let entry = histories.entry(key).or_insert_with(|| StatusRow {
                goal: selection.goal_ref.clone(),
                selection: BoundSelectionView::Database { selection },
                history_key: Nullable::Value(history),
                authority_state: AuthorityState::Unknown,
                frontier: vec![],
                coverage: vec![CheckResult {
                    code: "target_frontier".into(),
                    status: ConditionStatus::Unknown,
                    subject_ref: "current_authority".into(),
                    evidence_refs: vec![evidence.clone()],
                    diagnostics: vec![],
                }],
                unresolved_effects: vec![],
                active_runs: vec![],
                adoption_ref: None,
                external_history: None,
            });
            entry.unresolved_effects.extend(run.unresolved_effects);
            match run.status {
                RunStatus::Accepted | RunStatus::Running | RunStatus::CancelRequested => {
                    entry.active_runs.push(run.id);
                }
                RunStatus::Failed => entry.coverage.push(CheckResult {
                    code: "run.failed".into(),
                    status: ConditionStatus::Unsatisfied,
                    subject_ref: run.id.0,
                    evidence_refs: vec![evidence],
                    diagnostics: vec![],
                }),
                _ => {}
            }
        }
        cursor = list.next_cursor;
        if cursor.is_none() {
            break;
        }
        if index + 1 == max_pages {
            return Err(publications.error(ErrorCode::BudgetExceeded, "status.catalog-scan"));
        }
    }
    let generation = generation.ok_or_else(|| invalid(publications))?;
    let mut items = histories.into_values().collect::<Vec<_>>();
    for row in &mut items {
        row.unresolved_effects
            .sort_by(|left, right| left.0.cmp(&right.0));
        row.unresolved_effects.dedup();
    }
    let offset = if let Some(cursor) = &filter.page.cursor {
        let value = cursor_value(cursor, publications)?;
        if value["scope"] != meaning.0 || value["generation"] != generation.0 {
            return Err(publications.error(ErrorCode::Conflict, "status.cursor-snapshot"));
        }
        value["offset"]
            .as_u64()
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|offset| *offset < items.len())
            .ok_or_else(|| publications.error(ErrorCode::InvalidInput, "status.cursor"))?
    } else {
        0
    };
    let end = offset
        .saturating_add(output_limit as usize)
        .min(items.len());
    let next = (end < items.len()).then(|| {
        OpaqueId(
            serde_json::json!({
                "scope": meaning, "generation": generation, "offset": end,
            })
            .to_string(),
        )
    });
    page(
        stores,
        items.drain(offset..end).collect(),
        generation,
        next,
        "history_key",
        publications,
    )
}

fn optional_id(id: &Nullable<OpaqueId>) -> String {
    match id {
        Nullable::Value(id) => id.0.clone(),
        Nullable::Null => String::new(),
    }
}

async fn run_and_plan<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    row: ProjectRecord,
    call: &CallContext,
    publications: &Publications,
) -> Result<
    (
        RunSummary,
        Box<SelectionResolved>,
        Option<w::HistoryKey>,
        w::ArtifactRef,
    ),
    PortError,
> {
    let original = run_store::read_row(registry, stores, row, call, publications).await?;
    let run = run_store::project(registry, stores, &original, false, call, publications).await?;
    let Nullable::Value(run) = run.run else {
        return Err(invalid(publications));
    };
    let plan =
        plan_command::show(registry, stores, call, &original.run.plan_id, publications).await?;
    let (Nullable::Value(summary), Nullable::Value(core)) = (plan.summary, plan.core) else {
        return Err(invalid(publications));
    };
    let BoundSelectionView::Database { selection } = summary.selection else {
        return Err(publications.error(ErrorCode::Unsupported, "history.run-selection"));
    };
    let [binding] = core.bindings.as_slice() else {
        return Err(invalid(publications));
    };
    let history = match &binding.identity {
        w::BindingIdentity::DatabaseGraph { history, .. }
            if selection.project_id == history.project_id =>
        {
            Some(history.clone())
        }
        w::BindingIdentity::DatabaseScope { project_id, .. }
            if &selection.project_id == project_id =>
        {
            None
        }
        _ => return Err(publications.error(ErrorCode::Unsupported, "history.run-binding")),
    };
    if original.run.plan != core.plan {
        return Err(invalid(publications));
    }
    Ok((run, selection, history, original.row.payload))
}

fn matches_filter(selection: &SelectionResolved, filter: &FilterInput) -> bool {
    let requested = &filter.selection;
    requested
        .env
        .as_ref()
        .is_none_or(|env| selection.requested.env.as_ref() == Some(env))
        && requested
            .target
            .as_ref()
            .is_none_or(|target| selection.target_ref == *target)
        && requested
            .scope
            .as_ref()
            .is_none_or(|scope| selection.scope_id == *scope)
        && requested
            .graph
            .as_ref()
            .is_none_or(|graph| matches!(&selection.graph_id, Nullable::Value(id) if id == graph))
        && requested.binding.as_ref().is_none_or(
            |binding| matches!(&selection.binding_id, Nullable::Value(id) if id == binding),
        )
}

pub(crate) async fn scan(
    stores: &LocalManagementStore,
    call: &CallContext,
    kind: &str,
    size: u32,
    cursor: Option<&OpaqueId>,
    publications: &Publications,
) -> Result<w::storage::ProjectRecordPage, PortError> {
    let cursor = cursor
        .map(w::raw_core::identity)
        .transpose()
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "history.cursor"))?;
    stores
        .projects
        .scan(ProjectRecordScan {
            project_id: stores.project_id().clone(),
            filter: ProjectRecordFilter {
                namespace: ProjectRecordNamespace::ArtifactNamedRef,
                ids: vec![],
                kind: Some(kind.into()),
            },
            page_size: size,
            cursor,
            ctx: call.clone(),
        })
        .await
}

pub(crate) fn page<T>(
    stores: &LocalManagementStore,
    items: Vec<T>,
    revision: Revision,
    next: Option<OpaqueId>,
    ordering: &str,
    publications: &Publications,
) -> Result<Page<T>, PortError> {
    let observed = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "history.clock"))?;
    Ok(Page {
        items,
        observed_at: w::domain::Timestamp(observed.utc.as_str().into()),
        scope: ReadScope {
            project_id: Nullable::Value(OpaqueId(stores.project_id().as_str().into())),
            complete_for_requested_scope: next.is_none(),
            omitted: vec![],
            target_ids: vec![],
        },
        next_cursor: next.map_or(Nullable::Null, Nullable::Value),
        consistency: ReadConsistency::Snapshot { revision },
        ordering: ordering.into(),
    })
}

fn filter_meaning(
    stores: &LocalManagementStore,
    command: &str,
    filter: &FilterInput,
    limit: u32,
    publications: &Publications,
) -> Result<w::Digest, PortError> {
    w::codec::canonical_json("migra/history-filter/1/jcs-rfc8785-v1", &serde_json::json!({
        "project": stores.project_id().as_str(), "command": command, "selection": filter.selection, "limit": limit,
    })).map(|value| value.digest).map_err(|_| invalid(publications))
}

fn unwrap_run_cursor(
    cursor: &OpaqueId,
    meaning: &w::Digest,
    publications: &Publications,
) -> Result<OpaqueId, PortError> {
    let value = cursor_value(cursor, publications)?;
    if value["scope"] != meaning.0 {
        return Err(publications.error(ErrorCode::InvalidInput, "history.cursor-filter"));
    }
    value["native_cursor"]
        .as_str()
        .map(|cursor| OpaqueId(cursor.into()))
        .ok_or_else(|| publications.error(ErrorCode::InvalidInput, "history.cursor"))
}

fn cursor_value(
    cursor: &OpaqueId,
    publications: &Publications,
) -> Result<serde_json::Value, PortError> {
    w::codec::parse_json(
        cursor.0.as_bytes(),
        &w::commands::CodecLimits {
            max_bytes: w::UInt64Decimal("4096".into()),
            max_depth: 8,
            max_items: w::UInt64Decimal("32".into()),
        },
    )
    .map_err(|_| publications.error(ErrorCode::InvalidInput, "history.cursor"))
}

pub(crate) fn entry_budget(call: &CallContext) -> u32 {
    call.budget
        .limits
        .iter()
        .find(|(name, _)| name.as_str() == "store.entries")
        .map_or(0, |(_, value)| (*value).try_into().unwrap_or(u32::MAX))
}

pub(crate) fn limit(
    paging: &PageInput,
    call: &CallContext,
    publications: &Publications,
) -> Result<u32, PortError> {
    let limit = paging.limit.map_or(100, |value| value.0);
    if limit == 0 || limit > entry_budget(call) {
        return Err(publications.error(ErrorCode::BudgetExceeded, "history.page-size"));
    }
    Ok(limit)
}

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "history.original-record")
}
