//! Recover one original ordered history from actual retained execution receipts.
use crate::{
    build_artifacts as objects, history_query, initialization_command::Publications, plan_command,
    run_store,
};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, ArtifactRef, HistoryKey, OpaqueId, Revision,
    cli::ArtifactInput,
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d, execution as x,
    registry::BuiltinRegistry,
};
use migra_core::ErrorCode;
use migra_store::management::LocalManagementStore;
use std::collections::BTreeMap;

pub(crate) struct Original {
    pub plan: ArtifactRef,
    pub receipt: ArtifactRef,
    pub record: x::PlanRunReceipt,
    pub manifest: d::BoundPlanManifest,
    pub execution: x::ExecutionManifest,
}

pub(crate) struct Range {
    pub source_revision: Revision,
    pub history: HistoryKey,
    pub originals: Vec<Original>,
}

fn incomplete(publications: &Publications) -> PortError {
    publications.error(ErrorCode::Conflict, "squash.incomplete-original-history")
}

pub(crate) async fn endpoint<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    input: &ArtifactInput,
    call: &CallContext,
    publications: &Publications,
) -> Result<ArtifactRef, PortError> {
    let artifact = match input {
        ArtifactInput::Registered {
            id,
            expected_revision: None,
        } if id.starts_with("plan:") => {
            let shown =
                plan_command::show(registry, stores, call, &OpaqueId(id.clone()), publications)
                    .await?;
            let w::Nullable::Value(summary) = shown.summary else {
                return Err(incomplete(publications));
            };
            summary.r#ref
        }
        _ => {
            crate::artifact_command::resolve(registry, stores, input, call, publications)
                .await?
                .0
        }
    };
    if artifact.kind != "migra.plan" {
        return Err(publications.error(ErrorCode::InvalidInput, "squash.fixed-plan-endpoint"));
    }
    Ok(artifact)
}

pub(crate) async fn range<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    from: &ArtifactRef,
    to: &ArtifactRef,
    scope: &[ArtifactRef],
    call: &CallContext,
    publications: &Publications,
) -> Result<Range, PortError> {
    let (first, first_execution) = fixed_plan(registry, stores, from, call, publications).await?;
    let (last, last_execution) = fixed_plan(registry, stores, to, call, publications).await?;
    let identity = &first_execution.admission_target.identity;
    let w::BindingIdentity::DatabaseGraph { history, .. } = identity else {
        return Err(incomplete(publications));
    };
    let divergent = || publications.error(ErrorCode::Conflict, "squash.divergent-history");
    let [binding] = first.bindings.as_slice() else {
        return Err(divergent());
    };
    let extent = &binding.selector.value;
    if !matches!(first.intent, d::PlanIntent::Forward { .. })
        || !matches!(last.intent, d::PlanIntent::Forward { .. })
        || !changes(&last, &last_execution, history, extent)
        || first_execution.admission_target.profile != last_execution.admission_target.profile
        || (!scope.is_empty() && scope != std::slice::from_ref(extent))
    {
        return Err(divergent());
    }
    let (source_revision, by_revision) =
        read_history(registry, stores, history, extent, call, publications).await?;
    let revisions = by_revision
        .iter()
        .map(|(revision, original)| (*revision, &original.plan))
        .collect::<Vec<_>>();
    let (from, to) = positions(&revisions, from, to).ok_or_else(|| incomplete(publications))?;
    let originals = by_revision
        .into_iter()
        .filter_map(|(revision, original)| (from..=to).contains(&revision).then_some(original))
        .collect::<Vec<_>>();
    if originals.iter().any(|original| {
        !matches!(original.manifest.intent, d::PlanIntent::Forward { .. })
            || original.execution.admission_target.profile
                != first_execution.admission_target.profile
    }) {
        return Err(publications.error(ErrorCode::Conflict, "squash.range-boundary"));
    }
    Ok(Range {
        source_revision,
        history: history.clone(),
        originals,
    })
}

/// Whether a plan changed the scope with this extent in this history. Each Migra
/// home registers the database and the scope on its own, so the registration
/// that the plan was made with does not matter.
pub(crate) fn changes(
    plan: &d::BoundPlanManifest,
    execution: &x::ExecutionManifest,
    history: &HistoryKey,
    extent: &ArtifactRef,
) -> bool {
    matches!(&execution.admission_target.identity, w::BindingIdentity::DatabaseGraph { history: changed, .. }
        if changed == history)
        && matches!(plan.bindings.as_slice(), [binding] if &binding.selector.value == extent)
}

pub(crate) async fn read_history<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    history: &HistoryKey,
    extent: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<(Revision, BTreeMap<u64, Original>), PortError> {
    let mut source_revision = None;
    let mut cursor = None;
    let mut by_revision = BTreeMap::new();
    let budget = history_query::entry_budget(call);
    let page_size = 128.min(budget);
    if page_size == 0 {
        return Err(publications.error(ErrorCode::BudgetExceeded, "squash.history-budget"));
    }
    let mut read = 0;
    loop {
        let page = history_query::scan(
            stores,
            call,
            "migra.retained_run",
            page_size.min(budget - read),
            cursor.as_ref(),
            publications,
        )
        .await?;
        if source_revision
            .as_ref()
            .is_some_and(|revision| revision != &page.generation)
        {
            return Err(publications.error(ErrorCode::Conflict, "squash.catalog-revision"));
        }
        source_revision = Some(page.generation);
        read += page.items.len() as u32;
        for row in page.items {
            let stored = run_store::read_row(registry, stores, row, call, publications).await?;
            let x::RetainedRunState::Committed { receipt } = &stored.run.state else {
                continue;
            };
            let ArtifactDocument::PlanRunReceipt(record) =
                objects::document(stores, registry, receipt, call, publications).await?
            else {
                return Err(incomplete(publications));
            };
            if !run_store::matches_receipt(&stored.run, &record) {
                return Err(incomplete(publications));
            }
            if record.authority_bootstrap.is_some() {
                continue;
            }
            let Some(revision) = record
                .authority_revision
                .as_ref()
                .map(w::raw_core::unsigned)
                .transpose()
                .map_err(|_| incomplete(publications))?
            else {
                continue;
            };
            let (manifest, execution) =
                fixed_plan(registry, stores, &stored.run.plan, call, publications).await?;
            if !changes(&manifest, &execution, history, extent) {
                continue;
            }
            if execution.runtime_closure != record.runtime {
                return Err(publications.error(ErrorCode::Conflict, "squash.runtime-boundary"));
            }
            let original = Original {
                plan: stored.run.plan,
                receipt: receipt.clone(),
                record: *record,
                manifest,
                execution,
            };
            if by_revision.insert(revision, original).is_some() {
                return Err(publications.error(ErrorCode::Conflict, "squash.ambiguous-history"));
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
        if read >= budget {
            return Err(publications.error(ErrorCode::BudgetExceeded, "squash.history-budget"));
        }
    }
    Ok((
        source_revision.ok_or_else(|| incomplete(publications))?,
        by_revision,
    ))
}

/// Find an exact contiguous prefix ending at the currently observed revision.
/// Receipts are always taken from the selected history, even when source and
/// target candidates are byte-identical.
pub(crate) fn prefix_receipts(
    range: &Range,
    target: &BTreeMap<u64, Original>,
    revision: u64,
) -> Option<Vec<ArtifactRef>> {
    let original = range.originals.first()?;
    let matches = |observed: &Original, declared: &Original| {
        matches!(observed.manifest.intent, d::PlanIntent::Forward { .. })
            && observed.manifest.candidate == declared.manifest.candidate
            && observed.execution.runtime_closure == declared.execution.runtime_closure
            && observed.execution.recipe == declared.execution.recipe
            && observed.execution.admission_target.profile
                == declared.execution.admission_target.profile
            && observed.manifest.bindings.len() == 1
            && observed.manifest.bindings[0].selector.value
                == declared.manifest.bindings[0].selector.value
    };
    let minimum = revision.saturating_sub((range.originals.len() - 1) as u64);
    let mut prefix = None;
    for (&start, _) in target
        .range(minimum..=revision)
        .filter(|(_, item)| matches(item, original))
    {
        let mut found = Vec::new();
        for (index, declared) in range.originals.iter().enumerate() {
            let expected = start.checked_add(index as u64)?;
            let Some(observed) = target.get(&expected).filter(|item| matches(item, declared))
            else {
                break;
            };
            found.push(observed.receipt.clone());
            if expected == revision {
                if prefix.is_some() {
                    return None;
                }
                prefix = Some(found);
                break;
            }
        }
    }
    prefix
}

pub(crate) async fn fixed_plan<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    plan: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<(d::BoundPlanManifest, x::ExecutionManifest), PortError> {
    let ArtifactDocument::Plan(manifest) =
        objects::document(stores, registry, plan, call, publications).await?
    else {
        return Err(incomplete(publications));
    };
    if manifest.project_id.0 != stores.project_id().as_str() {
        return Err(incomplete(publications));
    }
    let ArtifactDocument::ExecutionManifest(execution) =
        objects::document(stores, registry, &manifest.execution, call, publications).await?
    else {
        return Err(incomplete(publications));
    };
    if execution.candidate != manifest.candidate
        || !manifest.bindings.iter().any(|binding| {
            binding.identity == execution.admission_target.identity
                && binding.profile == execution.admission_target.profile
        })
    {
        return Err(incomplete(publications));
    }
    Ok((*manifest, *execution))
}

pub(crate) async fn restore<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    originals: &[w::cli::SquashOriginalRecord],
    source_revision: &Revision,
    call: &CallContext,
    publications: &Publications,
) -> Result<Range, PortError> {
    if originals.is_empty() || originals.len() > 128 {
        return Err(incomplete(publications));
    }
    let mut restored = Vec::with_capacity(originals.len());
    let mut history = None;
    let mut prior_revision: Option<u64> = None;
    for original in originals {
        let (manifest, execution) =
            fixed_plan(registry, stores, &original.plan, call, publications).await?;
        let ArtifactDocument::PlanRunReceipt(receipt) =
            objects::document(stores, registry, &original.receipt, call, publications).await?
        else {
            return Err(incomplete(publications));
        };
        let revision = receipt
            .authority_revision
            .as_ref()
            .map(w::raw_core::unsigned)
            .transpose()
            .map_err(|_| incomplete(publications))?
            .ok_or_else(|| incomplete(publications))?;
        let persisted = run_store::read(registry, stores, &receipt.run_id, call, publications)
            .await?
            .ok_or_else(|| incomplete(publications))?;
        let w::BindingIdentity::DatabaseGraph {
            history: original_history,
            ..
        } = &execution.admission_target.identity
        else {
            return Err(incomplete(publications));
        };
        if !matches!(manifest.intent, d::PlanIntent::Forward { .. })
            || receipt.plan != original.plan
            || receipt.authority_bootstrap.is_some()
            || execution.runtime_closure != receipt.runtime
            || !run_store::matches_receipt(&persisted.run, &receipt)
            || !matches!(&persisted.run.state, x::RetainedRunState::Committed { receipt } if receipt == &original.receipt)
            || prior_revision.is_some_and(|prior| prior.checked_add(1) != Some(revision))
            || history
                .as_ref()
                .is_some_and(|prior| prior != original_history)
        {
            return Err(incomplete(publications));
        }
        prior_revision = Some(revision);
        history = Some(original_history.clone());
        restored.push(Original {
            plan: original.plan.clone(),
            receipt: original.receipt.clone(),
            record: *receipt,
            manifest,
            execution,
        });
    }
    Ok(Range {
        source_revision: source_revision.clone(),
        history: history.ok_or_else(|| incomplete(publications))?,
        originals: restored,
    })
}

fn positions<T: Eq>(rows: &[(u64, &T)], from: &T, to: &T) -> Option<(u64, u64)> {
    let exactly_one = |endpoint: &T| {
        let mut matches = rows.iter().filter(|(_, plan)| *plan == endpoint);
        let (revision, _) = matches.next()?;
        matches.next().is_none().then_some(*revision)
    };
    let (start, end) = (exactly_one(from)?, exactly_one(to)?);
    if end < start {
        return None;
    }
    let mut expected = start;
    for (revision, _) in rows
        .iter()
        .filter(|(revision, _)| (start..=end).contains(revision))
    {
        if expected != *revision {
            return None;
        }
        if expected == end {
            return Some((start, end));
        }
        expected = expected.checked_add(1)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::positions;

    #[test]
    fn an_original_range_requires_one_direction_and_no_unresolved_revision() {
        let rows = [(2, &"first"), (3, &"second"), (4, &"third")];
        assert_eq!(positions(&rows, &"first", &"third"), Some((2, 4)));
        assert_eq!(positions(&rows, &"third", &"first"), None);
        assert_eq!(positions(&[rows[0], rows[2]], &"first", &"third"), None);
        assert_eq!(
            positions(&[rows[0], rows[1], (4, &"first")], &"first", &"second"),
            None
        );
    }
}
