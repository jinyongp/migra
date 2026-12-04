//! Admit a published preservation range only where its original effects exist.
use crate::{
    build_artifacts as objects, initialization_command::Publications, plan_observation,
    plan_selection::RegisteredSelection, squash_command,
};
use migra_adapter_postgres::ledger::OriginalTable;
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, ArtifactRef, HistoryKey, OpaqueId, Revision, UInt64Decimal,
    cli::SquashLifecycle,
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d, execution as x,
    registry::BuiltinRegistry,
    storage::ProjectReadCondition,
};
use migra_core::{self as c, ErrorCode};
use migra_host::{
    authorization::AuthorizationSource, connection_policy::RegisteredConnectionPolicy,
};
use migra_store::management::LocalManagementStore;
use std::sync::Arc;

pub(crate) struct Adoption {
    pub package: ArtifactRef,
    pub fence: ProjectReadCondition,
    pub candidate: ArtifactRef,
    pub history: HistoryKey,
    pub scope_revision: Revision,
    pub profile: d::FixedRuntimeProfileRef,
    pub scope: ArtifactRef,
    pub authority_revision: UInt64Decimal,
    pub tables: Vec<Table>,
}

pub(crate) struct Table {
    pub(crate) run: c::RunId,
    pub(crate) effect: c::EffectId,
    pub(crate) receipt: Vec<u8>,
    pub(crate) schema: String,
    pub(crate) table: String,
}

impl Table {
    pub(crate) fn evidence(&self) -> OriginalTable<'_> {
        OriginalTable {
            run: &self.run,
            effect: &self.effect,
            receipt: &self.receipt,
            schema: &self.schema,
            table: &self.table,
        }
    }
}

fn conflict(publications: &Publications) -> PortError {
    publications.error(ErrorCode::Conflict, "squash.adopt-original-history")
}

pub(crate) async fn read<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<Adoption, PortError> {
    let saved = squash_command::require(registry, stores, id, call, publications).await?;
    if saved.record.lifecycle != SquashLifecycle::Published || saved.record.archive.is_none() {
        return Err(conflict(publications));
    }
    let range = squash_command::validate(registry, stores, &saved, call, publications).await?;
    let last = range
        .originals
        .last()
        .ok_or_else(|| conflict(publications))?;
    let authority_revision = last
        .record
        .authority_revision
        .clone()
        .ok_or_else(|| conflict(publications))?;
    let w::BindingIdentity::DatabaseGraph { scope_revision, .. } =
        &last.execution.admission_target.identity
    else {
        return Err(conflict(publications));
    };
    let scope = last
        .manifest
        .bindings
        .first()
        .ok_or_else(|| conflict(publications))?
        .selector
        .value
        .clone();
    let mut tables = Vec::new();
    for original in &range.originals {
        let [unit] = original.execution.units.as_slice() else {
            return Err(conflict(publications));
        };
        let x::UnitTemplate::Fixed {
            effect_id,
            unit: x::ExecutionUnit::Single { .. },
        } = &unit.template
        else {
            return Err(conflict(publications));
        };
        let ArtifactDocument::PostgresPlanObservation(observed) = objects::document(
            stores,
            registry,
            &original.manifest.policy,
            call,
            publications,
        )
        .await?
        else {
            return Err(conflict(publications));
        };
        let Some(table) = observed.absent_relation else {
            return Err(conflict(publications));
        };
        if !original.manifest.obligations.is_empty()
            || !original.execution.recipe.obligations.is_empty()
            || observed.target != original.execution.admission_target
            || observed.management_scope != scope
            || observed.reverse_table.is_some()
            || original.record.effect_id.as_ref() != Some(effect_id)
            || !matches!(&observed.target.identity, w::BindingIdentity::DatabaseGraph { history, scope_revision: source_scope, .. }
                if history == &range.history && source_scope == scope_revision)
        {
            return Err(conflict(publications));
        }
        tables.push(Table {
            run: w::raw_core::identity(&original.record.run_id)
                .map_err(|_| conflict(publications))?,
            effect: w::raw_core::identity(effect_id).map_err(|_| conflict(publications))?,
            receipt: objects::read(stores, &original.receipt, call, publications).await?,
            schema: table.schema,
            table: table.name,
        });
    }
    Ok(Adoption {
        package: saved.catalog.payload,
        fence: crate::plan_publication::exact(saved.catalog.key, saved.catalog.revision),
        candidate: last.manifest.candidate.clone(),
        history: range.history,
        scope_revision: scope_revision.clone(),
        profile: last.execution.admission_target.profile.clone(),
        scope,
        authority_revision,
        tables,
    })
}

pub(crate) struct AdoptionExecution<'a> {
    pub target: &'a x::TargetBinding,
    pub scope: &'a ArtifactRef,
    pub revision: &'a UInt64Decimal,
    pub candidate: &'a ArtifactRef,
}

pub(crate) async fn execution<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    package: &ArtifactRef,
    execution: AdoptionExecution<'_>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Adoption, PortError> {
    let AdoptionExecution {
        target,
        scope,
        revision,
        candidate,
    } = execution;
    let ArtifactDocument::SquashRecord(saved) =
        objects::document(stores, registry, package, call, publications).await?
    else {
        return Err(conflict(publications));
    };
    let found = read(registry, stores, &saved.id, call, publications).await?;
    if &found.package != package
        || &found.scope != scope
        || &found.authority_revision != revision
        || &found.candidate != candidate
        || found.profile != target.profile
        || !matches!(&target.identity, w::BindingIdentity::DatabaseGraph { history, scope_revision, .. }
            if history == &found.history && scope_revision == &found.scope_revision)
    {
        return Err(conflict(publications));
    }
    Ok(found)
}

pub(crate) struct AdoptionObservation<'a> {
    pub selected: &'a RegisteredSelection,
    pub extent: &'a ArtifactRef,
    pub profile: &'a d::FixedRuntimeProfileRef,
    pub observed: &'a plan_observation::TargetObservation,
}

pub(crate) async fn observe<S: AuthorizationSource + 'static>(
    store: &LocalManagementStore,
    original: &Adoption,
    policy: Arc<RegisteredConnectionPolicy>,
    identity: Arc<S>,
    selection: AdoptionObservation<'_>,
    call: &CallContext,
    publications: &Publications,
) -> Result<(), PortError> {
    let AdoptionObservation {
        selected,
        extent,
        profile,
        observed,
    } = selection;
    let c::IdentityObservation::Observed { value, .. } = &observed.inspection.actual_identity
    else {
        return Err(conflict(publications));
    };
    if !matches!(value.as_ref(), c::ObservedTargetIdentity::Database { physical_target_id,
        target_incarnation: Some(incarnation), authority_presence: c::AuthorityPresence::Present }
        if physical_target_id.as_str() == original.history.physical_target_id.0 && incarnation.as_str() == original.history.target_incarnation.0)
        || selected.selected.scope != original.history.scope_id
        || selected.selected.graph != original.history.graph_id
        || selected.scope.revision != original.scope_revision
        || profile != &original.profile
        || extent != &original.scope
        || observed
            .authority_revision
            .map(|value| UInt64Decimal(value.to_string()))
            .as_ref()
            != Some(&original.authority_revision)
    {
        return Err(conflict(publications));
    }
    let (prepared, lease) = plan_observation::prepare(
        policy,
        identity,
        plan_observation::TargetBoundary {
            project: store.project_id(),
            registration: selected,
            scope: extent,
            profile,
        },
        vec![],
        plan_observation::Access::Observe,
        call,
        publications,
    )
    .await?;
    let error = |fault, _: &CallContext| {
        publications.error(
            migra_adapter_postgres::inspection::InspectionFailure::Driver(fault).code(),
            "squash.adopt-observation",
        )
    };
    let (mut session, deadline) = crate::apply_command::connect(&prepared, lease, &error).await?;
    let tables = original
        .tables
        .iter()
        .map(Table::evidence)
        .collect::<Vec<_>>();
    if !session
        .inspect_original_tables(&tables, deadline)
        .await
        .map_err(|fault| error(fault, call))?
    {
        return Err(publications.error(ErrorCode::Conflict, "squash.adopt-table-drift"));
    }
    prepared.revalidate_observation(publications).await
}

pub(crate) fn effect(plan: &OpaqueId) -> OpaqueId {
    OpaqueId(format!(
        "effect:squash:{}",
        &w::codec::sha256(plan.0.as_bytes()).0[7..]
    ))
}
