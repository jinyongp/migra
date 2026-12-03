//! Read the original fixed plan through its project-owned index.
use crate::{build_artifacts, initialization_command::Publications};
use migra_app::{
    foundation::{CallContext, PortError},
    storage::ProjectRecordRead,
};
use migra_contracts::{
    self as w, Nullable, OpaqueId,
    cli::{BoundSelectionView, PlanShowData, PlanSummary},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain::{BoundPlanCore, NamedCondition, PlanIntent},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::ProjectRecordKey,
};
use migra_core::ErrorCode;
use migra_store::management::LocalManagementStore;

fn key(id: &OpaqueId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!("migra.plan.{}", id.0),
    }
}

pub async fn show<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    id: &OpaqueId,
    publications: &Publications,
) -> Result<PlanShowData, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "plan.retained-record");
    w::raw_core::identity::<migra_core::PlanId>(id)
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "plan.id"))?;
    let index = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: key(id),
            ctx: call.clone(),
        })
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "plan.id"))?;
    let bytes = build_artifacts::read(stores, &index.payload, call, publications).await?;
    let decoded = ProtocolCodec::new(registry)
        .verify_artifact(&index.payload, &bytes, build_artifacts::limits())
        .map_err(|_| invalid())?;
    let ArtifactDocument::PlanRecord(record) = decoded.value else {
        return Err(invalid());
    };
    if decoded.contract != index.schema
        || &record.id != id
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
    let summary = PlanSummary {
        id: record.id,
        r#ref: record.manifest.clone(),
        intent: intent(&manifest.intent).into(),
        has_changes: !execution.units.is_empty(),
        selection: record.selection,
        ready: record.ready_at_creation,
        required_permissions: record.required_permissions,
        diagnostics: record.diagnostics,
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
    })
}

fn intent(value: &PlanIntent) -> &'static str {
    match value {
        PlanIntent::Forward { .. } => "forward",
        PlanIntent::Down { .. } => "down",
        PlanIntent::Revert { .. } => "revert",
        PlanIntent::Recover { .. } => "recover",
        PlanIntent::Adopt { .. } => "adopt",
        PlanIntent::Baseline { .. } => "baseline",
        PlanIntent::Repair { .. } => "repair",
        PlanIntent::Scope { .. } => "scope",
        PlanIntent::Restore { .. } => "restore",
        PlanIntent::Prune { .. } => "prune",
    }
}

pub fn text_lines(view: &PlanShowData) -> Vec<String> {
    let Nullable::Value(summary) = &view.summary else {
        return Vec::new();
    };
    let mut lines = vec![format!("Plan {} · {}", summary.id.0, summary.intent)];
    if let BoundSelectionView::Database { selection } = &summary.selection {
        if let Some(environment) = &selection.requested.env {
            lines.push(format!("Environment · {environment}"));
        }
        lines.push(format!(
            "Target {} · Scope {}",
            selection.target_ref.0, selection.scope_id.0
        ));
    }
    lines.push(match (summary.ready, summary.has_changes) {
        (false, _) => "Blocked when planned".into(),
        (true, true) => "Ready when planned · Changes pending".into(),
        (true, false) => "Ready when planned · No changes".into(),
    });
    lines
}
