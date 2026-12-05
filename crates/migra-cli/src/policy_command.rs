//! Observe the exact current policy without reading credentials or dispatching.
use crate::{
    apply_command::target_binding,
    build_artifacts as objects,
    initialization_command::Publications,
    local_project::LocalProjectOwner,
    plan_command,
    plan_selection::{self, RegisteredSelection},
};
use migra_app::{
    execution::{AuthorizationDecision, AuthorizationPort, AuthorizationQuery, DeniedVerdict},
    foundation::{CallContext, PortError, UseCaseContext},
};
use migra_contracts::{
    self as w, ArtifactRef, ConditionStatus, Nullable, OpaqueId, Revision,
    cli::{
        BoundSelectionView, CheckResult, GateResult, PolicyData, PolicyDecision,
        PolicyDecisionView, SelectionInput, UncheckedLayer,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    registry::BuiltinRegistry,
};
use migra_core::{
    AuthorizationAction, AuthorizationLimits, AuthorizationScope, AuthorizationSnapshot, ErrorCode,
};
use migra_host::{
    authorization::{AuthorizationFault, AuthorizationSource, PolicyAuthorization},
    connection_policy::{ConnectionAuthorization, RegisteredConnectionPolicy},
    local_authorization::LocalAuthorizationFault,
};
use migra_store::management::LocalManagementStore;
use std::sync::Arc;

pub(crate) async fn check<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    id: &OpaqueId,
    publications: &Publications,
) -> Result<PolicyData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let call = &context.call;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "policy.fixed-plan");
    let plan = plan_command::show(registry, stores, call, id, publications).await?;
    let (Nullable::Value(summary), Nullable::Value(core)) = (plan.summary, plan.core) else {
        return Err(invalid());
    };
    let BoundSelectionView::Database { selection } = summary.selection else {
        return Err(publications.error(ErrorCode::Unsupported, "policy.plan-profile"));
    };
    let document = objects::document(stores, registry, &core.policy, call, publications).await?;
    if let ArtifactDocument::SqlitePlanObservation(original) = &document {
        let registered = plan_selection::read(
            registry,
            stores,
            context,
            host.authorization(),
            &selection.requested,
            publications,
        )
        .await?;
        return crate::atomic_target::read::policy_check(
            &crate::local_project_session::ProjectCommand {
                registry,
                stores,
                context,
                host,
            },
            &registered,
            original,
            &summary.r#ref,
            &core.policy,
            publications,
        );
    }
    let ArtifactDocument::PostgresPlanObservation(original) = document else {
        return Err(invalid());
    };
    let registered = plan_selection::read(
        registry,
        stores,
        context,
        host.authorization(),
        &selection.requested,
        publications,
    )
    .await?;
    let binding = target_binding(&original.target, publications)?;
    let scope = AuthorizationScope::Target { binding };
    let resource = summary.r#ref.digest.0.clone();

    let evidence = vec![summary.r#ref.clone(), core.policy.clone()];
    let extent = objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(&registered.declaration.selector).map_err(|_| invalid())?,
        publications,
    )?;
    let current = registered.target.payload == original.target.binding
        && registered.target.revision == original.target.binding_revision
        && registered.selected.scope == selection.scope_id
        && registered.scope.revision == selection.scope_revision
        && selection.graph_id == Nullable::Value(registered.selected.graph.clone())
        && extent.artifact() == &original.management_scope
        && match (&selection.binding_revision, &registered.selected.binding) {
            (Nullable::Null, None) => true,
            (Nullable::Value(expected), Some((id, revision))) => {
                expected == revision && selection.binding_id == Nullable::Value(id.clone())
            }
            _ => false,
        };
    let Ok(policy) = current_policy(host, stores, &registered, call, publications) else {
        let projected = result(
            core.policy,
            Revision(original.policy_digest.0),
            &resource,
            [("dispatch", PolicyDecision::Unknown, evidence)],
            publications,
        );
        return Ok(projected);
    };
    let (snapshot, permission) = decide(
        host.shared_policy_source(),
        Arc::new(policy),
        scope,
        vec![AuthorizationAction::Dispatch],
        call,
        publications,
    )
    .await?;
    let reference =
        w::semantic_json::artifact_ref(&snapshot.source_policy).map_err(|_| invalid())?;
    let expected = &original.policy_digest;
    let policy_matches = &reference.digest == expected;
    let mut gate = result(
        reference.clone(),
        Revision(snapshot.actor.policy_revision.as_str().into()),
        &resource,
        [("dispatch", permission, vec![reference, core.policy.clone()])],
        publications,
    );
    for (code, satisfied) in [
        ("binding_revision", current),
        ("policy_revision", policy_matches),
        ("plan_readiness", summary.ready),
    ] {
        let condition = if satisfied {
            ConditionStatus::Satisfied
        } else {
            ConditionStatus::Unsatisfied
        };
        gate.gate.checks.push(CheckResult {
            code: code.into(),
            status: condition,
            subject_ref: resource.clone(),
            evidence_refs: evidence.clone(),
            diagnostics: if satisfied {
                vec![]
            } else {
                publications.wire(&publications.error(ErrorCode::Conflict, code))
            },
        });
    }
    let waivers = if core
        .conditions
        .iter()
        .any(|check| matches!(check.condition, w::domain::Condition::Unsatisfied { .. }))
    {
        crate::waiver_command::active_findings(
            registry,
            stores,
            host.roots().state(),
            &core.plan,
            &core.policy,
            call,
            publications,
        )
        .await?
    } else {
        Default::default()
    };
    for finding in &core.conditions {
        use w::domain::Condition;
        let (mut status, references) = match &finding.condition {
            Condition::Satisfied { evidence } => (ConditionStatus::Satisfied, evidence.as_slice()),
            Condition::Unsatisfied { evidence } => {
                (ConditionStatus::Unsatisfied, evidence.as_slice())
            }
            Condition::Unknown { evidence, .. } => (ConditionStatus::Unknown, evidence.as_slice()),
            Condition::NotChecked { .. } => (ConditionStatus::Unknown, &[][..]),
        };
        let mut evidence_refs = references
            .iter()
            .map(|item| item.artifact.clone())
            .collect::<Vec<_>>();
        if status == ConditionStatus::Unsatisfied
            && let Some(approval) = waivers.get(&finding.id.0)
        {
            status = ConditionStatus::Satisfied;
            for artifact in approval {
                if !evidence_refs.contains(artifact) {
                    evidence_refs.push(artifact.clone());
                }
            }
        }
        let diagnostics = match status {
            ConditionStatus::Unknown => publications
                .wire(&publications.error(ErrorCode::Unavailable, "policy.retained-finding")),
            ConditionStatus::Unsatisfied => publications
                .wire(&publications.error(ErrorCode::Conflict, "policy.retained-finding")),
            _ => vec![],
        };
        gate.gate.checks.push(CheckResult {
            code: finding.id.0.clone(),
            status,
            subject_ref: resource.clone(),
            evidence_refs,
            diagnostics,
        });
    }
    gate.gate.checked_layers.push("retained_plan".into());
    Ok(gate)
}

pub(crate) async fn show<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    selection: &SelectionInput,
    publications: &Publications,
) -> Result<PolicyData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let registered = plan_selection::read(
        registry,
        stores,
        context,
        host.authorization(),
        selection,
        publications,
    )
    .await?;
    let policy = Arc::new(current_policy(
        host,
        stores,
        &registered,
        &context.call,
        publications,
    )?);
    let target = inspection(&policy, publications)?;
    let current = policy.document().target.binding == registered.target.payload
        && policy.document().target.binding_revision == registered.target.revision;
    let (snapshot, permission) = decide(
        host.shared_policy_source(),
        policy,
        AuthorizationScope::Connection { target },
        vec![AuthorizationAction::Observe],
        &context.call,
        publications,
    )
    .await?;
    let reference = w::semantic_json::artifact_ref(&snapshot.source_policy)
        .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "policy.evidence"))?;
    Ok(result(
        reference.clone(),
        Revision(snapshot.actor.policy_revision.as_str().into()),
        &registered.selected.target.0,
        [(
            "observe",
            if current {
                permission
            } else {
                PolicyDecision::Deny
            },
            vec![reference],
        )],
        publications,
    ))
}

fn current_policy<S, P>(
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    registered: &RegisteredSelection,
    call: &CallContext,
    publications: &Publications,
) -> Result<RegisteredConnectionPolicy, PortError>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "policy.selection");
    let target = w::raw_core::identity(&registered.selected.target).map_err(|_| invalid())?;
    let scope = w::raw_core::identity(&registered.selected.scope).map_err(|_| invalid())?;
    RegisteredConnectionPolicy::load(
        host.roots().state().clone(),
        stores.project_id(),
        &target,
        &scope,
        call,
    )
    .map_err(|code| publications.error(code, "policy.connection-authority"))
}

fn inspection(
    policy: &RegisteredConnectionPolicy,
    publications: &Publications,
) -> Result<migra_core::InspectionTarget, PortError> {
    w::raw_core::inspection_target(
        &policy.document().target,
        &mut w::raw_core::ValueBudget {
            nodes: 256,
            max_depth: 12,
            string_bytes: 32_768,
        },
    )
    .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "policy.inspection-target"))
}

async fn decide<S: AuthorizationSource>(
    base: Arc<S>,
    policy: Arc<RegisteredConnectionPolicy>,
    scope: AuthorizationScope,
    actions: Vec<AuthorizationAction>,
    call: &CallContext,
    publications: &Publications,
) -> Result<(Box<AuthorizationSnapshot>, PolicyDecision), PortError> {
    let target = inspection(&policy, publications)?;
    let source = ConnectionAuthorization::new(
        base,
        policy,
        target,
        call.clone(),
        |code, _: &CallContext| publications.error(code, "policy.authorization"),
    )
    .map_err(|code| publications.error(code, "policy.authorization"))?;
    let authority = PolicyAuthorization::new(
        Arc::new(source),
        AuthorizationLimits {
            max_rules: 1,
            max_actions: 4,
            max_evidence: 4,
        },
        |error: AuthorizationFault, _: &CallContext| {
            publications.error(error.code, "policy.authorization")
        },
    );
    let identity = authority.authenticate_current(call).await?;
    let decision = authority
        .authorize(AuthorizationQuery {
            ctx: call,
            identity: &identity,
            scope,
            actions,
        })
        .await?;
    Ok(match decision {
        AuthorizationDecision::Allowed { snapshot, .. } => (snapshot, PolicyDecision::Allow),
        AuthorizationDecision::Denied { snapshot, verdict } => (
            snapshot,
            match verdict {
                DeniedVerdict::Deny { .. } => PolicyDecision::Deny,
                DeniedVerdict::Unknown { .. } => PolicyDecision::Unknown,
            },
        ),
    })
}

pub(crate) fn result(
    policy_ref: ArtifactRef,
    authority_revision: Revision,
    resource: &str,
    evaluated: impl IntoIterator<Item = (&'static str, PolicyDecision, Vec<ArtifactRef>)>,
    publications: &Publications,
) -> PolicyData {
    let mut decisions = Vec::new();
    let mut checks = Vec::new();
    for (action, decision, evidence_refs) in evaluated {
        let (status, diagnostic) = match decision {
            PolicyDecision::Allow => (ConditionStatus::Satisfied, None),
            PolicyDecision::Deny => (ConditionStatus::Unsatisfied, Some(ErrorCode::Denied)),
            PolicyDecision::Unknown => (ConditionStatus::Unknown, Some(ErrorCode::Unavailable)),
        };
        checks.push(CheckResult {
            code: action.into(),
            status,
            subject_ref: resource.into(),
            evidence_refs: evidence_refs.clone(),
            diagnostics: diagnostic.map_or_else(Vec::new, |code| {
                publications.wire(&publications.error(code, "policy.decision"))
            }),
        });
        decisions.push(PolicyDecisionView {
            action: action.into(),
            resource_ref: resource.into(),
            result: decision,
            evidence_refs,
        });
    }
    PolicyData {
        policy_ref,
        authority_revision,
        decisions,
        gate: GateResult {
            checks,
            checked_layers: vec!["policy".into()],
            unchecked_layers: vec![UncheckedLayer {
                layer: "target".into(),
                reason: "The policy query does not connect to the target.".into(),
            }],
        },
    }
}

pub(crate) fn condition(data: &PolicyData) -> ConditionStatus {
    if data
        .gate
        .checks
        .iter()
        .any(|check| check.status == ConditionStatus::Unknown)
    {
        ConditionStatus::Unknown
    } else if data
        .gate
        .checks
        .iter()
        .any(|check| check.status == ConditionStatus::Unsatisfied)
    {
        ConditionStatus::Unsatisfied
    } else {
        ConditionStatus::Satisfied
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use w::{Program, diagnostic_archive::DiagnosticArchive, diagnostics::DiagnosticCatalog};

    #[test]
    fn check_outcomes_preserve_current_policy_evidence_and_unknown_precedence() {
        let catalog = Arc::new(DiagnosticCatalog::builtin().unwrap());
        let facts = catalog.input_facts(
            OpaqueId("fixture-check".into()),
            Program::Migra,
            vec!["policy".into(), "check".into()],
        );
        let mut publications = Publications::new(
            catalog,
            Arc::new(DiagnosticArchive::new(128, 65_536)),
            facts,
        )
        .unwrap();
        publications.error_phase = w::Phase::Observation;
        let evidence = ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: w::codec::sha256(b"current fixed policy"),
            byte_length: w::UInt64Decimal("20".into()),
        };
        for (verdict, expected) in [
            (PolicyDecision::Allow, ConditionStatus::Satisfied),
            (PolicyDecision::Deny, ConditionStatus::Unsatisfied),
            (PolicyDecision::Unknown, ConditionStatus::Unknown),
        ] {
            let data = result(
                evidence.clone(),
                Revision("current".into()),
                "plan-A",
                [("dispatch", verdict, vec![evidence.clone()])],
                &publications,
            );
            assert_eq!(condition(&data), expected);
            assert_eq!(data.decisions[0].evidence_refs, vec![evidence.clone()]);
            assert_eq!(
                data.gate.checks[0].diagnostics.is_empty(),
                verdict == PolicyDecision::Allow
            );
        }
        let data = result(
            evidence,
            Revision("current".into()),
            "plan-A",
            [
                ("dispatch", PolicyDecision::Deny, vec![]),
                ("observe", PolicyDecision::Unknown, vec![]),
            ],
            &publications,
        );
        assert_eq!(condition(&data), ConditionStatus::Unknown);
    }
}
