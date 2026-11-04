//! Receipt restoration yields raw values, never Validated plans or authority.
//! Complete issued diagnostic records must remain with the importing owner.
use super::*;
#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
fn charge_reference(value: &w::ArtifactRef, budget: &mut ValueBudget) -> Result<()> {
    budget.text(&value.kind)?;
    budget.text(&value.digest.0)?;
    budget.text(&value.byte_length.0)
}

pub fn binding_identity(
    value: &w::BindingIdentity,
    budget: &mut ValueBudget,
) -> Result<c::BindingIdentity> {
    budget.node(0)?;
    Ok(match value {
        w::BindingIdentity::DatabaseGraph {
            history,
            scope_revision,
            graph_revision,
        } => {
            for value in [
                &history.physical_target_id.0,
                &history.target_incarnation.0,
                &history.project_id.0,
                &history.scope_id.0,
                &history.graph_id.0,
                &scope_revision.0,
                &graph_revision.0,
            ] {
                budget.text(value)?;
            }
            c::BindingIdentity::DatabaseGraph {
                history: c::HistoryKey {
                    physical_target_id: identity(&history.physical_target_id)?,
                    target_incarnation: identity(&history.target_incarnation)?,
                    project_id: identity(&history.project_id)?,
                    scope_id: identity(&history.scope_id)?,
                    graph_id: identity(&history.graph_id)?,
                },
                scope_revision: revision(scope_revision)?,
                graph_revision: revision(graph_revision)?,
            }
        }
        w::BindingIdentity::DatabaseScope {
            physical_target_id,
            incarnation,
            project_id,
            scope_id,
            scope_revision,
            graphs,
        } => {
            for value in [
                &physical_target_id.0,
                &incarnation.0,
                &project_id.0,
                &scope_id.0,
                &scope_revision.0,
            ] {
                budget.text(value)?;
            }
            let mut decoded = Vec::new();
            let mut ids = BTreeSet::new();
            for graph in graphs {
                budget.node(0)?;
                budget.text(&graph.graph_id.0)?;
                budget.text(&graph.graph_revision.0)?;
                let id = identity(&graph.graph_id)?;
                if !ids.insert(id.clone()) {
                    return Err(invalid(()));
                }
                decoded.push(c::GraphRevision {
                    graph_id: id,
                    graph_revision: revision(&graph.graph_revision)?,
                });
            }
            c::BindingIdentity::DatabaseScope {
                physical_target_id: identity(physical_target_id)?,
                incarnation: identity(incarnation)?,
                project_id: identity(project_id)?,
                scope_id: identity(scope_id)?,
                scope_revision: revision(scope_revision)?,
                graphs: decoded,
            }
        }
        w::BindingIdentity::Storage {
            authority,
            namespace,
            revision: value,
        } => {
            budget.text(namespace)?;
            budget.text(&value.0)?;
            charge_reference(authority, budget)?;
            c::BindingIdentity::Storage {
                authority: artifact(authority)?,
                namespace: StandardScalars.name(namespace.clone()).map_err(invalid)?,
                revision: revision(value)?,
            }
        }
        w::BindingIdentity::Resource {
            identity_schema,
            identity: value,
            authority,
            revision: version,
        } => {
            budget.text(&identity_schema.id)?;
            budget.text(&identity_schema.digest.0)?;
            charge_reference(value, budget)?;
            charge_reference(authority, budget)?;
            budget.text(&version.0)?;
            c::BindingIdentity::Resource {
                identity_schema: schema(identity_schema)?,
                identity: artifact(value)?,
                authority: artifact(authority)?,
                revision: revision(version)?,
            }
        }
    })
}
pub fn evidence(value: &d::Evidence, budget: &mut ValueBudget) -> Result<c::Evidence> {
    budget.node(0)?;
    Ok(c::Evidence {
        artifact: artifact(&value.artifact)?,
        observed_at: StandardScalars
            .timestamp(value.observed_at.0.clone())
            .map_err(invalid)?,
        coverage: execution::coverage(&value.coverage, budget)?,
        profile: runtime_profile(&value.profile)?,
    })
}
pub fn condition<D>(
    value: &d::Condition,
    budget: &mut ValueBudget,
    diagnostics: &mut D,
) -> Result<c::Condition>
where
    D: FnMut(&[w::CommandDiagnostic]) -> Result<c::Diagnostics>,
{
    budget.node(0)?;
    let mut observations = |values: &[d::Evidence]| {
        values
            .iter()
            .map(|value| evidence(value, budget))
            .collect::<Result<Vec<_>>>()
    };
    Ok(match value {
        d::Condition::Satisfied { evidence } => c::Condition::Satisfied {
            evidence: observations(evidence)?,
        },
        d::Condition::Unsatisfied { evidence } => c::Condition::Unsatisfied {
            evidence: observations(evidence)?,
        },
        d::Condition::Unknown {
            diagnostics: issued,
            evidence,
        } => {
            let evidence = observations(evidence)?;
            let imported = import_diagnostics(issued, budget, diagnostics)?;
            c::Condition::Unknown {
                diagnostics: imported,
                evidence,
            }
        }
        d::Condition::NotChecked { reason } => {
            budget.text(&reason.0)?;
            c::Condition::NotChecked {
                reason: name(reason)?,
            }
        }
    })
}
/// Fixed-memory import must retain full original wire provenance separately;
/// generic core diagnostics cannot reconstruct that provenance on later export.
pub fn import_diagnostics<D>(
    issued: &[w::CommandDiagnostic],
    budget: &mut ValueBudget,
    diagnostics: &mut D,
) -> Result<c::Diagnostics>
where
    D: FnMut(&[w::CommandDiagnostic]) -> Result<c::Diagnostics>,
{
    for diagnostic in issued {
        budget.node(0)?;
        budget.text(&diagnostic.message)?;
    }
    let imported = diagnostics(issued)?;
    if imported.len() != issued.len()
        || imported.iter().zip(issued).any(|(core, wire)| {
            core.code.as_str() != wire.code.0
                || core.message != wire.message
                || !matches!(
                    (core.severity, wire.severity),
                    (c::Severity::Error, w::Severity::Error)
                        | (c::Severity::Warning, w::Severity::Warning)
                        | (c::Severity::Info, w::Severity::Info)
                )
        })
    {
        return Err(invalid(()));
    }
    Ok(imported)
}
pub fn obligation(value: &d::Obligation, budget: &mut ValueBudget) -> Result<c::Obligation> {
    budget.node(0)?;
    let mut segments = Vec::new();
    for segment in &value.step.0 {
        budget.node(0)?;
        budget.text(&segment.0)?;
        segments.push(name(segment)?);
    }
    Ok(c::Obligation {
        id: identity(&value.id)?,
        revision: revision(&value.revision)?,
        completion: match value.completion {
            d::CompletionRequirement::EffectReceipt => c::CompletionRequirement::EffectReceipt,
            d::CompletionRequirement::StateSatisfaction => {
                c::CompletionRequirement::StateSatisfaction
            }
        },
        step: StandardScalars.step_path(segments).map_err(invalid)?,
        coverage: execution::coverage(&value.coverage, budget)?,
        required_evidence_schema: schema(&value.required_evidence_schema)?,
    })
}
/// `diagnostics` imports the exact issued records into their fixed-memory
/// provenance owner. It must not resolve refs, call providers or republish
/// records as new observations of this invocation.
pub fn bound_plan<D>(
    value: &d::BoundPlanCore,
    budget: &mut ValueBudget,
    diagnostics: &mut D,
) -> Result<c::BoundPlanCore>
where
    D: FnMut(&[w::CommandDiagnostic]) -> Result<c::Diagnostics>,
{
    budget.node(0)?;
    let mut bindings = Vec::new();
    let mut resources = BTreeSet::new();
    for binding in &value.bindings {
        budget.node(0)?;
        budget.text(&binding.resource.0)?;
        let resource = name(&binding.resource)?;
        if !resources.insert(resource.clone()) {
            return Err(invalid(()));
        }
        bindings.push(c::PlanBinding {
            resource,
            identity: binding_identity(&binding.identity, budget)?,
            binding_ref: artifact(&binding.binding_ref)?,
            binding_revision: revision(&binding.binding_revision)?,
            selector: execution::selector(&binding.selector)?,
            profile: runtime_profile(&binding.profile)?,
        });
    }
    let plan_inputs: Vec<c::CompileInput> = value
        .plan_inputs
        .iter()
        .map(|value| compile_input(value, budget))
        .collect::<Result<_>>()?;
    if plan_inputs
        .iter()
        .map(|value| &value.name)
        .collect::<BTreeSet<_>>()
        .len()
        != plan_inputs.len()
    {
        return Err(invalid(()));
    }
    let mut semantic_secrets = Vec::new();
    let mut secret_names = BTreeSet::new();
    for secret in &value.semantic_secrets {
        budget.node(0)?;
        budget.text(&secret.name.0)?;
        budget.text(&secret.provider.0)?;
        budget.text(&secret.version)?;
        let name = name(&secret.name)?;
        if !secret_names.insert(name.clone())
            || secret.version.is_empty()
            || secret.version.chars().any(char::is_control)
        {
            return Err(invalid(()));
        }
        semantic_secrets.push(c::SemanticSecretBinding {
            name,
            provider: super::name(&secret.provider)?,
            version: secret.version.clone(),
            protected_ref: artifact(&secret.protected_ref)?,
            r#type: type_ref(&secret.r#type)?,
        });
    }
    let mut conditions = Vec::new();
    let mut condition_names = BTreeSet::new();
    for entry in &value.conditions {
        budget.node(0)?;
        budget.text(&entry.id.0)?;
        let id = name(&entry.id)?;
        if !condition_names.insert(id.clone()) {
            return Err(invalid(()));
        }
        conditions.push(c::NamedCondition {
            id,
            condition: condition(&entry.condition, budget, diagnostics)?,
        });
    }
    let mut obligations = Vec::new();
    let mut ids = BTreeSet::new();
    for value in &value.obligations {
        let value = obligation(value, budget)?;
        if !ids.insert(value.id.clone()) {
            return Err(invalid(()));
        }
        obligations.push(value);
    }
    let mut refs = |values: &[w::ArtifactRef]| {
        values
            .iter()
            .map(|value| {
                budget.node(0)?;
                artifact(value)
            })
            .collect::<Result<Vec<_>>>()
    };
    let guard_contracts = refs(&value.guard_contracts)?;
    let retention = refs(&value.retention)?;
    let recovery_link = value
        .recovery_link
        .as_ref()
        .map(|value| -> Result<c::RecoveryLink> {
            budget.node(0)?;
            Ok(c::RecoveryLink {
                run_id: identity(&value.run_id)?,
                expected_revision: revision(&value.expected_revision)?,
            })
        })
        .transpose()?;
    Ok(c::BoundPlanCore {
        plan: artifact(&value.plan)?,
        candidate: artifact(&value.candidate)?,
        intent: plan_intent(&value.intent, budget)?,
        bindings,
        plan_inputs,
        semantic_secrets,
        conditions,
        guard_contracts,
        policy: artifact(&value.policy)?,
        execution: artifact(&value.execution)?,
        obligations,
        recovery_link,
        retention,
    })
}
