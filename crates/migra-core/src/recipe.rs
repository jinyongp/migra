use crate::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn fail(code: DomainViolationCode, message: &str) -> DomainViolation {
    DomainViolation {
        code,
        diagnostics: vec![Diagnostic {
            code: StandardScalars
                .name(
                    match code {
                        DomainViolationCode::DependencyCycle => "migra.authoring.dependency_cycle",
                        DomainViolationCode::UnresolvedReference => {
                            "migra.authoring.unresolved_dependency"
                        }
                        _ => "migra.input.invalid_value",
                    }
                    .into(),
                )
                .unwrap(),
            severity: Severity::Error,
            message: message.into(),
            path: Location::None,
            related: vec![],
            redacted_details: BTreeMap::new(),
        }],
    }
}

fn unique<T: Ord>(values: impl IntoIterator<Item = T>) -> Result<BTreeSet<T>, DomainViolation> {
    let mut found = BTreeSet::new();
    for value in values {
        if !found.insert(value) {
            return Err(fail(
                DomainViolationCode::DuplicateIdentity,
                "Declarations must have unique identities.",
            ));
        }
    }
    Ok(found)
}

fn header(step: &Step) -> &StepHeader {
    match step {
        Step::Invoke(v) => &v.header,
        Step::Assert(v) => &v.header,
        Step::Atomic(v) => &v.header,
        Step::Batch(v) => &v.header,
    }
}

/// Check structural graph, scope, phase and container laws. This deliberately
/// returns no `Validated<RecipeIr>`: locked schema/type/capability attestations
/// are also needed before the full domain validator may issue that proof.
pub fn check_recipe_structure(recipe: &RecipeIr) -> Result<Vec<QualifiedStep>, DomainViolation> {
    if recipe.ir_version.get() != 1 {
        return Err(fail(
            DomainViolationCode::UnsupportedSemantics,
            "This reader supports recipe IR version 1.",
        ));
    }
    let resources = unique(recipe.resources.iter().map(|v| v.name.clone()))?;
    let inputs = unique(recipe.inputs.iter().map(|v| v.name.clone()))?;
    let secrets = unique(recipe.secrets.iter().map(|v| v.name.clone()))?;
    unique(recipe.obligations.iter().map(|v| v.id.clone()))?;
    for input in &recipe.inputs {
        if let Some(default) = &input.default {
            match default {
                ValueExpr::Literal { .. } | ValueExpr::Null => {}
                ValueExpr::Input { name, .. } if inputs.contains(name) => {
                    let source = recipe.inputs.iter().find(|v| v.name == *name).unwrap();
                    if input.phase == InputPhase::Build && source.phase == InputPhase::Plan {
                        return Err(fail(
                            DomainViolationCode::PhaseMismatch,
                            "A build input default cannot read a plan input.",
                        ));
                    }
                }
                _ => {
                    return Err(fail(
                        DomainViolationCode::InvalidShape,
                        "An input default must be a literal or declared input.",
                    ));
                }
            }
        }
    }
    // Defaults form a separate dependency graph; they never inherit source order.
    let defaults: Vec<StepHeader> = recipe
        .inputs
        .iter()
        .map(|input| StepHeader {
            id: input.name.clone(),
            needs: match &input.default {
                Some(ValueExpr::Input { name, .. }) => BTreeSet::from([name.clone()]),
                _ => BTreeSet::new(),
            },
        })
        .collect();
    predecessors(&defaults.iter().collect::<Vec<_>>())?;
    let credential_secrets: BTreeSet<_> = recipe
        .secrets
        .iter()
        .filter(|s| s.purpose == SecretPurpose::Credential)
        .map(|s| s.name.clone())
        .collect();
    let mut output = vec![];
    container(
        &recipe.steps,
        &[],
        &inputs,
        &resources,
        &secrets,
        &credential_secrets,
        &mut output,
    )?;
    let paths: BTreeSet<_> = output.iter().map(|s| s.path.clone()).collect();
    for obligation in &recipe.obligations {
        if !paths.contains(&obligation.step) {
            return Err(fail(
                DomainViolationCode::UnresolvedReference,
                "An obligation references an absent step.",
            ));
        }
    }
    Ok(output)
}

fn predecessors(
    headers: &[&StepHeader],
) -> Result<BTreeMap<Name, BTreeSet<Name>>, DomainViolation> {
    let names = unique(headers.iter().map(|v| v.id.clone()))?;
    let indexed: BTreeMap<_, _> = headers.iter().map(|h| (h.id.clone(), *h)).collect();
    let mut counts = BTreeMap::new();
    let mut successors: BTreeMap<Name, Vec<Name>> = BTreeMap::new();
    for h in headers {
        for need in &h.needs {
            if !names.contains(need) {
                return Err(fail(
                    DomainViolationCode::UnresolvedReference,
                    "A dependency must name a sibling in the same container.",
                ));
            }
            successors
                .entry(need.clone())
                .or_default()
                .push(h.id.clone());
        }
        counts.insert(h.id.clone(), h.needs.len());
    }
    let mut ready: VecDeque<_> = counts
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut closure: BTreeMap<Name, BTreeSet<Name>> = BTreeMap::new();
    while let Some(id) = ready.pop_front() {
        let mut parents = BTreeSet::new();
        let h = indexed[&id];
        for need in &h.needs {
            parents.insert(need.clone());
            parents.extend(closure[need].iter().cloned());
        }
        closure.insert(id.clone(), parents);
        if let Some(children) = successors.get(&id) {
            for child in children {
                let count = counts.get_mut(child).unwrap();
                *count -= 1;
                if *count == 0 {
                    ready.push_back(child.clone());
                }
            }
        }
    }
    if closure.len() != headers.len() {
        return Err(fail(
            DomainViolationCode::DependencyCycle,
            "The dependency graph contains a cycle.",
        ));
    }
    Ok(closure)
}

struct Scope<'a> {
    parent: &'a [Name],
    predecessors: &'a BTreeSet<Name>,
    inputs: &'a BTreeSet<Name>,
    resources: &'a BTreeSet<Name>,
    secrets: &'a BTreeSet<Name>,
    credential_secrets: &'a BTreeSet<Name>,
}

fn expression(expr: &ValueExpr, scope: &Scope<'_>) -> Result<(), DomainViolation> {
    let valid = match expr {
        ValueExpr::Literal { .. } | ValueExpr::Null => true,
        ValueExpr::Input { name, .. } => scope.inputs.contains(name),
        ValueExpr::Resource { name } => scope.resources.contains(name),
        ValueExpr::Secret { name } => {
            scope.secrets.contains(name) && !scope.credential_secrets.contains(name)
        }
        ValueExpr::StepOutput { step, .. } => {
            let path = step.segments();
            path.len() == scope.parent.len() + 1
                && path.starts_with(scope.parent)
                && scope.predecessors.contains(path.last().unwrap())
        }
    };
    if !valid {
        return Err(fail(
            DomainViolationCode::ScopeViolation,
            "A value references an undeclared, credential or non-predecessor value across its container boundary.",
        ));
    }
    Ok(())
}

fn operation(
    op: &Operation,
    scope: &Scope<'_>,
    atomic_resource: Option<&Name>,
) -> Result<(), DomainViolation> {
    if !scope.resources.contains(&op.resource) {
        return Err(fail(
            DomainViolationCode::UnresolvedReference,
            "The operation resource is not declared.",
        ));
    }
    if atomic_resource.is_some_and(|resource| *resource != op.resource)
        || (atomic_resource.is_some() && op.transaction == TransactionRequirement::Forbidden)
    {
        return Err(fail(
            DomainViolationCode::ScopeViolation,
            "Atomic members must share the declared resource and permit its transaction.",
        ));
    }
    for expr in op.payload.bindings.values() {
        expression(expr, scope)?;
    }
    recovery(&op.recovery, scope)?;
    Ok(())
}

fn recovery(contract: &RecoveryContract, scope: &Scope<'_>) -> Result<(), DomainViolation> {
    let payload = match contract {
        RecoveryContract::ProviderIdempotency {
            key_input, lookup, ..
        } => {
            expression(key_input, scope)?;
            Some(lookup)
        }
        RecoveryContract::EffectProbe { probe, .. } => Some(probe),
        RecoveryContract::ResumableExecutor { protocol, .. } => Some(protocol),
        _ => None,
    };
    if let Some(payload) = payload {
        for expr in payload.bindings.values() {
            expression(expr, scope)?;
        }
    }
    Ok(())
}

fn container(
    steps: &[Step],
    parent: &[Name],
    inputs: &BTreeSet<Name>,
    resources: &BTreeSet<Name>,
    secrets: &BTreeSet<Name>,
    credential_secrets: &BTreeSet<Name>,
    output: &mut Vec<QualifiedStep>,
) -> Result<(), DomainViolation> {
    let headers: Vec<_> = steps.iter().map(header).collect();
    let closure = predecessors(&headers)?;
    for step in steps {
        let h = header(step);
        let scope = Scope {
            parent,
            predecessors: &closure[&h.id],
            inputs,
            resources,
            secrets,
            credential_secrets,
        };
        let mut path = parent.to_vec();
        path.push(h.id.clone());
        output.push(QualifiedStep {
            path: StandardScalars.step_path(path.clone())?,
            step: step.clone(),
        });
        match step {
            Step::Invoke(v) => operation(&v.operation, &scope, None)?,
            Step::Assert(v) => {
                operation(&v.probe, &scope, None)?;
                if let Expectation::Typed { predicate, .. } = &v.expect {
                    for expr in predicate.bindings.values() {
                        expression(expr, &scope)?;
                    }
                }
            }
            Step::Atomic(v) => atomic(v, &scope, &path, output)?,
            Step::Batch(v) => {
                if v.budget.batch_size == 0 || v.budget.concurrency == 0 {
                    return Err(fail(
                        DomainViolationCode::InvalidShape,
                        "Batch size and concurrency must be positive.",
                    ));
                }
                for expr in v.bindings.values().chain(v.iterator.bindings.values()) {
                    expression(expr, &scope)?;
                }
                expression(&v.identity.source_version, &scope)?;
                for expr in v
                    .identity
                    .source_set_policy
                    .bindings
                    .values()
                    .chain(v.termination.predicate.bindings.values())
                {
                    expression(expr, &scope)?;
                }
                recovery(&v.checkpoint.recovery, &scope)?;
                let mut child_inputs: BTreeSet<_> = v.bindings.keys().cloned().collect();
                if !child_inputs.insert(v.item_input.clone()) {
                    return Err(fail(
                        DomainViolationCode::DuplicateIdentity,
                        "Batch item input collides with an explicit binding.",
                    ));
                }
                let children: Vec<_> = v
                    .body
                    .iter()
                    .map(|s| match s {
                        BatchChild::Invoke(v) => Step::Invoke(v.clone()),
                        BatchChild::Assert(v) => Step::Assert(v.clone()),
                        BatchChild::Atomic(v) => Step::Atomic(v.clone()),
                    })
                    .collect();
                container(
                    &children,
                    &path,
                    &child_inputs,
                    resources,
                    secrets,
                    credential_secrets,
                    output,
                )?;
            }
        }
    }
    Ok(())
}

fn atomic(
    atomic: &AtomicStep,
    outer: &Scope<'_>,
    path: &[Name],
    output: &mut Vec<QualifiedStep>,
) -> Result<(), DomainViolation> {
    if !outer.resources.contains(&atomic.resource) {
        return Err(fail(
            DomainViolationCode::UnresolvedReference,
            "The atomic resource is not declared.",
        ));
    }
    for expr in atomic.bindings.values() {
        expression(expr, outer)?;
    }
    let inputs: BTreeSet<_> = atomic.bindings.keys().cloned().collect();
    let children: Vec<_> = atomic
        .steps
        .iter()
        .map(|s| match s {
            AtomicChild::Invoke(v) => Step::Invoke(v.clone()),
            AtomicChild::Assert(v) => Step::Assert(v.clone()),
        })
        .collect();
    let headers: Vec<_> = children.iter().map(header).collect();
    let closure = predecessors(&headers)?;
    for child in &children {
        let h = header(child);
        let scope = Scope {
            parent: path,
            predecessors: &closure[&h.id],
            inputs: &inputs,
            resources: outer.resources,
            secrets: outer.secrets,
            credential_secrets: outer.credential_secrets,
        };
        let op = match child {
            Step::Invoke(v) => &v.operation,
            Step::Assert(v) => &v.probe,
            _ => unreachable!(),
        };
        operation(op, &scope, Some(&atomic.resource))?;
        if let Step::Assert(v) = child {
            if let Expectation::Typed { predicate, .. } = &v.expect {
                for expr in predicate.bindings.values() {
                    expression(expr, &scope)?;
                }
            }
        }
        let mut qualified = path.to_vec();
        qualified.push(h.id.clone());
        output.push(QualifiedStep {
            path: StandardScalars.step_path(qualified)?,
            step: child.clone(),
        });
    }
    let all: BTreeSet<_> = headers.iter().map(|h| h.id.clone()).collect();
    let export_scope = Scope {
        parent: path,
        predecessors: &all,
        inputs: &inputs,
        resources: outer.resources,
        secrets: outer.secrets,
        credential_secrets: outer.credential_secrets,
    };
    for export in atomic.outputs.values() {
        expression(&export.source, &export_scope)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn name(s: &str) -> Name {
        StandardScalars.name(s.into()).unwrap()
    }
    fn h(id: &str, needs: &[&str]) -> StepHeader {
        StepHeader {
            id: name(id),
            needs: needs.iter().map(|s| name(s)).collect(),
        }
    }

    #[test]
    fn graph_uses_explicit_edges_not_array_order() {
        let headers = [
            h("last", &["middle"]),
            h("independent", &[]),
            h("first", &[]),
            h("middle", &["first"]),
        ];
        let closure = predecessors(&headers.iter().collect::<Vec<_>>()).unwrap();
        assert_eq!(
            closure[&name("last")],
            BTreeSet::from([name("first"), name("middle")])
        );
        assert!(closure[&name("independent")].is_empty());
    }

    #[test]
    fn duplicate_missing_and_cyclic_edges_have_distinct_errors() {
        for (headers, expected) in [
            (
                vec![h("a", &[]), h("a", &[])],
                DomainViolationCode::DuplicateIdentity,
            ),
            (
                vec![h("a", &["outside"])],
                DomainViolationCode::UnresolvedReference,
            ),
            (
                vec![h("a", &["b"]), h("b", &["a"])],
                DomainViolationCode::DependencyCycle,
            ),
        ] {
            assert_eq!(
                predecessors(&headers.iter().collect::<Vec<_>>())
                    .unwrap_err()
                    .code,
                expected
            );
        }
    }

    #[test]
    fn output_reference_requires_predecessor_in_same_container() {
        let inputs = BTreeSet::new();
        let allowed = BTreeSet::from([name("producer")]);
        let parent = vec![name("batch")];
        let scope = Scope {
            parent: &parent,
            predecessors: &allowed,
            inputs: &inputs,
            resources: &inputs,
            secrets: &inputs,
            credential_secrets: &inputs,
        };
        for (segments, valid) in [
            (vec!["batch", "producer"], true),
            (vec!["producer"], false),
            (vec!["other", "producer"], false),
            (vec!["batch", "unrelated"], false),
        ] {
            let expr = ValueExpr::StepOutput {
                step: StandardScalars
                    .step_path(segments.into_iter().map(name).collect())
                    .unwrap(),
                pointer: StandardScalars.pointer("".into()).unwrap(),
            };
            assert_eq!(expression(&expr, &scope).is_ok(), valid);
        }
    }
}
