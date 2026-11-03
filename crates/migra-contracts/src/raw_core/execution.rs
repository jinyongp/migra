use super::*;

fn names(values: &[d::Name], budget: &mut ValueBudget) -> Result<BTreeSet<c::Name>> {
    unique(values.iter().map(|value| {
        budget.node(0)?;
        budget.text(&value.0)?;
        name(value)
    }))
}
pub(super) fn selector(value: &d::ObjectSelector) -> Result<c::ObjectSelector> {
    Ok(c::ObjectSelector {
        r#type: name(&value.r#type)?,
        version: StandardScalars
            .positive_int(value.version.0)
            .map_err(invalid)?,
        schema: schema(&value.schema)?,
        value: artifact(&value.value)?,
    })
}
pub(super) fn coverage(
    value: &d::ObjectCoverage,
    budget: &mut ValueBudget,
) -> Result<c::ObjectCoverage> {
    budget.node(0)?;
    Ok(c::ObjectCoverage {
        selection: selector(&value.selection)?,
        mode: match value.mode {
            d::CoverageMode::WholeObject => c::CoverageMode::WholeObject,
            d::CoverageMode::DeclaredSubset => c::CoverageMode::DeclaredSubset,
        },
        required_facets: names(&value.required_facets, budget)?,
    })
}
fn effect(value: &d::EffectScope, budget: &mut ValueBudget) -> Result<c::EffectScope> {
    budget.node(0)?;
    Ok(c::EffectScope {
        resource: name(&value.resource)?,
        access: match value.access {
            d::Access::Read => c::ResourceAccess::Read,
            d::Access::Write => c::ResourceAccess::Write,
        },
        selection: match &value.selection {
            d::EffectSelection::Precise { selector: value } => c::EffectSelection::Precise {
                selector: selector(value)?,
            },
            d::EffectSelection::Opaque {
                reason,
                upper_bound,
            } => {
                budget.text(reason)?;
                c::EffectSelection::Opaque {
                    reason: reason.clone(),
                    upper_bound: selector(upper_bound)?,
                }
            }
        },
    })
}
fn output(value: &d::OutputContract) -> Result<c::OutputContract> {
    Ok(c::OutputContract {
        r#type: type_ref(&value.r#type)?,
        sensitivity: match value.sensitivity {
            d::Sensitivity::Public => c::Sensitivity::Public,
            d::Sensitivity::Protected => c::Sensitivity::Protected,
        },
        required_for_completion: value.required_for_completion,
    })
}
fn recovery(value: &d::RecoveryContract, budget: &mut ValueBudget) -> Result<c::RecoveryContract> {
    budget.node(0)?;
    Ok(match value {
        d::RecoveryContract::None {} => c::RecoveryContract::None,
        d::RecoveryContract::TransactionReceipt { receipt_schema } => {
            c::RecoveryContract::TransactionReceipt {
                receipt_schema: schema(receipt_schema)?,
            }
        }
        d::RecoveryContract::ProviderIdempotency {
            key_input,
            validity,
            lookup,
        } => c::RecoveryContract::ProviderIdempotency {
            key_input: expression(key_input, budget)?,
            validity: c::DurationMs(unsigned(validity)?),
            lookup: payload(lookup, budget)?,
        },
        d::RecoveryContract::EffectProbe {
            probe,
            coverage: value,
        } => c::RecoveryContract::EffectProbe {
            probe: payload(probe, budget)?,
            coverage: coverage(value, budget)?,
        },
        d::RecoveryContract::ResumableExecutor {
            checkpoint_schema,
            protocol,
        } => c::RecoveryContract::ResumableExecutor {
            checkpoint_schema: schema(checkpoint_schema)?,
            protocol: payload(protocol, budget)?,
        },
    })
}

/// Admission preserves declared effects/recovery; it never proves execution is safe.
pub fn operation(value: &d::Operation, budget: &mut ValueBudget) -> Result<c::Operation> {
    budget.node(0)?;
    Ok(c::Operation {
        r#type: name(&value.r#type)?,
        version: StandardScalars
            .positive_int(value.version.0)
            .map_err(invalid)?,
        schema: schema(&value.schema)?,
        resource: name(&value.resource)?,
        payload: payload(&value.payload, budget)?,
        effects: value
            .effects
            .iter()
            .map(|value| effect(value, budget))
            .collect::<Result<_>>()?,
        transaction: match value.transaction {
            d::TransactionRequirement::Required => c::TransactionRequirement::Required,
            d::TransactionRequirement::Forbidden => c::TransactionRequirement::Forbidden,
            d::TransactionRequirement::ExecutorDefined => {
                c::TransactionRequirement::ExecutorDefined
            }
        },
        completion: match value.completion {
            d::CompletionRequirement::EffectReceipt => c::CompletionRequirement::EffectReceipt,
            d::CompletionRequirement::StateSatisfaction => {
                c::CompletionRequirement::StateSatisfaction
            }
        },
        recovery: recovery(&value.recovery, budget)?,
        output: value.output.as_ref().map(output).transpose()?,
        required_capabilities: names(&value.required_capabilities, budget)?,
    })
}
fn header(value: &d::StepHeader, budget: &mut ValueBudget) -> Result<c::StepHeader> {
    budget.node(0)?;
    Ok(c::StepHeader {
        id: name(&value.id)?,
        needs: names(&value.needs, budget)?,
    })
}
fn invoke(value: &d::InvokeStep, budget: &mut ValueBudget) -> Result<c::InvokeStep> {
    Ok(c::InvokeStep {
        header: header(&value.header, budget)?,
        operation: operation(&value.operation, budget)?,
    })
}
fn assertion(value: &d::AssertStep, budget: &mut ValueBudget) -> Result<c::AssertStep> {
    Ok(c::AssertStep {
        header: header(&value.header, budget)?,
        probe: operation(&value.probe, budget)?,
        expect: match &value.expect {
            d::Expectation::Boolean { value } => c::Expectation::Boolean { value: *value },
            d::Expectation::Typed { r#type, predicate } => c::Expectation::Typed {
                r#type: type_ref(r#type)?,
                predicate: Box::new(payload(predicate, budget)?),
            },
        },
        coverage: coverage(&value.coverage, budget)?,
        on_unknown: match value.on_unknown {
            d::UnknownPolicy::Block => c::UnknownConditionPolicy::Block,
        },
    })
}
fn bindings(
    values: &BTreeMap<d::Name, d::ValueExpr>,
    budget: &mut ValueBudget,
) -> Result<BTreeMap<c::Name, c::ValueExpr>> {
    let mut result = BTreeMap::new();
    for (key, value) in values {
        budget.node(0)?;
        budget.text(&key.0)?;
        result.insert(name(key)?, expression(value, budget)?);
    }
    Ok(result)
}
fn atomic(value: &d::AtomicStep, budget: &mut ValueBudget) -> Result<c::AtomicStep> {
    let header = header(&value.header, budget)?;
    let bindings = bindings(&value.bindings, budget)?;
    let steps = value
        .steps
        .iter()
        .map(|value| {
            budget.node(0)?;
            Ok(match value {
                d::AtomicMemberStep::Invoke(value) => {
                    c::AtomicChild::Invoke(Box::new(invoke(value, budget)?))
                }
                d::AtomicMemberStep::Assert(value) => {
                    c::AtomicChild::Assert(Box::new(assertion(value, budget)?))
                }
            })
        })
        .collect::<Result<_>>()?;
    let mut outputs = BTreeMap::new();
    for (key, value) in &value.outputs {
        budget.node(0)?;
        budget.text(&key.0)?;
        outputs.insert(
            name(key)?,
            c::AtomicOutput {
                source: expression(&value.source, budget)?,
                contract: output(&value.contract)?,
            },
        );
    }
    Ok(c::AtomicStep {
        header,
        resource: name(&value.resource)?,
        bindings,
        steps,
        outputs,
    })
}
fn batch(value: &d::BatchStep, budget: &mut ValueBudget) -> Result<c::BatchStep> {
    let header = header(&value.header, budget)?;
    let bindings = bindings(&value.bindings, budget)?;
    let iterator = payload(&value.iterator, budget)?;
    let identity = c::BatchIdentity {
        stable_key: pointer(&value.identity.stable_key)?,
        key_type: type_ref(&value.identity.key_type)?,
        source_version: expression(&value.identity.source_version, budget)?,
        source_set_policy: payload(&value.identity.source_set_policy, budget)?,
    };
    let body = value
        .body
        .iter()
        .map(|value| {
            budget.node(0)?;
            Ok(match value {
                d::BatchBodyStep::Invoke(value) => {
                    c::BatchChild::Invoke(Box::new(invoke(value, budget)?))
                }
                d::BatchBodyStep::Assert(value) => {
                    c::BatchChild::Assert(Box::new(assertion(value, budget)?))
                }
                d::BatchBodyStep::Atomic(value) => {
                    c::BatchChild::Atomic(Box::new(atomic(value, budget)?))
                }
            })
        })
        .collect::<Result<_>>()?;
    let checkpoint = c::BatchCheckpoint {
        codec: schema(&value.checkpoint.codec)?,
        effect_atomicity: match value.checkpoint.effect_atomicity {
            d::CheckpointAtomicity::SameCommit => c::CheckpointAtomicity::SameCommit,
            d::CheckpointAtomicity::RecoverableSeparate => {
                c::CheckpointAtomicity::RecoverableSeparate
            }
        },
        recovery: recovery(&value.checkpoint.recovery, budget)?,
    };
    let termination = c::BatchTermination {
        predicate: payload(&value.termination.predicate, budget)?,
        required_coverage: coverage(&value.termination.required_coverage, budget)?,
    };
    let mut limits = BTreeMap::new();
    for (key, value) in &value.budget.execution.limits {
        budget.node(0)?;
        budget.text(&key.0)?;
        limits.insert(name(key)?, unsigned(value)?);
    }
    let batch_size = unsigned(&value.budget.batch_size)?;
    let concurrency = unsigned(&value.budget.concurrency)?;
    if batch_size == 0 || concurrency == 0 {
        return Err(invalid(()));
    }
    Ok(c::BatchStep {
        header,
        bindings,
        item_input: name(&value.item_input)?,
        iterator,
        identity,
        body,
        checkpoint,
        termination,
        budget: c::BatchBudget {
            batch_size,
            concurrency,
            execution: c::ResourceBudget { limits },
        },
        output: value.output.as_ref().map(output).transpose()?,
    })
}
pub fn step(value: &d::Step, budget: &mut ValueBudget) -> Result<c::Step> {
    budget.node(0)?;
    Ok(match value {
        d::Step::Invoke(value) => c::Step::Invoke(Box::new(invoke(value, budget)?)),
        d::Step::Assert(value) => c::Step::Assert(Box::new(assertion(value, budget)?)),
        d::Step::Atomic(value) => c::Step::Atomic(Box::new(atomic(value, budget)?)),
        d::Step::Batch(value) => c::Step::Batch(Box::new(batch(value, budget)?)),
    })
}
