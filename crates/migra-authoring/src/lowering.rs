//! Deterministic lowering of already-admitted change documents. All referenced
//! assets, schemas, operations and selectors come from an explicit fixed map.
//! The result is raw IR; core validation separately issues semantic proofs.
use crate::AuthoringBoundaryFailure as Failure;
use migra_contracts::{documents as d, domain as w};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub struct FixedPayload {
    pub template: c::ArtifactRef,
    pub schema: c::SchemaRef,
}
#[derive(Clone, Default)]
pub struct FixedInputs {
    pub schemas: BTreeMap<String, c::SchemaRef>,
    pub operations: BTreeMap<(String, u32), c::OperationRegistration>,
    pub payloads: BTreeMap<String, FixedPayload>,
    /// Keyed by selector_key, never by a mutable "latest" name.
    pub selectors: BTreeMap<String, c::ObjectSelector>,
    pub artifacts: BTreeMap<String, c::ArtifactRef>,
    pub durations: BTreeMap<String, c::DurationMs>,
}
#[derive(Clone, Debug)]
pub struct LoweringFailure {
    pub kind: Failure,
    pub domain: Option<c::DomainViolation>,
}
fn fail(kind: Failure) -> LoweringFailure {
    LoweringFailure { kind, domain: None }
}
fn scalar<T>(value: Result<T, c::DomainViolation>) -> Result<T, LoweringFailure> {
    value.map_err(|domain| LoweringFailure {
        kind: Failure::TypeMismatch,
        domain: Some(domain),
    })
}
fn name(value: &str) -> Result<c::Name, LoweringFailure> {
    scalar(StandardScalars.name(value.into()))
}
fn names(values: &[migra_contracts::OpaqueId]) -> Result<BTreeSet<c::Name>, LoweringFailure> {
    let result = values
        .iter()
        .map(|v| name(&v.0))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if result.len() != values.len() {
        return Err(fail(Failure::DuplicateIdentity));
    }
    Ok(result)
}
pub fn selector_key(value: &d::SourceSelector) -> Result<String, LoweringFailure> {
    let value = serde_json::to_value(value).map_err(|_| fail(Failure::TypeMismatch))?;
    migra_contracts::codec::canonical_json("migra/source-selector/1/jcs-rfc8785-v1", &value)
        .map(|v| v.digest.0)
        .map_err(|_| fail(Failure::TypeMismatch))
}
pub fn literal(value: &w::PublicValue) -> Result<c::PublicValue, LoweringFailure> {
    Ok(match value {
        w::PublicValue::Boolean(v) => c::PublicValue::Boolean(*v),
        w::PublicValue::Integer(v) => {
            c::PublicValue::Integer(scalar(StandardScalars.safe_int(v.0))?)
        }
        w::PublicValue::String(v) => c::PublicValue::String(v.clone()),
        w::PublicValue::List(v) => {
            c::PublicValue::List(v.iter().map(literal).collect::<Result<_, _>>()?)
        }
        w::PublicValue::Map(v) => c::PublicValue::Object(
            v.iter()
                .map(|(k, v)| Ok((k.clone(), literal(v)?)))
                .collect::<Result<_, LoweringFailure>>()?,
        ),
    })
}
pub fn expression(value: &w::ValueExpr) -> Result<c::ValueExpr, LoweringFailure> {
    Ok(match value {
        w::ValueExpr::Literal { value } => c::ValueExpr::Literal {
            value: literal(value)?,
        },
        w::ValueExpr::Null {} => c::ValueExpr::Null,
        w::ValueExpr::Input { name: v, pointer } => c::ValueExpr::Input {
            name: name(&v.0)?,
            pointer: pointer
                .as_ref()
                .map(|p| scalar(StandardScalars.pointer(p.0.clone())))
                .transpose()?,
        },
        w::ValueExpr::Resource { name: v } => c::ValueExpr::Resource { name: name(&v.0)? },
        w::ValueExpr::Secret { name: v } => c::ValueExpr::Secret { name: name(&v.0)? },
        w::ValueExpr::StepOutput { step, pointer } => c::ValueExpr::StepOutput {
            step: scalar(
                StandardScalars.step_path(
                    step.0
                        .iter()
                        .map(|s| name(&s.0))
                        .collect::<Result<_, _>>()?,
                ),
            )?,
            pointer: scalar(StandardScalars.pointer(pointer.0.clone()))?,
        },
    })
}
fn completion(value: d::SourceCompletion) -> c::CompletionRequirement {
    match value {
        d::SourceCompletion::EffectReceipt => c::CompletionRequirement::EffectReceipt,
        d::SourceCompletion::StateSatisfaction => c::CompletionRequirement::StateSatisfaction,
    }
}
fn header(
    id: &migra_contracts::OpaqueId,
    needs: &[migra_contracts::OpaqueId],
) -> Result<c::StepHeader, LoweringFailure> {
    Ok(c::StepHeader {
        id: name(&id.0)?,
        needs: names(needs)?,
    })
}
fn bindings(
    values: &BTreeMap<String, w::ValueExpr>,
) -> Result<BTreeMap<c::Name, c::ValueExpr>, LoweringFailure> {
    values
        .iter()
        .map(|(key, value)| Ok((name(key)?, expression(value)?)))
        .collect()
}
impl FixedInputs {
    fn schema(&self, id: &str) -> Result<c::SchemaRef, LoweringFailure> {
        self.schemas
            .get(id)
            .cloned()
            .ok_or_else(|| fail(Failure::UnresolvedReference))
    }
    fn value_type(&self, value: &d::SourceTypeRef) -> Result<c::TypeRef, LoweringFailure> {
        Ok(c::TypeRef {
            schema: self.schema(&value.schema.0)?,
            pointer: scalar(StandardScalars.pointer(value.pointer.0.clone()))?,
        })
    }
    fn payload(&self, value: &d::SourcePayload) -> Result<c::SchemaBoundPayload, LoweringFailure> {
        scalar(StandardScalars.virtual_path(value.file.0.clone()))?;
        let fixed = self
            .payloads
            .get(&value.file.0)
            .ok_or_else(|| fail(Failure::MissingPinnedBytes))?;
        Ok(c::SchemaBoundPayload {
            schema: fixed.schema.clone(),
            template: fixed.template.clone(),
            bindings: value
                .bindings
                .iter()
                .map(|(key, value)| {
                    Ok((
                        scalar(StandardScalars.pointer(key.0.clone()))?,
                        expression(value)?,
                    ))
                })
                .collect::<Result<_, LoweringFailure>>()?,
        })
    }
    fn selector(&self, value: &d::SourceSelector) -> Result<c::ObjectSelector, LoweringFailure> {
        self.selectors
            .get(&selector_key(value)?)
            .cloned()
            .ok_or_else(|| fail(Failure::UnresolvedReference))
    }
    fn coverage(&self, value: &d::SourceCoverage) -> Result<c::ObjectCoverage, LoweringFailure> {
        Ok(c::ObjectCoverage {
            selection: self.selector(&value.selection)?,
            mode: match value.mode {
                d::SourceCoverageMode::WholeObject => c::CoverageMode::WholeObject,
                d::SourceCoverageMode::DeclaredSubset => c::CoverageMode::DeclaredSubset,
            },
            required_facets: names(&value.required_facets)?,
        })
    }
    fn output(
        &self,
        value: &d::SourceOutputContract,
    ) -> Result<c::OutputContract, LoweringFailure> {
        Ok(c::OutputContract {
            r#type: self.value_type(&value.value_type)?,
            sensitivity: match value.sensitivity {
                d::SourceSensitivity::Public => c::Sensitivity::Public,
                d::SourceSensitivity::Protected => c::Sensitivity::Protected,
            },
            required_for_completion: value.required_for_completion,
        })
    }
    fn recovery(&self, value: &d::SourceRecovery) -> Result<c::RecoveryContract, LoweringFailure> {
        Ok(match value {
            d::SourceRecovery::None => c::RecoveryContract::None,
            d::SourceRecovery::TransactionReceipt { receipt_schema } => {
                c::RecoveryContract::TransactionReceipt {
                    receipt_schema: self.schema(&receipt_schema.0)?,
                }
            }
            d::SourceRecovery::ProviderIdempotency {
                key_input,
                validity,
                lookup,
            } => c::RecoveryContract::ProviderIdempotency {
                key_input: expression(key_input)?,
                validity: self
                    .durations
                    .get(&validity.0)
                    .cloned()
                    .ok_or_else(|| fail(Failure::UnresolvedReference))?,
                lookup: self.payload(lookup)?,
            },
            d::SourceRecovery::EffectProbe { probe, coverage } => {
                c::RecoveryContract::EffectProbe {
                    probe: self.payload(probe)?,
                    coverage: self.coverage(coverage)?,
                }
            }
            d::SourceRecovery::ResumableExecutor {
                checkpoint_schema,
                protocol,
            } => c::RecoveryContract::ResumableExecutor {
                checkpoint_schema: self.schema(&checkpoint_schema.0)?,
                protocol: self.payload(protocol)?,
            },
        })
    }
    fn operation(&self, value: &d::SourceOperation) -> Result<c::Operation, LoweringFailure> {
        let registration = self
            .operations
            .get(&(value.operation_type.0.clone(), value.version))
            .ok_or_else(|| fail(Failure::UnsupportedOperation))?;
        if registration.r#type.as_str() != value.operation_type.0
            || registration.version.get() != value.version
        {
            return Err(fail(Failure::LockProjectionMismatch));
        }
        let payload = self.payload(&value.payload)?;
        if payload.schema != registration.payload_schema {
            return Err(fail(Failure::TypeMismatch));
        }
        let declared = names(&value.required_capabilities)?;
        // Locked registration requirements cannot be omitted by source code.
        let required_capabilities = declared
            .union(&registration.required_capabilities)
            .cloned()
            .collect();
        Ok(c::Operation {
            r#type: registration.r#type.clone(),
            version: registration.version.clone(),
            schema: registration.schema.clone(),
            resource: name(&value.resource.0)?,
            payload,
            effects: value
                .effects
                .iter()
                .map(|effect| {
                    Ok(c::EffectScope {
                        resource: name(&effect.resource.0)?,
                        access: match effect.access {
                            d::SourceAccess::Read => c::ResourceAccess::Read,
                            d::SourceAccess::Write => c::ResourceAccess::Write,
                        },
                        selection: match &effect.selection {
                            d::SourceEffectSelection::Precise { selector } => {
                                c::EffectSelection::Precise {
                                    selector: self.selector(selector)?,
                                }
                            }
                            d::SourceEffectSelection::Opaque {
                                reason,
                                upper_bound,
                            } => c::EffectSelection::Opaque {
                                reason: reason.0.clone(),
                                upper_bound: self.selector(upper_bound)?,
                            },
                        },
                    })
                })
                .collect::<Result<_, LoweringFailure>>()?,
            transaction: match value.transaction {
                d::SourceTransaction::Required => c::TransactionRequirement::Required,
                d::SourceTransaction::Forbidden => c::TransactionRequirement::Forbidden,
                d::SourceTransaction::ExecutorDefined => c::TransactionRequirement::ExecutorDefined,
            },
            completion: completion(value.completion),
            recovery: self.recovery(&value.recovery)?,
            output: value.output.as_ref().map(|v| self.output(v)).transpose()?,
            required_capabilities,
        })
    }
    fn assertion(
        &self,
        id: &migra_contracts::OpaqueId,
        needs: &[migra_contracts::OpaqueId],
        probe: &d::SourceOperation,
        expect: &d::SourceExpectation,
        coverage: &d::SourceCoverage,
    ) -> Result<c::AssertStep, LoweringFailure> {
        Ok(c::AssertStep {
            header: header(id, needs)?,
            probe: self.operation(probe)?,
            expect: match expect {
                d::SourceExpectation::Boolean { value } => {
                    c::Expectation::Boolean { value: *value }
                }
                d::SourceExpectation::Typed {
                    value_type,
                    predicate,
                } => c::Expectation::Typed {
                    r#type: self.value_type(value_type)?,
                    predicate: Box::new(self.payload(predicate)?),
                },
            },
            coverage: self.coverage(coverage)?,
            on_unknown: c::UnknownConditionPolicy::Block,
        })
    }
    fn leaf(&self, value: &d::SourceLeafStep) -> Result<c::AtomicChild, LoweringFailure> {
        Ok(match value {
            d::SourceLeafStep::Invoke {
                id,
                needs,
                operation,
            } => c::AtomicChild::Invoke(Box::new(c::InvokeStep {
                header: header(id, needs)?,
                operation: self.operation(operation)?,
            })),
            d::SourceLeafStep::Assert {
                id,
                needs,
                probe,
                expect,
                coverage,
                ..
            } => c::AtomicChild::Assert(Box::new(
                self.assertion(id, needs, probe, expect, coverage)?,
            )),
        })
    }
    fn atomic(
        &self,
        id: &migra_contracts::OpaqueId,
        needs: &[migra_contracts::OpaqueId],
        resource: &migra_contracts::OpaqueId,
        values: &BTreeMap<String, w::ValueExpr>,
        steps: &[d::SourceLeafStep],
        outputs: &BTreeMap<String, d::SourceAtomicOutput>,
    ) -> Result<c::AtomicStep, LoweringFailure> {
        Ok(c::AtomicStep {
            header: header(id, needs)?,
            resource: name(&resource.0)?,
            bindings: bindings(values)?,
            steps: steps
                .iter()
                .map(|step| self.leaf(step))
                .collect::<Result<_, _>>()?,
            outputs: outputs
                .iter()
                .map(|(key, value)| {
                    Ok((
                        name(key)?,
                        c::AtomicOutput {
                            source: expression(&value.source)?,
                            contract: self.output(&value.contract)?,
                        },
                    ))
                })
                .collect::<Result<_, LoweringFailure>>()?,
        })
    }
    fn batch_child(
        &self,
        value: &d::SourceBatchBodyStep,
    ) -> Result<c::BatchChild, LoweringFailure> {
        Ok(match value {
            d::SourceBatchBodyStep::Invoke {
                id,
                needs,
                operation,
            } => c::BatchChild::Invoke(Box::new(c::InvokeStep {
                header: header(id, needs)?,
                operation: self.operation(operation)?,
            })),
            d::SourceBatchBodyStep::Assert {
                id,
                needs,
                probe,
                expect,
                coverage,
                ..
            } => c::BatchChild::Assert(Box::new(
                self.assertion(id, needs, probe, expect, coverage)?,
            )),
            d::SourceBatchBodyStep::Atomic {
                id,
                needs,
                resource,
                bindings,
                steps,
                outputs,
            } => c::BatchChild::Atomic(Box::new(
                self.atomic(id, needs, resource, bindings, steps, outputs)?,
            )),
        })
    }
    fn step(&self, value: &d::SourceStep) -> Result<c::Step, LoweringFailure> {
        Ok(match value {
            d::SourceStep::Invoke {
                id,
                needs,
                operation,
            } => c::Step::Invoke(Box::new(c::InvokeStep {
                header: header(id, needs)?,
                operation: self.operation(operation)?,
            })),
            d::SourceStep::Assert {
                id,
                needs,
                probe,
                expect,
                coverage,
                ..
            } => c::Step::Assert(Box::new(
                self.assertion(id, needs, probe, expect, coverage)?,
            )),
            d::SourceStep::Atomic {
                id,
                needs,
                resource,
                bindings,
                steps,
                outputs,
            } => c::Step::Atomic(Box::new(
                self.atomic(id, needs, resource, bindings, steps, outputs)?,
            )),
            d::SourceStep::Batch {
                id,
                needs,
                bindings: values,
                item_input,
                iterator,
                identity,
                body,
                checkpoint,
                termination,
                budget,
                output,
            } => c::Step::Batch(Box::new(c::BatchStep {
                header: header(id, needs)?,
                bindings: bindings(values)?,
                item_input: name(&item_input.0)?,
                iterator: self.payload(iterator)?,
                identity: c::BatchIdentity {
                    stable_key: scalar(StandardScalars.pointer(identity.stable_key.0.clone()))?,
                    key_type: self.value_type(&identity.key_type)?,
                    source_version: expression(&identity.source_version)?,
                    source_set_policy: self.payload(&identity.source_set_policy)?,
                },
                body: body
                    .iter()
                    .map(|step| self.batch_child(step))
                    .collect::<Result<_, _>>()?,
                checkpoint: c::BatchCheckpoint {
                    codec: self.schema(&checkpoint.codec.0)?,
                    effect_atomicity: match checkpoint.effect_atomicity {
                        d::CheckpointAtomicity::SameCommit => c::CheckpointAtomicity::SameCommit,
                        d::CheckpointAtomicity::RecoverableSeparate => {
                            c::CheckpointAtomicity::RecoverableSeparate
                        }
                    },
                    recovery: self.recovery(&checkpoint.recovery)?,
                },
                termination: c::BatchTermination {
                    predicate: self.payload(&termination.predicate)?,
                    required_coverage: self.coverage(&termination.required_coverage)?,
                },
                budget: c::BatchBudget {
                    batch_size: budget.batch_size,
                    concurrency: budget.concurrency,
                    execution: c::ResourceBudget {
                        limits: budget
                            .execution
                            .iter()
                            .map(|(key, value)| {
                                Ok((
                                    name(&key.0)?,
                                    value
                                        .0
                                        .parse::<u64>()
                                        .map_err(|_| fail(Failure::TypeMismatch))?,
                                ))
                            })
                            .collect::<Result<_, LoweringFailure>>()?,
                    },
                },
                output: output
                    .as_ref()
                    .map(|value| self.output(value))
                    .transpose()?,
            })),
        })
    }
    fn artifact(&self, path: &w::VirtualPath) -> Result<c::ArtifactRef, LoweringFailure> {
        scalar(StandardScalars.virtual_path(path.0.clone()))?;
        self.artifacts
            .get(&path.0)
            .cloned()
            .ok_or_else(|| fail(Failure::MissingPinnedBytes))
    }
    pub fn lower_change(
        &self,
        document: &d::ChangeDocument,
        context: c::CandidateContext,
        max_steps: usize,
    ) -> Result<c::RecipeIr, LoweringFailure> {
        // Bounded structural counting precedes allocations in IR conversion.
        let mut count = 0usize;
        for step in &document.steps {
            count = count.saturating_add(1);
            match step {
                d::SourceStep::Atomic { steps, .. } => count = count.saturating_add(steps.len()),
                d::SourceStep::Batch { body, .. } => {
                    count = count.saturating_add(body.len());
                    for child in body {
                        if let d::SourceBatchBodyStep::Atomic { steps, .. } = child {
                            count = count.saturating_add(steps.len());
                        }
                    }
                }
                _ => {}
            }
        }
        if count > max_steps || count > 65_536 {
            return Err(fail(Failure::BudgetExceeded));
        }
        if document.dsl_version.0 != 1 {
            return Err(fail(Failure::UnsupportedDslVersion));
        }
        let recipe = c::RecipeIr {
            kind: c::RecipeKind::MigraIr,
            ir_version: scalar(StandardScalars.positive_int(1))?,
            context,
            change_id: scalar(StandardScalars.identity(document.change_id.0.clone()))?,
            resources: document
                .resources
                .iter()
                .map(|v| {
                    Ok(c::ResourceDecl {
                        name: name(&v.name.0)?,
                        kind: name(&v.kind.0)?,
                        adapter: v
                            .adapter
                            .as_ref()
                            .map(|v| scalar(StandardScalars.identity(v.0.clone())))
                            .transpose()?,
                    })
                })
                .collect::<Result<_, LoweringFailure>>()?,
            inputs: document
                .inputs
                .iter()
                .map(|v| {
                    Ok(c::InputDecl {
                        name: name(&v.name.0)?,
                        r#type: self.value_type(&v.value_type)?,
                        phase: match v.phase {
                            d::InputPhase::Build => c::InputPhase::Build,
                            d::InputPhase::Plan => c::InputPhase::Plan,
                        },
                        required: v.required,
                        default: v.default.as_ref().map(expression).transpose()?,
                    })
                })
                .collect::<Result<_, LoweringFailure>>()?,
            secrets: document
                .secrets
                .iter()
                .map(|v| {
                    Ok(c::SecretDecl {
                        name: name(&v.name.0)?,
                        r#type: self.value_type(&v.value_type)?,
                        purpose: match v.purpose {
                            d::SecretPurpose::SemanticPayload => c::SecretPurpose::SemanticPayload,
                            d::SecretPurpose::Credential => c::SecretPurpose::Credential,
                        },
                    })
                })
                .collect::<Result<_, LoweringFailure>>()?,
            steps: document
                .steps
                .iter()
                .map(|v| self.step(v))
                .collect::<Result<_, _>>()?,
            obligations: document
                .obligations
                .iter()
                .map(|v| {
                    Ok(c::Obligation {
                        id: scalar(StandardScalars.identity(v.id.0.clone()))?,
                        revision: scalar(StandardScalars.revision(v.revision.0.clone()))?,
                        completion: completion(v.completion),
                        step: scalar(
                            StandardScalars.step_path(
                                v.step
                                    .iter()
                                    .map(|v| name(&v.0))
                                    .collect::<Result<_, _>>()?,
                            ),
                        )?,
                        coverage: self.coverage(&v.coverage)?,
                        required_evidence_schema: self.schema(&v.required_evidence_schema.0)?,
                    })
                })
                .collect::<Result<_, LoweringFailure>>()?,
            reverse: document
                .reverse
                .iter()
                .map(|v| {
                    Ok(c::ReverseRecipe {
                        kind: match v.kind {
                            d::ReverseKind::StructuralReverse => c::ReverseKind::StructuralReverse,
                            d::ReverseKind::Compensation => c::ReverseKind::Compensation,
                            d::ReverseKind::Restore => c::ReverseKind::Restore,
                        },
                        recipe: self.artifact(&v.recipe)?,
                        prerequisites: v
                            .prerequisites
                            .iter()
                            .map(|v| self.payload(v))
                            .collect::<Result<_, _>>()?,
                        retained_assets: v
                            .retained_assets
                            .iter()
                            .map(|v| self.artifact(v))
                            .collect::<Result<_, _>>()?,
                    })
                })
                .collect::<Result<_, LoweringFailure>>()?,
        };
        c::check_recipe_structure(&recipe).map_err(|domain| LoweringFailure {
            kind: match domain.code {
                c::DomainViolationCode::DependencyCycle => Failure::DependencyCycle,
                c::DomainViolationCode::DuplicateIdentity => Failure::DuplicateIdentity,
                c::DomainViolationCode::UnresolvedReference => Failure::UnresolvedReference,
                c::DomainViolationCode::PhaseMismatch => Failure::PhaseMismatch,
                c::DomainViolationCode::ScopeViolation => Failure::ContainerScopeEscape,
                _ => Failure::TypeMismatch,
            },
            domain: Some(domain),
        })?;
        Ok(recipe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn digest(domain: &str) -> c::Digest {
        StandardScalars
            .digest(name(domain).unwrap(), c::DigestAlgorithm::Sha256, [0; 32])
            .unwrap()
    }
    fn schema(id: &str) -> c::SchemaRef {
        c::SchemaRef {
            id: name(id).unwrap(),
            revision: StandardScalars.positive_int(1).unwrap(),
            digest: digest("migra/schema/1/jcs-rfc8785-v1"),
        }
    }
    fn artifact() -> c::ArtifactRef {
        // Structural fixtures provide fixed references, not byte-validation proofs.
        c::ArtifactRef {
            kind: name("migra.data").unwrap(),
            format_revision: StandardScalars.positive_int(1).unwrap(),
            digest: digest("migra/data/1/jcs-rfc8785-v1"),
            byte_length: 0,
        }
    }
    fn context() -> c::CandidateContext {
        c::CandidateContext::Graph {
            project_id: StandardScalars.identity("project".into()).unwrap(),
            graph_id: StandardScalars.identity("main".into()).unwrap(),
        }
    }
    fn fixture() -> (d::ChangeDocument, FixedInputs) {
        let document = crate::toml::read(
            include_bytes!("../fixtures/change.toml"),
            Default::default(),
        )
        .unwrap();
        let d::AuthoredDocument::Change(document) = document.document else {
            panic!("change fixture")
        };
        let mut fixed = FixedInputs::default();
        for id in ["types/count", "receipt/fixture-v1"] {
            fixed.schemas.insert(id.into(), schema(id));
        }
        for (kind, path) in [
            ("fixture.bound_update", "payloads/write.json"),
            ("fixture.boolean_probe", "payloads/check.json"),
        ] {
            fixed.payloads.insert(
                path.into(),
                FixedPayload {
                    template: artifact(),
                    schema: schema("fixture.payload"),
                },
            );
            fixed.operations.insert(
                (kind.into(), 1),
                c::OperationRegistration {
                    r#type: name(kind).unwrap(),
                    version: StandardScalars.positive_int(1).unwrap(),
                    schema: schema("fixture.operation"),
                    payload_schema: schema("fixture.payload"),
                    profiles: BTreeSet::new(),
                    required_capabilities: BTreeSet::from([name("receipt.atomic").unwrap()]),
                },
            );
        }
        let d::SourceStep::Assert { coverage, .. } = &document.steps[1] else {
            panic!("assert fixture")
        };
        fixed.selectors.insert(
            selector_key(&coverage.selection).unwrap(),
            c::ObjectSelector {
                r#type: name("postgresql.schemas").unwrap(),
                version: StandardScalars.positive_int(1).unwrap(),
                schema: schema("postgresql.schemas"),
                value: artifact(),
            },
        );
        (document, fixed)
    }
    #[test]
    fn lowering_uses_fixed_assets_explicit_edges_and_locked_capabilities() {
        let (document, fixed) = fixture();
        let recipe = fixed.lower_change(&document, context(), 10).unwrap();
        assert_eq!(recipe.steps.len(), 2);
        let c::Step::Invoke(step) = &recipe.steps[0] else {
            panic!("invoke")
        };
        assert!(
            step.operation
                .required_capabilities
                .contains(&name("receipt.atomic").unwrap())
        );
        let c::Step::Assert(step) = &recipe.steps[1] else {
            panic!("assert")
        };
        assert_eq!(step.header.needs, BTreeSet::from([name("write").unwrap()]));
    }
    #[test]
    fn absent_assets_duplicate_edges_and_cycles_have_distinct_failures() {
        let (mut document, mut fixed) = fixture();
        assert_eq!(
            fixed
                .lower_change(&document, context(), 1)
                .unwrap_err()
                .kind,
            Failure::BudgetExceeded
        );
        fixed.payloads.remove("payloads/write.json");
        assert_eq!(
            fixed
                .lower_change(&document, context(), 10)
                .unwrap_err()
                .kind,
            Failure::MissingPinnedBytes
        );
        let (_, fixed) = fixture();
        let d::SourceStep::Assert { needs, .. } = &mut document.steps[1] else {
            panic!("assert")
        };
        needs.push(migra_contracts::OpaqueId("write".into()));
        assert_eq!(
            fixed
                .lower_change(&document, context(), 10)
                .unwrap_err()
                .kind,
            Failure::DuplicateIdentity
        );
        let (mut document, fixed) = fixture();
        let d::SourceStep::Invoke { needs, .. } = &mut document.steps[0] else {
            panic!("invoke")
        };
        needs.push(migra_contracts::OpaqueId("verify".into()));
        assert_eq!(
            fixed
                .lower_change(&document, context(), 10)
                .unwrap_err()
                .kind,
            Failure::DependencyCycle
        );
        let (mut document, fixed) = fixture();
        let d::SourceStep::Assert { needs, .. } = &mut document.steps[1] else {
            panic!("assert")
        };
        needs[0] = migra_contracts::OpaqueId("missing".into());
        assert_eq!(
            fixed
                .lower_change(&document, context(), 10)
                .unwrap_err()
                .kind,
            Failure::UnresolvedReference
        );
    }
    #[test]
    fn literal_objects_are_not_expression_or_dependency_syntax() {
        let value: w::ValueExpr = serde_json::from_value(serde_json::json!({"kind":"literal","value":{"kind":"step_output","step":["outside"],"pointer":""}})).unwrap();
        assert!(matches!(
            expression(&value).unwrap(),
            c::ValueExpr::Literal {
                value: c::PublicValue::Object(_)
            }
        ));
    }
}
