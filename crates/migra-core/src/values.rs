use crate::*;
use std::collections::BTreeMap;

/// A trusted validator over already supplied, exact offline schema bytes.
/// Nullability and protected-reference admissibility are schema decisions;
/// an expression or DTO cannot assert them by itself.
pub trait ValueSchemaValidator {
    fn validate_value(
        &self,
        expected: &TypeRef,
        value: &ResolvedValue,
    ) -> Result<(), DomainViolation>;
}

fn fail(code: DomainViolationCode, message: &str) -> DomainViolation {
    DomainViolation {
        code,
        diagnostics: vec![Diagnostic {
            code: StandardScalars
                .name(
                    match code {
                        DomainViolationCode::TypeMismatch => "migra.authoring.type_mismatch",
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

fn select(
    value: ResolvedValue,
    pointer: Option<&Pointer>,
    expected: &TypeRef,
) -> Result<ResolvedValue, DomainViolation> {
    let Some(pointer) = pointer.filter(|p| !p.as_str().is_empty()) else {
        return Ok(value);
    };
    let ResolvedValue::Public { value, .. } = value else {
        return Err(fail(
            DomainViolationCode::TypeMismatch,
            "Only public values permit pointer selection.",
        ));
    };
    let mut selected = &value;
    for segment in pointer.as_str().split('/').skip(1) {
        let key = segment.replace("~1", "/").replace("~0", "~");
        selected = match selected {
            PublicValue::Object(values) => values.get(&key),
            PublicValue::List(values)
                if key == "0"
                    || (!key.starts_with('0')
                        && !key.is_empty()
                        && key.bytes().all(|b| b.is_ascii_digit())) =>
            {
                key.parse::<usize>()
                    .ok()
                    .and_then(|index| values.get(index))
            }
            _ => None,
        }
        .ok_or_else(|| {
            fail(
                DomainViolationCode::UnresolvedReference,
                "The value pointer does not resolve.",
            )
        })?;
    }
    Ok(ResolvedValue::Public {
        r#type: expected.clone(),
        value: selected.clone(),
    })
}

/// Resolve only supplied inputs/outputs. No network, secret read or implicit
/// producer rerun can occur. The expected type is explicit even for literal and
/// null expressions, whose type cannot be inferred from `ValueEnvironment`.
pub fn resolve_typed_value(
    expression: ValueExpr,
    expected: TypeRef,
    environment: ValueEnvironment,
    validator: &impl ValueSchemaValidator,
) -> Result<ResolvedValue, DomainViolation> {
    let result = match expression {
        ValueExpr::Literal { value } => ResolvedValue::Public {
            r#type: expected.clone(),
            value,
        },
        ValueExpr::Null => ResolvedValue::Null {
            r#type: expected.clone(),
        },
        ValueExpr::Input { name, pointer } => {
            let value = environment.inputs.get(&name).cloned().ok_or_else(|| {
                fail(
                    DomainViolationCode::UnresolvedReference,
                    "The declared input has no bound value.",
                )
            })?;
            select(value, pointer.as_ref(), &expected)?
        }
        ValueExpr::Resource { name } => ResolvedValue::Resource {
            reference: environment.resources.get(&name).cloned().ok_or_else(|| {
                fail(
                    DomainViolationCode::UnresolvedReference,
                    "The resource has no fixed binding.",
                )
            })?,
        },
        ValueExpr::Secret { name } => {
            if environment.phase == ValuePhase::Build {
                return Err(fail(
                    DomainViolationCode::PhaseMismatch,
                    "Semantic secrets cannot enter build inputs.",
                ));
            }
            let binding = environment.secrets.get(&name).ok_or_else(|| {
                fail(
                    DomainViolationCode::UnresolvedReference,
                    "The semantic secret has no protected binding.",
                )
            })?;
            ResolvedValue::Protected {
                r#type: binding.r#type.clone(),
                reference: binding.protected_ref.clone(),
            }
        }
        ValueExpr::StepOutput { step, pointer } => {
            if environment.phase != ValuePhase::Dispatch {
                return Err(fail(
                    DomainViolationCode::PhaseMismatch,
                    "Step outputs are available only during dispatch.",
                ));
            }
            let mut outputs = environment.predecessor_outputs.iter().filter(|v| {
                v.step == step
                    && v.iteration_key == environment.iteration_key
                    && v.visibility == OutputVisibility::Committed
                    && !v.evidence.is_empty()
            });
            let output = outputs.next().ok_or_else(|| {
                fail(
                    DomainViolationCode::OutputUnavailable,
                    "The original committed predecessor output is unavailable.",
                )
            })?;
            if outputs.next().is_some() {
                return Err(fail(
                    DomainViolationCode::DuplicateIdentity,
                    "The predecessor output is ambiguous.",
                ));
            }
            let current = environment.current_path.segments();
            let producer = step.segments();
            if current.len() != producer.len()
                || current[..current.len() - 1] != producer[..producer.len() - 1]
                || current == producer
            {
                return Err(fail(
                    DomainViolationCode::ScopeViolation,
                    "Outputs cannot cross container boundaries implicitly.",
                ));
            }
            select(output.value.clone(), Some(&pointer), &expected)?
        }
    };
    if matches!(&result, ResolvedValue::Public { r#type, .. } | ResolvedValue::Null { r#type } | ResolvedValue::Protected { r#type, .. } if *r#type != expected)
    {
        return Err(fail(
            DomainViolationCode::TypeMismatch,
            "The value type differs from the expected fixed type.",
        ));
    }
    if environment.phase == ValuePhase::Build
        && matches!(
            result,
            ResolvedValue::Protected { .. } | ResolvedValue::Resource { .. }
        )
    {
        return Err(fail(
            DomainViolationCode::PhaseMismatch,
            "Build values cannot contain protected secrets or runtime resources.",
        ));
    }
    validator.validate_value(&expected, &result)?;
    Ok(result)
}

/// Top-level admission decisions. Container internals are executed by their
/// owning atomic/batch runtime; this function never schedules a child outside it.
pub fn top_level_readiness(
    recipe: &Validated<RecipeIr>,
    run: &Validated<RunState>,
) -> Result<Vec<Readiness>, DomainViolation> {
    let recipe = recipe.get();
    let run = run.get();
    check_recipe_structure(recipe)?;
    let mut result = vec![];
    for step in &recipe.steps {
        let h = match step {
            Step::Invoke(v) => &v.header,
            Step::Assert(v) => &v.header,
            Step::Atomic(v) => &v.header,
            Step::Batch(v) => &v.header,
        };
        let path = StandardScalars.step_path(vec![h.id.clone()])?;
        let own = run
            .effects
            .iter()
            .find(|e| e.step == path && e.iteration_key.is_none());
        let decision = if run.admission != AdmissionKnowledge::Admitted
            || run.stop_new_dispatch
            || run.recovery_owner.is_some()
        {
            ReadinessDecision::BlockedAuthority
        } else if let Some(effect) = own {
            if effect.completion == CompletionKnowledge::Unknown
                || effect.changes == ChangeKnowledge::Unknown
                || effect.dispatch == DispatchKnowledge::Unknown
                || effect.recovery == RecoveryState::ReconcileRequired
            {
                ReadinessDecision::BlockedUnknown
            } else if matches!(
                effect.completion,
                CompletionKnowledge::Committed | CompletionKnowledge::StateSatisfied
            ) {
                if matches!(
                    effect.output,
                    OutputKnowledge::NotRequired | OutputKnowledge::Available { .. }
                ) {
                    ReadinessDecision::Complete
                } else {
                    ReadinessDecision::BlockedOutput
                }
            } else if effect.recovery == RecoveryState::ResumeForbidden
                || matches!(
                    effect.completion,
                    CompletionKnowledge::RolledBack | CompletionKnowledge::FailedConfirmed
                )
            {
                ReadinessDecision::BlockedAuthority
            } else {
                ReadinessDecision::WaitingDependency
            }
        } else {
            let dependencies: Vec<_> = h
                .needs
                .iter()
                .map(|need| {
                    run.effects
                        .iter()
                        .find(|e| e.step.segments() == [need.clone()] && e.iteration_key.is_none())
                })
                .collect();
            if dependencies.iter().flatten().any(|e| {
                e.completion == CompletionKnowledge::Unknown
                    || e.changes == ChangeKnowledge::Unknown
                    || e.dispatch == DispatchKnowledge::Unknown
                    || e.recovery == RecoveryState::ReconcileRequired
            }) {
                ReadinessDecision::BlockedUnknown
            } else if dependencies.iter().any(|e| {
                e.is_none_or(|e| {
                    !matches!(
                        e.completion,
                        CompletionKnowledge::Committed | CompletionKnowledge::StateSatisfied
                    )
                })
            }) {
                ReadinessDecision::WaitingDependency
            } else if dependencies.iter().flatten().any(|e| {
                !matches!(
                    e.output,
                    OutputKnowledge::Available { .. } | OutputKnowledge::NotRequired
                )
            }) {
                ReadinessDecision::BlockedOutput
            } else {
                ReadinessDecision::Ready
            }
        };
        result.push(Readiness {
            step: path,
            decision,
            diagnostics: vec![],
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RejectNull;
    impl ValueSchemaValidator for RejectNull {
        fn validate_value(
            &self,
            _: &TypeRef,
            value: &ResolvedValue,
        ) -> Result<(), DomainViolation> {
            if matches!(value, ResolvedValue::Null { .. }) {
                return Err(fail(DomainViolationCode::TypeMismatch, "Not nullable."));
            }
            Ok(())
        }
    }

    fn type_ref() -> TypeRef {
        let name = StandardScalars.name("test".into()).unwrap();
        TypeRef {
            schema: SchemaRef {
                id: name.clone(),
                revision: StandardScalars.positive_int(1).unwrap(),
                digest: StandardScalars
                    .digest(name, DigestAlgorithm::Sha256, [0; 32])
                    .unwrap(),
            },
            pointer: StandardScalars.pointer("".into()).unwrap(),
        }
    }

    fn environment() -> ValueEnvironment {
        ValueEnvironment {
            phase: ValuePhase::Build,
            inputs: BTreeMap::new(),
            resources: BTreeMap::new(),
            secrets: BTreeMap::new(),
            predecessor_outputs: vec![],
            current_path: StandardScalars
                .step_path(vec![StandardScalars.name("current".into()).unwrap()])
                .unwrap(),
            iteration_key: None,
        }
    }

    #[test]
    fn null_and_literals_pass_through_exact_type_validation() {
        let rejected = resolve_typed_value(ValueExpr::Null, type_ref(), environment(), &RejectNull)
            .unwrap_err();
        assert_eq!(rejected.code, DomainViolationCode::TypeMismatch);
        let value = resolve_typed_value(
            ValueExpr::Literal {
                value: PublicValue::Boolean(true),
            },
            type_ref(),
            environment(),
            &RejectNull,
        )
        .unwrap();
        assert!(matches!(
            value,
            ResolvedValue::Public {
                value: PublicValue::Boolean(true),
                ..
            }
        ));
    }

    #[test]
    fn build_phase_cannot_smuggle_a_protected_input() {
        let mut env = environment();
        let name = StandardScalars.name("secret".into()).unwrap();
        let t = type_ref();
        let reference = ArtifactRef {
            kind: name.clone(),
            format_revision: t.schema.revision.clone(),
            digest: t.schema.digest.clone(),
            byte_length: 1,
        };
        env.inputs.insert(
            name.clone(),
            ResolvedValue::Protected {
                r#type: t.clone(),
                reference,
            },
        );
        let rejected = resolve_typed_value(
            ValueExpr::Input {
                name,
                pointer: None,
            },
            t,
            env,
            &RejectNull,
        )
        .unwrap_err();
        assert_eq!(rejected.code, DomainViolationCode::PhaseMismatch);
    }

    #[test]
    fn pointer_selection_distinguishes_keys_and_canonical_array_indices() {
        let schema = SchemaRef {
            id: StandardScalars.name("test".into()).unwrap(),
            revision: StandardScalars.positive_int(1).unwrap(),
            digest: StandardScalars
                .digest(
                    StandardScalars.name("test".into()).unwrap(),
                    DigestAlgorithm::Sha256,
                    [0; 32],
                )
                .unwrap(),
        };
        let t = TypeRef {
            schema,
            pointer: StandardScalars.pointer("".into()).unwrap(),
        };
        let value = ResolvedValue::Public {
            r#type: t.clone(),
            value: PublicValue::Object(BTreeMap::from([(
                "a/b~".into(),
                PublicValue::List(vec![PublicValue::Boolean(true)]),
            )])),
        };
        let found = select(
            value.clone(),
            Some(&StandardScalars.pointer("/a~1b~0/0".into()).unwrap()),
            &t,
        )
        .unwrap();
        assert!(matches!(
            found,
            ResolvedValue::Public {
                value: PublicValue::Boolean(true),
                ..
            }
        ));
        for pointer in ["/a~1b~0/00", "/a~1b~0/-", "/a~1b~0/1"] {
            assert!(
                select(
                    value.clone(),
                    Some(&StandardScalars.pointer(pointer.into()).unwrap()),
                    &t
                )
                .is_err()
            );
        }
    }
}
