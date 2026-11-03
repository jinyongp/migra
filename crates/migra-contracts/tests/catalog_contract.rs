#[path = "support/catalog.rs"]
mod support;

use migra_contracts::catalog::*;
use migra_contracts::{
    CommandDiagnostic, CommandErrorSummary, ConditionKnowledge, ContextObservedValue,
    ContextSlotValue, DiagnosticCode, DiagnosticFactsDto, DiagnosticOrigin,
    DiagnosticParameterValue, DiagnosticScope, DispatchKnowledge, EffectKnowledge,
    EvidenceSlotValue, FailureCategory, Location, MissingFact, MissingFactKind, OpaqueId, Phase,
    Program, Retry, Severity,
};
use serde_json::json;

fn source() -> CatalogSource {
    support::parse_catalog(support::CATALOG).expect("parse source")
}

#[test]
fn catalog_source_is_closed_and_every_declared_reference_resolves() {
    let catalog = support::load_catalog().expect("valid source catalog");
    for code in [
        "migra.execution.commit_unknown",
        "migra.condition.unknown",
        "migra.reporting.stdout_unavailable",
        "migra.diagnostics.catalog_missing",
        "migra.protocol.invalid_parameters",
        "migra.protocol.invalid_evidence",
    ] {
        assert!(
            catalog.diagnostics.contains_key(code),
            "required failure family: {code}"
        );
    }
    assert!(
        catalog
            .source
            .legacy_mappings
            .iter()
            .any(|m| m.source_code == "resource_exhausted"
                && m.predicate == MappingPredicate::PossibleEffectAfterDispatch)
    );
}

#[test]
fn taplo_rejects_duplicate_tables_and_keys_before_serde_can_hide_them() {
    for bad in [
        "a=1\na=2\n",
        "[a]\nx=1\n[a]\ny=2\n",
        "a={x=1,x=2}\n",
        "a=\"unterminated",
    ] {
        assert!(support::toml_value(bad).is_err(), "must reject {bad:?}");
    }
}

#[test]
fn unknown_catalog_fields_and_open_string_variants_are_rejected() {
    let original = support::toml_value(support::CATALOG).unwrap();
    for pointer in [
        "/typo",
        "/groups/input/exit_code",
        "/diagnostics/migra.input.invalid/retry",
        "/parameter_types/label/raw_template",
    ] {
        let mut bad = original.clone();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        bad.pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(key.into(), json!("forbidden"));
        assert!(
            serde_json::from_value::<CatalogSource>(bad).is_err(),
            "unknown field {pointer}"
        );
    }
    let mut bad = original;
    bad["groups"]["input"]["category"] = json!("driver_error");
    assert!(serde_json::from_value::<CatalogSource>(bad).is_err());
}

#[cfg(feature = "schema")]
#[test]
fn optional_catalog_overrides_may_be_omitted_but_never_explicitly_null() {
    let schema = serde_json::to_value(schemars::schema_for!(CatalogSource)).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let source = support::toml_value(support::CATALOG).unwrap();
    assert!(validator.is_valid(&source));
    for field in [
        "owner",
        "category",
        "default_severity",
        "allowed_severities",
        "severity_policy",
        "context",
        "evidence",
        "retry_policy",
        "recovery_recipes",
        "phases",
    ] {
        let mut invalid = source.clone();
        invalid["diagnostics"]["migra.input.invalid"][field] = serde_json::Value::Null;
        assert!(
            !validator.is_valid(&invalid),
            "null override {field} must be rejected before decoding"
        );
    }
}

#[test]
fn catalog_mutants_fail_semantic_constraints() {
    let mut cases: Vec<CatalogSource> = Vec::new();
    let mut bad = source();
    bad.api_version = 2;
    cases.push(bad);
    let mut bad = source();
    bad.categories.pop();
    cases.push(bad);
    let mut bad = source();
    bad.unknown_provider_code = "migra.nonexistent.fallback".into();
    cases.push(bad);
    let mut bad = source();
    bad.contexts.get_mut("execution").unwrap().slots.remove(0);
    cases.push(bad);
    let mut bad = source();
    bad.evidence.get_mut("execution").unwrap().slots.clear();
    cases.push(bad);
    let mut bad = source();
    bad.parameter_types.get_mut("count").unwrap().wire_kind = ParameterWireKind::TextSafe;
    cases.push(bad);
    let mut bad = source();
    bad.groups.get_mut("unknown").unwrap().severity_policy = SeverityPolicy::ErrorOnly;
    cases.push(bad);
    let mut bad = source();
    bad.groups.get_mut("input").unwrap().recovery_recipes = vec!["unregistered".into()];
    cases.push(bad);
    let mut bad = source();
    bad.groups.get_mut("input").unwrap().owner = "application-utils".into();
    cases.push(bad);
    let mut bad = source();
    bad.retry_policies
        .get_mut("reconcile_original")
        .unwrap()
        .eligible
        .push(Retry::SameRequest);
    cases.push(bad);
    let mut bad = source();
    bad.diagnostics
        .get_mut("migra.input.invalid")
        .unwrap()
        .template = "Bad {raw_exception}".into();
    cases.push(bad);
    let mut bad = source();
    bad.diagnostics
        .get_mut("migra.input.invalid")
        .unwrap()
        .group = "recursive_or_missing".into();
    cases.push(bad);
    let mut bad = source();
    let e = bad.diagnostics.remove("migra.input.invalid").unwrap();
    bad.diagnostics.insert("migra.INPUT.invalid".into(), e);
    cases.push(bad);
    let mut bad = source();
    bad.legacy_mappings[0].parameter_sources.clear();
    cases.push(bad);
    let mut bad = source();
    let m = bad
        .legacy_mappings
        .iter_mut()
        .find(|m| m.predicate == MappingPredicate::PossibleEffectAfterDispatch)
        .unwrap();
    m.target = "migra.input.budget_exceeded".into();
    cases.push(bad);
    let mut bad = source();
    bad.legacy_mappings.push(bad.legacy_mappings[0].clone());
    cases.push(bad);
    for (i, bad) in cases.into_iter().enumerate() {
        assert!(
            support::validate_catalog(bad).is_err(),
            "mutant {i} unexpectedly passed"
        );
    }
}

#[test]
fn template_grammar_has_no_expressions_formatters_or_implicit_parameters() {
    for invalid in [
        "{nested{key}}",
        "{field:?}",
        "{field.name}",
        "{}",
        "{missing",
        "extra}",
    ] {
        assert!(support::template_parameters(invalid).is_err(), "{invalid}");
    }
    assert_eq!(
        support::template_parameters("Value {field} then {field}.")
            .unwrap()
            .len(),
        1
    );
}

fn input_diagnostic() -> CommandDiagnostic {
    let catalog = support::load_catalog().unwrap();
    let spec = &catalog.diagnostics["migra.input.invalid"];
    let mut context_slots: std::collections::BTreeMap<_, _> = catalog.source.contexts
        [&spec.rules.context]
        .slots
        .iter()
        .map(|slot| (*slot, ContextSlotValue::NotCreated))
        .collect();
    context_slots.insert(
        ContextSlot::Invocation,
        ContextSlotValue::Observed {
            value: ContextObservedValue::Identity {
                namespace: ContextSlot::Invocation,
                value: OpaqueId("invocation-invalid-input".into()),
            }
            .into(),
        },
    );
    context_slots.insert(
        ContextSlot::Command,
        ContextSlotValue::Observed {
            value: ContextObservedValue::Command {
                program: Program::Migra,
                path: vec!["init".into()],
            }
            .into(),
        },
    );
    context_slots.insert(
        ContextSlot::Phase,
        ContextSlotValue::Observed {
            value: ContextObservedValue::Phase {
                value: Phase::BeforeDispatch,
            }
            .into(),
        },
    );
    context_slots.insert(
        ContextSlot::ResponsibilityScope,
        ContextSlotValue::Observed {
            value: ContextObservedValue::Scope {
                value: DiagnosticScope::Invocation,
            }
            .into(),
        },
    );
    let evidence_slots = catalog.source.evidence[&spec.rules.evidence]
        .slots
        .iter()
        .map(|slot| (*slot, EvidenceSlotValue::NotObserved))
        .collect();
    CommandDiagnostic {
        code: DiagnosticCode("migra.input.invalid".into()),
        severity: Severity::Error,
        message: "Input does not satisfy contract migra.project.".into(),
        parameters: [(
            "contract".into(),
            DiagnosticParameterValue::TextSafe {
                value: "migra.project".into(),
            },
        )]
        .into(),
        path: Location::None,
        related: vec![],
        redacted_details: Default::default(),
        scope: DiagnosticScope::Invocation,
        retry: Retry::AfterInput,
        error: Some(CommandErrorSummary {
            category: FailureCategory::Input,
            phase: Phase::BeforeDispatch,
        }),
        facts: Some(DiagnosticFactsDto {
            origin: DiagnosticOrigin::Builtin {
                component: "migra-contracts".into(),
            },
            responsibility: DiagnosticScope::Invocation,
            authority_scope: None,
            request: None,
            dispatch: DispatchKnowledge::NotApplicable,
            effect: EffectKnowledge::None,
            condition: ConditionKnowledge::NotChecked,
            context_slots,
            evidence_slots,
            evidence_refs: vec![],
            missing_facts: vec![],
        }),
    }
}

#[test]
fn supplied_diagnostics_use_registered_tagged_parameters_category_phase_and_retry() {
    let catalog = support::load_catalog().unwrap();
    support::validate_diagnostic(&catalog, &input_diagnostic()).unwrap();
    let mut cases = Vec::new();
    let mut bad = input_diagnostic();
    bad.code.0 = "migra.unknown.code".into();
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.parameters.clear();
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.parameters.insert(
        "raw_exception".into(),
        DiagnosticParameterValue::TextSafe {
            value: "password".into(),
        },
    );
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.parameters.insert(
        "contract".into(),
        DiagnosticParameterValue::Bool { value: false },
    );
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.parameters.insert(
        "contract".into(),
        DiagnosticParameterValue::TextSafe {
            value: "postgres://password@host".into(),
        },
    );
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.error.as_mut().unwrap().category = FailureCategory::Unknown;
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.error.as_mut().unwrap().phase = Phase::Reporting;
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.retry = Retry::SameRequest;
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.severity = Severity::Warning;
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.message.push('\u{001b}');
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.facts = None;
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.message = "password=a-private-value".into();
    cases.push(bad);
    let mut bad = input_diagnostic();
    bad.redacted_details
        .insert("exception".into(), "password=a-private-value".into());
    cases.push(bad);
    for bad in cases {
        assert!(support::validate_diagnostic(&catalog, &bad).is_err());
    }
}

fn unknown_diagnostic() -> CommandDiagnostic {
    let catalog = support::load_catalog().unwrap();
    let spec = &catalog.diagnostics["migra.execution.outcome_unknown"];
    let mut context_slots: std::collections::BTreeMap<_, _> = catalog.source.contexts
        [&spec.rules.context]
        .slots
        .iter()
        .map(|slot| (*slot, ContextSlotValue::NotObserved))
        .collect();
    context_slots.insert(
        ContextSlot::Invocation,
        ContextSlotValue::Observed {
            value: ContextObservedValue::Identity {
                namespace: ContextSlot::Invocation,
                value: OpaqueId("invocation-unknown".into()),
            }
            .into(),
        },
    );
    context_slots.insert(
        ContextSlot::Command,
        ContextSlotValue::Observed {
            value: ContextObservedValue::Command {
                program: Program::Migra,
                path: vec!["apply".into()],
            }
            .into(),
        },
    );
    context_slots.insert(
        ContextSlot::Phase,
        ContextSlotValue::Observed {
            value: ContextObservedValue::Phase {
                value: Phase::Observation,
            }
            .into(),
        },
    );
    context_slots.insert(
        ContextSlot::ResponsibilityScope,
        ContextSlotValue::Observed {
            value: ContextObservedValue::Scope {
                value: DiagnosticScope::Invocation,
            }
            .into(),
        },
    );
    let evidence_slots = catalog.source.evidence[&spec.rules.evidence]
        .slots
        .iter()
        .map(|slot| (*slot, EvidenceSlotValue::NotObserved))
        .collect();
    CommandDiagnostic {
        code: DiagnosticCode("migra.execution.outcome_unknown".into()),
        severity: Severity::Error,
        message: "The original effect outcome is unknown.".into(),
        parameters: Default::default(),
        path: Location::None,
        related: vec![],
        redacted_details: Default::default(),
        scope: DiagnosticScope::Invocation,
        retry: Retry::ReconcileFirst,
        error: Some(CommandErrorSummary {
            category: FailureCategory::Unknown,
            phase: Phase::Observation,
        }),
        facts: Some(DiagnosticFactsDto {
            origin: DiagnosticOrigin::Builtin {
                component: "migra-app".into(),
            },
            responsibility: DiagnosticScope::Invocation,
            authority_scope: None,
            request: None,
            dispatch: DispatchKnowledge::MayHaveSent {
                evidence_refs: vec![],
            },
            effect: EffectKnowledge::Unknown {
                evidence_refs: vec![],
            },
            condition: ConditionKnowledge::NotChecked,
            evidence_refs: vec![],
            missing_facts: vec![MissingFact {
                kind: MissingFactKind::OriginalRequestMapping,
                scope: DiagnosticScope::Invocation,
            }],
            context_slots,
            evidence_slots,
        }),
    }
}

#[test]
fn missing_mapping_and_evidence_remain_explicit_instead_of_becoming_confirmed_facts() {
    let catalog = support::load_catalog().unwrap();
    support::validate_diagnostic(&catalog, &unknown_diagnostic()).unwrap();
    let mut missing = unknown_diagnostic();
    missing.facts = None;
    assert!(support::validate_diagnostic(&catalog, &missing).is_err());
    let mut hidden = unknown_diagnostic();
    hidden.facts.as_mut().unwrap().missing_facts.clear();
    assert!(support::validate_diagnostic(&catalog, &hidden).is_err());
    let mut false_dispatch = unknown_diagnostic();
    false_dispatch.facts.as_mut().unwrap().dispatch = DispatchKnowledge::NotSent {
        evidence_refs: vec![],
    };
    assert!(support::validate_diagnostic(&catalog, &false_dispatch).is_err());
    let mut false_commit = unknown_diagnostic();
    false_commit.facts.as_mut().unwrap().effect = EffectKnowledge::Complete {
        evidence_refs: vec![],
    };
    assert!(support::validate_diagnostic(&catalog, &false_commit).is_err());
    let mut false_predicate = unknown_diagnostic();
    false_predicate.facts.as_mut().unwrap().condition = ConditionKnowledge::Satisfied {
        evidence_refs: vec![],
    };
    assert!(support::validate_diagnostic(&catalog, &false_predicate).is_err());
}

#[test]
fn unknown_info_is_permitted_only_as_successful_subject_observation() {
    let catalog = support::load_catalog().unwrap();
    let mut info = unknown_diagnostic();
    info.severity = Severity::Info;
    assert!(support::validate_diagnostic(&catalog, &info).is_err());
    support::validate_diagnostic_for(&catalog, &info, support::ObservationContext::SubjectQuery)
        .unwrap();
    assert!(
        support::validate_diagnostic_for(
            &catalog,
            &info,
            support::ObservationContext::DeclaredPartialQuery
        )
        .is_err()
    );
    let mut replay = unknown_diagnostic();
    replay.retry = Retry::SameRequest;
    assert!(support::validate_diagnostic(&catalog, &replay).is_err());
}

#[test]
fn resolved_slot_presence_typed_values_and_availability_cannot_be_skipped() {
    let catalog = support::load_catalog().unwrap();
    let mut missing = unknown_diagnostic();
    missing
        .facts
        .as_mut()
        .unwrap()
        .evidence_slots
        .remove(&EvidenceSlot::ReceiptObservation);
    assert!(support::validate_diagnostic(&catalog, &missing).is_err());
    let mut missing = unknown_diagnostic();
    missing
        .facts
        .as_mut()
        .unwrap()
        .context_slots
        .remove(&ContextSlot::SessionGeneration);
    assert!(support::validate_diagnostic(&catalog, &missing).is_err());
    let mut wrong = unknown_diagnostic();
    wrong.facts.as_mut().unwrap().context_slots.insert(
        ContextSlot::Invocation,
        ContextSlotValue::Observed {
            value: ContextObservedValue::Identity {
                namespace: ContextSlot::Run,
                value: OpaqueId("wrong".into()),
            }
            .into(),
        },
    );
    assert!(support::validate_diagnostic(&catalog, &wrong).is_err());
    let mut unavailable = unknown_diagnostic();
    unavailable.facts.as_mut().unwrap().evidence_slots.insert(
        EvidenceSlot::ReceiptObservation,
        EvidenceSlotValue::Unavailable,
    );
    unavailable
        .facts
        .as_mut()
        .unwrap()
        .evidence_slots
        .insert(EvidenceSlot::OutputObservation, EvidenceSlotValue::Withheld);
    support::validate_diagnostic(&catalog, &unavailable).unwrap();
    let mut fake_available = unavailable;
    fake_available
        .facts
        .as_mut()
        .unwrap()
        .evidence_slots
        .insert(
            EvidenceSlot::ReceiptObservation,
            EvidenceSlotValue::Available {
                evidence_refs: vec![],
            },
        );
    assert!(support::validate_diagnostic(&catalog, &fake_available).is_err());
}
