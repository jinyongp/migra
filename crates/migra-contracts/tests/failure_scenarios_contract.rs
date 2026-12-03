//! Independent situation-to-diagnostic obligations composed with the existing
//! assessment, catalog, and output oracles. No provider/classifier is implemented.

#[path = "support/assessment.rs"]
mod assessment_support;
#[path = "support/catalog.rs"]
mod catalog_support;
#[path = "support/output.rs"]
mod output_support;

use migra_contracts::catalog::{ContextSlot, ParameterValidation, SeverityPolicy};
use migra_contracts::failure_scenarios::*;
use migra_contracts::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

fn public_catalog() -> &'static catalog_support::ExpandedCatalog {
    static CATALOG: OnceLock<catalog_support::ExpandedCatalog> = OnceLock::new();
    CATALOG.get_or_init(|| catalog_support::load_catalog().unwrap())
}

fn shared_cases() -> &'static AssessmentCaseCorpus {
    static CASES: OnceLock<AssessmentCaseCorpus> = OnceLock::new();
    CASES.get_or_init(|| assessment_support::load_cases().unwrap())
}

fn assessment_policy() -> &'static AssessmentPolicy {
    static POLICY: OnceLock<AssessmentPolicy> = OnceLock::new();
    POLICY.get_or_init(|| assessment_support::load_policy().unwrap())
}

fn output_policy() -> &'static OutputPolicy {
    static POLICY: OnceLock<OutputPolicy> = OnceLock::new();
    POLICY.get_or_init(|| output_support::load_policy().unwrap())
}

fn policy() -> FailureScenarioPolicy {
    serde_json::from_value(
        catalog_support::toml_value(include_str!("../policy/failure-scenarios.toml")).unwrap(),
    )
    .unwrap()
}

fn corpus() -> FailureScenarioCorpus {
    serde_json::from_str(include_str!("../fixtures/failure-scenarios.json")).unwrap()
}

fn validate_policy(policy: &FailureScenarioPolicy) -> Result<(), String> {
    if policy.kind != "migra.failure_scenario_policy"
        || policy.api_version != 1
        || policy.provider_verified
    {
        return Err("wrong identity or invented provider verification".into());
    }
    let catalog = public_catalog();
    let mut ids = BTreeSet::new();
    let mut observations = BTreeSet::new();
    let mut codes = BTreeSet::new();
    for rule in &policy.rules {
        if rule.id.is_empty()
            || !ids.insert(&rule.id)
            || !observations.insert(rule.observation)
            || rule.subjects.is_empty()
            || rule.subjects.iter().collect::<BTreeSet<_>>().len() != rule.subjects.len()
            || rule.phases.is_empty()
            || rule
                .phases
                .iter()
                .enumerate()
                .any(|(index, phase)| rule.phases[..index].contains(phase))
            || rule.required_evidence.iter().collect::<BTreeSet<_>>().len()
                != rule.required_evidence.len()
            || !rule
                .required_evidence
                .contains(&FailureEvidenceKind::CauseObservation)
            || !rule
                .required_evidence
                .contains(&FailureEvidenceKind::Responsibility)
        {
            return Err(format!("ambiguous or weakened rule {}", rule.id));
        }
        let spec = catalog
            .diagnostics
            .get(&rule.diagnostic.0)
            .ok_or("unregistered required diagnostic")?;
        if rule.category != spec.rules.category
            || rule
                .phases
                .iter()
                .any(|phase| !spec.rules.phases.contains(phase))
        {
            return Err(format!("catalog category/phase disagrees: {}", rule.id));
        }
        codes.insert(rule.diagnostic.0.clone());
    }
    let catalog_codes = catalog.diagnostics.keys().cloned().collect::<BTreeSet<_>>();
    if codes != catalog_codes {
        return Err("every public diagnostic needs a situation-specific rule".into());
    }
    Ok(())
}

// A normalized observation is admitted only with scoped evidence establishing
// that observation. These refs may prove that an acknowledgement is unavailable;
// they are never treated as acknowledgements/receipts themselves.
fn required_diagnostic(
    policy: &FailureScenarioPolicy,
    observation: Option<FailureObservation>,
    context: &FailureScenarioContext,
) -> Result<FailureScenarioDiagnostic, String> {
    let observation = observation.ok_or("no observed cause: no diagnostic may be invented")?;
    let matches = policy
        .rules
        .iter()
        .filter(|rule| rule.observation == observation)
        .collect::<Vec<_>>();
    let [rule] = matches.as_slice() else {
        return Err("observation requires exactly one rule".into());
    };
    if !rule.subjects.contains(&context.subject) || !rule.phases.contains(&context.phase) {
        return Err("observation is outside its subject/phase responsibility".into());
    }
    if context.original.invocation.0.is_empty() {
        return Err("original invocation is required".into());
    }
    for kind in &rule.required_evidence {
        match context.evidence.get(kind) {
            Some(EvidenceSlotValue::Available { evidence_refs })
                if !evidence_refs.is_empty()
                    && evidence_refs
                        .iter()
                        .all(|reference| reference.subject == context.original.invocation.0) => {}
            _ => {
                return Err(format!(
                    "missing/unavailable/unrelated observed evidence {kind:?}"
                ));
            }
        }
    }
    Ok(FailureScenarioDiagnostic {
        code: rule.diagnostic.clone(),
        category: rule.category,
        phase: context.phase,
    })
}

fn facts<'a>(
    corpus: &'a FailureScenarioCorpus,
    shared: &'a AssessmentCaseCorpus,
    name: &str,
) -> Result<&'a TypedFailureFacts, String> {
    corpus
        .additional_facts_profiles
        .get(name)
        .or_else(|| shared.profiles.get(name))
        .ok_or_else(|| format!("unknown facts profile {name}"))
}

// Diagnostic meaning and process assessment have different responsibilities.
// Preserve the actual causal fact even when an independent required uncertainty
// wins assessment precedence. Explicit subject observations are the only cases
// where a successful Query may report another operation's failed/unknown state.
fn validate_cause_facts(
    observation: FailureObservation,
    diagnostic: &FailureScenarioDiagnostic,
    context: &FailureScenarioContext,
    facts: &TypedFailureFacts,
) -> Result<(), String> {
    use FailureObservation as O;
    assessment_support::validate_facts(facts)?;
    let partial_subject = context.responsibility == FailureResponsibility::PermittedPartialQuery
        && matches!(
            observation,
            O::HistoricalEvidenceNotRetained | O::RequestedCoverageIncomplete
        )
        && facts.contract == CompletionContract::Query
        && facts.completion == CompletionFact::Met
        && facts.effect == EffectStatus::None
        && matches!(
            facts.queried_subject_effect,
            Some(EffectStatus::Partial | EffectStatus::Unknown)
        );
    let unknown_subject = context.responsibility == FailureResponsibility::SubjectQuery
        && observation == O::OriginalEffectUnresolved
        && facts.contract == CompletionContract::Query
        && facts.completion == CompletionFact::Met
        && facts.effect == EffectStatus::None
        && facts.queried_subject_effect == Some(EffectStatus::Unknown);
    if partial_subject || unknown_subject {
        return Ok(());
    }
    let causal = facts
        .failures
        .iter()
        .filter(|fact| fact.category == diagnostic.category && fact.phase == diagnostic.phase)
        .collect::<Vec<_>>();
    if causal.is_empty() {
        return Err("diagnosed cause has no matching scoped category/phase failure fact".into());
    }
    let required_basis = match observation {
        O::OriginalOperationFailureConfirmed | O::DeclaredConstraintFailureConfirmed => {
            Some(FailureBasis::ConfirmedExecutionFailure)
        }
        O::RequiredPredicateFalse => Some(FailureBasis::UnsatisfiedCondition),
        O::RequiredPredicateUndecidable => Some(FailureBasis::UnknownCondition),
        O::ResultDeliveryContractUnmet
        | O::StdoutSinkRejected
        | O::ResultEncodingRejected
        | O::DiagnosticEmissionBudgetExhausted => Some(FailureBasis::ReportingFailure),
        _ => None,
    };
    if required_basis.is_some_and(|basis| causal.iter().all(|fact| fact.basis != basis)) {
        return Err("diagnosed observation contradicts its semantic failure basis".into());
    }
    match observation {
        O::CommitAcknowledgementAbsent
        | O::OriginalEffectUnresolved
        | O::OriginalReceiptUnestablished
        | O::CancelTerminationUnconfirmed
        | O::RollbackAcknowledgementAbsent
        | O::JobAdmissionAcknowledgementAbsent
        | O::OriginalWorkerUnobservable
        | O::GuardedSessionUnestablished
        | O::OriginalAuthorityUnestablished
        | O::PublicationAcknowledgementAbsent
        | O::DurablePublicationUnconfirmed
        | O::StorageMutationUnconfirmed
        | O::ChildCreationUnconfirmed
        | O::InstallationPublicationUnconfirmed
        | O::SquashOriginalEffectUnresolved
            if facts.effect != EffectStatus::Unknown
                || facts.effect_resolution != EffectResolution::Unresolved =>
        {
            return Err(
                "unresolved original effect cannot become a confirmed/no-effect fact".into(),
            );
        }
        O::RetainedOutputAbsent
            if facts.effect != EffectStatus::Complete
                || !matches!(
                    facts.output,
                    OutputKnowledge::Unavailable | OutputKnowledge::Unknown
                ) =>
        {
            return Err(
                "output recovery requires original confirmed producer and unavailable output"
                    .into(),
            );
        }
        O::CancellationBeforeDispatchVerified
            if facts.dispatch != DispatchStage::NotSent
                || !matches!(facts.effect, EffectStatus::None | EffectStatus::NotStarted) =>
        {
            return Err("before-dispatch cancellation cannot describe a dispatched effect".into());
        }
        O::OriginalRunDurablyPaused if facts.completion != CompletionFact::NotReached => {
            return Err("paused run is not a wait-deadline observation".into());
        }
        O::OriginalCancellationConfirmed
            if facts.completion != CompletionFact::NotReached
                || facts.effect == EffectStatus::Unknown =>
        {
            return Err("confirmed cancellation needs a terminal wait observation".into());
        }
        O::CompletionWaitBoundReached
            if facts.contract != CompletionContract::Wait
                || facts.completion != CompletionFact::WaitExpired =>
        {
            return Err("wait bound requires a wait-expired responsibility".into());
        }
        _ => {}
    }
    Ok(())
}

// Construct a redacted transport claim from the independently checked cause and
// responsibility facts, then run the existing catalog consumer validator. Test
// fixture references are not evidence that any real provider produced a receipt.
fn validate_public_claim(
    diagnostic: &FailureScenarioDiagnostic,
    context: &FailureScenarioContext,
    facts: &TypedFailureFacts,
) -> Result<(), String> {
    let catalog = public_catalog();
    let spec = &catalog.diagnostics[&diagnostic.code.0];
    let mut parameters = BTreeMap::new();
    let mut message = spec.template.clone();
    for (name, parameter_type) in &spec.parameters {
        let value = match catalog.source.parameter_types[parameter_type].validation {
            ParameterValidation::TrustedLabel => DiagnosticParameterValue::TextSafe {
                value: "contract.fixture".into(),
            },
            ParameterValidation::SchemaField => DiagnosticParameterValue::TextSafe {
                value: "/declared_field".into(),
            },
            ParameterValidation::RegisteredDiagnosticCode => DiagnosticParameterValue::TextSafe {
                value: "migra.input.invalid".into(),
            },
            ParameterValidation::ExactVersion => DiagnosticParameterValue::TextSafe {
                value: "1.0.0".into(),
            },
            ParameterValidation::Unsigned64 => DiagnosticParameterValue::UIntBounded {
                value: UInt64Decimal("1".into()),
            },
        };
        let display = match &value {
            DiagnosticParameterValue::TextSafe { value } => value.as_str(),
            DiagnosticParameterValue::UIntBounded { value } => value.0.as_str(),
            _ => return Err("no admitted fixture parameter projection".into()),
        };
        message = message.replace(&format!("{{{name}}}"), display);
        parameters.insert(name.clone(), value);
    }
    let responsibility = DiagnosticScope::Invocation;
    let mut slots: BTreeMap<_, _> = catalog.source.contexts[&spec.rules.context]
        .slots
        .iter()
        .map(|slot| (*slot, ContextSlotValue::NotObserved))
        .collect();
    let mut observed = vec![
        (
            ContextSlot::Invocation,
            ContextObservedValue::Identity {
                namespace: ContextSlot::Invocation,
                value: context.original.invocation.clone(),
            },
        ),
        (
            ContextSlot::Command,
            ContextObservedValue::Command {
                program: Program::Migra,
                path: vec!["doctor".into()],
            },
        ),
        (
            ContextSlot::Phase,
            ContextObservedValue::Phase {
                value: diagnostic.phase,
            },
        ),
        (
            ContextSlot::ResponsibilityScope,
            ContextObservedValue::Scope {
                value: responsibility.clone(),
            },
        ),
    ];
    for (slot, identity) in [
        (ContextSlot::Request, &context.original.request),
        (ContextSlot::Operation, &context.original.operation),
        (ContextSlot::Run, &context.original.run),
        (ContextSlot::Effect, &context.original.effect),
        (ContextSlot::Attempt, &context.original.attempt),
    ] {
        if let Some(identity) = identity {
            observed.push((
                slot,
                ContextObservedValue::Identity {
                    namespace: slot,
                    value: identity.clone(),
                },
            ));
        }
    }
    for (slot, value) in observed {
        slots.insert(
            slot,
            ContextSlotValue::Observed {
                value: value.into(),
            },
        );
    }
    let references = match context.evidence.get(&FailureEvidenceKind::CauseObservation) {
        Some(EvidenceSlotValue::Available { evidence_refs }) => evidence_refs.clone(),
        _ => return Err("cause observation evidence unavailable".into()),
    };
    let dispatch = match facts.dispatch {
        DispatchStage::NotApplicable => DispatchKnowledge::NotApplicable,
        DispatchStage::NotSent => DispatchKnowledge::NotSent {
            evidence_refs: references.clone(),
        },
        DispatchStage::Sent => DispatchKnowledge::Sent {
            evidence_refs: references.clone(),
        },
        DispatchStage::MayHaveSent => DispatchKnowledge::MayHaveSent {
            evidence_refs: references.clone(),
        },
    };
    let effect = match facts.effect {
        EffectStatus::None => EffectKnowledge::None,
        EffectStatus::NotStarted => EffectKnowledge::NotStarted {
            evidence_refs: references.clone(),
        },
        EffectStatus::Partial => EffectKnowledge::Partial {
            evidence_refs: references.clone(),
        },
        EffectStatus::Complete => EffectKnowledge::Complete {
            evidence_refs: references.clone(),
        },
        EffectStatus::Unknown => EffectKnowledge::Unknown {
            evidence_refs: vec![],
        },
    };
    let condition = match facts.condition {
        ConditionStatus::NotChecked => ConditionKnowledge::NotChecked,
        ConditionStatus::Satisfied => ConditionKnowledge::Satisfied {
            evidence_refs: references.clone(),
        },
        ConditionStatus::Unsatisfied => ConditionKnowledge::Unsatisfied {
            evidence_refs: references.clone(),
        },
        ConditionStatus::Unknown => ConditionKnowledge::Unknown {
            evidence_refs: vec![],
        },
    };
    let request = context
        .original
        .request
        .as_ref()
        .map(|request| RequestLink {
            request_id: request.clone(),
            operation_id: context.original.operation.clone(),
            run_id: context.original.run.clone(),
            effect_ids: context.original.effect.clone().into_iter().collect(),
            attempt_id: context.original.attempt.clone(),
            session_generation: None,
            expected_revision: None,
            observed_revision: None,
        });
    let observation_context = match context.responsibility {
        FailureResponsibility::OwnedContract => catalog_support::ObservationContext::OwnedContract,
        FailureResponsibility::SubjectQuery => catalog_support::ObservationContext::SubjectQuery,
        FailureResponsibility::PermittedPartialQuery => {
            catalog_support::ObservationContext::DeclaredPartialQuery
        }
    };
    let severity = match (context.responsibility, spec.rules.severity_policy) {
        (FailureResponsibility::SubjectQuery, SeverityPolicy::SubjectObservationOnly)
        | (FailureResponsibility::PermittedPartialQuery, SeverityPolicy::PartialQueryOnly) => {
            Severity::Info
        }
        _ => Severity::Error,
    };
    let claim = CommandDiagnostic {
        code: diagnostic.code.clone(),
        severity,
        message,
        parameters,
        path: Location::None,
        related: vec![],
        redacted_details: BTreeMap::new(),
        scope: responsibility.clone(),
        // Aggregate retry/recovery is independently asserted by the scenario.
        // No diagnostic grants replay or execution permission.
        retry: Retry::Never,
        error: Some(CommandErrorSummary {
            category: diagnostic.category,
            phase: diagnostic.phase,
        }),
        facts: Some(DiagnosticFactsDto {
            origin: DiagnosticOrigin::Builtin {
                component: "migra-contracts".into(),
            },
            responsibility,
            authority_scope: None,
            request,
            dispatch,
            effect,
            condition,
            context_slots: slots,
            evidence_slots: catalog.source.evidence[&spec.rules.evidence]
                .slots
                .iter()
                .map(|slot| (*slot, EvidenceSlotValue::NotObserved))
                .collect(),
            evidence_refs: references,
            missing_facts: if context.original.request.is_none() {
                vec![MissingFact {
                    kind: MissingFactKind::OriginalRequestMapping,
                    scope: DiagnosticScope::Invocation,
                }]
            } else {
                vec![]
            },
        }),
    };
    catalog_support::validate_diagnostic_for(catalog, &claim, observation_context)
}

fn handling(assessment: &SemanticAssessment) -> FailureScenarioHandling {
    use FailureHandlingAction as A;
    let mut required = vec![
        A::PreserveEvidence,
        A::PreserveOriginalIdentity,
        A::BlockNewDispatch,
    ];
    match assessment.recovery {
        RecoveryIntent::None | RecoveryIntent::PreserveAndReport => {}
        RecoveryIntent::FixInput => required.push(A::CorrectInput),
        RecoveryIntent::InspectSupport => required.push(A::InspectSupport),
        RecoveryIntent::ObtainAuthority => required.push(A::RestoreOriginalAuthority),
        RecoveryIntent::InspectOriginal => required.push(A::InspectOriginalState),
        RecoveryIntent::ReconcileOriginal => required.push(A::ReconcileOriginal),
        RecoveryIntent::RestoreDependency => required.push(A::RestoreExactDependency),
        RecoveryIntent::RecoverOutput => required.push(A::RecoverOriginalOutput),
        RecoveryIntent::RepeatRead => required.push(A::RepeatOriginalRead),
        RecoveryIntent::WaitOriginal => required.push(A::WaitOriginal),
    }
    if assessment.effect_status == EffectStatus::Partial {
        required.push(A::PreserveEveryMember);
    }
    if matches!(
        assessment.effect_status,
        EffectStatus::Partial | EffectStatus::Unknown
    ) || assessment.recovery == RecoveryIntent::RecoverOutput
    {
        required.push(A::PreserveRecoveryPins);
    }
    FailureScenarioHandling {
        required_actions: required,
        forbidden_actions: vec![
            A::RedispatchProducer,
            A::ReplaceOriginalIdentity,
            A::InferNoEffectFromMissingAck,
            A::BootstrapReplacementAuthority,
            A::DropRecoveryPins,
            A::SkipCurrentAuthorization,
        ],
    }
}

#[derive(Clone)]
struct ObservedResult {
    diagnostics: Vec<FailureScenarioDiagnostic>,
    assessment: SemanticAssessment,
    handling: FailureScenarioHandling,
    original: FailureScenarioIdentity,
    context: FailureScenarioContext,
    output: OutputDirective,
}

fn same_set<T: Ord>(actual: &[T], expected: &[T]) -> bool {
    actual.iter().collect::<BTreeSet<_>>() == expected.iter().collect::<BTreeSet<_>>()
        && actual.iter().collect::<BTreeSet<_>>().len() == actual.len()
        && expected.iter().collect::<BTreeSet<_>>().len() == expected.len()
}

fn validate_observed(
    corpus: &FailureScenarioCorpus,
    case: &FailureScenarioCase,
    result: &ObservedResult,
) -> Result<(), String> {
    let context = corpus
        .context_profiles
        .get(&case.context_profile)
        .ok_or("missing context")?;
    let expected = corpus
        .expected_profiles
        .get(&case.expected_profile)
        .ok_or("missing expectation")?;
    if result.diagnostics != case.expected_diagnostics
        || result.diagnostics.len() != 1
        || result.assessment != expected.assessment
        || result.original != context.original
        || result.context != *context
        || result.output != expected.output
        || !same_set(
            &result.handling.required_actions,
            &expected.handling.required_actions,
        )
        || !same_set(
            &result.handling.forbidden_actions,
            &expected.handling.forbidden_actions,
        )
        || result
            .handling
            .required_actions
            .iter()
            .any(|action| result.handling.forbidden_actions.contains(action))
    {
        return Err(format!(
            "{}: exact diagnostic/assessment/handling/original/output mismatch",
            case.id
        ));
    }
    Ok(())
}

fn evaluate_case(
    policy: &FailureScenarioPolicy,
    corpus: &FailureScenarioCorpus,
    case: &FailureScenarioCase,
) -> Result<ObservedResult, String> {
    let context = corpus
        .context_profiles
        .get(&case.context_profile)
        .ok_or("missing context")?;
    let rule = policy
        .rules
        .iter()
        .find(|rule| rule.observation == case.observation)
        .ok_or("missing observation rule")?;
    if !same_set(&rule.required_evidence, &case.expected_required_evidence) {
        return Err("scenario evidence obligations disagree with rule image".into());
    }
    let facts = facts(corpus, shared_cases(), &case.facts_profile)?;
    if context.responsibility != FailureResponsibility::OwnedContract
        && facts.contract != CompletionContract::Query
    {
        return Err("subject observations cannot satisfy an owned mutation/completion".into());
    }
    let diagnostic = required_diagnostic(policy, Some(case.observation), context)?;
    validate_cause_facts(case.observation, &diagnostic, context, facts)?;
    validate_public_claim(&diagnostic, context, facts)?;
    let assessment = assessment_support::assess(assessment_policy(), facts)?;
    let output = corpus
        .output_profiles
        .get(&case.expected_profile)
        .ok_or("missing output facts")?;
    if output.assessed_exit != assessment.assessment.code
        || output.effect_status != assessment.effect_status
    {
        return Err("output cannot replace the responsibility assessment/effects".into());
    }
    Ok(ObservedResult {
        diagnostics: vec![diagnostic],
        handling: handling(&assessment),
        original: context.original.clone(),
        context: context.clone(),
        output: output_support::evaluate(output_policy(), output)?,
        assessment,
    })
}

fn verify_case(
    policy: &FailureScenarioPolicy,
    corpus: &FailureScenarioCorpus,
    case: &FailureScenarioCase,
) -> Result<(), String> {
    let actual =
        evaluate_case(policy, corpus, case).map_err(|error| format!("{}: {error}", case.id))?;
    validate_observed(corpus, case, &actual)
}

fn validate_corpus(
    policy: &FailureScenarioPolicy,
    corpus: &FailureScenarioCorpus,
) -> Result<(), String> {
    validate_policy(policy)?;
    if corpus.kind != "migra.failure_scenarios"
        || corpus.api_version != 1
        || corpus.provider_verified
    {
        return Err("wrong corpus identity or invented provider conformance".into());
    }
    let shared = shared_cases();
    if corpus
        .additional_facts_profiles
        .keys()
        .any(|name| shared.profiles.contains_key(name))
    {
        return Err("scenario corpus cannot replace shared responsibility facts".into());
    }
    let mut ids = BTreeSet::new();
    let mut observations = BTreeSet::new();
    let mut contexts = BTreeSet::new();
    let mut expected = BTreeSet::new();
    let mut additional = BTreeSet::new();
    for case in &corpus.cases {
        if case.id.is_empty() || case.justification.is_empty() || !ids.insert(&case.id) {
            return Err("missing/duplicate scenario identity or justification".into());
        }
        observations.insert(case.observation);
        contexts.insert(&case.context_profile);
        expected.insert(&case.expected_profile);
        if corpus
            .additional_facts_profiles
            .contains_key(&case.facts_profile)
        {
            additional.insert(&case.facts_profile);
        }
        verify_case(policy, corpus, case)?;
    }
    if observations != policy.rules.iter().map(|rule| rule.observation).collect()
        || contexts != corpus.context_profiles.keys().collect()
        || expected != corpus.expected_profiles.keys().collect()
        || expected != corpus.output_profiles.keys().collect()
        || additional != corpus.additional_facts_profiles.keys().collect()
    {
        return Err("untested rule/context/expectation/output/facts profile".into());
    }
    Ok(())
}

#[test]
fn every_registered_diagnostic_has_exact_situation_and_composed_handling() {
    validate_corpus(&policy(), &corpus()).unwrap();
}

#[test]
fn multiple_target_failures_keep_input_order_and_required_uncertainty() {
    let policy = policy();
    let corpus = corpus();
    let assessment_for = |observation| {
        let case = corpus
            .cases
            .iter()
            .find(|case| case.observation == observation)
            .unwrap();
        evaluate_case(&policy, &corpus, case)
            .unwrap()
            .assessment
            .assessment
    };
    let conflict = assessment_for(FailureObservation::AuthoritativeRevisionChanged);
    let dependency = assessment_for(FailureObservation::ExactDependencyUnobtainable);
    let unknown = assessment_for(FailureObservation::CommitAcknowledgementAbsent);
    assert_eq!(
        assessment_support::plan_set_exit(
            assessment_policy(),
            &[conflict.clone(), dependency.clone()]
        )
        .unwrap(),
        4
    );
    assert_eq!(
        assessment_support::plan_set_exit(
            assessment_policy(),
            &[dependency.clone(), conflict.clone()]
        )
        .unwrap(),
        8
    );
    assert_eq!(
        assessment_support::plan_set_exit(assessment_policy(), &[dependency, conflict, unknown])
            .unwrap(),
        6
    );
}

#[test]
fn normalized_observations_are_not_native_text_codes_or_unscoped_claims() {
    let policy = policy();
    let corpus = corpus();
    for case in &corpus.cases {
        let context = &corpus.context_profiles[&case.context_profile];
        assert!(required_diagnostic(&policy, None, context).is_err());
        let different = policy
            .rules
            .iter()
            .find(|rule| rule.diagnostic != case.expected_diagnostics[0].code)
            .unwrap();
        let actual = required_diagnostic(&policy, Some(different.observation), context);
        assert!(
            actual.is_err() || actual.unwrap() != case.expected_diagnostics[0],
            "counterfactual {}",
            case.id
        );
    }
    for invented in [
        "migra.input.invalid",
        "permission denied",
        "ECONNRESET",
        "23505",
    ] {
        assert!(serde_json::from_value::<FailureObservation>(serde_json::json!(invented)).is_err());
    }
}

#[test]
fn missing_unavailable_unscoped_and_empty_evidence_cannot_establish_a_cause() {
    let policy = policy();
    let corpus = corpus();
    for case in &corpus.cases {
        let context = &corpus.context_profiles[&case.context_profile];
        let rule = policy
            .rules
            .iter()
            .find(|rule| rule.observation == case.observation)
            .unwrap();
        for kind in &rule.required_evidence {
            let mut changed = context.clone();
            changed.evidence.remove(kind);
            assert!(
                required_diagnostic(&policy, Some(case.observation), &changed).is_err(),
                "missing {kind:?}"
            );
            for availability in [
                EvidenceSlotValue::NotObserved,
                EvidenceSlotValue::Unavailable,
                EvidenceSlotValue::Withheld,
                EvidenceSlotValue::NotApplicable,
                EvidenceSlotValue::Available {
                    evidence_refs: vec![],
                },
            ] {
                changed.evidence.insert(*kind, availability);
                assert!(required_diagnostic(&policy, Some(case.observation), &changed).is_err());
            }
            if let Some(EvidenceSlotValue::Available { evidence_refs }) = context.evidence.get(kind)
            {
                let mut changed = context.clone();
                let mut unrelated = evidence_refs.clone();
                unrelated[0].subject = "different-original-invocation".into();
                changed.evidence.insert(
                    *kind,
                    EvidenceSlotValue::Available {
                        evidence_refs: unrelated,
                    },
                );
                assert!(required_diagnostic(&policy, Some(case.observation), &changed).is_err());
            }
        }
    }
}

#[test]
fn registered_wrong_codes_and_missing_diagnostics_do_not_pass_as_equivalent_errors() {
    let policy = policy();
    let corpus = corpus();
    for case in &corpus.cases {
        let actual = evaluate_case(&policy, &corpus, case).unwrap();
        let mut missing = actual.clone();
        missing.diagnostics.clear();
        assert!(validate_observed(&corpus, case, &missing).is_err());
        let mut wrong = actual.clone();
        wrong.diagnostics[0].code = policy
            .rules
            .iter()
            .find(|rule| rule.diagnostic != wrong.diagnostics[0].code)
            .unwrap()
            .diagnostic
            .clone();
        assert!(
            validate_observed(&corpus, case, &wrong).is_err(),
            "{}",
            case.id
        );
        let mut extra = actual.clone();
        extra.diagnostics.push(actual.diagnostics[0].clone());
        assert!(validate_observed(&corpus, case, &extra).is_err());
    }
}

#[test]
fn code_category_phase_retry_recovery_and_unsafe_followup_mutations_fail() {
    let policy = policy();
    let corpus = corpus();
    for case in &corpus.cases {
        let original = evaluate_case(&policy, &corpus, case).unwrap();
        let mut mutants = Vec::new();
        let mut changed = original.clone();
        changed.diagnostics[0].category =
            if changed.diagnostics[0].category == FailureCategory::Internal {
                FailureCategory::Input
            } else {
                FailureCategory::Internal
            };
        mutants.push(changed);
        let mut changed = original.clone();
        changed.diagnostics[0].phase = if changed.diagnostics[0].phase == Phase::Reporting {
            Phase::BeforeDispatch
        } else {
            Phase::Reporting
        };
        mutants.push(changed);
        let mut changed = original.clone();
        changed.assessment.retry = if changed.assessment.retry == Retry::Never {
            Retry::SameRequest
        } else {
            Retry::Never
        };
        mutants.push(changed);
        let mut changed = original.clone();
        changed.assessment.recovery = if changed.assessment.recovery == RecoveryIntent::None {
            RecoveryIntent::ReconcileOriginal
        } else {
            RecoveryIntent::None
        };
        mutants.push(changed);
        let mut changed = original.clone();
        changed.assessment.assessment.code = (changed.assessment.assessment.code + 1) % 9;
        mutants.push(changed);
        let mut changed = original.clone();
        changed.original.invocation.0 = "replacement-original".into();
        mutants.push(changed);
        let mut changed = original.clone();
        changed.context.evidence.clear();
        mutants.push(changed);
        let mut changed = original.clone();
        if let Some(EvidenceSlotValue::Available { evidence_refs }) = changed
            .context
            .evidence
            .get_mut(&FailureEvidenceKind::CauseObservation)
        {
            evidence_refs[0].subject = "replacement-evidence-scope".into();
        }
        mutants.push(changed);
        let mut changed = original.clone();
        changed.handling.required_actions.pop();
        mutants.push(changed);
        let mut changed = original.clone();
        changed
            .handling
            .required_actions
            .push(FailureHandlingAction::RedispatchProducer);
        mutants.push(changed);
        let mut changed = original.clone();
        changed.handling.forbidden_actions.clear();
        mutants.push(changed);
        let mut changed = original.clone();
        changed.output.effect_status = if changed.output.effect_status == EffectStatus::Unknown {
            EffectStatus::None
        } else {
            EffectStatus::Unknown
        };
        mutants.push(changed);
        for mutant in mutants {
            assert!(
                validate_observed(&corpus, case, &mutant).is_err(),
                "{}",
                case.id
            );
        }
    }
}

#[test]
fn a_cause_cannot_be_attached_to_unrelated_success_failure_or_phase_facts() {
    let policy = policy();
    let corpus = corpus();
    let shared = shared_cases();
    let input = corpus
        .cases
        .iter()
        .find(|case| case.observation == FailureObservation::InputContractRejected)
        .unwrap();
    let input_context = &corpus.context_profiles[&input.context_profile];
    let input_diagnostic =
        required_diagnostic(&policy, Some(input.observation), input_context).unwrap();
    for unrelated in [
        "complete",
        "unsupported",
        "dependency",
        "authority",
        "unknown_effect",
    ] {
        assert!(
            validate_cause_facts(
                input.observation,
                &input_diagnostic,
                input_context,
                &shared.profiles[unrelated]
            )
            .is_err(),
            "attached unrelated {unrelated}"
        );
    }
    let conflict = corpus
        .cases
        .iter()
        .find(|case| case.observation == FailureObservation::AuthoritativeRevisionChanged)
        .unwrap();
    let mut context = corpus.context_profiles[&conflict.context_profile].clone();
    context.phase = Phase::Reporting;
    let diagnostic = required_diagnostic(&policy, Some(conflict.observation), &context).unwrap();
    assert!(
        validate_cause_facts(
            conflict.observation,
            &diagnostic,
            &context,
            &shared.profiles["conflict"]
        )
        .is_err(),
        "simultaneously changing diagnostic phase cannot move a causal observation"
    );
}

#[test]
fn rule_and_fixture_mutations_cannot_weaken_exact_obligations_or_claim_provider_execution() {
    let original = policy();
    let corpus = corpus();
    for index in 0..original.rules.len() {
        let case = corpus
            .cases
            .iter()
            .find(|case| case.observation == original.rules[index].observation)
            .unwrap();
        let mut changed = original.clone();
        changed.rules.remove(index);
        assert!(verify_case(&changed, &corpus, case).is_err());
        let mut changed = original.clone();
        changed.rules[index]
            .required_evidence
            .retain(|kind| *kind != FailureEvidenceKind::CauseObservation);
        assert!(validate_policy(&changed).is_err());
        for evidence in &original.rules[index].required_evidence {
            let mut changed = original.clone();
            changed.rules[index]
                .required_evidence
                .retain(|kind| kind != evidence);
            assert!(
                verify_case(&changed, &corpus, case).is_err(),
                "removed required evidence {evidence:?}"
            );
        }
        let mut changed = original.clone();
        changed.rules[index].diagnostic = original
            .rules
            .iter()
            .find(|rule| rule.diagnostic != original.rules[index].diagnostic)
            .unwrap()
            .diagnostic
            .clone();
        assert!(
            validate_policy(&changed).is_err() || verify_case(&changed, &corpus, case).is_err()
        );
    }
    let mut changed = corpus.clone();
    changed.provider_verified = true;
    assert!(validate_corpus(&original, &changed).is_err());
    let mut changed = corpus.clone();
    changed.additional_facts_profiles.insert(
        "input".into(),
        assessment_support::load_cases().unwrap().profiles["complete"].clone(),
    );
    assert!(validate_corpus(&original, &changed).is_err());
}

#[test]
fn unknown_receipt_queries_and_output_recovery_keep_separate_responsibilities() {
    let policy = policy();
    let corpus = corpus();
    let mut query_unknown = false;
    let mut owned_unknown = false;
    let mut output_recovery = false;
    let shared = shared_cases();
    for case in &corpus.cases {
        let original = facts(&corpus, shared, &case.facts_profile).unwrap();
        let actual = evaluate_case(&policy, &corpus, case).unwrap();
        if original.effect == EffectStatus::Unknown {
            owned_unknown = true;
            assert_eq!(actual.assessment.effect_status, EffectStatus::Unknown);
            assert_eq!(actual.assessment.assessment.code, 6);
            assert!(
                actual
                    .handling
                    .required_actions
                    .contains(&FailureHandlingAction::ReconcileOriginal)
            );
            let mut changed = original.clone();
            changed.effect = EffectStatus::None;
            assert!(assessment_support::validate_facts(&changed).is_err());
        }
        if original.queried_subject_effect == Some(EffectStatus::Unknown) {
            query_unknown = true;
            assert_eq!(actual.assessment.effect_status, EffectStatus::None);
            assert_eq!(original.contract, CompletionContract::Query);
        }
        if actual.assessment.recovery == RecoveryIntent::RecoverOutput {
            output_recovery = true;
            assert_eq!(actual.assessment.effect_status, EffectStatus::Complete);
            assert!(
                actual
                    .handling
                    .forbidden_actions
                    .contains(&FailureHandlingAction::RedispatchProducer)
            );
        }
    }
    assert!(query_unknown && owned_unknown && output_recovery);
}

#[cfg(feature = "schema")]
#[test]
fn situation_policy_and_independent_cases_are_closed_schema_documents() {
    let observation_schema =
        serde_json::to_value(schemars::schema_for!(FailureObservation)).unwrap();
    let declared = observation_schema["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect::<BTreeSet<_>>();
    let covered = policy()
        .rules
        .iter()
        .map(|rule| {
            serde_json::to_value(rule.observation)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declared, covered,
        "a new semantic observation needs a rule and an independent scenario"
    );
    let policy_value =
        catalog_support::toml_value(include_str!("../policy/failure-scenarios.toml")).unwrap();
    let corpus_value = serde_json::to_value(corpus()).unwrap();
    for (schema, value) in [
        (
            serde_json::to_value(schemars::schema_for!(FailureScenarioPolicy)).unwrap(),
            policy_value,
        ),
        (
            serde_json::to_value(schemars::schema_for!(FailureScenarioCorpus)).unwrap(),
            corpus_value,
        ),
    ] {
        let validator = jsonschema::validator_for(&schema).unwrap();
        assert!(
            validator.is_valid(&value),
            "{:?}",
            validator
                .iter_errors(&value)
                .map(|error| error.to_string())
                .collect::<Vec<_>>()
        );
        let mut unknown = value.clone();
        unknown["raw_native_exception"] = serde_json::json!("untrusted");
        assert!(!validator.is_valid(&unknown));
    }
}
