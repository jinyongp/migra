use super::*;
use migra_contracts::{classifier::AssessmentEngine, *};
fn query() -> TypedFailureFacts {
    TypedFailureFacts {
        contract: CompletionContract::Query,
        completion: CompletionFact::Met,
        dispatch: DispatchStage::NotApplicable,
        effect: EffectStatus::None,
        effect_resolution: EffectResolution::NotApplicable,
        condition: ConditionStatus::NotChecked,
        output: OutputKnowledge::Available,
        required_effect: false,
        required_condition: false,
        required_completion: false,
        same_request_verified: false,
        reporting_failed: false,
        failures: vec![],
        queried_subject_effect: Some(EffectStatus::Unknown),
    }
}
#[test]
fn public_data_mapping_preserves_original_subject_unknown_and_query_exit() {
    let facts = query();
    let result = UseCaseResult::assess(
        &AssessmentEngine::builtin().unwrap(),
        facts.clone(),
        Some(7),
        vec![],
        vec![],
    )
    .unwrap();
    assert_eq!(result.outcome(), CommandOutcome::Succeeded);
    assert_eq!(result.effect_status(), EffectStatus::None);
    let mapped = result.map(|value| value.to_string());
    assert_eq!(mapped.data().map(String::as_str), Some("7"));
    assert_eq!(mapped.facts(), &facts);
    assert_eq!(mapped.assessment().assessment.code, 0);
    let parts = mapped.into_parts();
    assert_eq!(
        parts.facts.queried_subject_effect,
        Some(EffectStatus::Unknown)
    );
    assert_eq!(parts.assessment.effect_status, EffectStatus::None);
}
#[test]
fn invalid_gate_facts_cannot_construct_a_use_case_result() {
    let mut facts = query();
    facts.contract = CompletionContract::Gate;
    facts.queried_subject_effect = None;
    assert!(
        UseCaseResult::assess(
            &AssessmentEngine::builtin().unwrap(),
            facts,
            Some("success claim"),
            vec![],
            vec![]
        )
        .is_err()
    );
}
#[test]
fn unresolved_gate_condition_survives_data_mapping_with_unknown_exit() {
    let mut facts = query();
    facts.contract = CompletionContract::Gate;
    facts.completion = CompletionFact::NotReached;
    facts.condition = ConditionStatus::Unknown;
    facts.required_condition = true;
    facts.queried_subject_effect = None;
    let result = UseCaseResult::assess(
        &AssessmentEngine::builtin().unwrap(),
        facts.clone(),
        Some(false),
        vec![],
        vec![],
    )
    .unwrap()
    .map(|_| "data cannot prove the predicate");
    assert_eq!(result.assessment().assessment.code, 6);
    assert_eq!(result.condition_status(), ConditionStatus::Unknown);
    assert_eq!(result.facts(), &facts);
    let failed_report = result
        .reporting_failure(&AssessmentEngine::builtin().unwrap())
        .unwrap();
    assert_eq!(failed_report.assessment.code, 6);
    assert_eq!(failed_report.condition_status, ConditionStatus::Unknown);
}

#[test]
fn reporting_failure_keeps_confirmed_changes_and_an_existing_execution_failure() {
    let engine = AssessmentEngine::builtin().unwrap();
    let mut facts = query();
    facts.contract = CompletionContract::Mutation;
    facts.dispatch = DispatchStage::Sent;
    facts.effect = EffectStatus::Complete;
    facts.effect_resolution = EffectResolution::Confirmed;
    facts.required_effect = true;
    facts.queried_subject_effect = None;
    let result = UseCaseResult::assess(
        &engine,
        facts.clone(),
        Some("committed output"),
        vec![],
        vec![],
    )
    .unwrap();
    let failed_report = result.reporting_failure(&engine).unwrap();
    assert_eq!(failed_report.assessment.code, 1);
    assert_eq!(failed_report.effect_status, EffectStatus::Complete);
    assert_eq!(result.outcome(), CommandOutcome::Succeeded);
    assert_eq!(result.facts(), &facts);
    facts.completion = CompletionFact::NotReached;
    facts.effect = EffectStatus::Partial;
    facts.failures.push(TypedFailureFact {
        basis: FailureBasis::ConfirmedExecutionFailure,
        category: FailureCategory::Execution,
        phase: migra_contracts::Phase::Materialization,
        causal_rank: 0,
        obligation: FailureObligation::Contract,
    });
    let result = UseCaseResult::assess(&engine, facts, None::<()>, vec![], vec![]).unwrap();
    let failed_report = result.reporting_failure(&engine).unwrap();
    assert_eq!(failed_report.assessment.code, 5);
    assert_eq!(failed_report.effect_status, EffectStatus::Partial);
}
