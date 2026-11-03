#[path = "support/assessment.rs"]
mod assessment_support;
#[path = "support/catalog.rs"]
mod catalog_support;

use assessment_support::{assess, load_cases, load_policy, validate_facts, validate_policy};
use migra_contracts::*;
use std::collections::BTreeSet;

#[test]
fn independent_scenarios_cover_all_known_failure_families_and_rule_branches() {
    let policy = load_policy().unwrap();
    let corpus = load_cases().unwrap();
    let catalog = catalog_support::load_catalog().unwrap();
    assert_eq!(corpus.kind, "migra.assessment_cases");
    assert_eq!(corpus.api_version, 1);
    assert!(
        !corpus.provider_verified,
        "a fixture is not provider conformance evidence"
    );
    let mut ids = BTreeSet::new();
    let mut sources = BTreeSet::new();
    let mut used_profiles = BTreeSet::new();
    let mut exits = BTreeSet::new();
    let mut reasons = BTreeSet::new();
    for case in &corpus.cases {
        assert!(ids.insert(&case.id), "duplicate case {}", case.id);
        assert!(!case.justification.is_empty());
        sources.insert(case.source_case.as_str());
        used_profiles.insert(case.facts_profile.as_str());
        for code in &case.diagnostic_codes {
            assert!(
                catalog.diagnostics.contains_key(code),
                "{}: unregistered diagnostic {}",
                case.id,
                code
            );
        }
        let facts = corpus
            .profiles
            .get(&case.facts_profile)
            .expect("registered full fact profile");
        let actual = assess(&policy, facts).unwrap_or_else(|error| panic!("{}: {error}", case.id));
        assert_eq!(
            actual, case.expected,
            "independent expectation {} ({})",
            case.id, case.source_case
        );
        exits.insert(actual.assessment.code);
        reasons.insert(format!("{:?}", actual.assessment.reason));
        for index in &actual.assessment.decisive_fact_indices {
            assert!((*index as usize) < facts.failures.len());
        }
    }
    for number in 1..=36 {
        assert!(sources.contains(format!("ER-{number:02}").as_str()));
    }
    assert_eq!(
        used_profiles.len(),
        corpus.profiles.len(),
        "unreferenced profiles hide untested rules"
    );
    assert_eq!(exits, (0..=8).collect());
    assert_eq!(
        reasons.len(),
        12,
        "each semantic reason needs an independent scenario"
    );
}

#[test]
fn required_unknown_cannot_be_mutated_into_failure_success_or_safe_replay() {
    let policy = load_policy().unwrap();
    let corpus = load_cases().unwrap();
    let original = &corpus.profiles["unknown_effect"];
    for code in [0, 1, 2, 4, 5, 7, 8] {
        let mut altered = policy.clone();
        altered
            .rules
            .iter_mut()
            .find(|rule| rule.key == AssessmentMatch::RequiredEffectUnknown)
            .unwrap()
            .exit_code = code;
        assert_ne!(
            assess(&altered, original).unwrap(),
            corpus
                .cases
                .iter()
                .find(|case| case.id == "commit-ack-loss")
                .unwrap()
                .expected
        );
    }
    let mut altered = policy.clone();
    altered
        .rules
        .iter_mut()
        .find(|rule| rule.key == AssessmentMatch::RequiredEffectUnknown)
        .unwrap()
        .retry_policy = RetryAssessmentPolicy::ObserveSameRequestIfVerified;
    assert_ne!(
        assess(&altered, original).unwrap().retry,
        Retry::ReconcileFirst
    );
    assert_eq!(
        assess(&policy, original).unwrap().retry,
        Retry::ReconcileFirst
    );
}

#[test]
fn impossible_fact_combinations_fail_closed_instead_of_inventing_no_effect() {
    let corpus = load_cases().unwrap();
    let mut lost = corpus.profiles["unknown_effect"].clone();
    lost.effect = EffectStatus::None;
    assert!(validate_facts(&lost).is_err());
    let mut unsupported_receipt = corpus.profiles["unknown_effect"].clone();
    unsupported_receipt.effect = EffectStatus::Complete;
    assert!(validate_facts(&unsupported_receipt).is_err());
    let mut contradictory_category = corpus.profiles["dependency"].clone();
    contradictory_category.failures[0].category = FailureCategory::Input;
    assert!(validate_facts(&contradictory_category).is_err());
    let mut query = corpus.profiles["query_unknown"].clone();
    query.effect = EffectStatus::Unknown;
    query.effect_resolution = EffectResolution::Unresolved;
    assert!(validate_facts(&query).is_err());
    let mut accepted = corpus.profiles["detached"].clone();
    accepted.contract = CompletionContract::Completion;
    accepted.required_effect = true;
    assert!(validate_facts(&accepted).is_err());
    let mut unchecked_gate = corpus.profiles["gate_dependency"].clone();
    unchecked_gate.completion = CompletionFact::Met;
    unchecked_gate.failures.clear();
    assert!(validate_facts(&unchecked_gate).is_err());
}

#[test]
fn command_contract_obligations_cannot_be_disabled_with_fact_flags() {
    let policy = load_policy().unwrap();
    let corpus = load_cases().unwrap();
    let mut unchecked_gate = corpus.profiles["gate_dependency"].clone();
    unchecked_gate.completion = CompletionFact::Met;
    unchecked_gate.failures.clear();
    unchecked_gate.required_condition = false;
    assert!(validate_facts(&unchecked_gate).is_err());
    assert!(assess(&policy, &unchecked_gate).is_err());
    for profile in ["required_completion_unknown", "known_running"] {
        let mut weakened = corpus.profiles[profile].clone();
        weakened.required_completion = false;
        assert!(validate_facts(&weakened).is_err(), "{profile}");
        assert!(assess(&policy, &weakened).is_err(), "{profile}");
    }
}

#[test]
fn diagnostic_codes_are_not_a_process_code_lookup_table() {
    let policy = load_policy().unwrap();
    let corpus = load_cases().unwrap();
    let ids = [
        "query-unknown-run",
        "commit-ack-loss",
        "cancel-durably-accepted",
        "pin-gate-unsatisfied",
        "pin-normal-operation-conflict",
        "committed-output-dependency",
        "committed-output-internal",
        "query-output-unavailable",
    ];
    for id in ids {
        let case = corpus.cases.iter().find(|case| case.id == id).unwrap();
        assert_eq!(
            assess(&policy, &corpus.profiles[&case.facts_profile]).unwrap(),
            case.expected
        );
    }
    assert_eq!(
        corpus
            .cases
            .iter()
            .find(|case| case.id == "pin-gate-unsatisfied")
            .unwrap()
            .expected
            .assessment
            .code,
        5
    );
    assert_eq!(
        corpus
            .cases
            .iter()
            .find(|case| case.id == "pin-normal-operation-conflict")
            .unwrap()
            .expected
            .assessment
            .code,
        4
    );
    // Code names, messages, locale and provider exception strings are absent
    // from the evaluator signature, so they cannot supply classification facts.
}

#[test]
fn output_availability_cannot_relabel_an_unrelated_blocking_obligation() {
    let policy = load_policy().unwrap();
    let corpus = load_cases().unwrap();
    let mut facts = corpus.profiles["output_dependency"].clone();
    assert_eq!(
        assess(&policy, &facts).unwrap().recovery,
        RecoveryIntent::RecoverOutput
    );
    facts.failures[0].obligation = FailureObligation::Contract;
    let ordinary_dependency = assess(&policy, &facts).unwrap();
    assert_eq!(ordinary_dependency.assessment.code, 8);
    assert_eq!(ordinary_dependency.effect_status, EffectStatus::Complete);
    assert_eq!(
        ordinary_dependency.recovery,
        RecoveryIntent::RestoreDependency
    );
}

#[test]
fn required_unknown_precedes_even_an_earlier_causal_input_blocker() {
    let policy = load_policy().unwrap();
    let corpus = load_cases().unwrap();
    let mut facts = corpus.profiles["unknown_effect"].clone();
    facts.failures[0].causal_rank = 10;
    facts.failures.insert(
        0,
        TypedFailureFact {
            basis: FailureBasis::InvalidInput,
            category: FailureCategory::Input,
            phase: Phase::BeforeDispatch,
            causal_rank: 0,
            obligation: FailureObligation::Contract,
        },
    );
    let result = assess(&policy, &facts).unwrap();
    assert_eq!(result.assessment.code, 6);
    assert_eq!(result.assessment.decisive_fact_indices, [1]);
    assert_eq!(result.effect_status, EffectStatus::Unknown);
    assert_eq!(result.retry, Retry::ReconcileFirst);
}

#[test]
fn causal_order_and_ties_survive_diagnostic_and_fact_reordering() {
    let policy = load_policy().unwrap();
    let corpus = load_cases().unwrap();
    for profile in ["causal_conflict", "tie_authority_input"] {
        let original = &corpus.profiles[profile];
        let expected = assess(&policy, original).unwrap();
        let mut reordered = original.clone();
        reordered.failures.reverse();
        let actual = assess(&policy, &reordered).unwrap();
        assert_eq!(actual.outcome, expected.outcome);
        assert_eq!(actual.assessment.code, expected.assessment.code);
        assert_eq!(actual.assessment.reason, expected.assessment.reason);
        assert_eq!(actual.effect_status, expected.effect_status);
        let expected_basis =
            original.failures[expected.assessment.decisive_fact_indices[0] as usize].basis;
        let actual_basis =
            reordered.failures[actual.assessment.decisive_fact_indices[0] as usize].basis;
        assert_eq!(
            actual_basis, expected_basis,
            "indices remap to the original typed basis"
        );
    }
}

#[test]
fn ambiguous_missing_or_unrecognized_rules_are_not_accepted_as_fallback_success() {
    let policy = load_policy().unwrap();
    let mut duplicate = policy.clone();
    duplicate.rules.push(policy.rules[0].clone());
    assert!(validate_policy(&duplicate).is_err());
    let mut missing = policy.clone();
    missing.rules.remove(0);
    assert!(validate_policy(&missing).is_err());
    let mut priority = policy.clone();
    priority.required_unknown_priority.reverse();
    assert!(validate_policy(&priority).is_err());
    let mut invalid_exit = policy.clone();
    invalid_exit.rules[0].exit_code = 9;
    assert!(validate_policy(&invalid_exit).is_err());
    let mut json = serde_json::to_value(policy).unwrap();
    json["rules"][0]["expression"] = "provider.exit == 0".into();
    assert!(serde_json::from_value::<AssessmentPolicy>(json).is_err());
}

#[test]
fn reporting_failure_preserves_unknown_and_existing_nonzero_result() {
    let policy = load_policy().unwrap();
    let corpus = load_cases().unwrap();
    for profile in [
        "unknown_effect",
        "conflict",
        "partial_failure",
        "dependency",
    ] {
        let base = &corpus.profiles[profile];
        let before = assess(&policy, base).unwrap();
        let mut after = base.clone();
        after.reporting_failed = true;
        assert_eq!(assess(&policy, &after).unwrap(), before);
    }
    let completed = assess(&policy, &corpus.profiles["reporting_complete"]).unwrap();
    assert_eq!(completed.assessment.code, 1);
    assert_eq!(completed.effect_status, EffectStatus::Complete);
    assert_eq!(completed.recovery, RecoveryIntent::RecoverOutput);
    // CompletionFact already proves this contract was not reached. The caller
    // need not duplicate that fact in a separate diagnostic failure record.
    let mut known_incomplete = corpus.profiles["known_running"].clone();
    known_incomplete.failures.clear();
    assert_eq!(
        assess(&policy, &known_incomplete).unwrap().assessment.code,
        7
    );
    known_incomplete.reporting_failed = true;
    assert_eq!(
        assess(&policy, &known_incomplete).unwrap().assessment.code,
        7
    );
}

#[test]
fn plan_set_uses_input_order_and_retains_every_child_result() {
    let policy = load_policy().unwrap();
    let corpus = load_cases().unwrap();
    let cases = [
        "completion-success",
        "revision-conflict",
        "dependency-before-dispatch",
        "commit-ack-loss",
    ];
    let children: Vec<_> = cases
        .iter()
        .map(|id| {
            corpus
                .cases
                .iter()
                .find(|case| case.id == *id)
                .unwrap()
                .expected
                .clone()
        })
        .collect();
    let original = children.clone();
    let exits: Vec<_> = children
        .iter()
        .map(|child| child.assessment.clone())
        .collect();
    assert_eq!(
        assessment_support::plan_set_exit(&policy, &exits).unwrap(),
        6
    );
    assert_eq!(
        assessment_support::plan_set_exit(&policy, &exits[..3]).unwrap(),
        4
    );
    assert_eq!(
        assessment_support::plan_set_exit(&policy, &[exits[2].clone(), exits[1].clone()]).unwrap(),
        8
    );
    assert_eq!(
        assessment_support::plan_set_exit(&policy, &exits[..1]).unwrap(),
        0
    );
    assert!(assessment_support::plan_set_exit(&policy, &[]).is_err());
    assert_eq!(
        children, original,
        "a parent assessment cannot rewrite completed children as rolled back"
    );
}

#[cfg(feature = "schema")]
#[test]
fn corpus_and_policy_validate_against_source_derived_schemas() {
    let corpus = serde_json::to_value(load_cases().unwrap()).unwrap();
    let policy = serde_json::to_value(load_policy().unwrap()).unwrap();
    for (schema, value) in [
        (schemars::schema_for!(AssessmentCaseCorpus), corpus),
        (schemars::schema_for!(AssessmentPolicy), policy),
    ] {
        let schema = serde_json::to_value(schema).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        assert!(validator.is_valid(&value));
    }
    let schema = serde_json::to_value(schemars::schema_for!(TypedFailureFacts)).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let mut invalid =
        serde_json::to_value(load_cases().unwrap().profiles["complete"].clone()).unwrap();
    invalid["completion"] = "provider_claimed_success".into();
    assert!(!validator.is_valid(&invalid));
    let corpus = load_cases().unwrap();
    let mut unchecked_gate =
        serde_json::to_value(corpus.profiles["gate_dependency"].clone()).unwrap();
    unchecked_gate["required_condition"] = false.into();
    assert!(!validator.is_valid(&unchecked_gate));
    for profile in ["required_completion_unknown", "known_running"] {
        let mut weakened = serde_json::to_value(corpus.profiles[profile].clone()).unwrap();
        weakened["required_completion"] = false.into();
        assert!(!validator.is_valid(&weakened));
    }
}
