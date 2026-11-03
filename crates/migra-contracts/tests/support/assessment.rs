//! Verification-only interpretation of the shipped declarative rule image.
//! No product crate links this helper or receives an executable classifier.

use migra_contracts::*;
use std::collections::BTreeSet;

pub fn load_policy() -> Result<AssessmentPolicy, String> {
    let value =
        super::catalog_support::toml_value(include_str!("../../policy/assessment-rules.toml"))?;
    let policy =
        serde_json::from_value(value).map_err(|error| format!("policy structure: {error}"))?;
    validate_policy(&policy)?;
    Ok(policy)
}

pub fn load_cases() -> Result<AssessmentCaseCorpus, String> {
    serde_json::from_str(include_str!("../../fixtures/assessment-cases.json"))
        .map_err(|error| format!("case structure: {error}"))
}

pub fn validate_policy(policy: &AssessmentPolicy) -> Result<(), String> {
    if policy.kind != "migra.assessment_policy" || policy.api_version != 1 {
        return Err("unsupported policy identity".into());
    }
    if policy.evaluation
        != "validate_facts_then_required_unknown_then_causal_minimum_then_typed_tiebreaker_then_exactly_one_key"
    {
        return Err("unsupported evaluation order".into());
    }
    if policy.required_unknown_priority
        != [
            AssessmentMatch::RequiredEffectUnknown,
            AssessmentMatch::RequiredConditionUnknown,
            AssessmentMatch::RequiredCompletionUnknown,
        ]
    {
        return Err("required uncertainty precedence changed".into());
    }
    let required_basis = [
        FailureBasis::InvalidInput,
        FailureBasis::Unsupported,
        FailureBasis::AuthorityDenied,
        FailureBasis::StateConflict,
        FailureBasis::ConfirmedExecutionFailure,
        FailureBasis::UnsatisfiedCondition,
        FailureBasis::UnavailableDependency,
        FailureBasis::CompletionNotReached,
        FailureBasis::ReportingFailure,
        FailureBasis::InternalFailure,
    ];
    if policy.causal_tiebreaker != required_basis {
        return Err("causal basis tie priority changed".into());
    }
    let all_keys = [
        AssessmentMatch::RequiredEffectUnknown,
        AssessmentMatch::RequiredConditionUnknown,
        AssessmentMatch::RequiredCompletionUnknown,
        AssessmentMatch::AcceptedDurably,
        AssessmentMatch::QueryMet,
        AssessmentMatch::ContractMet,
        AssessmentMatch::InvalidInput,
        AssessmentMatch::Unsupported,
        AssessmentMatch::AuthorityDenied,
        AssessmentMatch::StateConflict,
        AssessmentMatch::ConfirmedFailure,
        AssessmentMatch::OutputDependency,
        AssessmentMatch::OutputInternal,
        AssessmentMatch::MissingDependency,
        AssessmentMatch::IncompleteContract,
        AssessmentMatch::ReportingFailure,
        AssessmentMatch::InternalFailure,
    ];
    let mut ids = BTreeSet::new();
    for rule in &policy.rules {
        if rule.id.is_empty() || !ids.insert(&rule.id) || rule.exit_code > 8 {
            return Err("invalid rule id or process code".into());
        }
    }
    if policy.rules.len() != all_keys.len()
        || all_keys
            .iter()
            .any(|key| policy.rules.iter().filter(|rule| rule.key == *key).count() != 1)
    {
        return Err("each typed branch requires exactly one rule".into());
    }
    Ok(())
}

pub fn validate_facts(facts: &TypedFailureFacts) -> Result<(), String> {
    if facts.contract == CompletionContract::Gate && !facts.required_condition {
        return Err("Gate cannot omit its required predicate".into());
    }
    if matches!(
        facts.contract,
        CompletionContract::Completion | CompletionContract::Wait
    ) && !facts.required_completion
    {
        return Err("Completion and Wait cannot omit required completion knowledge".into());
    }
    match facts.effect {
        EffectStatus::Unknown if facts.effect_resolution != EffectResolution::Unresolved => {
            return Err("unknown effect must retain unresolved evidence".into());
        }
        EffectStatus::None if facts.effect_resolution == EffectResolution::Unresolved => {
            return Err("unresolved mutation cannot assert no effect".into());
        }
        EffectStatus::NotStarted | EffectStatus::Partial | EffectStatus::Complete
            if facts.effect_resolution != EffectResolution::Confirmed =>
        {
            return Err("effect claim lacks confirmed scope resolution".into());
        }
        _ => {}
    }
    if matches!(
        facts.dispatch,
        DispatchStage::Sent | DispatchStage::MayHaveSent
    ) && facts.effect == EffectStatus::None
        && facts.effect_resolution != EffectResolution::Confirmed
    {
        return Err("send history cannot become no effect without resolution".into());
    }
    if facts.contract == CompletionContract::Query
        && (facts.effect != EffectStatus::None || facts.required_effect)
    {
        return Err("query subject effect mixed into invocation responsibility".into());
    }
    if facts.queried_subject_effect.is_some() && facts.contract != CompletionContract::Query {
        return Err("queried subject projection belongs to Query".into());
    }
    if facts.completion == CompletionFact::AcceptedDurably
        && (facts.contract != CompletionContract::Acceptance
            || facts.required_effect
            || facts.required_condition
            || facts.required_completion)
    {
        return Err("durable acceptance cannot satisfy an effects completion contract".into());
    }
    if facts.contract == CompletionContract::Acceptance && facts.completion == CompletionFact::Met {
        return Err("Acceptance requires its durable admission evidence".into());
    }
    if facts.completion == CompletionFact::Met {
        if facts.required_effect
            && matches!(
                facts.effect,
                EffectStatus::Unknown | EffectStatus::Partial | EffectStatus::NotStarted
            )
        {
            return Err("completed effects contract contradicts effect knowledge".into());
        }
        if facts.required_condition && facts.condition != ConditionStatus::Satisfied {
            return Err("completed required gate lacks satisfaction".into());
        }
        if facts.required_effect
            && facts.effect == EffectStatus::None
            && facts.effect_resolution != EffectResolution::Confirmed
        {
            return Err("verified no-change completion lacks scope resolution".into());
        }
        if facts
            .failures
            .iter()
            .any(|fact| fact.basis != FailureBasis::ReportingFailure)
        {
            return Err("completion met contradicts blocking failure facts".into());
        }
    }
    for fact in &facts.failures {
        if fact.obligation == FailureObligation::RetainedOutput
            && !matches!(
                facts.output,
                OutputKnowledge::Unavailable | OutputKnowledge::Unknown
            )
        {
            return Err("retained-output failure lacks output unavailability".into());
        }
        let expected_category = match fact.basis {
            FailureBasis::InvalidInput => FailureCategory::Input,
            FailureBasis::Unsupported => FailureCategory::Unsupported,
            FailureBasis::AuthorityDenied => FailureCategory::Authority,
            FailureBasis::StateConflict => FailureCategory::Conflict,
            FailureBasis::ConfirmedExecutionFailure | FailureBasis::UnsatisfiedCondition => {
                FailureCategory::Execution
            }
            FailureBasis::UnknownCondition | FailureBasis::UnknownEffect => {
                FailureCategory::Unknown
            }
            FailureBasis::CompletionNotReached => FailureCategory::Incomplete,
            FailureBasis::UnavailableDependency => FailureCategory::Dependency,
            FailureBasis::ReportingFailure | FailureBasis::InternalFailure => {
                FailureCategory::Internal
            }
        };
        if fact.category != expected_category {
            return Err("typed basis and category contradict".into());
        }
        if fact.basis == FailureBasis::UnknownEffect
            && (facts.effect != EffectStatus::Unknown || !facts.required_effect)
        {
            return Err("unknown-effect blocker lacks required unresolved effect".into());
        }
        if fact.basis == FailureBasis::UnknownCondition
            && (facts.condition != ConditionStatus::Unknown || !facts.required_condition)
        {
            return Err("unknown-condition blocker lacks required predicate uncertainty".into());
        }
        if fact.basis == FailureBasis::UnsatisfiedCondition
            && facts.condition != ConditionStatus::Unsatisfied
        {
            return Err("unsatisfied-condition blocker has no failed predicate".into());
        }
        if fact.basis == FailureBasis::ReportingFailure && !facts.reporting_failed {
            return Err("reporting failure lacks reporting observation".into());
        }
    }
    Ok(())
}

fn selected_key(
    policy: &AssessmentPolicy,
    facts: &TypedFailureFacts,
) -> Result<(AssessmentMatch, Vec<u32>), String> {
    validate_facts(facts)?;
    for key in &policy.required_unknown_priority {
        let basis = match key {
            AssessmentMatch::RequiredEffectUnknown
                if facts.required_effect && facts.effect == EffectStatus::Unknown =>
            {
                Some(FailureBasis::UnknownEffect)
            }
            AssessmentMatch::RequiredConditionUnknown
                if facts.required_condition && facts.condition == ConditionStatus::Unknown =>
            {
                Some(FailureBasis::UnknownCondition)
            }
            AssessmentMatch::RequiredCompletionUnknown
                if facts.required_completion && facts.completion == CompletionFact::Unknown =>
            {
                Some(FailureBasis::CompletionNotReached)
            }
            _ => None,
        };
        if let Some(basis) = basis {
            let indices = facts
                .failures
                .iter()
                .enumerate()
                .filter(|(_, fact)| fact.basis == basis)
                .map(|(index, _)| index as u32)
                .collect();
            return Ok((*key, indices));
        }
    }
    let blocking: Vec<_> = facts
        .failures
        .iter()
        .enumerate()
        .filter(|(_, fact)| {
            !matches!(
                fact.basis,
                FailureBasis::ReportingFailure
                    | FailureBasis::UnknownEffect
                    | FailureBasis::UnknownCondition
            )
        })
        .collect();
    if let Some((index, fact)) = blocking.into_iter().min_by_key(|(_, fact)| {
        (
            fact.causal_rank,
            policy
                .causal_tiebreaker
                .iter()
                .position(|basis| *basis == fact.basis)
                .unwrap_or(usize::MAX),
        )
    }) {
        let missing_output = fact.obligation == FailureObligation::RetainedOutput;
        let key = match fact.basis {
            FailureBasis::InvalidInput => AssessmentMatch::InvalidInput,
            FailureBasis::Unsupported => AssessmentMatch::Unsupported,
            FailureBasis::AuthorityDenied => AssessmentMatch::AuthorityDenied,
            FailureBasis::StateConflict => AssessmentMatch::StateConflict,
            FailureBasis::ConfirmedExecutionFailure | FailureBasis::UnsatisfiedCondition => {
                AssessmentMatch::ConfirmedFailure
            }
            FailureBasis::UnavailableDependency if missing_output => {
                AssessmentMatch::OutputDependency
            }
            FailureBasis::UnavailableDependency => AssessmentMatch::MissingDependency,
            FailureBasis::CompletionNotReached => AssessmentMatch::IncompleteContract,
            FailureBasis::InternalFailure if missing_output => AssessmentMatch::OutputInternal,
            FailureBasis::InternalFailure => AssessmentMatch::InternalFailure,
            _ => return Err("unsupported blocking fact".into()),
        };
        return Ok((key, vec![index as u32]));
    }
    let base = match (facts.contract, facts.completion) {
        (CompletionContract::Acceptance, CompletionFact::AcceptedDurably) => {
            (AssessmentMatch::AcceptedDurably, vec![])
        }
        (CompletionContract::Query, CompletionFact::Met) => (AssessmentMatch::QueryMet, vec![]),
        (_, CompletionFact::Met) => (AssessmentMatch::ContractMet, vec![]),
        (_, CompletionFact::NotReached | CompletionFact::WaitExpired) => {
            (AssessmentMatch::IncompleteContract, vec![])
        }
        _ => return Err("no complete typed branch; reject invalid facts".into()),
    };
    if facts.reporting_failed
        && matches!(
            base.0,
            AssessmentMatch::AcceptedDurably
                | AssessmentMatch::QueryMet
                | AssessmentMatch::ContractMet
        )
    {
        return Ok((
            AssessmentMatch::ReportingFailure,
            facts
                .failures
                .iter()
                .enumerate()
                .filter(|(_, fact)| fact.basis == FailureBasis::ReportingFailure)
                .map(|(index, _)| index as u32)
                .collect(),
        ));
    }
    Ok(base)
}

pub fn assess(
    policy: &AssessmentPolicy,
    facts: &TypedFailureFacts,
) -> Result<SemanticAssessment, String> {
    validate_policy(policy)?;
    let (key, decisive_fact_indices) = selected_key(policy, facts)?;
    let mut matched = policy.rules.iter().filter(|rule| rule.key == key);
    let rule = matched.next().ok_or("missing branch")?;
    if matched.next().is_some() {
        return Err("ambiguous branch".into());
    }
    let retry = match rule.retry_policy {
        RetryAssessmentPolicy::Never => Retry::Never,
        RetryAssessmentPolicy::AfterInput => Retry::AfterInput,
        RetryAssessmentPolicy::AfterDependency => Retry::AfterDependency,
        RetryAssessmentPolicy::ReconcileOriginal => Retry::ReconcileFirst,
        RetryAssessmentPolicy::ReadSameRequestIfVerified
        | RetryAssessmentPolicy::ObserveSameRequestIfVerified
            if facts.same_request_verified =>
        {
            Retry::SameRequest
        }
        RetryAssessmentPolicy::ReadSameRequestIfVerified
        | RetryAssessmentPolicy::ObserveSameRequestIfVerified => Retry::AfterDependency,
    };
    Ok(SemanticAssessment {
        outcome: rule.outcome,
        effect_status: facts.effect,
        condition_status: facts.condition,
        assessment: ExitAssessment {
            code: rule.exit_code,
            reason: rule.reason,
            decisive_fact_indices,
        },
        retry,
        recovery: rule.recovery,
    })
}

pub fn plan_set_exit(
    policy: &AssessmentPolicy,
    children_in_input_order: &[ExitAssessment],
) -> Result<u8, String> {
    validate_policy(policy)?;
    if children_in_input_order.is_empty()
        || children_in_input_order.iter().any(|child| child.code > 8)
    {
        return Err("plan set requires nonempty valid child assessments".into());
    }
    match policy.plan_set_exit {
        PlanSetExitPolicy::RequiredUnknownThenFirstNonzeroInputOrder => {
            if children_in_input_order.iter().any(|child| child.code == 6) {
                return Ok(6);
            }
            Ok(children_in_input_order
                .iter()
                .find(|child| child.code != 0)
                .map_or(0, |child| child.code))
        }
    }
}
