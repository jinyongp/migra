//! Process outcomes from typed responsibility facts, never diagnostic prose.
use crate::*;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssessmentError {
    InvalidPolicy,
    InvalidFacts(&'static str),
}

pub struct AssessmentEngine {
    policy: AssessmentPolicy,
}

const UNKNOWN: [AssessmentMatch; 3] = [
    AssessmentMatch::RequiredEffectUnknown,
    AssessmentMatch::RequiredConditionUnknown,
    AssessmentMatch::RequiredCompletionUnknown,
];
const PRIORITY: [FailureBasis; 10] = [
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
const KEYS: [AssessmentMatch; 17] = [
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

fn invalid(reason: &'static str) -> AssessmentError {
    AssessmentError::InvalidFacts(reason)
}
fn category(basis: FailureBasis) -> FailureCategory {
    match basis {
        FailureBasis::InvalidInput => FailureCategory::Input,
        FailureBasis::Unsupported => FailureCategory::Unsupported,
        FailureBasis::AuthorityDenied => FailureCategory::Authority,
        FailureBasis::StateConflict => FailureCategory::Conflict,
        FailureBasis::ConfirmedExecutionFailure | FailureBasis::UnsatisfiedCondition => {
            FailureCategory::Execution
        }
        FailureBasis::UnknownCondition | FailureBasis::UnknownEffect => FailureCategory::Unknown,
        FailureBasis::CompletionNotReached => FailureCategory::Incomplete,
        FailureBasis::UnavailableDependency => FailureCategory::Dependency,
        FailureBasis::ReportingFailure | FailureBasis::InternalFailure => FailureCategory::Internal,
    }
}

pub fn validate_assessment_facts(f: &TypedFailureFacts) -> Result<(), AssessmentError> {
    if f.contract == CompletionContract::Gate && !f.required_condition {
        return Err(invalid("Gate predicate is required."));
    }
    if matches!(
        f.contract,
        CompletionContract::Completion | CompletionContract::Wait
    ) && !f.required_completion
    {
        return Err(invalid("Completion knowledge is required."));
    }
    match (f.effect, f.effect_resolution) {
        (EffectStatus::Unknown, EffectResolution::Unresolved) => {}
        (EffectStatus::Unknown, _) => {
            return Err(invalid("Unknown effects require unresolved evidence."));
        }
        (EffectStatus::None, EffectResolution::Unresolved) => {
            return Err(invalid("Unresolved effects cannot become no effect."));
        }
        (
            EffectStatus::NotStarted | EffectStatus::Partial | EffectStatus::Complete,
            EffectResolution::Confirmed,
        ) => {}
        (EffectStatus::NotStarted | EffectStatus::Partial | EffectStatus::Complete, _) => {
            return Err(invalid("Effect scope is not confirmed."));
        }
        _ => {}
    }
    if matches!(f.dispatch, DispatchStage::Sent | DispatchStage::MayHaveSent)
        && f.effect == EffectStatus::None
        && f.effect_resolution != EffectResolution::Confirmed
    {
        return Err(invalid("Transport history cannot prove no effect."));
    }
    if f.contract == CompletionContract::Query
        && (f.effect != EffectStatus::None || f.required_effect)
    {
        return Err(invalid(
            "A query must preserve its own responsibility scope.",
        ));
    }
    if f.queried_subject_effect.is_some() && f.contract != CompletionContract::Query {
        return Err(invalid("Subject state belongs only to a query."));
    }
    if f.completion == CompletionFact::AcceptedDurably
        && (f.contract != CompletionContract::Acceptance
            || f.required_effect
            || f.required_condition
            || f.required_completion)
    {
        return Err(invalid(
            "Acceptance does not prove execution or predicates.",
        ));
    }
    if f.contract == CompletionContract::Acceptance && f.completion == CompletionFact::Met {
        return Err(invalid("Acceptance requires durable admission."));
    }
    if f.completion == CompletionFact::Met {
        if f.required_effect
            && (matches!(
                f.effect,
                EffectStatus::Unknown | EffectStatus::Partial | EffectStatus::NotStarted
            ) || (f.effect == EffectStatus::None
                && f.effect_resolution != EffectResolution::Confirmed))
        {
            return Err(invalid("Completion contradicts required effect knowledge."));
        }
        if f.required_condition && f.condition != ConditionStatus::Satisfied {
            return Err(invalid("Completion contradicts the required predicate."));
        }
        if f.failures
            .iter()
            .any(|e| e.basis != FailureBasis::ReportingFailure)
        {
            return Err(invalid("Blocking facts contradict completion."));
        }
    }
    for failure in &f.failures {
        if failure.category != category(failure.basis) {
            return Err(invalid("Failure basis and category disagree."));
        }
        if failure.obligation == FailureObligation::RetainedOutput
            && !matches!(
                f.output,
                OutputKnowledge::Unavailable | OutputKnowledge::Unknown
            )
        {
            return Err(invalid(
                "Retained-output failure requires unavailable output.",
            ));
        }
        let supported = match failure.basis {
            FailureBasis::UnknownEffect => f.required_effect && f.effect == EffectStatus::Unknown,
            FailureBasis::UnknownCondition => {
                f.required_condition && f.condition == ConditionStatus::Unknown
            }
            FailureBasis::UnsatisfiedCondition => f.condition == ConditionStatus::Unsatisfied,
            FailureBasis::ReportingFailure => f.reporting_failed,
            _ => true,
        };
        if !supported {
            return Err(invalid("A failure lacks its supporting observation."));
        }
    }
    Ok(())
}

impl AssessmentEngine {
    pub fn builtin() -> Result<Self, AssessmentError> {
        let image: serde_json::Value =
            serde_json::from_str(include_str!("../catalog/registry.json"))
                .map_err(|_| AssessmentError::InvalidPolicy)?;
        let policy: AssessmentPolicy = serde_json::from_value(image["assessment"].clone())
            .map_err(|_| AssessmentError::InvalidPolicy)?;
        if policy.kind != "migra.assessment_policy"
            || policy.api_version != 1
            || policy.required_unknown_priority != UNKNOWN
            || policy.causal_tiebreaker != PRIORITY
            || policy.rules.len() != KEYS.len()
            || policy.evaluation
                != "validate_facts_then_required_unknown_then_causal_minimum_then_typed_tiebreaker_then_exactly_one_key"
        {
            return Err(AssessmentError::InvalidPolicy);
        }
        let mut ids = BTreeSet::new();
        if policy
            .rules
            .iter()
            .any(|r| r.id.is_empty() || !ids.insert(&r.id) || r.exit_code > 8)
            || KEYS
                .iter()
                .any(|key| policy.rules.iter().filter(|r| r.key == *key).count() != 1)
        {
            return Err(AssessmentError::InvalidPolicy);
        }
        Ok(Self { policy })
    }

    fn key(&self, f: &TypedFailureFacts) -> Result<(AssessmentMatch, Vec<u32>), AssessmentError> {
        for (required, unknown, key, basis) in [
            (
                f.required_effect,
                f.effect == EffectStatus::Unknown,
                UNKNOWN[0],
                FailureBasis::UnknownEffect,
            ),
            (
                f.required_condition,
                f.condition == ConditionStatus::Unknown,
                UNKNOWN[1],
                FailureBasis::UnknownCondition,
            ),
            (
                f.required_completion,
                f.completion == CompletionFact::Unknown,
                UNKNOWN[2],
                FailureBasis::CompletionNotReached,
            ),
        ] {
            if required && unknown {
                return Ok((
                    key,
                    f.failures
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| e.basis == basis)
                        .map(|(i, _)| i as u32)
                        .collect(),
                ));
            }
        }
        let decisive = f
            .failures
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                !matches!(
                    e.basis,
                    FailureBasis::ReportingFailure
                        | FailureBasis::UnknownCondition
                        | FailureBasis::UnknownEffect
                )
            })
            .min_by_key(|(_, e)| {
                (
                    e.causal_rank,
                    PRIORITY
                        .iter()
                        .position(|b| *b == e.basis)
                        .unwrap_or(usize::MAX),
                )
            });
        if let Some((index, failure)) = decisive {
            let output = failure.obligation == FailureObligation::RetainedOutput;
            let key = match failure.basis {
                FailureBasis::InvalidInput => AssessmentMatch::InvalidInput,
                FailureBasis::Unsupported => AssessmentMatch::Unsupported,
                FailureBasis::AuthorityDenied => AssessmentMatch::AuthorityDenied,
                FailureBasis::StateConflict => AssessmentMatch::StateConflict,
                FailureBasis::ConfirmedExecutionFailure | FailureBasis::UnsatisfiedCondition => {
                    AssessmentMatch::ConfirmedFailure
                }
                FailureBasis::UnavailableDependency if output => AssessmentMatch::OutputDependency,
                FailureBasis::UnavailableDependency => AssessmentMatch::MissingDependency,
                FailureBasis::InternalFailure if output => AssessmentMatch::OutputInternal,
                FailureBasis::InternalFailure => AssessmentMatch::InternalFailure,
                FailureBasis::CompletionNotReached => AssessmentMatch::IncompleteContract,
                _ => return Err(invalid("Unsupported causal failure.")),
            };
            return Ok((key, vec![index as u32]));
        }
        let key = match (f.contract, f.completion) {
            (CompletionContract::Acceptance, CompletionFact::AcceptedDurably) => {
                AssessmentMatch::AcceptedDurably
            }
            (CompletionContract::Query, CompletionFact::Met) => AssessmentMatch::QueryMet,
            (_, CompletionFact::Met) => AssessmentMatch::ContractMet,
            (_, CompletionFact::NotReached | CompletionFact::WaitExpired) => {
                AssessmentMatch::IncompleteContract
            }
            _ => return Err(invalid("Required completion has no resolved branch.")),
        };
        if f.reporting_failed
            && matches!(
                key,
                AssessmentMatch::AcceptedDurably
                    | AssessmentMatch::QueryMet
                    | AssessmentMatch::ContractMet
            )
        {
            return Ok((
                AssessmentMatch::ReportingFailure,
                f.failures
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| e.basis == FailureBasis::ReportingFailure)
                    .map(|(i, _)| i as u32)
                    .collect(),
            ));
        }
        Ok((key, vec![]))
    }

    pub fn assess(&self, facts: &TypedFailureFacts) -> Result<SemanticAssessment, AssessmentError> {
        validate_assessment_facts(facts)?;
        let (key, decisive_fact_indices) = self.key(facts)?;
        let rule = self
            .policy
            .rules
            .iter()
            .find(|r| r.key == key)
            .ok_or(AssessmentError::InvalidPolicy)?;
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
            _ => Retry::AfterDependency,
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

    pub fn plan_set_exit(&self, children: &[ExitAssessment]) -> Result<u8, AssessmentError> {
        if children.is_empty() || children.iter().any(|c| c.code > 8) {
            return Err(invalid(
                "A plan set requires nonempty valid child assessments.",
            ));
        }
        Ok(if children.iter().any(|c| c.code == 6) {
            6
        } else {
            children.iter().find(|c| c.code != 0).map_or(0, |c| c.code)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_classifier_matches_independently_authored_expectations() {
        let engine = AssessmentEngine::builtin().unwrap();
        let corpus: AssessmentCaseCorpus =
            serde_json::from_str(include_str!("../fixtures/assessment-cases.json")).unwrap();
        for case in &corpus.cases {
            assert_eq!(
                engine
                    .assess(&corpus.profiles[&case.facts_profile])
                    .unwrap(),
                case.expected,
                "{}",
                case.id
            );
        }
    }
    #[test]
    fn unresolved_effect_cannot_be_relabelled_as_no_effect() {
        let corpus: AssessmentCaseCorpus =
            serde_json::from_str(include_str!("../fixtures/assessment-cases.json")).unwrap();
        let mut facts = corpus.profiles["unknown_effect"].clone();
        facts.effect = EffectStatus::None;
        assert!(AssessmentEngine::builtin().unwrap().assess(&facts).is_err());
    }
}
